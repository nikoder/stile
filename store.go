package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// StoredCredential wraps the library's credential with bookkeeping shown
// to the human (name, timestamps). The embedded webauthn.Credential holds
// the public key, credential ID and sign counter.
type StoredCredential struct {
	Name       string              `json:"name"`
	AddedAt    time.Time           `json:"added_at"`
	LastUsedAt time.Time           `json:"last_used_at"`
	Credential webauthn.Credential `json:"credential"`
}

type UserRecord struct {
	// ID is the WebAuthn user handle: random bytes fixed at creation,
	// never the username (the spec forbids PII in user handles).
	ID       []byte `json:"id"`
	Username string `json:"username"`
	// Admin users can mint invite codes. Set automatically for the
	// bootstrap user; editable by hand in users.json or via
	// STILE_ADMIN_USERS.
	Admin bool `json:"admin"`
	// SessionEpoch is the revocation lever: every cookie embeds the epoch
	// it was minted under and is rejected on mismatch. Bump this number
	// (edit users.json — the file is re-read on change) to kill every
	// outstanding session for the user at once.
	SessionEpoch int64 `json:"session_epoch"`
	// Disputed is the frozen state: no login, step-up, ticket redemption
	// or invite works for the account until an admin clears it (or the
	// flag is edited away in users.json).
	Disputed bool `json:"disputed,omitempty"`
	// AllowedHosts, when non-empty, is the only set of app hostnames this
	// user's tickets and service cookies work for (case-insensitive exact
	// match against X-Forwarded-Host). Empty/absent = every gated host —
	// back-compat, and the right default for single-operator deployments.
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
	// FreezeEpoch is embedded in the user's device freeze tokens at mint.
	// Bumping it is the remediation for a LEAKED freeze token (year-long
	// freeze-DoS otherwise): all the user's tokens die at once and their
	// real devices re-arm at next login. Deliberately NOT bumpable from
	// any ordinary session — only an admin step-up (for OTHER accounts)
	// or a users.json edit (for one's own) — so a stolen session or even
	// a stolen admin key cannot disarm the admin's own devices.
	FreezeEpoch int64              `json:"freeze_epoch,omitempty"`
	CreatedAt   time.Time          `json:"created_at"`
	Credentials []StoredCredential `json:"credentials"`
}

// Store is a mutex-guarded JSON file. The whole dataset is a handful of
// public keys for a handful of humans; a database would be ceremony.
//
// The file is re-read whenever its mtime/size changes, so a hand edit
// (delete a user, bump an epoch) takes effect on the next request — no
// restart, and no risk of the next login's save clobbering the edit.
type Store struct {
	mu   sync.Mutex
	path string
	data map[string]*UserRecord

	loadedMod  time.Time
	loadedSize int64
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, data: map[string]*UserRecord{}}
	if err := s.reloadLocked(); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *Store) reloadLocked() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	data := map[string]*UserRecord{}
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	s.data = data
	if st, err := os.Stat(s.path); err == nil {
		s.loadedMod, s.loadedSize = st.ModTime(), st.Size()
	}
	return nil
}

// maybeReloadLocked picks up external edits to users.json. On a parse
// error the previous in-memory state is kept (and the error logged) so a
// half-finished edit can't lock everyone out.
func (s *Store) maybeReloadLocked() {
	st, err := os.Stat(s.path)
	if err != nil {
		return
	}
	if st.ModTime().Equal(s.loadedMod) && st.Size() == s.loadedSize {
		return
	}
	if err := s.reloadLocked(); err != nil {
		log.Printf("users.json changed but failed to reload (keeping previous state): %v", err)
		// Remember the broken version so the error isn't logged per-request.
		s.loadedMod, s.loadedSize = st.ModTime(), st.Size()
	} else {
		log.Printf("users.json reloaded (external change)")
	}
}

// Get returns a deep-enough copy: callers may read the record and its
// credential slice without racing later writes.
func (s *Store) Get(username string) *UserRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return nil
	}
	cp := *rec
	cp.Credentials = append([]StoredCredential(nil), rec.Credentials...)
	// Deep-copied so no caller shares the live backing array — the first
	// future in-place mutation would otherwise be a cross-request race.
	cp.AllowedHosts = append([]string(nil), rec.AllowedHosts...)
	return &cp
}

func (s *Store) UserCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	return len(s.data)
}

// AddCredential creates the user record on first enrollment. userID is the
// handle the registration ceremony ran with; for an existing user it must
// match the stored handle. admin and hosts are only applied when creating
// the record (invites may carry an initial host allowlist).
func (s *Store) AddCredential(username string, userID []byte, name string, cred webauthn.Credential, admin bool, hosts []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		rec = &UserRecord{ID: userID, Username: username, Admin: admin, AllowedHosts: hosts, CreatedAt: time.Now().UTC()}
		s.data[username] = rec
	} else if !bytes.Equal(rec.ID, userID) {
		return fmt.Errorf("user handle mismatch for %q", username)
	} else if len(hosts) > 0 {
		// Belt for the invite-hosts TOCTOU: silently ignoring an initial
		// allowlist because the record appeared mid-ceremony would leave
		// the account wider than the admin intended.
		return fmt.Errorf("initial hosts are create-only and %q already exists", username)
	}
	rec.Credentials = append(rec.Credentials, StoredCredential{
		Name:       name,
		AddedAt:    time.Now().UTC(),
		LastUsedAt: time.Now().UTC(),
		Credential: cred,
	})
	return s.saveLocked()
}

// TouchCredential persists the post-login credential state (sign counter)
// and bumps last_used_at.
func (s *Store) TouchCredential(username string, cred *webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	for i := range rec.Credentials {
		if bytes.Equal(rec.Credentials[i].Credential.ID, cred.ID) {
			rec.Credentials[i].Credential = *cred
			rec.Credentials[i].LastUsedAt = time.Now().UTC()
			return s.saveLocked()
		}
	}
	return fmt.Errorf("unknown credential for %q", username)
}

// RenameCredential changes a credential's display name.
func (s *Store) RenameCredential(username string, credID []byte, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	for i := range rec.Credentials {
		if bytes.Equal(rec.Credentials[i].Credential.ID, credID) {
			rec.Credentials[i].Name = name
			return s.saveLocked()
		}
	}
	return fmt.Errorf("unknown credential for %q", username)
}

// DeleteCredential removes a credential. Deleting a key is treated as a
// revocation event (keys get deleted because they're lost or distrusted),
// so the epoch is bumped: every outstanding session dies, including ones
// that key minted. Deleting the LAST credential is allowed — its honest
// use is decommissioning a key you still hold (the step-up needs it) —
// and leaves the account credential-less until an admin invite
// re-enrolls it. The handler demands an explicit confirmation for that
// case. The stolen-key scenario is the freeze flow's job, not this one's.
func (s *Store) DeleteCredential(username string, credID []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	for i := range rec.Credentials {
		if bytes.Equal(rec.Credentials[i].Credential.ID, credID) {
			rec.Credentials = append(rec.Credentials[:i], rec.Credentials[i+1:]...)
			rec.SessionEpoch++
			return s.saveLocked()
		}
	}
	return fmt.Errorf("unknown credential for %q", username)
}

// canonHost canonicalizes a hostname for comparison and learning:
// lowercase (plain ToLower + ==, NOT EqualFold — full Unicode folding
// would make this code's safety rest on the reverse proxy never routing
// a Unicode-Host request here) and ANY port stripped. stile authorizes
// HOSTNAMES, never host:port pairs: the reverse proxy's host matching
// ignores the Host header's port, so two spellings differing only by
// port reach the SAME backend — port-distinct authorization is
// unexpressible behind such a proxy, and treating port variants as
// distinct would turn every gated host into 65k learnable, grantable
// aliases (de-listing the canonical name would not revoke an alias
// grant). Port-distinct services need distinct hostnames.
func canonHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	// SplitHostPort rather than suffix-trims: exactly ONE port is
	// considered, so a malformed "host:80:443" cannot strip its way to a
	// clean hostname (it stays uncanonical and matches nothing).
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// MayAccess reports whether the user is authorized for an app host.
func (r *UserRecord) MayAccess(host string) bool {
	if len(r.AllowedHosts) == 0 {
		return true
	}
	host = canonHost(host)
	for _, h := range r.AllowedHosts {
		if canonHost(h) == host {
			return true
		}
	}
	return false
}

// SetAllowedHosts replaces the user's host allowlist (nil/empty = all).
func (s *Store) SetAllowedHosts(username string, hosts []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	rec.AllowedHosts = hosts
	return s.saveLocked()
}

// Users returns copies of every record, sorted by username.
func (s *Store) Users() []*UserRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	names := make([]string, 0, len(s.data))
	for n := range s.data {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]*UserRecord, 0, len(names))
	for _, n := range names {
		rec := s.data[n]
		cp := *rec
		cp.Credentials = append([]StoredCredential(nil), rec.Credentials...)
		cp.AllowedHosts = append([]string(nil), rec.AllowedHosts...)
		out = append(out, &cp)
	}
	return out
}

// Freeze puts the account in the disputed state and revokes everything
// outstanding. Idempotent: freezing a frozen account is a no-op.
func (s *Store) Freeze(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	if rec.Disputed {
		return nil
	}
	rec.Disputed = true
	rec.SessionEpoch++
	return s.saveLocked()
}

// ClearDispute unfreezes the account and bumps the epoch AGAIN: the user
// signs in fresh anyway, and the bump guarantees that nothing minted
// before — or during — the dispute survives into the cleared state.
func (s *Store) ClearDispute(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	rec.Disputed = false
	rec.SessionEpoch++
	return s.saveLocked()
}

// DisarmFreezeTokens bumps the user's freeze epoch: every outstanding
// device freeze token dies, remediating a leaked one. Real devices re-arm
// at the next login tap.
func (s *Store) DisarmFreezeTokens(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return fmt.Errorf("unknown user %q", username)
	}
	rec.FreezeEpoch++
	return s.saveLocked()
}

// BumpEpoch invalidates every outstanding cookie for the user ("sign out
// everywhere" / the panic button) and returns the new epoch.
func (s *Store) BumpEpoch(username string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeReloadLocked()
	rec, ok := s.data[username]
	if !ok {
		return 0, fmt.Errorf("unknown user %q", username)
	}
	rec.SessionEpoch++
	return rec.SessionEpoch, s.saveLocked()
}

// saveLocked writes atomically (temp + rename) and fsyncs both the file
// and its directory: this box has lost power with dirty storage before,
// and a truncated users.json means total lockout.
func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: persist the rename itself
		d.Close()
	}
	if st, err := os.Stat(s.path); err == nil {
		s.loadedMod, s.loadedSize = st.ModTime(), st.Size()
	}
	return nil
}
