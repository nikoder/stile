package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// hostLog is the learned service universe behind the admin access matrix.
// stile has no configured list of gated services — the reverse proxy owns
// that — so it records every app hostname /verify is actually asked
// about. Learning happens ONLY on real forward_auth subrequests: a
// hostname arriving there is one the proxy really routes through stile.
// Ticket-mint targets are deliberately never learned — any signed-in user
// can name an arbitrary in-zone hostname in ?rd= and would pollute the
// matrix with it.
//
// The file is hand-editable like users.json (re-read on mtime/size
// change): deleting a retired service's entry is the cleanup path.
type hostSeen struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type hostLog struct {
	mu   sync.Mutex
	path string
	data map[string]*hostSeen

	loadedMod  time.Time
	loadedSize int64
	lastSave   time.Time
	lastCapLog time.Time
}

// maxLearnedHosts caps the log: with every gated host named explicitly in
// the proxy config the set stays tiny, but forward_auth on a wildcard
// route would otherwise let client-chosen Host headers grow this file
// without bound.
const maxLearnedHosts = 256

// lastSeenFlush throttles persistence of bare last_seen updates — a new
// host is written immediately, a timestamp refresh at most this often.
const lastSeenFlush = time.Hour

// openHostLog never fails the process: this file is an advisory cache,
// and a corrupt one (e.g. truncated by power loss) must not keep the
// whole gate from starting. It is logged and rebuilt from live traffic.
func openHostLog(path string) *hostLog {
	l := &hostLog{path: path, data: map[string]*hostSeen{}}
	if err := l.reloadLocked(); err != nil && !os.IsNotExist(err) {
		log.Printf("hosts.json unreadable, starting with an empty host log: %v", err)
	}
	return l
}

func (l *hostLog) reloadLocked() error {
	raw, err := os.ReadFile(l.path)
	if err != nil {
		return err
	}
	data := map[string]*hostSeen{}
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("parse %s: %w", l.path, err)
	}
	l.data = data
	if st, err := os.Stat(l.path); err == nil {
		l.loadedMod, l.loadedSize = st.ModTime(), st.Size()
	}
	return nil
}

// maybeReloadLocked picks up external edits (the documented way to forget
// a retired host). On a parse error the previous in-memory state is kept.
func (l *hostLog) maybeReloadLocked() {
	st, err := os.Stat(l.path)
	if err != nil {
		return
	}
	if st.ModTime().Equal(l.loadedMod) && st.Size() == l.loadedSize {
		return
	}
	if err := l.reloadLocked(); err != nil {
		log.Printf("hosts.json changed but failed to reload (keeping previous state): %v", err)
		l.loadedMod, l.loadedSize = st.ModTime(), st.Size()
	} else {
		log.Printf("hosts.json reloaded (external change)")
	}
}

// Observe records that the gate was consulted for host. Callers pass only
// proxy-attested hostnames (see the type comment).
func (l *hostLog) Observe(host string) {
	host = canonHost(host)
	if host == "" || !hostRe.MatchString(host) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeReloadLocked()
	now := time.Now().UTC()
	e, ok := l.data[host]
	if !ok {
		if len(l.data) >= maxLearnedHosts {
			// Rate-limited: a full log is reachable by unauthenticated
			// traffic (via a gated wildcard route), so logging every
			// refusal would hand that traffic a log-amplification lever.
			if now.Sub(l.lastCapLog) >= time.Minute {
				l.lastCapLog = now
				log.Printf("host log full (%d entries): not learning %q (further refusals logged at most once a minute)", maxLearnedHosts, host)
			}
			return
		}
		l.data[host] = &hostSeen{FirstSeen: now, LastSeen: now}
		if err := l.saveLocked(); err != nil {
			log.Printf("save hosts.json: %v", err)
		}
		log.Printf("learned gated host: %s", host)
		return
	}
	e.LastSeen = now
	if now.Sub(l.lastSave) >= lastSeenFlush {
		if err := l.saveLocked(); err != nil {
			log.Printf("save hosts.json: %v", err)
		}
	}
}

// Seen reports whether the gate has been consulted for host.
func (l *hostLog) Seen(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeReloadLocked()
	_, ok := l.data[canonHost(host)]
	return ok
}

// Hosts returns a copy of the learned set.
func (l *hostLog) Hosts() map[string]hostSeen {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybeReloadLocked()
	out := make(map[string]hostSeen, len(l.data))
	for h, e := range l.data {
		out[h] = *e
	}
	return out
}

// saveLocked writes atomically (temp + rename) but, unlike users.json,
// does not fsync: losing a host observation to a power cut costs nothing —
// the next forwarded request re-learns it.
func (l *hostLog) saveLocked() error {
	raw, err := json.MarshalIndent(l.data, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(l.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, l.path); err != nil {
		return err
	}
	if st, err := os.Stat(l.path); err == nil {
		l.loadedMod, l.loadedSize = st.ModTime(), st.Size()
	}
	l.lastSave = time.Now()
	return nil
}
