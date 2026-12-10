package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type App struct {
	cfg     *Config
	store   *Store
	wa      *webauthn.WebAuthn
	hosts   *hostLog
	pending *pendingStore
	codes   *codeStore
	limiter *limiter
}

const (
	svcCookieName  = "stile_svc"
	ceremonyCookie = "stile_ceremony"
	ticketParam    = "stile_ticket"

	// The freeze cookie is path-scoped to its own endpoints: the browser
	// never attaches it to anything else, so it can only leak via direct
	// cookie-jar extraction.
	freezeCookieName = "stile_freeze"
	freezePath       = "/api/freeze"

	// Public-device sessions: short, never renewed.
	publicSessionTTL = time.Hour

	ticketTTL = 30 * time.Second // portal → app bounce
	actionTTL = 2 * time.Minute  // step-up tap → sensitive operation
	inviteTTL = 15 * time.Minute // admin invite → enrollment

	// maxPortalLineage caps how long a portal session can keep renewing
	// itself since the original key tap. Past this, sign in again.
	maxPortalLineage = 90 * 24 * time.Hour
)

// stepUpOps are the operations a step-up tap can authorize; the client
// declares one up front and the minted action token spends only on it.
var stepUpOps = map[string]bool{"delete-key": true, "add-key": true, "invite": true, "clear-dispute": true, "disarm-freeze": true, "set-hosts": true}

var usernameRe = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)

// hostRe accepts the hostnames admins may put in allowlists — compared
// canonically (lowercased, port-stripped) against X-Forwarded-Host. No
// port group: every caller canonicalizes first, and stile authorizes
// hostnames, never host:port pairs (see canonHost).
var hostRe = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)

func (a *App) Routes(static fs.FS) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", a.servePage(static, "portal.html"))
	mux.HandleFunc("GET /enroll", a.servePage(static, "enroll.html"))
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))

	mux.HandleFunc("GET /verify", a.handleVerify)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("GET /api/session", a.handleSession)
	mux.HandleFunc("POST /api/ticket", a.handleTicket)
	mux.HandleFunc("OPTIONS /api/ticket", a.handleTicketPreflight)
	mux.HandleFunc("POST /api/login/begin", a.handleLoginBegin)
	mux.HandleFunc("POST /api/login/finish", a.handleLoginFinish)
	mux.HandleFunc("POST /api/enroll/begin", a.handleEnrollBegin)
	mux.HandleFunc("POST /api/enroll/finish", a.handleEnrollFinish)
	mux.HandleFunc("POST /api/stepup/begin", a.handleStepupBegin)
	mux.HandleFunc("POST /api/stepup/finish", a.handleStepupFinish)
	mux.HandleFunc("GET /api/keys", a.handleKeysList)
	mux.HandleFunc("POST /api/keys/rename", a.handleKeyRename)
	mux.HandleFunc("POST /api/keys/delete", a.handleKeyDelete)
	mux.HandleFunc("POST /api/keys/add/begin", a.handleKeyAddBegin)
	mux.HandleFunc("GET /api/users", a.handleUsersList)
	mux.HandleFunc("GET /api/hosts", a.handleHostsList)
	mux.HandleFunc("POST /api/users/hosts", a.handleSetHosts)
	mux.HandleFunc("POST /api/invite", a.handleInvite)
	mux.HandleFunc("POST /api/logout", a.handleLogout)
	mux.HandleFunc("POST /api/logout-all", a.handleLogoutAll)
	mux.HandleFunc("POST /api/freeze", a.handleFreeze)
	mux.HandleFunc("GET /api/freeze/status", a.handleFreezeStatus)
	mux.HandleFunc("POST /api/freeze/arm", a.handleFreezeArm)
	mux.HandleFunc("POST /api/freeze/forget", a.handleFreezeForget)
	mux.HandleFunc("POST /api/freeze/disarm", a.handleFreezeDisarm)
	mux.HandleFunc("POST /api/dispute/clear", a.handleDisputeClear)

	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy",
			"default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (a *App) servePage(static fs.FS, name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := fs.ReadFile(static, name)
		if err != nil {
			http.Error(w, "missing page", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(raw)
	}
}

// ---- forward auth ---------------------------------------------------------

// handleVerify is the Caddy forward_auth endpoint. Order of business:
// redeem a one-time ticket into a host-bound service cookie, else accept a
// valid service cookie, else bounce browsers to the portal (401 for API
// clients). The portal session cookie is deliberately NOT accepted here —
// it never leaves the portal origin.
func (a *App) handleVerify(w http.ResponseWriter, r *http.Request) {
	fwdHost := r.Header.Get("X-Forwarded-Host")
	// Only trust the X-Forwarded-* bundle on a real forward_auth
	// subrequest. Two independent tells, either sufficient: forward_auth
	// subrequests carry the protected app's original Host header (the
	// portal route's proxied requests carry the portal's own Host, so
	// those are refused without trusting any X-Forwarded-* header), and
	// X-Forwarded-Method is set by Caddy's forward_auth and additionally
	// stripped from client requests on the portal route.
	isFwd := r.Header.Get("X-Forwarded-Method") != "" && fwdHost != "" &&
		canonHost(requestHostname(r)) != canonHost(a.cfg.PortalURL.Hostname())

	if isFwd {
		// Learn the host for the admin access matrix: this request was
		// provably forwarded by the proxy for this hostname, so it belongs
		// to the real gated universe — regardless of whether the request
		// itself ends up authorized.
		if canonHost(fwdHost) != canonHost(a.cfg.PortalURL.Hostname()) {
			a.hosts.Observe(fwdHost)
		}
		if a.redeemTicket(w, r, fwdHost) {
			return
		}
		if tok, ok := a.checkServiceToken(r, fwdHost); ok {
			w.Header().Set("Remote-User", tok.Username)
			w.WriteHeader(http.StatusOK)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			rd := fwdProto(r) + "://" + fwdHost + r.Header.Get("X-Forwarded-Uri")
			http.Redirect(w, r, a.cfg.PortalURL.String()+"/?rd="+url.QueryEscape(rd), http.StatusFound)
			return
		}
		// A failing non-HTML request learns where renewal lives: Caddy
		// copies non-2xx forward_auth responses to the client, headers
		// included, so an open page can read this off its own origin's 401
		// and renew in the background (see README). It names nothing the
		// HTML branch's redirect doesn't already.
		w.Header().Set("X-Stile-Portal", a.cfg.PortalURL.String())
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// redeemTicket converts ?stile_ticket=CODE on the forwarded URI into a
// host-bound service cookie and 302s to the clean URL. This works because
// Caddy copies a non-2xx forward_auth response to the browser in the app
// host's own context — the backend never sees the code or the Set-Cookie.
func (a *App) redeemTicket(w http.ResponseWriter, r *http.Request, fwdHost string) bool {
	u, err := url.ParseRequestURI(r.Header.Get("X-Forwarded-Uri"))
	if err != nil {
		return false
	}
	q := u.Query()
	code := q.Get(ticketParam)
	if code == "" {
		return false
	}
	e, ok := a.codes.Take("ticket", code)
	if !ok || e.Host != canonHost(fwdHost) {
		// Stale, replayed or cross-host ticket: fall through — the portal
		// bounce will mint a fresh one if the browser holds a session.
		log.Printf("refused ticket on %s (ip %s)", fwdHost, clientIP(r))
		return false
	}
	if e.IP != clientIP(r) {
		// A ticket surfacing from a different client than minted it is the
		// exfiltration signature the IP binding exists to catch. The code
		// is already burned (Take), so the rightful client can't replay it
		// either — it just re-bounces for a fresh one.
		log.Printf("REFUSED ticket on %s: minted for ip %s, redeemed from %s", fwdHost, e.IP, clientIP(r))
		return false
	}
	rec := a.store.Get(e.Username)
	if rec == nil || len(rec.Credentials) == 0 || rec.Disputed || !rec.MayAccess(fwdHost) {
		return false
	}
	a.setServiceCookie(w, e.Username, canonHost(fwdHost), rec.SessionEpoch, e.SvcCap)
	q.Del(ticketParam)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, fwdProto(r)+"://"+fwdHost+u.String(), http.StatusFound)
	log.Printf("service session: %s on %s (ip %s)", e.Username, fwdHost, clientIP(r))
	return true
}

func (a *App) checkServiceToken(r *http.Request, fwdHost string) (Token, bool) {
	c, err := r.Cookie(svcCookieName)
	if err != nil {
		return Token{}, false
	}
	tok, err := verifyToken(a.cfg.SessionSecret, tokenSvc, c.Value, time.Now())
	if err != nil || tok.Host == "" || tok.Host != canonHost(fwdHost) {
		return Token{}, false
	}
	rec := a.store.Get(tok.Username)
	// MayAccess re-checked live: editing a user's allowlist revokes their
	// existing service cookies for de-listed hosts on the next request,
	// same philosophy as epoch bumps.
	if rec == nil || len(rec.Credentials) == 0 || rec.SessionEpoch != tok.Epoch || rec.Disputed || !rec.MayAccess(tok.Host) {
		return Token{}, false
	}
	return tok, true
}

// checkPortalSession validates the portal cookie: user still exists, still
// owns a credential, and the cookie's epoch matches users.json.
func (a *App) checkPortalSession(r *http.Request) (Token, *UserRecord, bool) {
	c, err := r.Cookie(a.cfg.CookieName)
	if err != nil {
		return Token{}, nil, false
	}
	tok, err := verifyToken(a.cfg.SessionSecret, tokenPortal, c.Value, time.Now())
	if err != nil {
		return Token{}, nil, false
	}
	rec := a.store.Get(tok.Username)
	if rec == nil || len(rec.Credentials) == 0 || rec.SessionEpoch != tok.Epoch || rec.Disputed {
		return Token{}, nil, false
	}
	return tok, rec, true
}

// setPortalCookie mints the portal session cookie. first is the original
// login time carried across renewals; pass 0 for a fresh login. noRenew
// marks a public-device session: short-lived and never renewed.
func (a *App) setPortalCookie(w http.ResponseWriter, username string, epoch, first int64, noRenew bool) {
	now := time.Now()
	if first == 0 {
		first = now.Unix()
	}
	ttl := a.cfg.SessionTTL
	if noRenew && ttl > publicSessionTTL {
		ttl = publicSessionTTL
	}
	exp := now.Add(ttl)
	a.setCookie(w, a.cfg.CookieName, Token{
		Type: tokenPortal, Username: username,
		IssuedAt: now.Unix(), First: first, Expiry: exp.Unix(), Epoch: epoch,
		NoRenew: noRenew,
	}, exp)
}

// setServiceCookie mints a host-bound service cookie; a non-zero cap
// (from a public-device session's ticket) shortens it.
func (a *App) setServiceCookie(w http.ResponseWriter, username, host string, epoch int64, cap time.Time) {
	exp := time.Now().Add(a.cfg.SvcTTL)
	if !cap.IsZero() && cap.Before(exp) {
		exp = cap
	}
	a.setCookie(w, svcCookieName, Token{
		Type: tokenSvc, Username: username, Host: host,
		IssuedAt: time.Now().Unix(), Expiry: exp.Unix(), Epoch: epoch,
	}, exp)
}

// setCookie emits a HOST-ONLY cookie (no Domain attribute): the portal
// cookie stays on the portal origin and each service cookie on its own
// app host. Nothing stile mints is ever a domain-wide bearer token.
func (a *App) setCookie(w http.ResponseWriter, name string, tok Token, exp time.Time) {
	raw, err := signToken(a.cfg.SessionSecret, tok)
	if err != nil {
		log.Printf("sign %s token: %v", tok.Type, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    raw,
		Path:     "/",
		Expires:  exp,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ---- portal API -----------------------------------------------------------

func (a *App) handleSession(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"authenticated": false,
		// bootstrap: true only while the store is empty and a bootstrap
		// token is configured — i.e. first-run. Afterwards enrollment
		// happens via admin-minted invites.
		"bootstrap": a.store.UserCount() == 0 && a.cfg.BootstrapToken != "",
	}
	if tok, rec, ok := a.checkPortalSession(r); ok {
		resp["authenticated"] = true
		resp["username"] = tok.Username
		resp["admin"] = a.isAdmin(rec)
		resp["public"] = tok.NoRenew
		// Sliding renewal belongs here: the browser talks to the portal
		// origin directly, so Set-Cookie actually lands (on forward_auth
		// 2xx responses Caddy discards it). Renewal stops once the session
		// lineage is older than maxPortalLineage — a stolen cookie can't
		// renew itself forever — and never happens for public-device
		// sessions.
		first := tok.First
		if first == 0 {
			first = tok.IssuedAt
		}
		if !tok.NoRenew &&
			time.Until(time.Unix(tok.Expiry, 0)) < a.cfg.SessionTTL/2 &&
			time.Since(time.Unix(first, 0)) < maxPortalLineage {
			a.setPortalCookie(w, tok.Username, rec.SessionEpoch, first, false)
		}
	}
	// The portal echoes ?rd= back through the server so redirect targets
	// are validated in exactly one place.
	if rd := a.safeRedirect(r.URL.Query().Get("rd")); rd != "" {
		resp["redirect"] = rd
	}
	writeJSON(w, resp)
}

// handleTicket mints a one-time service ticket for an already-signed-in
// browser (the fresh-login path gets its ticket from login/finish).
//
// Besides the portal's own page, the page of a GATED APP may call this
// cross-origin to renew its lapsed service session in the background
// (single-page apps never navigate, so the normal portal bounce never
// happens for them). Renewal still happens here, at the portal, with the
// portal session — no cookie gains the power to renew itself — and an
// app page may request a ticket only for ITS OWN host, so it can obtain
// nothing a top-level visit to itself wouldn't already give its user.
// Background mints deliberately do not slide the portal session: keeping
// that alive still requires a human actually using the portal.
func (a *App) handleTicket(w http.ResponseWriter, r *http.Request) {
	appHost := ""
	if !a.checkOrigin(r) {
		origin, host, ok := a.appOrigin(r)
		if !ok {
			jsonError(w, "bad origin", http.StatusForbidden)
			return
		}
		// From here every response — refusals included — carries the CORS
		// grant: the page must be able to read a 401 ("portal session
		// gone, navigate to sign in") as distinct from a network error.
		corsTicket(w, origin)
		appHost = host
	}
	if !a.limiter.Allow("ticket:"+clientIP(r), 60) {
		jsonError(w, "slow down", http.StatusTooManyRequests)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	var req struct {
		Rd string `json:"rd"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	target := a.safeRedirect(req.Rd)
	if target == "" {
		jsonError(w, "bad redirect target", http.StatusBadRequest)
		return
	}
	if appHost != "" {
		// Origin-bound: an app page renews only itself, never another app.
		if u, err := url.Parse(target); err != nil || canonHost(u.Host) != appHost {
			jsonError(w, "app pages may only request tickets for their own host", http.StatusForbidden)
			return
		}
	}
	if !a.authorizedTarget(rec, target) {
		jsonError(w, "not authorized for this service", http.StatusForbidden)
		return
	}
	writeJSON(w, map[string]string{"redirect": a.ticketRedirect(tok.Username, target, svcCapFor(tok), clientIP(r))})
}

// appOrigin reports whether a cross-origin request comes from the page of
// a gated app this instance fronts: https, hostname inside the RP zone,
// not the portal itself, and a host the gate has actually been consulted
// for. The learned-set condition keeps arbitrary in-zone names that are
// not behind forward_auth empty-handed, and it is self-healing exactly
// where it matters: the 401 that sends a page here was itself a forwarded
// /verify consult that (re)taught the gate that page's host.
func (a *App) appOrigin(r *http.Request) (origin, host string, ok bool) {
	origin = r.Header.Get("Origin")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return "", "", false
	}
	h := u.Hostname()
	if h != a.cfg.RPID && !strings.HasSuffix(h, "."+a.cfg.RPID) {
		return "", "", false
	}
	host = canonHost(u.Host)
	if host == canonHost(a.cfg.PortalURL.Hostname()) || !a.hosts.Seen(host) {
		return "", "", false
	}
	return origin, host, true
}

// corsTicket emits the CORS grant for /api/ticket — the ONE portal
// endpoint a gated app's page may call cross-origin. The origin is echoed
// exactly (never a wildcard; wildcards cannot carry credentials anyway),
// and Vary: Origin keeps any cache from serving one origin's grant to
// another.
func corsTicket(w http.ResponseWriter, origin string) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Credentials", "true")
	h.Add("Vary", "Origin")
}

// handleTicketPreflight answers the CORS preflight for /api/ticket.
// Preflights carry no cookies, so only the origin's standing can be
// checked here; the session and the user's allowlist are enforced on the
// POST itself. Answering a gated origin's preflight grants nothing.
func (a *App) handleTicketPreflight(w http.ResponseWriter, r *http.Request) {
	origin, _, ok := a.appOrigin(r)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	corsTicket(w, origin)
	h := w.Header()
	h.Set("Access-Control-Allow-Methods", "POST")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

// authorizedTarget applies the user's host allowlist to a redirect
// target; portal-host targets are always fine (the portal is not a
// gated app).
func (a *App) authorizedTarget(rec *UserRecord, target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	if canonHost(u.Hostname()) == canonHost(a.cfg.PortalURL.Hostname()) {
		return true
	}
	return rec.MayAccess(u.Host)
}

// svcCapFor derives the service-cookie expiry cap a session imposes on
// its tickets: public-device sessions must not spawn cookies that
// outlive them.
func svcCapFor(tok Token) time.Time {
	if tok.NoRenew {
		return time.Unix(tok.Expiry, 0)
	}
	return time.Time{}
}

// ticketRedirect appends a one-time ticket to an app-host target; targets
// on the portal host itself pass through untouched. ip binds the ticket
// to the minting client (see codeEntry.IP).
func (a *App) ticketRedirect(username, target string, svcCap time.Time, ip string) string {
	u, err := url.Parse(target)
	// Hostname comparison on purpose: an explicit default port in the rd
	// (tap.example.com:443) must not slip past the portal exclusion and
	// mint an unredeemable port-suffixed ticket.
	if err != nil || canonHost(u.Hostname()) == canonHost(a.cfg.PortalURL.Hostname()) {
		return target
	}
	// The ticket binds the CANONICAL host: an rd carrying :443 must mint
	// a ticket redeemable against the portless X-Forwarded-Host (raw
	// binding caused a fail-closed self-bounce loop for such clients).
	code := a.codes.Put(codeEntry{Kind: "ticket", Username: username, Host: canonHost(u.Host), SvcCap: svcCap, IP: ip}, ticketTTL)
	q := u.Query()
	q.Set(ticketParam, code)
	u.RawQuery = q.Encode()
	return u.String()
}

func (a *App) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !a.guardCeremony(w, r) {
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))

	rec := a.store.Get(req.Username)
	if !usernameRe.MatchString(req.Username) || rec == nil || len(rec.Credentials) == 0 || rec.Disputed {
		// Uniform failure: don't leak which usernames exist (or which are
		// frozen — the thief holding the key learns nothing here).
		a.limiter.Allow("fail:"+clientIP(r), 10)
		jsonError(w, "login failed", http.StatusBadRequest)
		return
	}
	a.beginAssertion(w, r, rec, "login", "")
}

// beginAssertion starts a presence-only assertion ceremony against the
// user's enrolled credentials (shared by login and step-up). op is the
// step-up operation riding the ceremony; empty for plain login.
func (a *App) beginAssertion(w http.ResponseWriter, r *http.Request, rec *UserRecord, kind, op string) {
	opts, sess, err := a.wa.BeginLogin(waUser{rec.ID, rec.Username, credentials(rec)},
		webauthn.WithUserVerification(protocol.VerificationDiscouraged))
	if err != nil {
		log.Printf("begin %s %s: %v", kind, rec.Username, err)
		jsonError(w, "login failed", http.StatusBadRequest)
		return
	}
	id := a.pending.Put(pendingCeremony{Kind: kind, Username: rec.Username, Op: op, Session: *sess})
	a.setCeremonyCookie(w, id)
	writeJSON(w, opts)
}

// finishAssertion completes an assertion ceremony and returns the record
// and credential on success (nil on failure, with the response written).
func (a *App) finishAssertion(w http.ResponseWriter, r *http.Request, kind string) (*UserRecord, *webauthn.Credential) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return nil, nil
	}
	p, ok := a.takeCeremony(r, kind)
	if !ok {
		jsonError(w, "no ceremony in progress", http.StatusBadRequest)
		return nil, nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	// Re-checked at finish time, not just begin: a freeze landing while
	// the ceremony is in flight must abort it, or a thief who began a
	// login pre-freeze could mint a cookie that sleeps through the
	// dispute and wakes up valid after the admin clears it.
	rec := a.assertableUser(p.Username)
	if rec == nil {
		jsonError(w, "login failed", http.StatusBadRequest)
		return nil, nil
	}
	cred, err := a.wa.FinishLogin(waUser{rec.ID, rec.Username, credentials(rec)}, p.Session, r)
	if err != nil {
		a.limiter.Allow("fail:"+clientIP(r), 10)
		log.Printf("finish %s %s: %v", kind, p.Username, err)
		jsonError(w, "login failed", http.StatusBadRequest)
		return nil, nil
	}
	if cred.Authenticator.CloneWarning {
		log.Printf("REFUSED %s %s: sign counter regression (cloned credential?)", kind, p.Username)
		jsonError(w, "login failed", http.StatusBadRequest)
		return nil, nil
	}
	if err := a.store.TouchCredential(p.Username, cred); err != nil {
		log.Printf("touch credential %s: %v", p.Username, err)
	}
	a.clearCeremonyCookie(w)
	return rec, cred
}

func (a *App) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	rec, cred := a.finishAssertion(w, r, "login")
	if rec == nil {
		return
	}
	public := r.URL.Query().Get("public") == "1"
	a.setPortalCookie(w, rec.Username, rec.SessionEpoch, 0, public)
	// Arming a device rides the login tap (trust=1): minting a 1-year
	// deny capability is gated on key possession, never on a bare
	// session — a transiently stolen session must not arm the thief's
	// device with an irrevocable freeze loop.
	if !public && r.URL.Query().Get("trust") == "1" {
		if err := a.setFreezeCookie(w, rec.Username, rec.FreezeEpoch); err != nil {
			log.Printf("arm freeze token for %s: %v", rec.Username, err)
		} else {
			log.Printf("device armed for %s at login (ip %s)", rec.Username, clientIP(r))
		}
	}
	var cap time.Time
	if public {
		cap = time.Now().Add(publicSessionTTL)
	}
	redirect := a.safeRedirect(r.URL.Query().Get("rd"))
	if redirect == "" || !a.authorizedTarget(rec, redirect) {
		// An rd outside the user's allowlist must not block the login
		// itself — they land on the portal instead of the app.
		redirect = a.cfg.PortalURL.String() + "/"
	} else {
		redirect = a.ticketRedirect(rec.Username, redirect, cap, clientIP(r))
	}
	log.Printf("login ok: %s (key %q, public=%v, ip %s)", rec.Username, credentialName(rec, cred), public, clientIP(r))
	writeJSON(w, map[string]string{"redirect": redirect})
}

// ---- step-up: a fresh tap unlocks one sensitive operation -----------------

func (a *App) handleStepupBegin(w http.ResponseWriter, r *http.Request) {
	if !a.guardCeremony(w, r) {
		return
	}
	_, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	var req struct {
		Op string `json:"op"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	// The intended operation is declared up front and rides the ceremony:
	// the resulting action token spends on that operation only, so a tap
	// meant for "delete key" can't be redirected into "mint invite".
	if !stepUpOps[req.Op] {
		jsonError(w, "unknown step-up operation", http.StatusBadRequest)
		return
	}
	a.beginAssertion(w, r, rec, "stepup", req.Op)
}

func (a *App) handleStepupFinish(w http.ResponseWriter, r *http.Request) {
	tok, _, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	p, pok := a.takeCeremony(r, "stepup")
	if !pok {
		jsonError(w, "no ceremony in progress", http.StatusBadRequest)
		return
	}
	if p.Username != tok.Username {
		jsonError(w, "session mismatch", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	rec := a.assertableUser(p.Username)
	if rec == nil {
		jsonError(w, "login failed", http.StatusBadRequest)
		return
	}
	cred, err := a.wa.FinishLogin(waUser{rec.ID, rec.Username, credentials(rec)}, p.Session, r)
	if err != nil || cred.Authenticator.CloneWarning {
		a.limiter.Allow("fail:"+clientIP(r), 10)
		log.Printf("finish stepup %s refused: %v (clone=%v)", p.Username, err, cred != nil && cred.Authenticator.CloneWarning)
		jsonError(w, "login failed", http.StatusBadRequest)
		return
	}
	if err := a.store.TouchCredential(p.Username, cred); err != nil {
		log.Printf("touch credential %s: %v", p.Username, err)
	}
	a.clearCeremonyCookie(w)
	action := a.codes.Put(codeEntry{Kind: "action", Username: rec.Username, Op: p.Op}, actionTTL)
	writeJSON(w, map[string]string{"action_token": action})
}

// consumeAction redeems a step-up action token for the given user and
// operation.
func (a *App) consumeAction(username, token, op string) bool {
	e, ok := a.codes.Take("action", token)
	return ok && e.Username == username && e.Op == op
}

// ---- key management (self-service, step-up gated where it matters) --------

func (a *App) handleKeysList(w http.ResponseWriter, r *http.Request) {
	_, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	type key struct {
		ID         string    `json:"id"`
		Name       string    `json:"name"`
		AddedAt    time.Time `json:"added_at"`
		LastUsedAt time.Time `json:"last_used_at"`
	}
	keys := make([]key, 0, len(rec.Credentials))
	for _, c := range rec.Credentials {
		keys = append(keys, key{
			ID:         base64.RawURLEncoding.EncodeToString(c.Credential.ID),
			Name:       c.Name,
			AddedAt:    c.AddedAt,
			LastUsedAt: c.LastUsedAt,
		})
	}
	writeJSON(w, map[string]any{"keys": keys})
}

// Renaming is cosmetic: session-gated only.
func (a *App) handleKeyRename(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, _, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	var req struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	credID, err := base64.RawURLEncoding.DecodeString(req.ID)
	if err != nil || req.Name == "" || len(req.Name) > 64 {
		jsonError(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := a.store.RenameCredential(tok.Username, credID, req.Name); err != nil {
		jsonError(w, "rename failed", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]string{"status": "renamed"})
}

// Deleting a credential needs a FRESH tap (action token), not just the
// session cookie — otherwise a stolen session could strip the account.
func (a *App) handleKeyDelete(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	var req struct {
		ID          string `json:"id"`
		ActionToken string `json:"action_token"`
		// Deleting the ONLY key locks the account completely (re-entry
		// needs an admin invite) — the client must say it means it. This
		// is checked before the action token is consumed, so a refusal
		// doesn't burn the step-up tap.
		ConfirmLockout bool `json:"confirm_lockout"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	lastKey := len(rec.Credentials) <= 1
	if lastKey && !req.ConfirmLockout {
		jsonError(w, "this is the only key: deleting it locks the account until an admin re-invites it (confirm_lockout required)", http.StatusBadRequest)
		return
	}
	if !a.consumeAction(tok.Username, req.ActionToken, "delete-key") {
		jsonError(w, "step-up required", http.StatusForbidden)
		return
	}
	credID, err := base64.RawURLEncoding.DecodeString(req.ID)
	if err != nil {
		jsonError(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := a.store.DeleteCredential(tok.Username, credID); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The delete bumped the epoch (revocation event), which also killed
	// the session this request rode in on. The human is present and just
	// step-upped, so hand them a fresh cookie under the new epoch — unless
	// they deleted their last key, in which case the lockout is the point.
	if lastKey {
		http.SetCookie(w, &http.Cookie{
			Name: a.cfg.CookieName, Value: "", Path: "/", MaxAge: -1,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		log.Printf("LAST key deleted: %s — account locked until re-invited (ip %s)", tok.Username, clientIP(r))
		writeJSON(w, map[string]string{"status": "deleted; account locked until re-invited"})
		return
	}
	if rec2 := a.store.Get(tok.Username); rec2 != nil {
		a.setPortalCookie(w, tok.Username, rec2.SessionEpoch, 0, tok.NoRenew)
	}
	log.Printf("key deleted: %s — epoch bumped, outstanding sessions revoked (ip %s)", tok.Username, clientIP(r))
	writeJSON(w, map[string]string{"status": "deleted"})
}

// Adding a key also needs a fresh tap — a stolen session must not be able
// to convert itself into a permanent credential. The flow is two taps:
// step-up with an existing key, then the registration tap on the new one.
func (a *App) handleKeyAddBegin(w http.ResponseWriter, r *http.Request) {
	if !a.guardCeremony(w, r) {
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	var req struct {
		ActionToken string `json:"action_token"`
		KeyName     string `json:"key_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !a.consumeAction(tok.Username, req.ActionToken, "add-key") {
		jsonError(w, "step-up required", http.StatusForbidden)
		return
	}
	if req.KeyName == "" || len(req.KeyName) > 64 {
		jsonError(w, "key name must be 1-64 characters", http.StatusBadRequest)
		return
	}
	a.beginRegistration(w, rec.Username, rec.ID, req.KeyName, false, nil, credentialDescriptors(rec))
}

// ---- enrollment (bootstrap or invite) --------------------------------------

func (a *App) handleEnrollBegin(w http.ResponseWriter, r *http.Request) {
	if !a.guardCeremony(w, r) {
		return
	}
	var req struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		KeyName  string `json:"key_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernameRe.MatchString(req.Username) {
		jsonError(w, "username must match [a-z0-9._-]{1,32}", http.StatusBadRequest)
		return
	}
	if req.KeyName == "" || len(req.KeyName) > 64 {
		jsonError(w, "key name must be 1-64 characters", http.StatusBadRequest)
		return
	}

	// The env token only bootstraps the FIRST user (who becomes admin).
	// After that, enrollment runs on single-use, username-bound, expiring
	// invite codes minted by an admin — a standing shared secret that can
	// silently add keys to existing accounts is not a thing here.
	admin := false
	var initialHosts []string
	if a.store.UserCount() == 0 {
		if a.cfg.BootstrapToken == "" ||
			subtle.ConstantTimeCompare([]byte(req.Token), []byte(a.cfg.BootstrapToken)) != 1 {
			a.limiter.Allow("fail:"+clientIP(r), 10)
			log.Printf("enrollment refused for %q: bad bootstrap token (ip %s)", req.Username, clientIP(r))
			jsonError(w, "enrollment refused", http.StatusForbidden)
			return
		}
		admin = true
	} else {
		e, ok := a.codes.Take("invite", req.Token)
		if !ok || e.Username != req.Username {
			a.limiter.Allow("fail:"+clientIP(r), 10)
			log.Printf("enrollment refused for %q: invalid invite (ip %s)", req.Username, clientIP(r))
			jsonError(w, "enrollment refused", http.StatusForbidden)
			return
		}
		// A disputed account stays sealed until an admin clears it — even
		// against an invite minted before the freeze.
		if rec := a.store.Get(req.Username); rec != nil && rec.Disputed {
			log.Printf("enrollment refused for %q: account disputed (ip %s)", req.Username, clientIP(r))
			jsonError(w, "enrollment refused", http.StatusForbidden)
			return
		}
		// Scope a brand-new account before its first ticket: hosts carried
		// by the invite apply only at record creation. The mint-side 400
		// has a TOCTOU window (another invite can create the record while
		// this one is outstanding) — re-check here so the hosts are never
		// silently dropped against admin intent.
		if len(e.Hosts) > 0 && a.store.Get(req.Username) != nil {
			log.Printf("enrollment refused for %q: hosts-carrying invite but account now exists (ip %s)", req.Username, clientIP(r))
			jsonError(w, "this invite carried an initial allowlist but the account already exists — ask your admin for a fresh invite", http.StatusForbidden)
			return
		}
		initialHosts = e.Hosts
	}

	var userID []byte
	var exclusions []protocol.CredentialDescriptor
	if rec := a.store.Get(req.Username); rec != nil {
		userID = rec.ID
		exclusions = credentialDescriptors(rec)
	} else {
		userID = make([]byte, 16)
		if _, err := rand.Read(userID); err != nil {
			panic(err)
		}
	}
	a.beginRegistration(w, req.Username, userID, req.KeyName, admin, initialHosts, exclusions)
}

// beginRegistration starts the registration ceremony shared by enrollment
// and self-service key addition. The whole point of stile: non-discoverable
// credential, presence only. Browsers honour both on PIN-less keys.
func (a *App) beginRegistration(w http.ResponseWriter, username string, userID []byte, keyName string, admin bool, hosts []string, exclusions []protocol.CredentialDescriptor) {
	opts, sess, err := a.wa.BeginRegistration(waUser{userID, username, nil},
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.CrossPlatform,
			ResidentKey:             protocol.ResidentKeyRequirementDiscouraged,
			RequireResidentKey:      protocol.ResidentKeyNotRequired(),
			UserVerification:        protocol.VerificationDiscouraged,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclusions),
	)
	if err != nil {
		log.Printf("begin registration %s: %v", username, err)
		jsonError(w, "enrollment failed", http.StatusBadRequest)
		return
	}
	id := a.pending.Put(pendingCeremony{
		Kind:     "register",
		Username: username,
		UserID:   userID,
		CredName: keyName,
		Admin:    admin,
		Hosts:    hosts,
		Session:  *sess,
	})
	a.setCeremonyCookie(w, id)
	writeJSON(w, opts)
}

// handleEnrollFinish completes registration for both the enroll page and
// the portal's add-key flow (they share the pending "register" kind).
func (a *App) handleEnrollFinish(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	p, ok := a.takeCeremony(r, "register")
	if !ok {
		jsonError(w, "no ceremony in progress", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)

	// Same finish-time re-check as assertions: a freeze mid-ceremony must
	// abort enrollment, or a thief could plant a credential on a disputed
	// account that survives both the dispute and every epoch bump. (A nil
	// record is fine here — brand-new users are the point of enrollment.)
	if rec := a.store.Get(p.Username); rec != nil && rec.Disputed {
		log.Printf("enrollment aborted for %q: account disputed at finish (ip %s)", p.Username, clientIP(r))
		jsonError(w, "enrollment failed", http.StatusBadRequest)
		return
	}

	cred, err := a.wa.FinishRegistration(waUser{p.UserID, p.Username, nil}, p.Session, r)
	if err != nil {
		log.Printf("finish registration %s: %v", p.Username, err)
		jsonError(w, "enrollment failed", http.StatusBadRequest)
		return
	}
	if err := a.store.AddCredential(p.Username, p.UserID, p.CredName, *cred, p.Admin, p.Hosts); err != nil {
		log.Printf("store credential %s: %v", p.Username, err)
		jsonError(w, "enrollment failed", http.StatusInternalServerError)
		return
	}
	a.clearCeremonyCookie(w)
	log.Printf("enrolled: %s key %q (ip %s)", p.Username, p.CredName, clientIP(r))
	writeJSON(w, map[string]string{"status": "enrolled"})
}

// ---- invites (admin, step-up gated) ----------------------------------------

func (a *App) handleInvite(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.isAdmin(rec) {
		jsonError(w, "admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Username    string   `json:"username"`
		ActionToken string   `json:"action_token"`
		Hosts       []string `json:"hosts"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	// An invite adds a key to (or creates) the named account — that's as
	// sensitive as adding a key directly, so it costs a fresh tap too.
	if !a.consumeAction(tok.Username, req.ActionToken, "invite") {
		jsonError(w, "step-up required", http.StatusForbidden)
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernameRe.MatchString(req.Username) {
		jsonError(w, "username must match [a-z0-9._-]{1,32}", http.StatusBadRequest)
		return
	}
	if target := a.store.Get(req.Username); target != nil && target.Disputed {
		jsonError(w, "account is disputed — clear the dispute first", http.StatusConflict)
		return
	}
	hosts, err := normalizeHosts(req.Hosts)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Invite-carried hosts apply only at record CREATION; accepting them
	// for an existing account would silently discard them (the old list —
	// possibly "all hosts" — survives), which is admin-intent widening.
	// Refuse the ambiguity: existing users are scoped in the users panel.
	if len(hosts) > 0 && a.store.Get(req.Username) != nil {
		jsonError(w, "user already exists — set allowed hosts in the users panel instead", http.StatusBadRequest)
		return
	}
	code := a.codes.Put(codeEntry{Kind: "invite", Username: req.Username, Hosts: hosts}, inviteTTL)
	link := a.cfg.PortalURL.String() + "/enroll?invite=" + url.QueryEscape(code) +
		"&username=" + url.QueryEscape(req.Username)
	log.Printf("invite minted for %q by %s (ip %s)", req.Username, tok.Username, clientIP(r))
	writeJSON(w, map[string]any{"code": code, "link": link, "expires_in_minutes": int(inviteTTL.Minutes())})
}

// normalizeHosts canonicalizes, de-dupes and validates an allowlist. A
// request that contained entries but normalized to NOTHING is refused:
// silently turning a malformed narrowing request into the widest grant
// (empty = all hosts) is exactly the failure this feature exists to
// prevent. An explicitly empty list remains the documented clear-to-all.
func normalizeHosts(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, h := range in {
		h = canonHost(h)
		if h == "" || seen[h] {
			continue
		}
		if !hostRe.MatchString(h) {
			return nil, fmt.Errorf("invalid hostname %q", h)
		}
		seen[h] = true
		out = append(out, h)
	}
	if len(in) > 0 && len(out) == 0 {
		return nil, fmt.Errorf("no valid hosts in request; send an empty list to mean all hosts")
	}
	return out, nil
}

// handleUsersList powers the admin UI: usernames, flags and allowlists.
func (a *App) handleUsersList(w http.ResponseWriter, r *http.Request) {
	_, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.isAdmin(rec) {
		jsonError(w, "admin only", http.StatusForbidden)
		return
	}
	type row struct {
		Username     string   `json:"username"`
		Admin        bool     `json:"admin"`
		Disputed     bool     `json:"disputed"`
		Keys         int      `json:"keys"`
		AllowedHosts []string `json:"allowed_hosts"`
	}
	users := a.store.Users()
	rows := make([]row, 0, len(users))
	for _, u := range users {
		rows = append(rows, row{
			Username: u.Username, Admin: a.isAdmin(u), Disputed: u.Disputed,
			Keys: len(u.Credentials), AllowedHosts: u.AllowedHosts,
		})
	}
	writeJSON(w, map[string]any{"users": rows})
}

// handleHostsList powers the admin access matrix: the learned gated
// hosts, unioned with every host already named in a user allowlist — so
// a granted-but-not-yet-visited host still shows up as a row instead of
// silently vanishing from the editor.
func (a *App) handleHostsList(w http.ResponseWriter, r *http.Request) {
	_, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.isAdmin(rec) {
		jsonError(w, "admin only", http.StatusForbidden)
		return
	}
	type row struct {
		Host string `json:"host"`
		// Seen distinguishes hosts the gate has actually been asked about
		// from ones that only appear in someone's allowlist.
		Seen      bool       `json:"seen"`
		FirstSeen *time.Time `json:"first_seen,omitempty"`
		LastSeen  *time.Time `json:"last_seen,omitempty"`
	}
	rows := map[string]row{}
	for h, e := range a.hosts.Hosts() {
		e := e
		rows[h] = row{Host: h, Seen: true, FirstSeen: &e.FirstSeen, LastSeen: &e.LastSeen}
	}
	for _, u := range a.store.Users() {
		for _, h := range u.AllowedHosts {
			h = canonHost(h)
			if _, ok := rows[h]; !ok {
				rows[h] = row{Host: h}
			}
		}
	}
	names := make([]string, 0, len(rows))
	for h := range rows {
		names = append(names, h)
	}
	sort.Strings(names)
	out := make([]row, 0, len(names))
	for _, h := range names {
		out = append(out, rows[h])
	}
	writeJSON(w, map[string]any{"hosts": out})
}

// handleSetHosts replaces a user's host allowlist: admin + fresh tap.
// An empty list means "all hosts" — the back-compat default, so clearing
// the field restores unrestricted access rather than denying everything.
func (a *App) handleSetHosts(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.isAdmin(rec) {
		jsonError(w, "admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Username string `json:"username"`
		// Pointer on purpose: an ABSENT field must not read as "clear to
		// all hosts" — only an explicit [] means that. Checked before the
		// step-up token is consumed, so a malformed request doesn't burn
		// the tap.
		Hosts       *[]string `json:"hosts"`
		ActionToken string    `json:"action_token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Hosts == nil {
		jsonError(w, "hosts field required — send an explicit [] to mean all hosts", http.StatusBadRequest)
		return
	}
	if !a.consumeAction(tok.Username, req.ActionToken, "set-hosts") {
		jsonError(w, "step-up required", http.StatusForbidden)
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernameRe.MatchString(req.Username) {
		jsonError(w, "username must match [a-z0-9._-]{1,32}", http.StatusBadRequest)
		return
	}
	hosts, err := normalizeHosts(*req.Hosts)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := a.store.SetAllowedHosts(req.Username, hosts); err != nil {
		jsonError(w, "set failed", http.StatusBadRequest)
		return
	}
	log.Printf("allowed_hosts for %q set to %v by %s (ip %s)", req.Username, hosts, tok.Username, clientIP(r))
	writeJSON(w, map[string]any{"status": "saved", "allowed_hosts": hosts})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cfg.CookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, map[string]string{"status": "logged out"})
}

// handleLogoutAll bumps the user's epoch: every portal and service cookie
// everywhere dies on its next check. Session-gated on purpose — the worst
// a stolen session can do here is log its victim out, and this doubles as
// the UI panic button (the alternative is editing users.json by hand).
func (a *App) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, _, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if _, err := a.store.BumpEpoch(tok.Username); err != nil {
		jsonError(w, "failed", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cfg.CookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	log.Printf("logout-all: %s — epoch bumped, all sessions revoked (ip %s)", tok.Username, clientIP(r))
	writeJSON(w, map[string]string{"status": "logged out everywhere"})
}

// ---- emergency freeze --------------------------------------------------------
//
// The scenario: your (possibly only) key is stolen and the thief may hold
// live sessions. You can't step-up — the needed key is gone — but any
// device you previously trusted still carries a deny-only freeze token.
// One click there disputes the account: epoch bump + Disputed flag, so
// nothing signs in until an admin clears it. Freeze tokens have no
// server-side registry and carry no epoch, so there is deliberately NO
// remote way to disarm the victim's devices.

// freezeTokenUser validates the device's freeze token: signature, expiry
// AND the user's current freeze epoch — a bumped epoch (the leaked-token
// remediation) makes every older token dead on arrival.
func (a *App) freezeTokenUser(r *http.Request) string {
	c, err := r.Cookie(freezeCookieName)
	if err != nil {
		return ""
	}
	tok, err := verifyToken(a.cfg.SessionSecret, tokenFreeze, c.Value, time.Now())
	if err != nil {
		return ""
	}
	rec := a.store.Get(tok.Username)
	if rec == nil || tok.Epoch != rec.FreezeEpoch {
		return ""
	}
	return tok.Username
}

// handleFreeze disputes the account named by the device's freeze token,
// or by the portal session. The response is uniform regardless of
// outcome: no oracle about tokens, users or dispute state.
func (a *App) handleFreeze(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	if !a.limiter.Allow("freeze:"+clientIP(r), 20) {
		jsonError(w, "slow down", http.StatusTooManyRequests)
		return
	}
	var req struct {
		// "session" freezes the signed-in account even when the device
		// carries another user's freeze token (which otherwise takes
		// precedence) — without it, a guest's own session-freeze would be
		// shadowed on a device trusted by someone else.
		Scope string `json:"scope"`
	}
	// Panic-path tolerance: an EMPTY body means default scope — a
	// hand-rolled curl in a genuine emergency must not 400 over a missing
	// '{}'. Malformed non-empty JSON still fails: silently defaulting a
	// mangled scope could freeze the wrong account.
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		jsonError(w, "bad request", http.StatusBadRequest)
		return
	}
	username := ""
	if req.Scope != "session" {
		username = a.freezeTokenUser(r)
	}
	if username == "" {
		if tok, _, ok := a.checkPortalSession(r); ok {
			username = tok.Username
		}
	}
	if username != "" {
		if err := a.store.Freeze(username); err != nil {
			log.Printf("freeze failed for %q: %v (ip %s)", username, err, clientIP(r))
		} else {
			log.Printf("FROZEN: %s — account disputed, all sessions revoked (ip %s)", username, clientIP(r))
		}
	} else {
		log.Printf("freeze request with no credential (ip %s)", clientIP(r))
	}
	writeJSON(w, map[string]string{"status": "frozen"})
}

// handleFreezeStatus tells the requesting DEVICE whether it carries a
// valid freeze token (the cookie is HttpOnly, so the page can't look).
func (a *App) handleFreezeStatus(w http.ResponseWriter, r *http.Request) {
	if username := a.freezeTokenUser(r); username != "" {
		writeJSON(w, map[string]any{"armed": true, "username": username})
		return
	}
	writeJSON(w, map[string]any{"armed": false})
}

// setFreezeCookie mints the device freeze token; Epoch carries the user's
// freeze epoch (NOT the session epoch — freeze tokens survive those bumps).
func (a *App) setFreezeCookie(w http.ResponseWriter, username string, freezeEpoch int64) error {
	exp := time.Now().Add(a.cfg.FreezeTTL)
	raw, err := signToken(a.cfg.SessionSecret, Token{
		Type: tokenFreeze, Username: username,
		IssuedAt: time.Now().Unix(), Expiry: exp.Unix(), Epoch: freezeEpoch,
	})
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     freezeCookieName,
		Value:    raw,
		Path:     freezePath,
		Expires:  exp,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// handleFreezeArm SLIDES an existing freeze token's lifetime; it never
// mints one. Minting happens only at login with the trust choice (the
// login tap is the authorization), so a stolen session can't arm new
// devices — and the username match keeps one user's authenticated visit
// on a shared trusted device from silently clobbering another's token.
func (a *App) handleFreezeArm(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if tok.NoRenew {
		jsonError(w, "public-device sessions don't arm devices", http.StatusBadRequest)
		return
	}
	if holder := a.freezeTokenUser(r); holder == "" || holder != tok.Username {
		jsonError(w, "arming happens at sign-in via the device-trust choice", http.StatusForbidden)
		return
	}
	if err := a.setFreezeCookie(w, tok.Username, rec.FreezeEpoch); err != nil {
		jsonError(w, "failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"status": "armed"})
}

// handleFreezeDisarm is the leaked-freeze-token remediation: admin +
// fresh tap bumps the target's freeze epoch, killing every outstanding
// freeze token for that account (real devices re-arm at next login).
// Deliberately refused for the caller's OWN account: otherwise an
// attacker holding the admin's key could pre-emptively disarm the
// admin's devices before striking. Self-disarm lives in users.json
// (freeze_epoch), behind host access.
func (a *App) handleFreezeDisarm(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.isAdmin(rec) {
		jsonError(w, "admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Username    string `json:"username"`
		ActionToken string `json:"action_token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !a.consumeAction(tok.Username, req.ActionToken, "disarm-freeze") {
		jsonError(w, "step-up required", http.StatusForbidden)
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernameRe.MatchString(req.Username) {
		jsonError(w, "username must match [a-z0-9._-]{1,32}", http.StatusBadRequest)
		return
	}
	if req.Username == tok.Username {
		jsonError(w, "own-account disarm is a users.json edit (freeze_epoch) — see README", http.StatusBadRequest)
		return
	}
	if err := a.store.DisarmFreezeTokens(req.Username); err != nil {
		jsonError(w, "disarm failed", http.StatusBadRequest)
		return
	}
	log.Printf("freeze tokens disarmed for %q by %s (ip %s)", req.Username, tok.Username, clientIP(r))
	writeJSON(w, map[string]string{"status": "disarmed"})
}

// handleFreezeForget clears THIS device's freeze token. Local-only by
// construction: a Set-Cookie lands only on the requesting device.
func (a *App) handleFreezeForget(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: freezeCookieName, Value: "", Path: freezePath, MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, map[string]string{"status": "forgotten"})
}

// handleDisputeClear unfreezes an account: admin + fresh tap.
func (a *App) handleDisputeClear(w http.ResponseWriter, r *http.Request) {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return
	}
	tok, rec, ok := a.checkPortalSession(r)
	if !ok {
		jsonError(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !a.isAdmin(rec) {
		jsonError(w, "admin only", http.StatusForbidden)
		return
	}
	var req struct {
		Username    string `json:"username"`
		ActionToken string `json:"action_token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !a.consumeAction(tok.Username, req.ActionToken, "clear-dispute") {
		jsonError(w, "step-up required", http.StatusForbidden)
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernameRe.MatchString(req.Username) {
		jsonError(w, "username must match [a-z0-9._-]{1,32}", http.StatusBadRequest)
		return
	}
	if err := a.store.ClearDispute(req.Username); err != nil {
		jsonError(w, "clear failed", http.StatusBadRequest)
		return
	}
	log.Printf("dispute cleared for %q by %s (ip %s)", req.Username, tok.Username, clientIP(r))
	writeJSON(w, map[string]string{"status": "cleared"})
}

// ---- helpers ----------------------------------------------------------------

func (a *App) isAdmin(rec *UserRecord) bool {
	return rec.Admin || slices.Contains(a.cfg.AdminUsers, rec.Username)
}

// guardCeremony applies the origin check and rate limits to ceremony
// starts: per-IP volume plus recent-failure lockout.
func (a *App) guardCeremony(w http.ResponseWriter, r *http.Request) bool {
	if !a.checkOrigin(r) {
		jsonError(w, "bad origin", http.StatusForbidden)
		return false
	}
	ip := clientIP(r)
	if !a.limiter.Peek("fail:"+ip, 10) {
		jsonError(w, "too many failures, wait a few minutes", http.StatusTooManyRequests)
		return false
	}
	if !a.limiter.Allow("begin:"+ip, 30) {
		jsonError(w, "slow down", http.StatusTooManyRequests)
		return false
	}
	return true
}

// checkOrigin requires state-changing requests to come from the portal's
// own origin. The WebAuthn ceremonies additionally verify the origin
// embedded in the signed clientDataJSON.
func (a *App) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	for _, allowed := range a.cfg.Origins {
		if origin == allowed {
			return true
		}
	}
	return false
}

// safeRedirect allows only https URLs on the RP ID domain or below it —
// anything else collapses to "" (portal home). The RP ID doubles as the
// zone of protectable apps; it no longer scopes any cookie.
func (a *App) safeRedirect(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	h := u.Hostname()
	if h == a.cfg.RPID || strings.HasSuffix(h, "."+a.cfg.RPID) {
		return u.String()
	}
	return ""
}

func (a *App) setCeremonyCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     ceremonyCookie,
		Value:    id,
		Path:     "/api/",
		MaxAge:   300,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *App) clearCeremonyCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: ceremonyCookie, Value: "", Path: "/api/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (a *App) takeCeremony(r *http.Request, kind string) (pendingCeremony, bool) {
	c, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return pendingCeremony{}, false
	}
	p, ok := a.pending.Take(c.Value)
	if !ok || p.Kind != kind {
		return pendingCeremony{}, false
	}
	return p, true
}

// assertableUser returns the record iff the account can authenticate at
// all: exists, owns credentials, and is not disputed. Used at ceremony
// begin AND finish so a freeze aborts anything in flight.
func (a *App) assertableUser(username string) *UserRecord {
	rec := a.store.Get(username)
	if rec == nil || len(rec.Credentials) == 0 || rec.Disputed {
		return nil
	}
	return rec
}

// waUser adapts a user record to the library's interface.
type waUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return u.id }
func (u waUser) WebAuthnName() string                       { return u.name }
func (u waUser) WebAuthnDisplayName() string                { return u.name }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func credentials(rec *UserRecord) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(rec.Credentials))
	for _, c := range rec.Credentials {
		out = append(out, c.Credential)
	}
	return out
}

func credentialDescriptors(rec *UserRecord) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(rec.Credentials))
	for _, c := range rec.Credentials {
		out = append(out, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: c.Credential.ID,
			Transport:    c.Credential.Transport,
		})
	}
	return out
}

func credentialName(rec *UserRecord, cred *webauthn.Credential) string {
	for _, c := range rec.Credentials {
		if string(c.Credential.ID) == string(cred.ID) {
			return c.Name
		}
	}
	return "?"
}

// requestHostname is the Host header without any port.
func requestHostname(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		return host
	}
	return r.Host
}

func fwdProto(r *http.Request) string {
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		return p
	}
	return "https"
}

// clientIP takes the LAST X-Forwarded-For entry: that one was appended by
// our own Caddy. Leftmost entries are client-supplied and become
// attacker-controlled the moment any hop is added in front of Caddy.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write json: %v", err)
	}
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(v); err != nil {
		jsonError(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}
