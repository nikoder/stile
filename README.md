# stile

A minimal WebAuthn forward-auth gate: **type your username, tap your
hardware key, you're in**. No password. No PIN.

A [stile](https://en.wikipedia.org/wiki/Stile) is the arrangement of steps
that lets a person cross a fence effortlessly while remaining a fence to
everything else. That is the whole design.

stile exists because of a gap in the current IdP landscape: usernameless
"passkey" login needs discoverable credentials, and mainstream browsers
(Chromium in particular) refuse to create or enumerate discoverable
credentials on a security key that has no PIN set. Every polished SSO
solution therefore quietly taxes hardware-key users with either a PIN or a
password. stile instead runs the *username-first* WebAuthn flow: the
server already knows your credential IDs, sends them in `allowCredentials`,
and the browser performs a presence-only (`userVerification: discouraged`)
assertion — which every major browser happily does on a PIN-less key.

## How sessions work (two tiers, no domain-wide cookie)

Nothing stile mints is ever a domain-wide bearer token:

1. Logging in at the portal sets a **host-only portal cookie** on the
   portal origin. Long-lived, renewed sliding while you keep using it. No
   backend ever sees it.
2. Visiting a protected app without a session bounces you to the portal,
   which mints a **one-time ticket** (single use, ~30 s, bound to your
   user and that app's hostname) and redirects back with
   `?stile_ticket=CODE`. The forward-auth endpoint redeems it — before the
   backend sees the request — into a **host-only service cookie** for that
   app alone (short-lived; when it expires the re-bounce through the
   portal is silent). A compromised backend can replay its own cookie
   against itself until expiry, and nothing else.
3. **Revocation**: every user record in `users.json` has a
   `session_epoch`, embedded in every cookie at mint time and compared on
   every check. Bump the number (just edit the file — it is re-read on
   change, no restart) and every outstanding session for that user dies
   within one request. Deleting the user works too.

### Background renewal for pages that never navigate

A single-page app's tab can outlive its 8 h service cookie; its fetches
then fail with 401s until a reload, which can lose in-page state. A
stile-aware page can renew itself instead: the 401 from `/verify`
carries `X-Stile-Portal`, and the page may `POST {"rd": <its own URL>}`
to `<portal>/api/ticket` with `credentials: 'include'` — the **one**
portal endpoint that answers cross-origin, and only to the https origin
of a host the gate actually fronts — then fetch the returned redirect on
its own origin to redeem the ticket into a fresh cookie and retry.

The two-tier design is preserved: renewal still happens at the portal,
mediated by the portal session; no cookie can renew itself. The ticket
is bound to the requesting origin's **own host**, so a page (even a
compromised one) can obtain nothing a top-level visit to itself wouldn't
already give its user, and never a ticket for another app. Every ticket
is also bound to the **client address that minted it** and refused (and
burned) from any other — a page necessarily holds its ticket briefly in
script, and the binding keeps an exfiltrated code from becoming a
session on hardware the user doesn't control. The binding assumes a
client reaches the portal and the apps at the **same address**: don't
split address families between them (a dual-stack client minting over
one family and redeeming over the other would loop, not self-heal). A 401 from
the portal means the portal session itself has ended — fall back to a
top-level navigation so the human can sign in. Background mints
deliberately do **not** slide the portal session: keeping that alive
still requires a human actually using the portal.

```js
// On a 401 from the app's own origin:
const portal = resp.headers.get('X-Stile-Portal');
const { redirect } = await (await fetch(portal + '/api/ticket', {
  method: 'POST', credentials: 'include',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ rd: location.origin + '/' }),
})).json();
await fetch(redirect);   // same origin: redeems the ticket, sets the cookie
// ...retry the request that was refused.
```

## Authorization: per-user host allowlists

Authentication answers "is this an enrolled human?"; authorization
answers "may *this* human cross at *this* fence?" Each user can carry an
`allowed_hosts` list — exact hostnames, matched against
`X-Forwarded-Host`. stile authorizes **hostnames, never host:port
pairs**: every port spelling is an alias of the same entry, because a
host-matching reverse proxy routes them all to the same backend anyway —
services needing port-distinct policy need distinct hostnames. **Empty
or absent means every gated host**, which keeps single-operator
deployments zero-config and is why clearing the field in the admin UI
restores access rather than denying everything. Consequently there is no
"deny everything" state in the matrix: locking an account out entirely
is what the freeze/dispute flow (or deleting its credentials) is for.

The list is enforced in three places: ticket minting (the portal refuses
to mint for a de-listed host), ticket redemption, and every service
cookie check — so **editing a user's allowlist revokes their existing
sessions on de-listed hosts at the next request**, the same live-policy
philosophy as epoch bumps. One inherent limit: an app that converts the
forwarded identity into its *own* session keeps that session until it
expires app-side — fence-level revocation can't reach it. An unauthorized post-login redirect falls back
to the portal rather than blocking the login.

Admins manage allowlists from the portal's **access matrix** (step-up
gated, like every sensitive action): per user, "every service" — the
empty-list default — or an explicit checkbox selection. **Invites can
carry an initial allowlist**, so a new user is scoped before their first
ticket ever mints.

The matrix needs to know which services exist, and stile deliberately
has no config for that — the reverse proxy owns the route table. Instead
the gate **learns** hostnames as forward_auth consults it (`hosts.json`
in the data dir, hand-editable like `users.json`: delete an entry to
forget a retired service). Only proxy-attested requests teach it —
ticket redirect targets never do, so a signed-in user cannot seed the
matrix with made-up hosts — and the set is capped in case forward_auth
is ever put in front of a wildcard route, where client-chosen Host
headers would otherwise grow it without bound.

## Threat model — read this before using it

The key tap defends against **remote** attacks: credential stuffing,
phishing (assertions are origin-bound), keylogging, database leaks (only
public keys are stored). It deliberately does **not** defend against
someone who physically steals your key and knows your username — if that
is in your threat model, you want a PIN and should use a mainstream IdP
instead. stile is built for the operator who judged that trade honestly.

Other sharp edges, stated plainly:

- Cookies are stateless HMAC tokens: plain "Sign out" clears only the
  portal cookie — service cookies on app hosts live until they expire.
  "Sign out everywhere" bumps your epoch and kills every cookie at once;
  it's also the panic button, and deleting a key does the same bump
  automatically (keys get deleted because they're lost or distrusted).
  Rotating `STILE_SESSION_SECRET` logs everyone out.
- Portal sessions renew while used, but a session lineage dies 90 days
  after its original key tap regardless — a stolen portal cookie cannot
  renew itself forever.
- forward_auth only protects the proxy's path. A service with a
  LAN-reachable port is **not** behind stile until that port is closed,
  and `Remote-User` is forgeable by anything that can reach the backend
  directly — keep per-app trust secrets if the backend is reachable at all.
- SameSite is computed on the registrable domain: XSS in (or compromise
  of) *any* site on it can fire blind authenticated requests at protected
  services from a logged-in browser. Backend CSRF protections remain
  load-bearing.
- The portal remembers the last username in localStorage, so on a
  previously-used machine a borrowed key alone signs in — coherent with
  the accepted physical-theft trade-off, but know it's there. (Public
  device mode at login skips it.)

## Deployment

stile is a single static binary / scratch container listening on `:9092`.
It must only be reachable through your TLS-terminating reverse proxy.

### docker compose

```yaml
services:
  stile:
    build: https://github.com/nikoder/stile.git   # or a local checkout
    restart: unless-stopped
    user: "1000:1000"
    environment:
      STILE_PORTAL_URL: https://auth.example.com
      STILE_RP_ID: example.com          # the zone your apps live under
      STILE_SESSION_SECRET: ${STILE_SESSION_SECRET:?generate: openssl rand -hex 32}
      STILE_BOOTSTRAP_TOKEN: ${STILE_BOOTSTRAP_TOKEN:-}   # first user only
    volumes:
      - ./data:/data                    # users.json lives here
    networks: [proxy]                   # reachable by your reverse proxy ONLY
```

### Caddy

```caddyfile
# the login portal
@tap host tap.example.com
reverse_proxy @tap stile:9092

# a protected service
@app host app.example.com
route @app {
  forward_auth stile:9092 {
    uri /verify
    copy_headers Remote-User
  }
  # hygiene: the backend never needs stile's cookie
  request_header Cookie "(;\s*)?stile_svc=[^;]*" ""
  reverse_proxy app:8080
}
```

### Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `STILE_PORTAL_URL` | *(required)* | Public https URL of the portal, e.g. `https://tap.example.com` |
| `STILE_SESSION_SECRET` | *(required)* | ≥32 chars; HMAC key for all tokens (`openssl rand -hex 32`) |
| `STILE_RP_ID` | portal host | WebAuthn RP ID, and the domain zone protected apps may live under. Does **not** scope any cookie |
| `STILE_BOOTSTRAP_TOKEN` | *(unset)* | Enrolls the **first** user only (who becomes admin); inert once any user exists |
| `STILE_ADMIN_USERS` | *(unset)* | Comma-separated extra admin usernames |
| `STILE_SESSION_TTL` | `720h` | Portal session lifetime (sliding) |
| `STILE_SVC_TTL` | `8h` | Per-app service cookie lifetime |
| `STILE_FREEZE_TTL` | `8760h` | Device freeze-token lifetime (slides on portal use) |
| `STILE_LISTEN` | `:9092` | Bind address |
| `STILE_DATA` | `/data` | Directory for `users.json` |
| `STILE_EXTRA_ORIGINS` | *(unset)* | Comma-separated additional WebAuthn origins |
| `STILE_COOKIE_NAME` | `stile_session` | Portal cookie name |
| `STILE_DISPLAY_NAME` | `stile` | RP name shown in authenticator UIs |

### Enrollment and key management

- **First run**: set `STILE_BOOTSTRAP_TOKEN`, open `/enroll`, enter it
  with your username — this account becomes the admin. The token is inert
  from then on.
- **Further users/keys**: an admin mints a single-use, 15-minute,
  username-bound invite from the portal (this costs a fresh key tap).
  Invite links are safe to send — they are nothing like a standing shared
  secret.
- **Self-service**: the portal lists your keys; rename freely. Adding or
  deleting a key requires a **fresh tap of an existing key** (step-up),
  never just the session cookie — a stolen session cannot convert itself
  into a permanent credential. Any deletion revokes all sessions.
- **Deleting your only key** is allowed behind an extra explicit
  confirmation. Its honest use is decommissioning a key you still *hold*
  (retiring it, emptying a test account): the account goes
  credential-less, every session dies, and the way back in is a fresh
  admin invite.
- **If a key is stolen, you are in a race**: an attacker holding the key
  (and your username) can sign in, add a credential of their own, and
  delete yours. The way to win the race is the **emergency freeze**
  (below) — freeze first, sort out credentials afterwards. When
  un-freezing and cleaning up, always **audit the key list for anything
  you don't recognize**. The terminal backstop remains whoever can edit
  `users.json` on the host; there is no in-protocol substitute for it.

## Emergency freeze

Freezing puts an account in a **disputed** state: epoch bump (all
sessions die instantly) plus a flag that blocks login, step-up, ticket
redemption and even invite redemption — **including ceremonies already in
flight**, which are re-checked at finish time — until an **admin clears
the dispute** (a step-up-gated portal action, or editing `disputed` away
in `users.json`). Clearing bumps the epoch again, so nothing minted
before or during the dispute survives into the cleared state.

Who can pull the lever:

- **Any signed-in session** of the account (no step-up needed — the worst
  a stolen session can do here is protect its victim).
- **Any trusted device**, even signed out: at login on a token-less
  device you make a one-time explicit choice — *own device* keeps a
  **freeze token**, a deny-only cookie scoped to the freeze endpoints.
  Minting rides the login tap itself (a bare session can never arm a
  device, and renewal requires the device's own matching token — so a
  stolen session can neither arm the thief's machine nor clobber another
  user's token on a shared one). It can only ever freeze its own
  account, never unlock anything, so it is long-lived
  (`STILE_FREEZE_TTL`, default a year, sliding with use) and
  **deliberately survives epoch bumps and "sign out everywhere"** — an
  attacker's first move must not disarm your other devices. No ordinary
  session can revoke one; each device can locally *Forget* its own token.
- **Leaked freeze token remediation** (otherwise a stale cookie jar is a
  year-long freeze-DoS on that account): every user has a `freeze_epoch`,
  embedded in their tokens at mint and checked on use. An admin bumps it
  for *another* user from the portal (step-up gated) — all that user's
  tokens die, and their real devices re-arm at the next login tap. One's
  **own** account can only be disarmed by editing `freeze_epoch` in
  `users.json`: if it were reachable in-protocol, an attacker holding the
  admin's key could pre-emptively disarm the admin's own devices. The
  full remediation sequence is "disarm, then have the user sign in
  again" — re-arming only happens at login, so a disarmed device stays
  disarmed until then. Multi-admin caveat: the self-refusal protects only
  the admin's *own* account, so a stolen **admin** key could pre-emptively
  disarm *other* users' devices — with more than one human on an
  instance, treat a compromised admin key as a compromise of everyone's
  freeze protection and respond at the host level.
- Choosing **public or shared device** instead keeps nothing: no freeze
  token, no remembered username, a short (1 h) non-renewing session, and
  service cookies capped to it.

Worst-case analysis of a leaked freeze token (stolen cookie jar, old
device backup): targeted denial of service of one account — it grants
nothing. Residual gap, stated honestly: if every trusted device is lost
*along with* the key, freezing falls back to the admin/host path.
- Re-inviting a username restores its existing record — **including an
  Admin flag it previously carried**. If you hand out invites for
  usernames you didn't create, check `users.json` first.

Credentials are non-discoverable: they consume **no** storage slots on the
key, and the key never needs a PIN set at any point.

### Endpoints

| Path | Purpose |
|---|---|
| `GET /verify` | forward-auth check: redeems tickets, validates service cookies; 200 + `Remote-User`, or 302 (browsers) / 401 (API clients). Honors `X-Forwarded-*` only on real forward_auth subrequests |
| `GET /` | login portal + key management (`?rd=` = validated post-login redirect) |
| `GET /enroll` | enrollment page (bootstrap token or invite code) |
| `GET /healthz` | liveness |
| `POST /api/...` | ceremony, ticket, step-up, key and invite endpoints used by the two pages |

## Building

```sh
go build .          # or:
docker build -t stile .
```

## License

MIT — see [LICENSE](LICENSE).
