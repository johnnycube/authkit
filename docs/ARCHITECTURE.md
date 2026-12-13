# Architecture

authkit is a Go library a host backend embeds. It has no process of its own: the host constructs it, mounts its
handlers, runs its migrations and its background jobs.

## Components

```
host main ──> authkit.New(Config, Deps) ──> *Auth
                                             ├─ Handler / Mount        /auth/*, /account/* (net/http ServeMux)
                                             ├─ RequireUser, OptionalUser, CORS, Protect, SecurityHeaders
                                             ├─ RunJobs / RunJobsOnce  purges and cleanup (advisory lock)
                                             └─ Close                  drains queued mail and background work
authkit.Migrate(pool) ──> goose, embedded SQL, schema "authkit"
authkit.MigrateFS(pool, schema, fs) ──> the same goose setup for the host's schema

ports (interfaces)                adapters shipped
  mail.Mailer                       mail.SMTP (go-mail), mail.MailerFunc
  ratelimit.Limiter                 ratelimit.Memory (sethvargo/go-limiter)
  ratelimit.FailureCounter          ratelimit.MemoryFailures (jellydator/ttlcache)
  ratelimit.Limiter + FailureCounter ratelimit.Unlimited (local e2e only, DEV_DISABLE_RATE_LIMITS)
  Deps.Observer                     optional callbacks for events, mail delivery, job runs
storage                           internal/db (sqlc over pgx/v5), owned schema authkit
crypto                            internal/token (opaque tokens, HMAC-SHA256 at rest), internal/secretbox (AES-GCM)
```

| Package | Role |
|---|---|
| `authkit` | configuration, HTTP handlers for every flow, session middleware, jobs, hooks |
| `mail` | `Mailer` port, SMTP adapter, renderer with per-language catalogs and HTML/text layouts |
| `ratelimit` | limiter and failure-counter ports with in-process adapters |
| `authkittest` | test support for hosts and authkit: recording mailer, clock, protocol client, user/session fixtures |
| `internal/db` | sqlc queries and goose migrations |
| `internal/token` | 256-bit random tokens, strict parsing, keyed hashing |
| `internal/secretbox` | AES-256-GCM sealing bound to the user id |

External libraries do the security-critical work: argon2id (`alexedwards/argon2id`), WebAuthn
(`go-webauthn/webauthn`), TOTP (`pquerna/otp`), OIDC (`coreos/go-oidc`, `x/oauth2`), ALTCHA
(`altcha-org/altcha-lib-go/v2`), CORS (`rs/cors`), cross-origin protection (stdlib `http.CrossOriginProtection`).

## Boundaries

- **Schema.** authkit owns schema `authkit` and nothing else (ADR 0005). Host tables reference `authkit.users(id)`
  with `ON DELETE CASCADE`; authkit never reads host tables. Hooks get the open `pgx.Tx` where atomicity matters.
- **HTTP.** authkit answers only `/auth/*` and `/account/*`. The host owns its routes, the server, TLS termination
  (at a gateway or in the host's server) and `/healthz`, `/readyz`, `/metrics`.
- **Browser.** JSON over `fetch` with credentials; the frontend lives on another host of the same site. The contract
  is `api/openapi.yaml`; the TS client in `client/` generates its types and routes from it and its tests check every
  request and response against it.

## Data flow

- **Sessions** (ADR 0002): 32 random bytes in a `__Host-` cookie (HttpOnly, Secure, SameSite=Lax); Postgres stores
  `HMAC-SHA256(SESSION_KEY, token)`. Every authenticated request looks the hash up, slides the 30-day expiry at most
  once a minute (never past 90 days after login) and attaches the user. Sudo mode is `sessions.reauth_at` within
  5 minutes; an OAuth login sets it only when the provider's `auth_time` shows a new login (ADR 0010).
- **Mail tokens** (verify, reset, email change, revert, deletion cancel) are the same kind of token, stored hashed
  with purpose, target address, the account's address and security version at issue time and expiry, consumed
  atomically (`UPDATE … WHERE used_at IS NULL … RETURNING`). Verifying also needs the account's password (ADR 0009).
  Email change and revert follow ADR 0006 and ADR 0012; confirming also needs a session of the account that asked
  (ADR 0011).
- **Flows** hold short-lived server state keyed by a token: pending logins between factors (cookie), WebAuthn
  ceremonies (`ceremony_id` in the body) and OAuth state, nonce and PKCE verifier (cookie bound to the browser).
- **Writes after a checked credential** (session, password, passkey, TOTP, provider link, restore, deletion request)
  lock the user's row and compare its `security_version` with the one read before the check (`inUserTx`). A request
  that a password reset, password change, sign out everywhere, email revert or deletion request overtakes fails instead
  of undoing it.
- **Login**: first factor (password, passkey, OAuth) → second factor if TOTP or a passkey exists (a user-verified
  passkey counts as both) → restore offer if deletion is pending → session.
- **Abuse**: per-IP limits (IPv6 by /64); failed logins escalate to ALTCHA (per account or IP) and a per-IP
  doubling delay, never an account lockout; failed second factors count per account in `users.mfa_failures` and
  escalate to ALTCHA plus a doubling delay; argon2id runs behind a semaphore (`MaxConcurrentHashes`), answering
  `503 server_busy` when the queue times out.
- **Mail and registration**: register, reset, resend and email change answer first and do the account work and mail
  rendering on a tracked goroutine, so response times do not reveal whether an account exists; `Close` waits for it on
  shutdown. Mail is at most once.
- **Jobs** run under `pg_try_advisory_lock`: purge unverified accounts after 7 days and deleted accounts after the
  14-day grace (each user in its own transaction with `OnUserDeleted`, then the final mail; a failing user is
  counted in `JobReport.PurgeFailed`, skipped by a keyset cursor and retried next run), and delete expired sessions,
  tokens, flows and ALTCHA replay records. Every step runs even when an earlier one failed.

## Decisions that shaped it

1. Server-side opaque sessions instead of JWTs: instant revocation, nothing to leak in storage (ADR 0002).
2. Accounts are linked to OAuth identities only explicitly from a signed-in session, never by email (ADR 0003).
3. Deletion locks immediately and purges after a 14-day grace period that a login or the mailed link can end
   (ADR 0004).
4. The revert link of an email change evicts whoever changed it (ADR 0006), also if they registered the old address
   again; an account that goes back by hand leaves no link behind (ADR 0012). OAuth creates accounts only from
   provider-verified addresses (ADR 0007), and a verification link activates no password its opener does not know
   (ADR 0009).
5. The Go API, env names, HTTP contract and TS client are one versioned surface (ADR 0008).

The threat model and the security guarantees are in [security.md](security.md); the decisions are indexed in
[adr/README.md](adr/README.md).
