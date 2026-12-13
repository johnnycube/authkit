# authkit

[![ci](https://github.com/johnnycube/authkit/actions/workflows/ci.yml/badge.svg)](https://github.com/johnnycube/authkit/actions/workflows/ci.yml)
[![codeql](https://github.com/johnnycube/authkit/actions/workflows/codeql.yml/badge.svg)](https://github.com/johnnycube/authkit/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/johnnycube/authkit.svg)](https://pkg.go.dev/github.com/johnnycube/authkit)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Embeddable authentication for Go backends on `net/http`, backed by Postgres, with a typed TypeScript client for
the browser.

Documentation: <https://authkit.johanneskueber.com>, starting with a
[service to copy and run](https://authkit.johanneskueber.com/docs/getting-started/).

authkit gives a backend the complete account lifecycle as a library: registration with email verification,
password and passkey login, TOTP with recovery codes, OAuth/OIDC providers, sessions, account management, a GDPR
data export and grace-period deletion. It owns the Postgres schema `authkit` and the HTTP routes under `/auth/*`
and `/account/*`; the host keeps its domain data in its own schema and reacts to account events through hooks
that run in authkit's transactions.

It exists for backends that want first-party accounts without running a separate identity server: one process,
one database, no token juggling, and security defaults that are hard to get right by hand.

> **Status: pre-1.0.** The exported Go API and the HTTP contract may change between minor versions. Every change
> is listed in [CHANGELOG.md](CHANGELOG.md); see [Versioning](#versioning).

## Features

- **Sign-in methods**: email and password (argon2id), passkeys (passwordless and as second factor, conditional UI),
  TOTP with recovery codes, OAuth2 and OpenID Connect providers (GitHub preset; Google as OIDC, single-tenant
  Microsoft for linking).
- **Account lifecycle**: email verification, password reset and change, email change with a revert link, session
  list and revocation, sign out everywhere, re-authentication (sudo mode), GDPR export, deletion with a 14-day
  grace period and restore.
- **Abuse protection**: per-IP rate limits, ALTCHA proof of work after repeated failures, a doubling per-IP delay,
  bounded password hashing, no account lockout, and forms that do not tell whether an address has an account (with one
  [limit](#abuse-protection)).
- **Integration**: middleware for the host's own routes (`RequireUser`, `OptionalUser`), credentialed CORS, CSRF
  and Origin protection, security headers, lifecycle hooks, an observer for metrics, transactional mails in nine
  languages, embedded migrations, background purge jobs.
- **Browser client**: `@johnnycube/authkit-client`, generated from [`api/openapi.yaml`](api/openapi.yaml), with
  CSRF handling, passkey ceremonies, ALTCHA solving and a session store for plain JavaScript, Svelte and Astro.
- **Testing support**: `authkittest` with a recording mailer, a manual clock, a protocol client and fixtures.

## Security model

- **Sessions** are 256-bit random tokens in a `__Host-` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`), stored as
  HMAC-SHA256 hashes. They slide for 30 days and end 90 days after login. A logout revokes one at once, a password
  change every other one, and a password reset, sign out everywhere or an email revert all of them
  ([ADR 0002](docs/adr/0002-server-side-sessions-over-jwt.md)).
- **Requests** that change state must come from `FRONTEND_ORIGIN` and carry a CSRF token, also on the host's routes
  behind `RequireUser`.
- **Secrets at rest**: passwords as argon2id, every token as a keyed hash, TOTP secrets encrypted with AES-256-GCM.
- **Mail links** carry single-use tokens in the URL fragment, so they never reach access logs or `Referer` headers.
- **Failed logins** escalate to ALTCHA and a per-IP delay instead of locking accounts; second factors escalate per
  account. Registration, reset, resend and email change answer before doing the work, so timing does not reveal
  accounts.
- **Verifying an address** needs the mailed link and the account's password, so nobody activates a password that
  somebody else registered for their address ([ADR 0009](docs/adr/0009-verification-needs-the-password.md)).
- **Sensitive actions** need a re-authentication within 5 minutes; a provider counts only when its ID token shows a
  new login ([ADR 0010](docs/adr/0010-provider-logins-and-sudo-mode.md)).
- **Accounts are never linked by email**: OAuth creates accounts only from provider-verified addresses and links
  identities only from a signed-in session ([ADR 0003](docs/adr/0003-explicit-account-linking.md),
  [ADR 0007](docs/adr/0007-oauth-verified-email.md)).

The threat model, the guarantees and what stays with the host are in [docs/security.md](docs/security.md).
Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Requirements

- Go 1.27 or newer, Postgres 16 or newer (tested on 19), no extensions.
- An SMTP account for transactional mail, or your own `mail.Mailer`.
- The frontend on `https://<domain>` and the API on a host of the same site, e.g. `https://api.<domain>`.
- For the TypeScript client: a bundler that understands ESM; Node.js 22 or newer to build it from source.

## Installation

```sh
go get github.com/johnnycube/authkit@latest
```

The TypeScript client is attached to every GitHub release, see [Installing the client](#installing-the-client).

## Quickstart

```go
package main

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sethvargo/go-envconfig/v2"

	"github.com/johnnycube/authkit"
	"github.com/johnnycube/authkit/mail"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// FRONTEND_ORIGIN, PUBLIC_API_URL, SMTP_FROM, SESSION_KEY, ... and SMTP_HOST, SMTP_PORT, SMTP_USERNAME, ...
	cfg, smtp, err := authkit.LoadEnv(ctx, envconfig.OsLookuper())
	if err != nil {
		log.Fatal(err)
	}
	cfg.ProductName = "Example Notes"
	cfg.Languages = []string{"en", "de", "fr"}

	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	if err := authkit.Migrate(ctx, pool); err != nil { // schema authkit; run before your own migrations
		log.Fatal(err)
	}
	migrations, _ := fs.Sub(migrationFiles, "migrations")
	if err := authkit.MigrateFS(ctx, pool, "notes", migrations); err != nil { // your schema, same goose setup
		log.Fatal(err)
	}
	mailer, err := mail.NewSMTP(smtp)
	if err != nil {
		log.Fatal(err)
	}
	auth, err := authkit.New(cfg, authkit.Deps{Pool: pool, Mailer: mailer, Hooks: authkit.Hooks{ /* see below */ }})
	if err != nil {
		log.Fatal(err)
	}
	go auth.RunJobs(ctx) // purges and cleanup, hourly

	mux := http.NewServeMux()
	auth.Mount(mux) // /auth/* and /account/*
	mux.Handle("GET /notes", auth.RequireUser(http.HandlerFunc(listNotes)))

	srv := &http.Server{Addr: ":8080", Handler: auth.CORS(auth.SecurityHeaders(mux))}
	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err) // e.g. the port is taken
		}
	}()

	<-ctx.Done() // SIGTERM or SIGINT
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil { // finishes in-flight requests first
		log.Print(err)
	}
	if err := auth.Close(shutdownCtx); err != nil { // then drains queued mail and registration work
		log.Print(err)
	}
}

func listNotes(w http.ResponseWriter, r *http.Request) {
	user, _ := authkit.UserFromContext(r.Context())
	_ = user.ID // scope every query to the user
}
```

Host tables reference users with `user_id uuid NOT NULL REFERENCES authkit.users(id) ON DELETE CASCADE`. The
[package documentation](https://pkg.go.dev/github.com/johnnycube/authkit) has runnable examples.

## Integration guide

### Configuration

`authkit.Config` and `mail.SMTPConfig` carry `env` tags for
[sethvargo/go-envconfig](https://github.com/sethvargo/go-envconfig); `authkit.LoadEnv(ctx, lookuper)` loads both in
one call. These names are public surface ([ADR 0008](docs/adr/0008-public-surface-and-stability.md)):

| Variable | Field | Meaning |
|---|---|---|
| `FRONTEND_ORIGIN` | `Config.FrontendOrigin` | required; the only origin allowed for CORS and state-changing requests, `https://<domain>` |
| `PUBLIC_API_URL` | `Config.PublicAPIURL` | required; public URL of the API host; OAuth callbacks go to `<PUBLIC_API_URL>/auth/oauth/<name>/callback` |
| `WEBAUTHN_RP_ID` | `Config.WebAuthnRPID` | passkey relying party ID; defaults to the host of `FRONTEND_ORIGIN` |
| `SMTP_FROM` | `Config.MailFrom` | required; sender, e.g. `Example Notes <noreply@example.com>` |
| `TRUSTED_PROXY_CIDRS` | `Config.TrustedProxyCIDRs` | proxies whose `X-Forwarded-For` is trusted (comma separated) |
| `SESSION_KEY` | `Config.SessionKey` | required; keys the hashes of session and mail tokens (base64, 32 bytes) |
| `CSRF_KEY` | `Config.CSRFKey` | required; signs CSRF tokens (base64, 32 bytes) |
| `TOTP_ENCRYPTION_KEY` | `Config.TOTPEncryptionKey` | required; AES-256-GCM key for TOTP secrets (base64, 32 bytes) |
| `ALTCHA_HMAC_KEY` | `Config.AltchaHMACKey` | required; signs ALTCHA challenges (base64, 32 bytes) |
| `DEV_INSECURE_COOKIES` | `Config.DevInsecureCookies` | local plain-HTTP development only: drops `Secure`, the `__Host-` prefix and HSTS |
| `DEV_DISABLE_RATE_LIMITS` | `Config.DevDisableRateLimits` | local e2e suites only: no rate limits, login backoff or failed-login ALTCHA; refused unless `DEV_INSECURE_COOKIES` is set, logs a warning |
| `SMTP_HOST` | `SMTPConfig.Host` | required; SMTP server |
| `SMTP_PORT` | `SMTPConfig.Port` | default `587` |
| `SMTP_USERNAME` | `SMTPConfig.Username` | enables SMTP authentication when set |
| `SMTP_PASSWORD` | `SMTPConfig.Password` | SMTP password |
| `SMTP_TLS` | `SMTPConfig.TLS` | `starttls` (default, mandatory STARTTLS), `tls` (implicit TLS) or `none` (local Mailpit only) |
| `SMTP_TIMEOUT` | `SMTPConfig.Timeout` | connection and per-command timeout, default `15s` |

Generate keys with `openssl rand -base64 32`.

Set in code: `ProductName` (required), `Languages`, `DefaultLanguage`, `AccentColor`, `Paths` or `Link` for the
frontend pages mails link to, `OAuthProviders`, `MailOverlay`, `MaxConcurrentHashes` (4) and `HashQueueTimeout`
(3 s), and the durations (defaults: session 30 days sliding, at most 90 days after login (`SessionMaxAge`), re-auth
window 5 minutes, verification link 24 h, reset link 1 h, revert link 7 days, unverified purge 7 days, deletion
grace 14 days). `authkit.LinkKinds()` and `authkit.DefaultPath(kind)` list the pages below.

### Frontend pages

Mails link to `FrontendOrigin + path`, with the token in the URL fragment (`#token=…`) so it never reaches access
logs or `Referer` headers. Defaults, overridable per kind with `Config.Paths` (`{lang}` is replaced by the user's
language, e.g. `/{lang}/verify`) or completely with `Config.Link`:

| Kind | Default path | Page calls |
|---|---|---|
| verify | `/verify` | asks for the password, then `POST /auth/verify` with token and password |
| reset | `/reset-password` | `POST /auth/password/reset/confirm` |
| email_change | `/email-change` | `POST /auth/email/confirm`, signed in to the account that asked |
| email_revert | `/email-revert` | `POST /auth/email/revert` |
| deletion_cancel | `/cancel-deletion` | `POST /auth/deletion/cancel` |
| login | `/login` | linked from the "account exists" mail |
| oauth_result | `/oauth/callback` | receives `?status=` or `?error=` after an OAuth round trip |

### Browser contract

1. `GET /auth/csrf` once per page load; send the token as `X-CSRF-Token` on every non-GET request. Use
   `credentials: "include"` on every request.
2. Register and request resets with an ALTCHA payload from `GET /auth/altcha` (ALTCHA widget v3 / protocol v2).
3. `POST /auth/login` answers `status: ok` (with the full account, the same document as `GET /account`), `mfa_required` (then `/auth/login/totp` or `/auth/login/passkey/*`) or
   `restore_required` (then `/auth/login/restore` to cancel a pending deletion). After 3 failures per account or IP
   the answer carries `altcha_required: true` and the next attempt needs a payload; see
   [Abuse protection](#abuse-protection).
4. Sensitive operations answer `403 reauth_required` outside the 5-minute window; call `POST /account/reauth`
   (password or TOTP), the passkey re-auth ceremony or OAuth with `mode: reauth`, then retry. An OAuth login or
   `mode: reauth` opens the window only when the provider confirms a new login; see [OAuth providers](#oauth-providers).
5. `POST /auth/verify` answers `401 password_mismatch` when the password is not the account's, for instance because
   somebody else registered the address last. Nothing is verified and the link stays valid: offer "forgot password",
   which sets a new password and verifies the address.
6. `POST /auth/email/confirm` needs a session of the account that asked for the change. On `401 unauthorized` let the
   user sign in, with the old address, and on `403 wrong_account` with another account; then send the token again, it
   stays valid. Keep it until then, also when a sign-in leaves the page, and drop it on `invalid_token`.
7. Endpoints that hash a password may answer `503 server_busy` with `Retry-After` under load; retry after it.

All errors are `{"error": "<code>"}`; [`api/openapi.yaml`](api/openapi.yaml) lists the codes per endpoint.

### Migrations

`authkit.Migrate(ctx, pool)` creates and migrates schema `authkit` with embedded goose migrations; its version
table is `authkit.goose_db_version`. Run it on start, before your own migrations: it takes a Postgres session lock,
so concurrent replicas migrate once. `authkit.MigrateFS(ctx, pool, schema, fsys)` applies your goose SQL files (at the
root of `fsys`) with the same setup into your own schema (`<schema>.goose_db_version`). The `authkit` schema is not public API: read
and change accounts through authkit, and in tests through `authkittest`. Every release names its migrations in the
CHANGELOG ([ADR 0005](docs/adr/0005-schema-ownership.md)).

### Hooks

```go
authkit.Hooks{
	// In the transaction that inserts the user; an error rolls the account back. Self-registration runs after
	// the 202 answer (timing must not reveal accounts), so a failure there is logged, not returned. Keep it fast.
	OnUserCreated: func(ctx context.Context, tx pgx.Tx, u authkit.User) error { return nil },
	// Hide public data while the account waits for deletion; restore it on cancel.
	OnDeletionRequested: func(ctx context.Context, tx pgx.Tx, u authkit.User) error { return nil },
	OnDeletionCancelled: func(ctx context.Context, tx pgx.Tx, u authkit.User) error { return nil },
	// In the purge transaction right before the user row is deleted (7-day unverified and 14-day deletion purges).
	// An error skips this user only; it is retried on the next job run while everyone else is purged. Also runs when an
	// email revert removes an unverified account from the restored address; an error then fails the revert.
	OnUserDeleted: func(ctx context.Context, tx pgx.Tx, u authkit.User) error { return nil },
	// Project data for GET /account/export (GDPR Art. 20), embedded under "project".
	Export: func(ctx context.Context, u authkit.User) (any, error) { return nil, nil },
}
```

A hook error inside a request rolls the transaction back and the client gets `500 internal`; panics are not
recovered. Project tables reference users with `user_id uuid NOT NULL REFERENCES authkit.users(id) ON DELETE
CASCADE`, so the purge removes domain rows even without a hook; use `OnUserDeleted` for anything outside Postgres.
`RunJobsOnce` returns a `JobReport` (with `PurgeFailed`) and the joined error of every failed step.

### Observer

`Deps.Observer` receives operational signals for metrics without a Prometheus dependency: `Event(ctx, name)` for
every audit event (`login`, `login_failed`, `rate_limited`, `hash_busy`, `user_purged`, ...), `Mail(ctx, kind, err)`
for each delivery attempt and `Jobs(ctx, report, err)` for each job run. Mail is at most once: a failed send is
logged and reported, not retried; users recover with "resend verification" or a new reset request.

### Abuse protection

- Per-IP rate limits key IPv4 clients by address and IPv6 clients by their /64.
- Failed password logins never lock an account. After 3 failures per account or per IP every attempt needs an
  ALTCHA, and the IP waits a delay that doubles from 1 s to 5 minutes between attempts.
- Failed TOTP or recovery codes count per account in Postgres (across logins, decaying after a day): from the fifth
  on, each attempt needs an ALTCHA and waits a delay that doubles from 1 s to 15 minutes; a pending login allows 5
  attempts; a code is accepted once.
- argon2id (19 MiB per run) is bounded by `MaxConcurrentHashes`; requests wait up to `HashQueueTimeout`, then get
  `503 server_busy`. Unknown accounts run a dummy hash through the same queue.
- Reset and resend each allow 3 mails an hour per address and count only after their ALTCHA was accepted, so nobody
  uses the limit up for free. Verifying an address allows 10 password attempts per account in 5 minutes.
- Register, reset, resend and email change answer alike for every address and before doing the account work, so neither
  the answer nor its time reveals accounts. One way to find out remains: somebody who registers an address and then
  signs in with the password they chose gets `403 email_not_verified`, but `401 invalid_credentials` if the address
  already has a verified account. Each try needs an ALTCHA, counts against 10 registrations an hour per IP, and sends
  a mail to the address.

### Email change and revert

A change needs sudo mode and a link to the new address (24 h). The link works in any browser that is signed in to the
account ([ADR 0011](docs/adr/0011-email-change-needs-the-session.md)), and only while the account still has the address
and security version it was requested under: a password reset, password change or logout-all cancels the pending
change. The old address gets a 7-day revert link, which needs no session; it restores the address, signs out
everywhere, removes the password and every passkey, TOTP setup and OAuth link added since the change was requested,
and mails a link to set a new password ([ADR 0006](docs/adr/0006-email-change-and-revert.md)).

If an unverified account has registered the old address meanwhile, the revert deletes it. If a verified account has it,
the answer is `409 email_in_use` and the link stays valid: the owner gives that account another address and opens the
link again. An account that moves back by hand to an address with an open revert link keeps the oldest link to it and
drops the later ones; the address it leaves gets a notice without a link. The kept link still removes everything added
since the first change, also what the owner added after moving back
([ADR 0012](docs/adr/0012-protect-the-revert-link.md)).

### OAuth providers

`Config.OAuthProviders` takes OIDC providers (`Issuer`, discovery and ID-token verification) and plain OAuth2
providers (`AuthURL`, `TokenURL`, `UserInfoURL`, claim names). `authkit.GitHub(id, secret)` configures GitHub,
which takes the primary address from `/user/emails`. An account is created only from an address the provider
marks verified; otherwise the callback answers `?error=email_unverified` and the user registers with a password
and links the provider later ([ADR 0007](docs/adr/0007-oauth-verified-email.md)). Not supported yet: Apple
(`form_post` callback, rotating JWT client secret) and Microsoft multi-tenant issuers (`{tenantid}`). Google works as
an OIDC provider; so does single-tenant Microsoft, but its ID tokens carry no `email_verified`, so users link it to an
existing account and cannot sign up with it.

Sudo mode through a provider needs proof of a new login there: `mode: reauth` sends `max_age=0` and checks `auth_time`
in the ID token, and the result page gets `?error=reauth_not_fresh` when it is missing or old. Plain OAuth2 providers
(GitHub) answer `400 reauth_unsupported`; Google does not support re-authentication; Microsoft sends `auth_time` only
as an optional claim of the app registration. A login through a provider opens sudo mode by the same test. Users with
no other sign-in method set a password through "forgot password", sign in with it and can then do everything else
([ADR 0010](docs/adr/0010-provider-logins-and-sudo-mode.md)).

### Testing with authkittest

`github.com/johnnycube/authkit/authkittest` (test files only) replaces hand-written fixtures:
`authkittest.NewMailer()` records mails and extracts links and tokens (`Token(t, mail.KindVerifyEmail, to)`),
`NewClock` is a manual clock for `Deps.Now`, `NewClient` speaks Origin, CSRF and ALTCHA (`SignUp`, `Login`,
`Altcha`), and `CreateUser` / `Session` create an account and a session cookie without SQL against authkit's
tables (they skip `OnUserCreated`; use `Client.SignUp` when the hook must run). For local e2e suites set
`DEV_DISABLE_RATE_LIMITS=true` next to `DEV_INSECURE_COOKIES=true`.

### Middleware

- `auth.Mount(mux)` / `auth.Handler()`: the authkit routes, with security headers, body limit, Origin and CSRF checks.
- `auth.RequireUser(h)`: 401 without a session; also enforces Origin and CSRF on non-GET requests.
- `auth.OptionalUser(h)`: attaches the user when signed in.
- `authkit.UserFromContext(ctx)`: the signed-in `authkit.User`.
- `auth.CORS(h)`: credentialed CORS for `FrontendOrigin` only; wrap the whole mux.
- `auth.SecurityHeaders(h)`, `auth.Protect(h)`, `auth.ClientIP(r)`.

connect-go services mount next to authkit on the same mux and wrap their handler with `auth.RequireUser`; the
client sends `X-CSRF-Token` on every call.

### Mail texts and branding

Mails are sent in the user's stored language (en, de, fr, es, it, pt, ja, nb, zh), as HTML and plain text. Set
`Config.MailOverlay` to an `fs.FS` holding `<lang>.json` files to replace whole message kinds or add a language, and
`layout.html.tmpl` / `layout.text.tmpl` to replace the layouts; see [`mail/templates`](mail/templates). The renderer
validates every kind in every language at startup. A language that only the overlay adds borrows missing kinds from
the default language (logged as a warning at startup), so a new mail kind in authkit does not break it.
`mail.SupportedLanguages()` and `mail.AllKinds()` list the built-in languages and kinds.

### Operating notes

- **Replicas and rate limiting.** Sessions, tokens, flows, the second-factor failure count and ALTCHA replay
  records live in Postgres, and the jobs take an advisory lock, so any number of replicas share them. Rate limits,
  the login failure counter and the hashing queue are in-process (`ratelimit.Memory`, `ratelimit.MemoryFailures`):
  correct for one replica, while N replicas allow N times the configured rates. Pass shared implementations of
  `ratelimit.Limiter` and `ratelimit.FailureCounter` in `Deps` before scaling out.
- **Memory.** Each argon2id run takes 19 MiB; `MaxConcurrentHashes` (4) bounds the peak. Size the container for it.
- **Trusted proxies.** Set `TRUSTED_PROXY_CIDRS` to the proxies in front of the backend, otherwise every client
  shares the proxy's address in the rate limits.
- **Migrations** run on start under a session lock; releases only expand the schema
  ([ADR 0005](docs/adr/0005-schema-ownership.md)), so rolling updates and rollbacks keep working.
- **Shutdown.** Call `Close` after `http.Server.Shutdown` returned: it waits for queued mail and registration work.
- **Health and metrics** belong to the host: authkit serves no `/healthz` or `/metrics`; use `Deps.Observer` for
  counters.
- **Keys.** Rotating `SESSION_KEY` ends every session; rotating `TOTP_ENCRYPTION_KEY` makes stored TOTP secrets
  unreadable. See [docs/security.md](docs/security.md).

## TypeScript client

`client/` holds `@johnnycube/authkit-client`, a framework-agnostic ESM package for the browser: a typed method per
endpoint, `credentials: "include"` on every request, the CSRF token fetched once and refreshed after `csrf_failed`,
passkey ceremonies through [`@simplewebauthn/browser`](https://simplewebauthn.dev), ALTCHA solving through the
official [`altcha`](https://altcha.org) package, a session store and helpers for the mail-link pages. Request and
response types are generated from [`api/openapi.yaml`](api/openapi.yaml) (`make client-gen`); `make check` fails when
they drift.

### Installing the client

The client is not published to the npm registry. Each release `vX.Y.Z` carries the packed client as
`johnnycube-authkit-client-X.Y.Z.tgz`, with its `.sha256`, a keyless cosign bundle (`.sigstore.json`), an SPDX SBOM,
SLSA build provenance and a signed `SHA256SUMS`. Depend on the tarball URL; the lockfile records its integrity
hash.

```sh
npm install https://github.com/johnnycube/authkit/releases/download/v0.1.1/johnnycube-authkit-client-0.1.1.tgz
```

```jsonc
// package.json
"dependencies": {
  "@johnnycube/authkit-client": "https://github.com/johnnycube/authkit/releases/download/v0.1.1/johnnycube-authkit-client-0.1.1.tgz"
}
```

Verify a downloaded tarball: the signature ties it to this repository's CI workflow (`release.yml` up to v0.1.0,
`ci.yml` after), the attestation to the commit it was built from.

```sh
cosign verify-blob --bundle johnnycube-authkit-client-0.1.1.tgz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/johnnycube/authkit/\.github/workflows/(ci|release)\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  johnnycube-authkit-client-0.1.1.tgz
gh attestation verify johnnycube-authkit-client-0.1.1.tgz -R johnnycube/authkit
```

The Go module and the client share one version (the tag): pair `@johnnycube/authkit-client` X.Y.Z with
`github.com/johnnycube/authkit` vX.Y.Z.

### Keeping the client current

Renovate updates the Go module through its `gomod` manager, but does not follow tarball URLs on its own. A regex
manager with the `github-releases` datasource keeps the URL on the latest release:

```json
{
  "customManagers": [
    {
      "customType": "regex",
      "description": "@johnnycube/authkit-client tarball from the authkit GitHub release",
      "managerFilePatterns": ["/(^|/)package\\.json$/"],
      "matchStrings": [
        "\"@johnnycube/authkit-client\":\\s*\"https://github\\.com/johnnycube/authkit/releases/download/(?<currentValue>v[^/]+)/johnnycube-authkit-client-[^\"]+\\.tgz\""
      ],
      "depNameTemplate": "johnnycube/authkit",
      "datasourceTemplate": "github-releases",
      "autoReplaceStringTemplate": "\"@johnnycube/authkit-client\": \"https://github.com/johnnycube/authkit/releases/download/{{{newValue}}}/johnnycube-authkit-client-{{{replace '^v' '' newValue}}}.tgz\""
    }
  ],
  "packageRules": [
    {
      "description": "authkit: Go module and TypeScript client in one PR",
      "matchPackageNames": ["github.com/johnnycube/authkit", "johnnycube/authkit"],
      "groupName": "authkit"
    }
  ]
}
```

Renovate then rewrites only `package.json`; run `npm install` (or let Renovate's `postUpgradeTasks` do it) so the
lockfile follows.

### Usage

```ts
import { createAuthClient, isAuthkitError } from "@johnnycube/authkit-client";

export const auth = createAuthClient({ baseUrl: "https://api.example.com" });

const r = await auth.login({ email, password, altcha }); // altcha only once the server asked for it
if (r.status === "mfa_required") await auth.loginSecondFactor({ code: "123456" }); // or { recovery_code }, loginWithPasskey()
if (r.status === "restore_required") await auth.restoreAccount();

try {
  await auth.login({ email, password });
} catch (e) {
  if (isAuthkitError(e, "invalid_credentials") && e.altchaRequired) showAltcha();
  if (isAuthkitError(e, "rate_limited")) wait(e.retryAfter);
}

// Sensitive actions: re-authenticate when the server answers reauth_required, then retry once.
await auth.withReauth(() => auth.requestDeletion(), () => auth.reauth({ password: prompt("Password") ?? "" }));
```

- **Methods**: `register`, `verifyEmail`, `resendVerification`, `login`, `loginSecondFactor`, `loginWithPasskey`,
  `restoreAccount`, `passkeyLogin({ autofill })`, `logout`, `logoutAll`, `listSessions`, `revokeSession`,
  `requestPasswordReset`, `confirmPasswordReset`, `changePassword`, `requestEmailChange`, `confirmEmailChange`,
  `revertEmailChange`, `listPasskeys`, `registerPasskey`, `renamePasskey`, `deletePasskey`, `enrollTotp`,
  `confirmTotp`, `disableTotp`, `regenerateRecoveryCodes`, `listOAuthProviders`, `startOAuth`, `redirectToOAuth`,
  `listIdentities`, `linkIdentity`, `unlinkIdentity`, `reauth`, `reauthWithPasskey`, `reauthWithOAuth`,
  `withReauth`, `requestDeletion`, `cancelDeletion`, `exportData`, `getAccount`, `updateAccount`. Bodies and results
  use the wire format of the OpenAPI spec (snake_case).
- **Errors**: every failure is an `AuthkitError` with the server's `code` (typed union `AuthkitErrorCode`), `status`,
  `retryAfter` and `altchaRequired`; client-side failures use status 0 (`network_error`, `webauthn_cancelled`,
  `webauthn_failed`, `altcha_failed`, `unexpected_response`).
- **Session store**: `auth.session` is a Svelte store (`subscribe` calls back at once and on every change) and works
  in plain JS (`get()`, `refresh()`). Its state is `{ status: "unknown" | "signed_in" | "signed_out", account }`;
  the first subscription in a browser loads `GET /account`, a successful login sets it from the response (which
  carries the full account), account changes refresh it, `signIn(account)` sets it by hand, logout, deletion,
  password reset and email revert clear it. After a 401 from an endpoint that needs a session the client asks
  `GET /account` once and clears the store if that answers 401 too; with any other answer, or none, the state stays.
- **ALTCHA**: `auth.solveAltcha()` fetches a challenge and solves it (main thread, or Web Workers with
  `{ createWorker }`); the solver loads lazily, or import it from `@johnnycube/authkit-client/altcha`. With the widget,
  use `<altcha-widget challenge={auth.altchaChallengeUrl}>` and take `detail.payload` from its `verified` event.
- **Mail links**: `readLinkToken()` reads `#token=` on the verify, reset, email-change, email-revert and
  cancel-deletion pages, `clearLinkToken()` drops it from the history; `readOAuthResult()` reads `?status=`/`?error=`
  on the OAuth result page.
- **Own API**: `auth.fetch` adds credentials and the CSRF header to unsafe requests, e.g. as the `fetch` of a
  connect-web transport; `auth.csrfToken()` returns the token.

### SvelteKit

```ts
// src/lib/auth.ts
import { PUBLIC_API_BASE } from "$env/static/public";
import { createAuthClient } from "@johnnycube/authkit-client";

export const auth = createAuthClient({ baseUrl: PUBLIC_API_BASE });
export const session = auth.session; // a Svelte store; loads on first use in the browser
```

```svelte
<!-- src/routes/login/+page.svelte -->
<script lang="ts">
  import "altcha";
  import { goto } from "$app/navigation";
  import { isAuthkitError } from "@johnnycube/authkit-client";
  import { auth, session } from "$lib/auth";

  let email = $state(""), password = $state(""), code = $state("");
  let altcha = $state<string>(), needAltcha = $state(false), step = $state<"password" | "mfa">("password");

  async function submit() {
    try {
      const r = await auth.login(altcha ? { email, password, altcha } : { email, password });
      if (r.status === "mfa_required") step = "mfa";
      else if (r.status === "restore_required") await auth.restoreAccount();
    } catch (e) {
      needAltcha = isAuthkitError(e) && (e.altchaRequired || e.code === "altcha_required");
    }
  }
</script>

{#if $session.status === "signed_in"}
  <p>Signed in as {$session.account?.email}</p>
  <button onclick={() => auth.logout()}>Sign out</button>
{:else if step === "mfa"}
  <form onsubmit={(e) => { e.preventDefault(); auth.loginSecondFactor({ code }).then(() => goto("/")); }}>
    <input bind:value={code} inputmode="numeric" autocomplete="one-time-code" />
  </form>
{:else}
  <form onsubmit={(e) => { e.preventDefault(); submit(); }}>
    <input bind:value={email} type="email" autocomplete="username webauthn" />
    <input bind:value={password} type="password" autocomplete="current-password" />
    {#if needAltcha}
      <altcha-widget challenge={auth.altchaChallengeUrl} onverified={(e) => (altcha = e.detail.payload)}></altcha-widget>
    {/if}
    <button>Sign in</button>
    <button type="button" onclick={() => auth.passkeyLogin()}>Use a passkey</button>
  </form>
{/if}
```

### Astro

```astro
---
// src/pages/verify.astro: the page the verification mail links to (#token=...)
---
<form id="verify">
  <label>Password <input name="password" type="password" autocomplete="current-password" required /></label>
  <button>Confirm address</button>
</form>
<p id="status" role="status"></p>
<a id="forgot" href="/forgot-password" hidden>Forgot password</a>
<script>
  import { createAuthClient, readLinkToken, clearLinkToken, isAuthkitError } from "@johnnycube/authkit-client";

  const auth = createAuthClient({ baseUrl: import.meta.env.PUBLIC_API_BASE });
  const form = document.querySelector<HTMLFormElement>("#verify")!;
  const forgot = document.getElementById("forgot")!;
  const status = document.getElementById("status")!;
  const token = readLinkToken() ?? "";
  clearLinkToken();
  form.hidden = token === "";
  status.textContent = token === "" ? "This link is incomplete." : "";

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = String(new FormData(form).get("password"));
    try {
      await auth.verifyEmail({ token, password });
      form.hidden = forgot.hidden = true;
      status.textContent = "Address confirmed. You can sign in now.";
    } catch (e) {
      // Not the account's password: "forgot password" sets a new one and confirms the address as well.
      forgot.hidden = !isAuthkitError(e, "password_mismatch");
      if (!forgot.hidden) status.textContent = "That is not the password of this account.";
      else if (isAuthkitError(e, "invalid_token")) status.textContent = "This link has expired.";
      else status.textContent = "Please try again.";
    }
  });
</script>
```

Astro islands share one client through a module such as `src/lib/auth.ts`; `auth.session.subscribe(...)` updates
the header of every island. Pages render statically, so the session loads in the browser only.

### Client development

```sh
make client-install      # npm ci (lockfile enforced, install scripts off via client/.npmrc)
make client-check        # spec drift, biome, tsc, Vitest with coverage >= 85 %, build, knip, npm audit, licenses
make client-integration  # Vitest against the Go server (client/test/server) with Postgres, as for the Go tests
make client-gen          # regenerate client/src/generated after changing api/openapi.yaml
```

The unit tests run the client against a fake server that checks every request and response against
`api/openapi.yaml`; the integration tests do the same against the real handlers.

## Versioning

authkit follows [Semantic Versioning](https://semver.org/). Before v1.0, a minor release (0.x.0) may change the
public surface, a patch release (0.x.y) only fixes and adds without breaking. The public surface is the exported
Go API of `authkit`, `authkit/mail`, `authkit/ratelimit` and `authkit/authkittest`, the environment variable
names, the HTTP contract in `api/openapi.yaml` and the TypeScript client; the database schema and `internal/` are
not ([ADR 0008](docs/adr/0008-public-surface-and-stability.md)). `make check` compares every change against the
previous release with gorelease and oasdiff. Releases are immutable and signed; see
[docs/upgrading.md](docs/upgrading.md) for the upgrade procedure.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, boundaries and data flow
- [authkit.johanneskueber.com](https://authkit.johanneskueber.com): the user documentation, from `site/`, with the
  [security model](https://authkit.johanneskueber.com/docs/security/) and
  [upgrades](https://authkit.johanneskueber.com/docs/upgrading/)
- [docs/adr](docs/adr): architecture decision records
- [api/openapi.yaml](api/openapi.yaml): the HTTP contract
- [pkg.go.dev](https://pkg.go.dev/github.com/johnnycube/authkit): Go API reference with examples

## Development

```sh
make tools       # pinned golangci-lint, govulncheck, go-licenses, sqlc, gorelease, oasdiff, gitleaks, fleetlint
make check-fast  # format, lint, unit tests (no database)
make check       # the gate: sqlc drift, lint, race tests, coverage >= 85 %, audit, build, API compatibility,
                 # TS client, fleetlint
make fuzz        # fuzz the token, cookie and client IP parsers
make sqlc        # regenerate internal/db after changing migrations or queries
```

Integration tests start Postgres 19 (and Mailpit for the SMTP test) with testcontainers-go, through Docker or
rootless podman (the Makefile points `DOCKER_HOST` at the podman user socket when it is unset). CI uses service
containers and sets `AUTHKIT_TEST_DATABASE_URL` and `AUTHKIT_TEST_MAILPIT_HOST` instead. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/johnnycube/authkit/security/advisories/new), see
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
