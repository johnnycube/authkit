# Changelog

All notable changes to authkit are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project follows
[Semantic Versioning](https://semver.org/) with the pre-1.0 rules in
[ADR 0008](docs/adr/0008-public-surface-and-stability.md). The Go module and the TypeScript client share one
version.

## [Unreleased]

Migrations: none.

### Security

- **Requests that outlived a password reset.** A request under way while the owner reset or changed the password,
  signed out everywhere or reverted an email change could still finish: a password change replaced the new password, a
  sign-in got a session, and a passkey, a provider, TOTP or a deletion request went through. Such a request now fails
  with `401`, as with wrong credentials or without a session, and an OAuth flow with `?error=state_invalid`. A deletion
  request stops it in the same way.

### Changed

- `POST /auth/password/reset/confirm` answers `400 invalid_token` instead of `500` when the account is deleted at that
  moment.

## [0.1.0] - 2026-11-29

First public release.

Migrations: `00001_init` (schema `authkit`).

### Added

- Go library with HTTP handlers under `/auth/*` and `/account/*` for `net/http`: registration with ALTCHA and email
  verification, password login, passkeys (passwordless and as second factor), TOTP with recovery codes, generic
  OAuth2/OIDC providers with explicit account linking and a `GitHub` preset, sudo mode (re-authentication window),
  session list and revocation, password reset and change, email change with a revert link that evicts whoever
  changed the address, grace-period deletion with restore, and a GDPR data export. A successful login returns the
  full account.
- Server-side opaque sessions in a `__Host-` cookie, stored as keyed hashes: 30 days sliding, at most
  `SessionMaxAge` (90 days) after login.
- Session middleware (`RequireUser`, `OptionalUser`, `UserFromContext`), credentialed CORS for one frontend origin,
  CSRF and Origin protection, security headers, client IP resolution behind trusted proxies.
- Abuse protection without account lockout: per-IP rate limits (IPv6 by /64), ALTCHA after repeated failures, a
  doubling per-IP delay for password logins, a per-account escalation for second-factor failures, bounded argon2id
  hashing (`MaxConcurrentHashes`, `HashQueueTimeout`, `503 server_busy`) and response timing that does not reveal
  whether an account exists.
- Embedded goose migrations for schema `authkit`, `MigrateFS` for the host's own schema, purge and cleanup jobs
  under an advisory lock that isolate failing users (`JobReport.PurgeFailed`).
- Lifecycle hooks in the account transactions (`OnUserCreated`, `OnDeletionRequested`, `OnDeletionCancelled`,
  `OnUserDeleted`, `Export`) and `Deps.Observer` for audit events, mail delivery and job runs.
- `LoadEnv` loads `Config` and `mail.SMTPConfig` from environment variables; `DEV_INSECURE_COOKIES` and
  `DEV_DISABLE_RATE_LIMITS` for local development and end-to-end suites.
- `mail` package: `Mailer` port, SMTP adapter (go-mail), transactional mails in en, de, fr, es, it, pt, ja, nb and
  zh as HTML and plain text, brandable and overridable per kind and language.
- `ratelimit` package: `Limiter` and `FailureCounter` ports with in-process adapters and `Unlimited`.
- `authkittest` package: recording mailer with link and token extraction, manual clock, a protocol client (Origin,
  CSRF, ALTCHA, `SignUp`, `Login`) and `CreateUser` / `Session` fixtures.
- OpenAPI 3.1 description of every endpoint in `api/openapi.yaml`.
- TypeScript client `@johnnycube/authkit-client`: typed methods for every endpoint, automatic CSRF handling (sent to
  the API origin only), passkey ceremonies, ALTCHA solving, a session store that works as a Svelte store and in plain
  JavaScript, and helpers for mail-link and OAuth result pages. Distributed as a tarball on the GitHub release,
  signed with cosign (keyless), with an SBOM and SLSA provenance.

[Unreleased]: https://github.com/johnnycube/authkit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/johnnycube/authkit/releases/tag/v0.1.0
