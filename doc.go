// Package authkit is embeddable authentication for Go backends on net/http, backed by Postgres.
//
// It provides the HTTP handlers for registration with email verification, password and passkey login, TOTP with
// recovery codes, OAuth2/OIDC providers with explicit account linking, sessions, re-authentication (sudo mode),
// password reset, email change with a revert link, grace-period deletion and a GDPR data export. The browser
// talks to it with JSON over fetch; api/openapi.yaml describes every endpoint and the TypeScript client
// @johnnycube/authkit-client is generated from it.
//
// # Ownership
//
// authkit owns the Postgres schema "authkit" (created and migrated by [Migrate]) and the routes under /auth/ and
// /account/ (registered by [Auth.Mount]). The host keeps its domain data in its own schema, references
// authkit.users(id) with ON DELETE CASCADE and reacts to account events through [Hooks], which run inside
// authkit's transactions. authkit has no process of its own: the host constructs it with [New], mounts its
// handlers, wraps its own routes with [Auth.RequireUser] and runs the background jobs with [Auth.RunJobs].
//
// # Security model
//
// Sessions are opaque random tokens in a __Host- cookie, stored as HMAC-SHA256 hashes and revocable at once.
// State-changing requests must come from [Config.FrontendOrigin] and carry a CSRF token. Failed logins never
// lock an account; they escalate to a proof-of-work challenge (ALTCHA) and a per-IP delay. Password hashing
// (argon2id) runs behind a bounded queue. Mail links carry their token in the URL fragment, tokens are single use
// and hashed at rest, TOTP secrets are encrypted. Rate limits and failure counters are in-process by default,
// which suits one replica; pass shared implementations of the [ratelimit] ports in [Deps] to scale out.
//
// # Configuration
//
// [Config] holds the environment-driven settings (origins, keys, SMTP sender, trusted proxies) and the
// code-driven ones (product name, languages, frontend paths, OAuth providers, durations). [LoadEnv] reads the
// environment and the [mail.SMTPConfig] in one call. Every key is 32 random bytes, base64 encoded.
//
// Package [github.com/johnnycube/authkit/authkittest] provides a recording mailer, a clock, a protocol client
// and fixtures for the host's own tests.
package authkit
