# 2. Server-side sessions over JWT

Date: 2026-11-28 · Status: accepted

## Context

A backend using authkit serves one first-party frontend on the same site (`<domain>` and `api.<domain>`). Users must be
able to see and revoke sessions, sign out everywhere, and lose every session on a password reset, revert or
deletion request. Each backend talks to its own Postgres anyway.

## Decision

Sessions are opaque 256-bit random tokens in a `__Host-authkit_session` cookie (`HttpOnly; Secure; SameSite=Lax`,
path `/`, no domain). Postgres stores only `HMAC-SHA256(SESSION_KEY, token)`; the expiry slides to 30 days on use.
No JWTs are issued. CSRF protection layers SameSite, the stdlib cross-origin check with the frontend as the only
trusted origin, and a token (`X-CSRF-Token`) that is an HMAC of a separate `__Host-` cookie.

## Consequences

- Revocation is a `DELETE`; a stolen database dump contains no usable session tokens.
- Every authenticated request costs one indexed lookup (plus a throttled update for the sliding expiry).
- Non-browser clients must send the cookie and the CSRF header like a browser; there are no bearer tokens.
- Scaling out needs nothing for sessions; rate limiting needs a shared `ratelimit.Limiter`.
