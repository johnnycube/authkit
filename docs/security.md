# Security considerations

This document describes what authkit protects against, how, and what it leaves to the host. Report vulnerabilities
as described in [SECURITY.md](../SECURITY.md).

## Deployment assumptions

- The frontend runs on `https://<domain>` and the API on another host of the same site, e.g. `https://api.<domain>`.
  Cookies are first-party; `SameSite=Lax` and the `__Host-` prefix apply.
- TLS terminates in front of the host (gateway or the host's own server). authkit sends HSTS unless
  `DEV_INSECURE_COOKIES` is set.
- Postgres is reachable only by the backend. A database read leak must not yield usable sessions or mail links; a
  database write by an attacker is out of scope.
- The four keys (`SESSION_KEY`, `CSRF_KEY`, `TOTP_ENCRYPTION_KEY`, `ALTCHA_HMAC_KEY`) are 32 random bytes each,
  stored as secrets, and differ from each other.
- `TRUSTED_PROXY_CIDRS` lists exactly the proxies in front of the backend. Client IPs drive rate limits; a wrong
  value lets clients choose their IP through `X-Forwarded-For`.

## Assets

Account credentials (passwords, passkeys, TOTP secrets, recovery codes), sessions, mail-link tokens, the user's
email address and the existence of an account.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Stolen database dump | Session, mail and flow tokens are stored as HMAC-SHA256 with `SESSION_KEY`; passwords as argon2id; TOTP secrets sealed with AES-256-GCM bound to the user id; recovery codes hashed. |
| Session theft through XSS on the frontend | The session cookie is `HttpOnly`; authkit cannot prevent actions an injected script performs in the user's browser. The host's frontend needs its own CSP. |
| Cross-site request forgery | Origin check against `FRONTEND_ORIGIN` (stdlib `http.CrossOriginProtection` plus an explicit Origin match) and a CSRF token (`X-CSRF-Token`, HMAC of a cookie value) on every state-changing request, including the host's routes behind `RequireUser`. |
| Credential stuffing and password guessing | Per-IP rate limits (IPv6 by /64), ALTCHA proof of work after 3 failures per account or IP, a doubling per-IP delay up to 5 minutes. No account lockout, so an attacker cannot lock users out. |
| Second-factor guessing | Failures count per account in Postgres across logins; from the fifth, ALTCHA plus a doubling delay up to 15 minutes; a pending login allows 5 attempts; codes are single use. |
| Account enumeration | Register, reset, resend and email change answer `202` before doing the account work; unknown accounts run a dummy argon2id hash; login errors do not distinguish unknown accounts from wrong passwords. Not covered: registering an address and signing in with the chosen password answers `403 email_not_verified`, or `401` if the address already has a verified account. Each try costs a proof of work, counts against 10 registrations an hour per IP and sends a mail to the address. |
| Blocking somebody's mail | Reset and resend have separate limits per address and count only after the proof of work was accepted. Somebody who solves three can still use up the resets of an hour, but the latest of those mails gives the owner a link that works. |
| Denial of service through hashing | argon2id runs behind a semaphore (`MaxConcurrentHashes`); requests wait up to `HashQueueTimeout` and then get `503 server_busy`. Request bodies are capped (`MaxBodyBytes`). |
| Mail-link tokens leaking through logs or `Referer` | Tokens travel in the URL fragment (`#token=`), never in the query; 256 random bits, single use, short-lived, bound to the address and the account's security version at issue time. |
| Moving an account to somebody else's address | Confirming needs the mailed token and a session of the account that asked, so the click of an address's owner never puts it on another person's account, and that person never gets a revert link ([ADR 0011](adr/0011-email-change-needs-the-session.md)). Not covered: an owner who passes the link on, or confirms it in a browser where the other person is signed in. |
| Account takeover through email change | Changing the address needs sudo mode and a link to the new address. The old address gets a revert link that restores it, ends every session and removes credentials added since the change ([ADR 0006](adr/0006-email-change-and-revert.md)). Registering the old address does not block it, and moving the account back by hand gives the address in between no link ([ADR 0012](adr/0012-protect-the-revert-link.md)). Not covered: an owner who moves the account by hand to a third address, or after the link has expired; the address it leaves then gets a revert link too. |
| Registering an address that belongs to somebody else | Verifying needs the mailed token and the account's password, so the owner's click never activates a password somebody else chose; "forgot password" hands the address to its owner and removes sign-in methods attached before ([ADR 0009](adr/0009-verification-needs-the-password.md)). |
| Account takeover through OAuth | Accounts are created only from provider-verified addresses and never linked by email; linking needs a signed-in session ([ADR 0003](adr/0003-explicit-account-linking.md), [ADR 0007](adr/0007-oauth-verified-email.md)). OAuth uses state, nonce and PKCE bound to the browser. |
| Stale sessions after a credential change | Password reset, logout-all and email revert end every session, a password change every other one. Requests under way at that moment fail, because they compare the security version of the account with the one they read before they checked the credential. Sessions expire 30 days after last use and at most 90 days after login ([ADR 0002](adr/0002-server-side-sessions-over-jwt.md)). |
| Sensitive actions from a hijacked but old session | Sudo mode: deletion, email change, credential management (passkeys, TOTP, OAuth links) and the data export need a re-authentication within 5 minutes; a password change needs the current password. A provider counts only when its ID token shows a new login ([ADR 0010](adr/0010-provider-logins-and-sudo-mode.md)). |
| Clickjacking and content sniffing on API responses | `SecurityHeaders`: `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `no-store`. |

## What the host is responsible for

- The frontend's own XSS defenses (CSP, output encoding). A script running on the frontend origin acts as the user.
- Shared rate limiting with more than one replica: the default `ratelimit.Memory` and `ratelimit.MemoryFailures`
  are per process, so N replicas allow N times the configured rates. Pass shared `ratelimit.Limiter` and
  `ratelimit.FailureCounter` implementations in `Deps` before scaling out.
- Keeping `DEV_INSECURE_COOKIES` and `DEV_DISABLE_RATE_LIMITS` out of production. authkit logs a warning when the
  latter is set and refuses it without the former.
- Logging: authkit logs audit events as structured JSON with user ids and client IPs. Retention and IP truncation
  in the host's log pipeline are the host's decision.
- Mail delivery: mail is sent at most once; users recover from a lost mail by requesting it again.
- Key rotation: rotating `SESSION_KEY` ends every session and invalidates pending mail links; rotating
  `TOTP_ENCRYPTION_KEY` makes stored TOTP secrets unreadable (users must enroll again). There is no built-in
  multi-key rotation yet.

## Not supported

- Apple sign-in (`form_post` callback, rotating JWT client secret) and Microsoft multi-tenant issuers.
- SMS or email one-time codes as second factor (by design: weaker than TOTP and passkeys).
- Account lockout after failed logins (by design: it is a denial-of-service vector).
