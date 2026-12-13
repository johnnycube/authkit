# 10. A provider login opens sudo mode only when it is fresh

Date: 2026-12-13 · Status: accepted · Refines ADR 0003

## Context

Sudo mode protects deletion, email change, credentials and the export from somebody who finds a signed-in browser.
Re-authentication through a provider (`mode: reauth`) accepted any answer of a linked identity. A provider with a live
session in that browser answers without asking, so the same person got sudo mode with one click. Signing out and in
again through the provider had the same effect, because every login started in sudo mode.

## Decision

- `mode: reauth` sends `max_age=0`. OpenID Connect defines it as equal to `prompt=login` and, unlike that, makes the
  `auth_time` claim mandatory. `prompt=login` is not sent: Google does not offer it.
- The callback compares `auth_time` with the start of the flow, with a minute of tolerance for clocks. A missing,
  older or future `auth_time` ends in `?error=reauth_not_fresh`.
- Plain OAuth 2.0 providers such as GitHub have no ID token and so no `auth_time`. `POST /auth/oauth/{provider}/start`
  refuses `mode: reauth` for them with `400 reauth_unsupported`.
- An OAuth login opens sudo mode by the same test; a login asks for no fresh credentials, so usually it does not. A
  second factor checked by authkit counts as fresh: a TOTP or recovery code as in `POST /account/reauth`, and a passkey
  because the second-factor ceremony requires user verification like `POST /account/reauth/passkey/begin`.

## Consequences

An account whose only sign-in method is a provider that cannot show a fresh login never reaches sudo mode through it.
That is every plain OAuth 2.0 provider, Google (which does not support re-authentication requests) and Microsoft
unless the app registration adds the optional claim `auth_time`. Such a user sets a password through "forgot password"
(`POST /auth/password/reset`), which needs only the mailbox, signs in with it and can then add a passkey, change the
address or delete the account. The provider stays linked. A user who has lost the mailbox as well cannot get there;
deleting the account is then up to the operator.
