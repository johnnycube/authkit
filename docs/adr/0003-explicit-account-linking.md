# 3. Explicit account linking only

Date: 2026-11-28 · Status: accepted, refined by ADR 0007

## Context

OAuth/OIDC providers return an email address, sometimes marked verified. Linking a provider identity to an existing
account with the same email ("auto-linking") lets anyone who controls that address at any provider, or a provider
that verifies carelessly, take over the account; it also enables pre-hijacking.

## Decision

- An identity is linked only from a signed-in session in sudo mode (`POST /auth/oauth/{p}/start` with
  `mode: link`), bound to that browser by the state cookie, with PKCE and nonce.
- A sign-in with an unknown identity whose email belongs to an existing account fails with `account_exists`; the
  user signs in another way and links from settings.
- A new account is created through OAuth only if the provider marks the email verified (ADR 0007).
- An identity belongs to at most one account; unlinking needs sudo mode and never removes the last login method.

## Consequences

Users who registered with a password and later click "Sign in with X" get an error and must link first. No provider
is configured by default; the code paths are tested against a mock OIDC provider and a plain OAuth2 provider.
