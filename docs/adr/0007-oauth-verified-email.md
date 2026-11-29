# 7. OAuth accounts need a provider-verified email

Date: 2026-11-29 · Status: accepted · Refines ADR 0003

## Context

ADR 0003 created an unverified account when a provider did not mark the email verified, and mailed a verification
link. That allowed a pre-account takeover: an attacker signs in through a provider that hands out an
address they do not own (plain OAuth2 providers, generic OIDC, Microsoft multi-tenant `email`), the real owner later
registers, resets or clicks the verification mail, and the attacker's identity stays linked to the now verified
account. The answer `account_exists` also told such an attacker which addresses have accounts.

## Decision

- An OAuth sign-in with an unknown identity creates an account only when the provider asserts the email verified.
  Otherwise the callback redirects with `?error=email_unverified`, before any account lookup; the user registers
  with a password and links the provider from settings.
- Linking stays explicit from a signed-in session in sudo mode (ADR 0003); a linked identity's email need not be
  verified, because the session proved the account.
- Defence in depth for accounts created by older versions: when a still unverified account is re-registered or
  verified through a reset link, its OAuth identities and passkeys are removed.
- GitHub reports verification only through `/user/emails`; the `GitHub` preset (and any provider with `EmailsURL`)
  uses the primary address and its `verified` flag, and refuses when the primary address is unverified.

## Consequences

Providers that never assert verification can only be used for linking, not for sign-up. `account_exists` is
answered only for verified addresses, where the address owner is the one signing in.
