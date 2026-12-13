# 9. Verifying an address needs the password

Date: 2026-12-13 · Status: accepted · Refines ADR 0007

## Context

Anybody can register an address they do not own. Until the address is verified, a new registration replaces the
password and the older link, so that the owner is not kept out by somebody who was first. The link in the mail proved
only the mailbox: whoever registered last chose the password, and the owner who opened the newest link activated it.
That person could then sign in and add a passkey, which a later password reset keeps. ADR 0007 closed the same
takeover for OAuth identities, but not for passwords.

## Decision

- `POST /auth/verify` takes the token and the password. Only the owner's own registration has a password the owner
  knows, and only the mailbox owner has the token.
- The token is looked up without using it up. Only a live token of an unverified account leads to an argon2id run,
  which counts against a limit of its own, 10 in 5 minutes per account, besides the limit per IP.
- On a match, one transaction uses the token up and verifies the address. Its update requires that the stored hash is
  still the one that was compared, so a registration that arrives in between is not verified by the older comparison.
- Without a password the answer is `400 password_required`, with a wrong one `401 password_mismatch`. Nothing is
  verified and the token stays usable. An account without a password gets `password_mismatch` too.
- The way on after `password_mismatch` is "forgot password": the reset link proves the mailbox, replaces the password,
  verifies the address and removes sign-in methods attached before.

Considered and rejected: dropping the password when a second registration brings another one. It leaves the case in
which only the other person registered.

## Consequences

The verification page needs a password field, also on a device the user did not register on. Clients that send only
the token verify nothing.
