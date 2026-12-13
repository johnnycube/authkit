# 6. Email change, recovery and revert

Date: 2026-11-29 · Status: accepted, refined by ADR 0011 and ADR 0012

## Context

authkit offers an email change with fresh re-auth, verification of the new address and a 7-day revert link to
the old one, without saying what a revert resets. Two gaps showed up before the first release: an email-change token
survived the owner's password reset (the link needed no session, so a revoked attacker could still move the
address), and a revert restored the address but left the attacker's password, passkeys and TOTP in place, so the
attacker signed straight back in.

## Decision

- Requesting a change needs sudo mode. The token goes to the new address (24 h) and records the account's current
  address and `security_version`.
- Confirming works without a session (the link is often opened on another device), but only while the account
  still has that address and security version. A password reset, a password change and logout-all bump the
  version, delete pending email-change tokens and drop pending logins and ceremonies.
- Confirming mails a revert link to the old address (7 days). Revert links accumulate: a chained second change does
  not void the first owner's link, and a revert deletes revert links issued after the one used, never older ones.
- A revert hands the account back to the old mailbox in one transaction: it restores the address, revokes every
  session, sets the password to none, removes passkeys and OAuth identities created since the change was
  requested and TOTP enabled since then (with its recovery codes), cancels other pending changes and reset links,
  and bumps the security version. Factors that predate the request stay, so the owner keeps their own TOTP or
  passkey. The restored address gets an `email_reverted` notice with a 1-hour link to set a new password;
  "forgot password" works after it expires.
- The revert link itself is not bound to the security version: it is the owner's escape hatch and must work after
  an attacker reset the password through the new address.

## Consequences

Whoever holds the old mailbox wins within 7 days, whatever the attacker changed in between. A legitimate owner who
reverts by mistake has to set a new password. Projects keep a single token landing page for confirm and revert;
both stay usable without a session.
