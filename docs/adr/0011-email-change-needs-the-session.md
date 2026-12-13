# 11. Confirming an email change needs the session that asked for it

Date: 2026-12-13 · Status: accepted · Refines ADR 0006

## Context

ADR 0006 let the link in the mail confirm a change without a session, because it is often opened on another device. So
the link proved the mailbox, but not that its owner wanted the account. Somebody could ask to change their own account
to an address of another person; if that person opened the link, their address belonged to the stranger's account. They
could not register with it, "forgot password" led them into that account, and the stranger's passkeys stayed. The
7-day revert link went to the stranger's old address, so the stranger could also take the account back with everything
the other person had put into it.

## Decision

- `POST /auth/email/confirm` needs the mailed token and a session of the account that requested the change, in any
  browser. Sudo mode is not needed; the request already had it.
- The session is checked before the token is used up. Without one the answer is `401 unauthorized`, whatever the token
  is. With a session of another account it is `403 wrong_account`. The token stays usable in both cases, so the page can
  let the user sign in and send it again. `409 email_in_use` leaves it usable as well.
- `wrong_account` differs from `invalid_token` on purpose. Only somebody who holds the mail can send a live token, since
  it has 256 random bits; the answer tells that person nothing new. It names neither the account nor the address. A
  user with two accounts learns that they have to switch, instead of reading that the link has expired. An unknown, used
  or expired token is `invalid_token` for everybody who is signed in.
- A link voided by a password reset, password change or sign out everywhere stays `invalid_token`, also when that
  happens while the confirmation is under way: signing in again would not help.
- The revert link still needs no session. Its reader may have lost access, and ADR 0006 exists for that case.

Considered and rejected: ending sessions and removing sign-in methods when an address changes. It would stop the
stranger as well, but also sign out everybody who changes their own address and delete their passkeys. Asking for the
password on the page was rejected because accounts without one exist.

## Consequences

A click by the owner of the address changes nothing, unless the person who asked is signed in to that browser. The page
should therefore name the signed-in account and wait for a click. Nobody gets a revert link for an account whose new
address was confirmed by somebody else.

On another device the user signs in first, with the old address, and the page has to keep the token until then.
Confirm and revert can still share a landing page, but only revert works signed out.
