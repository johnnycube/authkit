# 12. Nothing blocks or outlives the owner's revert link

Date: 2026-12-13 · Status: accepted · Refines ADR 0006

## Context

ADR 0006 promises that whoever holds the old mailbox gets the account back within 7 days. Two ways around it were left.

- Whoever moved the account could register the old address again, without verifying it. The owner's revert then answered
  `409 email_in_use` and had used the link up.
- An owner who still had access and moved the account back by hand, not with the link, left the other mailbox with a
  revert link of its own. That link was younger, so it outlived the owner's and gave the account away again.

## Decision

- A revert uses the link up in the transaction that applies it. A refused or failed revert leaves the link usable.
- In that transaction the revert deletes an unverified account that holds the old address, with `OnUserDeleted` as in
  the purge. The link proves the mailbox, and the mailbox gives access to such an account anyway through "forgot
  password". An error of the hook fails the revert with `500`.
- A verified account keeps the address, and the revert answers `409 email_in_use`.
- An account that moves back to an address with an open revert link keeps the oldest link to that address and loses all
  links issued since. The address it leaves gets a notice without a link (`email_changed_back`).
- The oldest link is kept, not replaced. Sign-in methods that the other person added are still there after a move by
  hand, and only this link removes everything added since the first change.
- Only links younger than one to the target address go, and moving there needs that mailbox, whose link could do the
  same. So nobody can use the rule against an older link. Which link is older is stored as the order of issue and does
  not depend on the clocks of the replicas.

Considered and rejected: no revert link at all for an address the account had only for a short time. The server cannot
tell the owner from the other person, so the rule would also take the link away from owners.

## Consequences

The kept link works for its 7 days, also after the move back. Using it removes as well what the owner added since the
first change: the password, passkeys, TOTP and provider links. The owner sets them up again.

If the old address belongs to a verified account, its owner has to give that account another address first. The link
then works, while its 7 days last. Deleting that account does not free the address in time, because of the grace period
of 14 days.

An owner should use the revert link and not move the account by hand. By hand, the sessions and sign-in methods of the
other person stay. A move to a third address, or a move after the owner's link has expired, still sends a 7-day link to
the address the account leaves.

A host's `OnUserDeleted` also runs inside a request now.
