---
title: Changing the email address
linkTitle: Email change
description: How an authkit user changes the email address, why confirming it needs a session, and how the old mailbox can undo it for seven days.
weight: 60
---

Whoever controls the address of an account controls the account, because a password reset goes there. authkit therefore
asks the new mailbox before a change, accepts the answer only from a browser that is signed in to the account, and gives
the old mailbox seven days to take the account back.

## Change

1. The user is in [sudo mode](/docs/sessions/#sudo) and sends `POST /account/email` with the new address.
2. The answer is `202`, before the work starts. If the new address is free, it gets a mail with a link. If another
   account has it, nothing is sent.
3. The link leads to `/email-change#token=…` and works for 24 hours (`EmailChangeTTL`), in any browser that is signed in
   to the account. The page sends the token with `POST /auth/email/confirm`. Sudo mode is not needed for this step.
4. The account has the new address. The old one gets a mail about it with a link to undo the change.

```ts
import { auth } from "./auth";

await auth.withReauth(
  () => auth.requestEmailChange("ada@example.net"),
  () => auth.reauth({ password: prompt("Your password") ?? "" }),
);
```

Sessions stay open. A password change, a password reset or "sign out everywhere" between the request and the click makes
the link invalid: somebody who wanted to secure the account also stopped the change. A second request replaces the first
one. An account can request three changes an hour.

## The page that confirms the change {#confirm}

The link proves who reads the mailbox, not whose account it is. If the click were enough, somebody could enter another
person's address, and that person's click would put it on the wrong account. So the page needs a session of the account
that asked. On another device the user signs in first, with the old address.

Show which account is signed in, wait for a click, and keep the token until it is used up. A sign-in through a provider
leaves the page, so the token has to survive that too. Load this module on the page `/email-change` only, because it
takes the token of whatever link was opened:

```ts {filename="src/email-change.ts"}
import { clearLinkToken, isAuthkitError, readLinkToken } from "@johnnycube/authkit-client";
import { auth } from "./auth";

const key = "email-change-token";
const fromLink = readLinkToken();
clearLinkToken();
if (fromLink) sessionStorage.setItem(key, fromLink);

// For the button "Confirm the new address for ada@example.org", with the address from auth.session.
export async function confirmNewAddress(): Promise<string> {
  const token = sessionStorage.getItem(key);
  if (!token) return "This link is incomplete.";
  try {
    await auth.confirmEmailChange(token);
  } catch (e) {
    // In these three cases the link stays valid.
    if (isAuthkitError(e, "unauthorized")) return "Sign in with your old address, then confirm again.";
    if (isAuthkitError(e, "wrong_account")) return "Another account asked for this change. Sign in to that one.";
    if (isAuthkitError(e, "email_in_use")) return "Another account has this address.";
    if (!isAuthkitError(e, "invalid_token")) throw e;
    sessionStorage.removeItem(key);
    return "This link has expired or was used already.";
  }
  sessionStorage.removeItem(key);
  return "Your address is changed.";
}
```

After a sign-in through a provider, the browser is on your [page for OAuth results](/docs/oauth/#results). Send it back
to `/email-change` from there while the token is in `sessionStorage`.

| Answer | Meaning |
| --- | --- |
| `204` | The account has the new address. |
| `400 invalid_token` | The link has expired, was used, or a password change or a newer request voided it. Signing in again does not help. |
| `401 unauthorized` | Nobody is signed in. The link stays valid. |
| `403 wrong_account` | The session belongs to another account. The answer does not say to which account the link belongs. The link stays valid. |
| `409 email_in_use` | Another account has taken the address since the request. The link stays valid. |

## Undo it from the old mailbox {#revert}

The link in the second mail leads to `/email-revert#token=…` and works for seven days (`RevertTTL`). The page sends the
token with `POST /auth/email/revert`, which needs no session, because the owner may have lost access. The link is meant
for the case that somebody took over the session, so it does more than restore the address. In one transaction it

- restores the old address,
- ends every session and every sign-in that is under way,
- removes the password,
- removes the passkeys and OAuth links that were added since the change was requested,
- turns TOTP off if it was turned on since then, and deletes its recovery codes.

The old address then gets a mail with a link to set a new password, valid for one hour. After that, "forgot password"
works.

Passkeys, TOTP and links that were there before the change was requested stay. If they might be in the wrong hands as
well, the user has to remove them after the new password is set.

After several changes in a row, each earlier address has a link of its own. Using an older one makes the newer ones
invalid.

If somebody has registered the old address in the meantime, it depends on whether they confirmed it:

- An account that was not confirmed is deleted, and [`OnUserDeleted`](/docs/hooks/) runs for it in the same transaction.
  If the hook returns an error, the answer is `500`, nothing has changed, and the link still works.
- A confirmed account keeps the address. The answer is `409 email_in_use`, and the link stays valid. If that account is
  the user's own, give it another address and open the link again. Deleting it does not free the address in time,
  because the grace period of 14 days is longer than the seven days of the link.

### Going back by hand {#by-hand}

A user who still has access could change the address back in the settings. The link is the better way: a change by hand
leaves the sessions, passkeys and providers of the other person in place.

If the account goes back to an address whose link is still open, that link stays valid for the rest of its seven days,
and the links issued since stop working. The address the account leaves gets the notice `email_changed_back`, which has
no link. The link that was kept still removes everything added since the first change, also what the owner added after
going back.

A change to a third address, or one after the seven days, sends a link to the address the account leaves, as every
change does.

The reasons are in ADR [6](https://github.com/johnnycube/authkit/blob/main/docs/adr/0006-email-change-and-revert.md),
[11](https://github.com/johnnycube/authkit/blob/main/docs/adr/0011-email-change-needs-the-session.md) and
[12](https://github.com/johnnycube/authkit/blob/main/docs/adr/0012-protect-the-revert-link.md).
