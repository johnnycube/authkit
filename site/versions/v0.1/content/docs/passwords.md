---
title: Passwords, password change and reset
linkTitle: Passwords
description: The password rules of authkit for Go, how argon2id hashing is limited, and what a password change or reset does to sessions and pending links.
weight: 50
---

authkit accepts passwords of 10 characters and more, up to 256 bytes, and has no rules about digits or symbols.
`Config.PasswordMinLength` changes the minimum. It does not check passwords against lists of leaked ones.

## Hashing

Passwords are hashed with argon2id: 19 MiB of memory, 2 iterations, 1 lane, a salt of 16 bytes. These are the values
OWASP recommends, and they are not configurable.

At most four hashes are computed at a time (`MaxConcurrentHashes`), which limits them to 76 MiB of memory. Further
requests wait for up to three seconds (`HashQueueTimeout`) and then get `503 server_busy` with `Retry-After: 2`. A
sign-in for an unknown address computes a hash as well, so it takes as long as one for an existing account.

## Change the password

A signed-in user sends the current and the new password with `POST /account/password`:

```ts
import { auth } from "./auth";

await auth.changePassword({
  current_password: "correct horse battery",
  new_password: "a longer one is better",
});
```

This ends every other session, keeps the one that made the request, cancels a pending [email
change](/docs/email-change/), and sends a mail that the password was changed. A wrong current password answers `401
invalid_credentials`, and so does a change that a reset or another change has overtaken.

An account that was created through an OAuth provider, or whose address was [reverted](/docs/email-change/#revert), has
no password. `has_password` in `GET /account` says so. Leave `current_password` out then. The call needs [sudo
mode](/docs/sessions/#sudo) instead, which a sign-in through a provider [usually does not open](/docs/oauth/#sudo).
These users set their first password with a reset.

## Reset a forgotten password {#reset}

1. `POST /auth/password/reset` with the address and a [proof of work](/docs/rate-limits/#altcha). It answers `202` for
   every address, and only an existing account gets a mail. Three requests an hour per address are allowed, and only
   those with an accepted proof of work count.
2. The link leads to `/reset-password#token=…`. It works once and for one hour (`ResetTTL`). A newer link makes the
   older one invalid.
3. The page sends the token and the new password with `POST /auth/password/reset/confirm`.

```ts
import { auth } from "./auth";

await auth.requestPasswordReset({ email: "ada@example.org", altcha: await auth.solveAltcha() });

// On the page /reset-password, with the token from the link:
async function setPassword(token: string, password: string) {
  await auth.confirmPasswordReset({ token, password });
}
```

A password that is too short answers `weak_password` and does not use up the link.

A reset ends every session, cancels a pending email change, and sends the mail that the password was changed. A sign-in
or a change to the account that is under way at that moment [fails](/docs/sessions/#overtaken). A reset does not sign
in.

If the address was not confirmed yet, the reset confirms it, because the link proves that the mailbox can be read. It
then also removes passkeys and providers that were added before, since nobody had proved until then whose account it
was.

On a confirmed account, a reset does not remove passkeys and linked OAuth providers. Each of them can still be used to
sign in, including one that somebody else added. After a reset, show the user both lists, from `auth.listPasskeys()` and
`auth.listIdentities()`, and ask them to remove what they do not know. The same goes for a password change.

A reset does not remove the second factor either. Somebody who can read the mailbox still needs the TOTP code, a
recovery code or the passkey. This is also true for the owner: read [If the passkey is lost](/docs/passkeys/#lost)
before you offer passkeys.

An account that has only OAuth gets a password this way too. Afterwards it has both ways to sign in, and the password
opens [sudo mode](/docs/oauth/#sudo).
