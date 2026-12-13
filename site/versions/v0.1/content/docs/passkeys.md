---
title: Passkeys with authkit for Go
linkTitle: Passkeys
seoTitle: Passkey sign-in and lost passkeys
description: Add passkey sign-in to a Go service with authkit, with and without a password, choose the relying party ID, and plan for a lost passkey.
weight: 70
---

Passkeys are on in every authkit service. A user adds them in the settings and then signs in with the fingerprint, face
or PIN of the device, without an address or a password. The same passkey also serves as second factor after a password.

## Add one

```ts
import { auth } from "./auth";

const passkey = await auth.withReauth(
  () => auth.registerPasskey({ name: "Laptop" }),
  () => auth.reauth({ password: prompt("Your password") ?? "" }),
);
console.log(passkey.id, passkey.name);
```

Adding and removing needs [sudo mode](/docs/sessions/#sudo). The name is for the list in your settings page. It is cut
at 64 characters and is `Passkey` when you give none. `listPasskeys`, `renamePasskey` and `deletePasskey` do the rest.
The last way to sign in cannot be removed: the answer is `409 last_login_method`.

authkit asks for a discoverable credential with user verification. A security key that cannot store a passkey, or cannot
ask for a PIN or a fingerprint, does not work. authkit does not ask for attestation, so it cannot tell which kind of
device holds the key.

## Sign in without a password

```ts
import { auth } from "./auth";

document.querySelector("#passkey")?.addEventListener("click", () => auth.passkeyLogin());
```

To offer the passkey in the autofill list of the address field, give the field `autocomplete="username webauthn"` and
start this when the page loads:

```ts
import { auth } from "./auth";

if (await PublicKeyCredential.isConditionalMediationAvailable?.()) {
  auth.passkeyLogin({ autofill: true }).catch(() => undefined);
}
```

The browser shows the list when the user selects the field. The challenge lives for five minutes, so after that the
sign-in answers `ceremony_expired` and the page has to start again.

A passkey counts as both factors, so no TOTP code follows. The answer can be `restore_required` if the account [waits
for its deletion](/docs/account-deletion/).

## A passkey changes the other ways to sign in {#second-factor}

As soon as an account has one passkey, sign-in with the password or through OAuth asks for a second factor. The answer
is `mfa_required` with `passkey` in `methods`, next to `totp` and `recovery_code` if the account has TOTP. The frontend
continues with `auth.loginWithPasskey()`. The device has to verify the user here too, with a PIN, a fingerprint or the
face: a touch alone is not enough, because the sign-in also opens [sudo mode](/docs/sessions/#sudo). There is no setting
to turn this off, so do not show a button for passkeys before your sign-in page can do it.

## If the passkey is lost {#lost}

An account whose only second factor is a passkey has no recovery codes: they belong to [TOTP](/docs/totp/). If the
device is lost and the passkey was not synced, the user cannot sign in any more. A password reset does not help, because
it leaves the second factor in place. The user is locked out in the same way when the device can no longer verify them,
for example because the screen lock was turned off. Turning it on again helps then.

authkit has no function for an operator to remove a passkey. If you are sure who is asking, delete it in the database.
Once no passkey is left and TOTP is off, the password is enough again:

```sql
-- look first
SELECT c.id, c.name, c.created_at, c.last_used_at
FROM authkit.webauthn_credentials c JOIN authkit.users u ON u.id = c.user_id
WHERE u.email = 'ada@example.org';

DELETE FROM authkit.webauthn_credentials WHERE id = '…';
```

So let users add a second passkey on another device, or turn on TOTP and store the recovery codes, at the moment they
add the first one.

## The relying party ID {#rp-id}

A passkey belongs to a domain, the relying party ID. authkit takes the host of `FRONTEND_ORIGIN`. With
`https://app.example.org` the ID is `app.example.org`.

Set `WEBAUTHN_RP_ID=example.org` before the first user adds a passkey if the frontend may move to another host of the
same domain. The ID has to be the host of the frontend or a parent domain of it. Browsers find a passkey only under the
ID it was made for, so a later change makes all existing ones useless.

Passkeys work on `https` addresses and on `http://localhost`, not on other plain HTTP addresses.

## What is stored

`authkit.webauthn_credentials` holds the public key, the credential ID, flags and the signature counter, the name, and
when the passkey was last used. If a counter runs backwards, which hints at a copied key, the sign-in answers
`passkey_invalid`. Passkeys that are synced between devices keep the counter at zero, so this check does not apply to
them.
