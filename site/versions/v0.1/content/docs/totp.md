---
title: TOTP and recovery codes
linkTitle: TOTP and recovery codes
description: Turn on codes from an authenticator app for authkit accounts, show the recovery codes, and see how failed codes are counted and slowed down.
weight: 80
---

Users of an authkit service can turn on TOTP, the six digits of an authenticator app, as second factor. It asks for a
code after the password and after an OAuth sign-in. A sign-in with a [passkey](/docs/passkeys/) does not need one.

## Turn it on

```ts
import { auth } from "./auth";

const { secret, otpauth_url } = await auth.enrollTotp(); // needs sudo mode
// Show otpauth_url as a QR code and secret as text for typing. Then ask for a code:
const recoveryCodes = await auth.confirmTotp("123456");
// Show them now. They cannot be read again.
```

authkit returns the address for the QR code and leaves drawing it to you. Do not use a web service for that: the address
contains the secret. Until the code is confirmed, nothing changes for the sign-in, and starting again replaces the
secret.

The codes have six digits, change every 30 seconds and use SHA-1, which every common app supports. authkit also takes
the code before and after the current one, for clocks that are up to 30 seconds off. Each code works once.

## Recovery codes

Confirming TOTP returns ten codes such as `k3mwq7-x9tzra`. Each one replaces the app once, for a sign-in or for [sudo
mode](/docs/sessions/#sudo). Capitals, spaces and the hyphen do not matter. `recovery_codes_left` in `GET /account` says
how many remain, and `auth.regenerateRecoveryCodes()` makes ten new ones and voids the old.

A user who loses both the app and the recovery codes can no longer sign in with the password. authkit has no function
for an operator to turn TOTP off for somebody else. If you are sure who is asking, do it in the database, with the
user's ID from `SELECT id FROM authkit.users WHERE email = 'ada@example.org'`:

```sql
BEGIN;
UPDATE authkit.users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = '…';
DELETE FROM authkit.recovery_codes WHERE user_id = '…';
COMMIT;
```

## Sign in with a code {#sign-in}

After five wrong codes the service asks for a [proof of work](/docs/rate-limits/#altcha) with every further code, even a
correct one. This function sends the code, and sends it again with the proof if the service asks for it:

```ts {filename="src/second-factor.ts"}
import { isAuthkitError } from "@johnnycube/authkit-client";
import { auth } from "./auth";

export async function sendCode(code: string) {
  return auth.loginSecondFactor({ code }).catch(async (e: unknown) => {
    if (!isAuthkitError(e, "altcha_required")) throw e;
    return auth.loginSecondFactor({ code, altcha: await auth.solveAltcha() });
  });
}
```

Call it when the password was right and the account has a second factor:

```ts
import { auth } from "./auth";
import { sendCode } from "./second-factor";

const result = await auth.login({ email: "ada@example.org", password: "correct horse battery" });
if (result.status === "mfa_required") await sendCode("123456");
```

For a recovery code, send `recovery_code` in place of `code`.

The sign-in waits for five minutes and takes five requests with a code. A request that was refused with `403
altcha_required` or `429 rate_limited` counts as one of them. After that the answer is `401 pending_expired`, and the
user starts again with the password.

## Wrong codes {#failures}

Wrong codes are counted per account in Postgres, across sign-ins and replicas. After the fifth one, each attempt needs a
[proof of work](/docs/rate-limits/#altcha) and has to wait, first for one second and then twice as long each time, up to
15 minutes. An attempt without the proof answers `403 altcha_required`, one that comes too early `429 rate_limited`.

The same holds for a code that is sent to `POST /account/reauth`. A right code sets the count to zero, and so do a
[password reset](/docs/passwords/#reset) and a day without a wrong code.

Only somebody who knows the password, or has a session, gets this far. Such a person can slow down the owner's sign-in
with codes, and the owner can still use a passkey.

## Turn it off

`auth.disableTotp()` needs sudo mode and deletes the secret and the recovery codes.

## What is stored

The secret is encrypted with AES-256-GCM under `TOTP_ENCRYPTION_KEY` and bound to the user's ID. Recovery codes are
stored as hashes with `SESSION_KEY`. [Replacing one of these keys](/docs/production/#keys) has consequences for
everybody who uses TOTP.
