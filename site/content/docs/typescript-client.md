---
title: TypeScript client for authkit
linkTitle: TypeScript client
seoTitle: TypeScript client for the browser
description: Install the typed browser client of authkit for Go, sign users in, read links from mails, and call your own API with the session and CSRF token.
weight: 20
---

`@johnnycube/authkit-client` is authkit's client for the browser. It has a typed method for every endpoint, fetches the
CSRF token, runs the passkey dialogs, solves the proof of work, and keeps track of who is signed in. It is an ES module
without a framework and needs a bundler such as Vite.

## Install it

The package is not on the npm registry. Every release carries it as a file, and npm installs it from there:

```sh
npm install https://github.com/johnnycube/authkit/releases/download/v{{< version >}}/johnnycube-authkit-client-{{< version >}}.tgz
```

The lockfile records the checksum. Use the client of the same version as the Go module, because both are made from one
[API description](/docs/http-api/).

To check who built the file, download it with its `.sigstore.json` and run:

```sh
cosign verify-blob --bundle johnnycube-authkit-client-{{< version >}}.tgz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/johnnycube/authkit/\.github/workflows/(ci|release)\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  johnnycube-authkit-client-{{< version >}}.tgz
```

## Create a client

Make one client for the whole frontend and import it everywhere, so that all parts share one CSRF token and one session:

```ts {filename="src/auth.ts"}
import { createAuthClient } from "@johnnycube/authkit-client";

export const auth = createAuthClient({ baseUrl: "https://api.example.org" });
```

`baseUrl` is the address of the API, and an empty string when the API has the same origin as the page. The other options
replace parts for tests: `fetch`, `webauthn` and `navigate`. `autoRefresh: false` stops the client from loading the
session by itself.

## Sign in

```ts
import { isAuthkitError } from "@johnnycube/authkit-client";
import { auth } from "./auth";
import { sendCode } from "./second-factor";

async function signIn(email: string, password: string) {
  let result = await auth.login({ email, password }).catch(async (e: unknown) => {
    if (!isAuthkitError(e, "altcha_required")) throw e;
    return auth.login({ email, password, altcha: await auth.solveAltcha() });
  });
  if (result.status === "mfa_required") {
    // result.methods has "totp" and "recovery_code", "passkey", or all three.
    result = result.methods?.includes("totp")
      ? await sendCode(prompt("Code from your app") ?? "")
      : await auth.loginWithPasskey();
  }
  if (result.status === "restore_required") {
    // The account waits for its deletion. This keeps it and signs in.
    await auth.restoreAccount();
  }
}
```

`sendCode` is on the page about [TOTP](/docs/totp/#sign-in). Like the password, a code needs a proof of work after a few
failures.

The server answers a correct password with one of three values in `status`:

| `status` | Meaning | Next call |
| --- | --- | --- |
| `ok` | Signed in. `user` is the account. | none |
| `mfa_required` | The account has a second factor. `methods` names what it has. | `loginSecondFactor` or `loginWithPasskey`, within five minutes |
| `restore_required` | The account is about to be deleted. It can come after the second factor. | `restoreAccount`, or nothing to let the deletion go on |

## Follow the session {#session}

`auth.session` tells the page who is signed in. `subscribe` calls back at once and after every change:

```ts
import { auth } from "./auth";

const stop = auth.session.subscribe(({ status, account }) => {
  // status is "unknown" until the first answer, then "signed_in" or "signed_out".
  document.title = status === "signed_in" ? `Notes of ${account?.email}` : "Notes";
});

auth.session.get(); // the state now
await auth.session.refresh(); // asks the server again
stop();
```

The first subscription in a browser loads `GET /account`. Sign-in, sign-out and changes to the account update the store.
If the server cannot be reached, the status stays `unknown`.

When a call that needs a session answers `401 unauthorized`, the client asks `GET /account` once and changes to
`signed_out` only if that answers `401` too. The call fails in both cases. If the store still says `signed_in`
afterwards, a password change in another tab got in between, and the user can repeat the action. A `401` from your own
API does not change the store: call `auth.session.refresh()` when you get one.

The store follows the contract of Svelte stores, so `$session` works in a Svelte component:

```ts {filename="src/lib/auth.ts"}
import { createAuthClient } from "@johnnycube/authkit-client";

export const auth = createAuthClient({ baseUrl: "https://api.example.org" });
export const session = auth.session;
```

## Make the pages that mails link to {#links}

Mails carry a link to your frontend with a token behind `#token=`. Read it, remove it from the address bar, and pass it
on. The page that confirms the address after sign-up also asks for the password, because the link alone [is not
enough](/docs/registration/#why-the-password):

```ts {filename="src/verify.ts"}
import { clearLinkToken, isAuthkitError, readLinkToken } from "@johnnycube/authkit-client";
import { auth } from "./auth";

const token = readLinkToken();
clearLinkToken();

// The page shows a password field and calls this when the form is sent.
export async function confirmAddress(password: string): Promise<string> {
  if (!token) return "This link is incomplete.";
  try {
    await auth.verifyEmail({ token, password });
    return "Your address is confirmed. You can sign in now.";
  } catch (e) {
    // The link stays valid. Show "forgot password" here: it sets a new password and confirms the address as well.
    if (isAuthkitError(e, "password_mismatch")) return "That is not the password of this account.";
    if (isAuthkitError(e, "invalid_token")) return "This link has expired or was used already.";
    throw e;
  }
}
```

| Page | Default path | Call |
| --- | --- | --- |
| Confirm the address after sign-up | `/verify` | `verifyEmail({ token, password })` |
| Choose a new password | `/reset-password` | `confirmPasswordReset({ token, password })` |
| Confirm a new address | `/email-change` | `confirmEmailChange(token)`, signed in to the account that asked, see [Email change](/docs/email-change/#confirm) |
| Take the old address back | `/email-revert` | `revertEmailChange(token)` |
| Keep an account that was to be deleted | `/cancel-deletion` | `cancelDeletion(token)` |
| Sign in | `/login` | none, the link has no token |
| Result of an OAuth sign-in | `/oauth/callback` | `readOAuthResult()`, see [OAuth](/docs/oauth/#results) |

`Config.Paths` in the Go service [changes the paths](/docs/configuration/#links).

Wait for a click before you post a token on the pages that undo or cancel something, and on the one that confirms a new
address. Some mail scanners open links and run the scripts of the page.

## Call your own API {#fetch}

`auth.fetch` works like `fetch`, sends the cookies, and adds the CSRF token to requests that change something. It adds
the token only to requests to `baseUrl`.

```ts
import { auth } from "./auth";

await auth.fetch("https://api.example.org/notes", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ body: "Water the plants" }),
});
```

For connect-web, pass it as the transport's `fetch`. If you use a client that takes no `fetch`, set `X-CSRF-Token` to
the value of `await auth.csrfToken()` and send the request with credentials.

## Ask for the password again {#reauth}

Deleting the account, changing the address and a few more calls answer `reauth_required` when the last sign-in is more
than five minutes ago. `withReauth` runs the call, asks when it has to, and runs it once more:

```ts
import { auth } from "./auth";

const deletedOn = await auth.withReauth(
  () => auth.requestDeletion(),
  () => auth.reauth({ password: prompt("Your password") ?? "" }),
);
```

`reauth` takes `{ password }`, `{ code }` or `{ recovery_code }`. An account without a password uses
`reauthWithPasskey()` or `reauthWithOAuth(provider)`. The last one leaves the page, so it cannot be the second argument
of `withReauth`. It throws `reauth_unsupported` for GitHub and other plain OAuth 2.0 providers, and [not every other
provider](/docs/oauth/#sudo) confirms the new login it asks for.

## Handle errors {#errors}

Every failure is an `AuthkitError`. `code` is the server's error code, `status` the HTTP status.

```ts
import { isAuthkitError } from "@johnnycube/authkit-client";

function explain(e: unknown): string {
  if (!isAuthkitError(e)) return "Something went wrong.";
  switch (e.code) {
    case "invalid_credentials":
      return "The address or the password is wrong.";
    case "email_not_verified":
      return "Confirm your address first. The link is in your mail.";
    case "rate_limited":
      return `Wait ${e.retryAfter ?? "a few"} seconds.`;
    case "webauthn_cancelled":
      return "No passkey was used.";
    case "network_error":
      return "The server cannot be reached.";
    default:
      return "Something went wrong.";
  }
}
```

`altchaRequired` is true when the next attempt needs a proof of work. These codes come from the client itself and have
the status 0, except that `unexpected_response` keeps the status of the answer:

| Code | Reason |
| --- | --- |
| `network_error` | The request got no answer, or CORS hid it. |
| `unexpected_response` | The answer was not what the API describes, for example a page from a proxy. |
| `webauthn_cancelled` | The user closed the passkey dialog, or it timed out. |
| `webauthn_failed` | The browser refused the passkey for another reason. |
| `altcha_failed` | The proof of work was aborted or took longer than 90 seconds. |

## Solve the proof of work {#altcha}

`auth.solveAltcha()` fetches a challenge and solves it on the main thread. The code for it loads on first use.
Registration, "forgot password" and "send the link again" always need the result, sign-in only after failures. To keep
the page responsive on slow devices, solve it in workers:

```ts
import { auth } from "./auth";

const altcha = await auth.solveAltcha({
  createWorker: () => new Worker(new URL("altcha/workers/pbkdf2", import.meta.url), { type: "module" }),
});
```

This form needs `altcha` as a dependency of your own. You can also show the ALTCHA widget, version 3: give it
`auth.altchaChallengeUrl` as its `challenge` and send the `payload` of its `verified` event.

## All methods {#methods}

Arguments and results have the field names of the [HTTP API](/docs/http-api/).

| Topic | Methods |
| --- | --- |
| [Registration](/docs/registration/) | `register`, `verifyEmail`, `resendVerification` |
| Sign-in | `login`, `loginSecondFactor`, `loginWithPasskey`, `passkeyLogin`, `restoreAccount`, `logout`, `logoutAll` |
| [Sessions](/docs/sessions/) | `listSessions`, `revokeSession`, `reauth`, `reauthWithPasskey`, `reauthWithOAuth`, `withReauth` |
| [Passwords](/docs/passwords/) | `requestPasswordReset`, `confirmPasswordReset`, `changePassword` |
| [Email change](/docs/email-change/) | `requestEmailChange`, `confirmEmailChange`, `revertEmailChange` |
| [Passkeys](/docs/passkeys/) | `listPasskeys`, `registerPasskey`, `renamePasskey`, `deletePasskey` |
| [TOTP](/docs/totp/) | `enrollTotp`, `confirmTotp`, `disableTotp`, `regenerateRecoveryCodes` |
| [OAuth](/docs/oauth/) | `listOAuthProviders`, `startOAuth`, `redirectToOAuth`, `listIdentities`, `linkIdentity`, `unlinkIdentity` |
| Account | `getAccount`, `updateAccount`, `requestDeletion`, `cancelDeletion`, `exportData` |
| Lower level | `csrfToken`, `fetch`, `getAltchaChallenge`, `solveAltcha` |

## Keep it up to date

Renovate updates the Go module but does not follow the address of a file. The
[README](https://github.com/johnnycube/authkit#keeping-the-client-current) has a rule that moves the client along with
the module.
