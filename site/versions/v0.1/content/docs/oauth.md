---
title: OAuth and OpenID Connect sign-in
linkTitle: OAuth and OpenID Connect
description: Let users of a Go service sign in with GitHub, Google or another OpenID Connect provider through authkit, link accounts, and handle results and sudo mode.
weight: 90
---

authkit signs users in through providers that speak OpenID Connect or OAuth 2.0. You register your service with the
provider, add an entry to `Config.OAuthProviders`, and make one page for the result. No provider is on by default.

## Configure providers

```go
cfg.OAuthProviders = []authkit.OAuthProvider{
	authkit.GitHub(os.Getenv("GITHUB_CLIENT_ID"), os.Getenv("GITHUB_CLIENT_SECRET")),
	{
		Name:         "google",
		DisplayName:  "Google",
		ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
		ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
		Issuer:       "https://accounts.google.com",
	},
}
```

At the provider, register this redirect address, with the `Name` from the configuration:

```text
https://api.example.org/auth/oauth/google/callback
```

With `Issuer`, authkit reads the endpoints from the provider's discovery document at the first sign-in and verifies the
ID token. The scopes are `openid` and `email` unless you set others. A list of your own has to contain `openid`, or the
provider sends no ID token and the sign-in ends with `provider_error`. Any provider with discovery works this way, for
example Keycloak with `https://sso.example.org/realms/main`.

For plain OAuth 2.0, set the endpoints and say where the claims are:

| Field | Meaning | Default |
| --- | --- | --- |
| `Name` | Part of the address, lower-case letters, digits and hyphens, at most 32 | required |
| `DisplayName` | The name for your button | empty |
| `ClientID`, `ClientSecret` | From the provider | ID required |
| `Issuer` | The OpenID Connect issuer | empty |
| `AuthURL`, `TokenURL`, `UserInfoURL` | The endpoints without `Issuer` | required without `Issuer` |
| `Scopes` | What to ask for. With `Issuer`, `openid` has to be in the list. | `openid`, `email` with `Issuer`, else none |
| `SubjectClaim` | Field with the stable user ID | `sub` |
| `EmailClaim` | Field with the address | `email` |
| `EmailVerifiedClaim` | Field that says the address is confirmed | `email_verified` |
| `EmailsURL` | An endpoint that lists addresses as GitHub does. The primary one is used. | empty |

The three claim fields apply to plain OAuth 2.0 only. Treat `Name` as permanent: the identities in the database carry
it.

Every provider you add decides who owns an address. A provider that calls an address confirmed without having checked it
lets its users register here with other people's addresses. Add only providers you trust with that.

Sign in with Apple and Microsoft accounts of any tenant (`common`, `organizations`) do not work in this version.

A single Microsoft tenant has an issuer of its own, which authkit accepts. Microsoft's ID tokens may lack the claim
`email_verified`. Without it, authkit creates no account and answers `email_unverified`. Users who already have an
account can still link the provider and then sign in with it. The same is true for any provider that leaves the claim
out. This has not been tried with a Microsoft tenant.

## Start the sign-in

```ts
import { auth } from "./auth";

for (const provider of await auth.listOAuthProviders()) {
  const button = document.createElement("button");
  button.textContent = `Sign in with ${provider.display_name}`;
  button.onclick = () => auth.redirectToOAuth(provider.name, { mode: "login" });
  document.body.append(button);
}
```

The browser goes to the provider and comes back to the callback of the API. authkit checks the state, the PKCE code, and
for OpenID Connect the signature, issuer, audience and nonce of the ID token. It then redirects to `/oauth/callback` on
your frontend. The user has ten minutes for all of this.

## Handle the result {#results}

```ts {filename="src/oauth-callback.ts"}
import { readOAuthResult } from "@johnnycube/authkit-client";
import { auth } from "./auth";
import { sendCode } from "./second-factor";

const result = readOAuthResult();
if (result?.ok && result.status === "mfa_required") {
  await sendCode(prompt("Code from your app") ?? "");
} else if (result?.ok && result.status === "restore_required") {
  await auth.restoreAccount();
} else if (result?.ok) {
  await auth.session.refresh();
} else if (result?.error === "reauth_not_fresh") {
  alert("Your provider did not ask you to sign in again. Set a password by mail instead.");
} else if (result) {
  console.warn(result.error);
}
```

`sendCode` is on the page about [TOTP](/docs/totp/#sign-in). It sends a proof of work when the service asks for one.

| `?status=` | Meaning |
| --- | --- |
| `ok` | Signed in, usually [without sudo mode](#sudo). |
| `mfa_required` | The account has a second factor. The result does not say which, so offer both a code and a passkey. |
| `restore_required` | The account is about to be deleted. `restoreAccount()` keeps it. |
| `verification_required` | The account's own address is not confirmed yet. |
| `linked` | The provider is linked to the signed-in account. |
| `reauthenticated` | The answer to `reauthWithOAuth`: [sudo mode](/docs/sessions/#sudo) is open. |

| `?error=` | Meaning |
| --- | --- |
| `state_invalid` | The sign-in took too long, was opened twice, or came back to another browser. Also when the password was reset or changed while the user was away to link a provider or to re-authenticate. |
| `access_denied` | The user declined, or the provider sent an error. |
| `provider_error` | Discovery, the token or the user info failed. The log has the cause at level `WARN`. |
| `email_required` | The provider sent no address. Ask for the right scope. |
| `email_unverified` | The provider does not confirm the address. Let the user register with a password and link the provider afterwards. |
| `account_exists` | There is an account with this address. The user has to sign in and link the provider. |
| `identity_in_use` | This provider account is linked to another account. |
| `identity_mismatch` | Re-authentication with a provider account that is not linked to this account. |
| `reauth_not_fresh` | Re-authentication, but the provider did not confirm a new login. [Sudo mode](#sudo) stays closed. |

## Sudo mode through a provider {#sudo}

A provider that still has a session in the browser sends the user back without a question. So its answer alone does not
show that the owner of the account is sitting there, and authkit does not open [sudo mode](/docs/sessions/#sudo) for it.
It wants the claim `auth_time` in the ID token, with a time no more than a minute before the user left for the provider.

`auth.reauthWithOAuth(name)` asks the provider for a new login, with the parameter `max_age=0`. What follows depends on
the provider:

| Provider | Result |
| --- | --- |
| OpenID Connect, with `auth_time` in the ID token | `?status=reauthenticated`, and sudo mode is open |
| OpenID Connect, without `auth_time` or with an old one | `?error=reauth_not_fresh` |
| Google | Does not support re-authentication |
| Microsoft, a single tenant | Sends `auth_time` only if you add it to the app registration as an optional claim |
| GitHub and every other provider without `Issuer` | `400 reauth_unsupported` from `POST /auth/oauth/{provider}/start`, before the user leaves the page |

authkit's tests use a provider of their own. Google and Microsoft have not been tried.

A sign-in is judged by the same claim, but authkit does not ask for a new login there. After most sign-ins through a
provider, sudo mode is therefore closed, and adding a passkey or setting a first password answers `403 reauth_required`.
A second factor that authkit checked itself, such as a TOTP code, opens it in any case.

A user who has nothing but such a provider sets a password by mail. That takes only the mailbox. Offer it where you
would otherwise ask for the password:

```ts
import { auth } from "./auth";

const account = await auth.getAccount();
if (!account.has_password && !account.totp_enabled && account.passkeys === 0) {
  await auth.requestPasswordReset({ email: account.email, altcha: await auth.solveAltcha() });
  alert("We have sent you a link to set a password. Then sign in with it.");
}
```

The reset ends all sessions. After a sign-in with the new password the user can delete the account, change the address
or add a passkey, and the provider stays linked. [ADR
10](https://github.com/johnnycube/authkit/blob/main/docs/adr/0010-provider-logins-and-sudo-mode.md) has the reasons.

## Accounts are never joined by address {#linking}

If somebody signs in with GitHub and an account with the same address exists, authkit does not join the two. It answers
`account_exists`. The user signs in as before and links the provider in the settings, which needs [sudo
mode](/docs/sessions/#sudo):

```ts
import { auth } from "./auth";

await auth.withReauth(
  () => auth.linkIdentity("github"), // leaves the page, comes back with ?status=linked
  () => auth.reauth({ password: prompt("Your password") ?? "" }),
);

const [first] = await auth.listIdentities();
if (first) await auth.unlinkIdentity(first.id);
```

The address at the provider does not have to match the one of the account. The last way to sign in cannot be unlinked.
The reasons are in [ADR 3](https://github.com/johnnycube/authkit/blob/main/docs/adr/0003-explicit-account-linking.md)
and [ADR 7](https://github.com/johnnycube/authkit/blob/main/docs/adr/0007-oauth-verified-email.md).

## What authkit keeps

The table `authkit.oauth_identities` has the provider's name, the user's ID there, and the address the provider reported
last. Access and refresh tokens are used for the sign-in and then dropped. If you need to call the provider's API for
the user, run an OAuth flow of your own for that.

When the user's address changes at the provider, the account here keeps its own.
