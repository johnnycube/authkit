---
title: Registration and email verification
linkTitle: Registration
description: How sign-up works with authkit for Go, why it answers 202 for every address, and why the link in the mail also needs the password.
weight: 40
---

A new account in authkit starts with an address and a password, and works after its owner has opened the link in a mail
and entered the password there once more. Accounts made through an [OAuth provider](/docs/oauth/) skip the mail, because
the provider has confirmed the address.

## The steps

1. The frontend solves a [proof of work](/docs/rate-limits/#altcha) and sends `POST /auth/register` with the address,
   the password and, if you like, the language for mails.
2. The service checks the form of the address, the length of the password and the proof of work, hashes the password and
   answers `202 {"status":"accepted"}`.
3. After the answer it creates the account, runs [`OnUserCreated`](/docs/hooks/) in the same transaction, and sends the
   mail.
4. The link leads to `/verify#token=…` on your frontend. The page asks for the password and sends it with the token to
   `POST /auth/verify`.
5. The user signs in. Confirming the address does not do that.

```ts
import { auth } from "./auth";

await auth.register({
  email: "ada@example.org",
  password: "correct horse battery",
  language: "en",
  altcha: await auth.solveAltcha(),
});
```

## One answer for every address {#answer}

`202` means that the request was well formed. It does not mean that an account was created, and your page should say
"check your mail" and no more. What happens depends on the address, and only its owner learns it:

| Address | Effect |
| --- | --- |
| New | An account and the mail with the link |
| Registered, not confirmed | The new password replaces the old one. The mail is sent again with a new link, and the older link stops working. |
| Registered and confirmed | Nothing changes. The owner gets a mail that somebody tried to sign up, with a link to the sign-in page. |

The work runs after the answer so that the time it takes does not give the difference away either. The price is that an
error in this step cannot reach the browser. A failing database or an error from `OnUserCreated` is in the
[log](/docs/hooks/#audit) as `authkit: register`, the account is not created, and the user has to try again.

These errors do reach the browser: `400 invalid_email`, `400 weak_password`, `403 altcha_required`, `403
altcha_invalid`, `429 rate_limited` and `503 server_busy`.

## Addresses

authkit stores an address in lower case and in Unicode form NFC, and looks it up the same way. It takes an address of up
to 254 bytes without a display name, whose domain has a dot. Parts such as `+news` stay as they are, so
`ada+news@example.org` is another account than `ada@example.org`.

## The link

The link works once and for 24 hours (`VerifyTTL`). `POST /auth/verify/resend` sends a new one, which makes the older
one invalid. It also answers `202` for every address, and only an account that is not confirmed gets a mail. Three
requests an hour per address are allowed, and only those with an accepted proof of work count.

The [TypeScript client](/docs/typescript-client/#links) page has the code for `/verify`. These are the answers of `POST
/auth/verify`:

| Answer | Meaning |
| --- | --- |
| `204` | The address is confirmed, and the link is used up. |
| `400 invalid_token` | The link has expired, was used, or a newer one replaced it. Offer to send a new one. |
| `400 password_required` | The request has no password. A page written for authkit 0.1.0 sends none, see [the upgrade](/docs/upgrading/#v0-1-1). |
| `401 password_mismatch` | This is not the password of the account. Nothing is confirmed, and the link stays valid. |
| `429 rate_limited` | More than ten attempts for the account in five minutes, or more than 30 from the client IP. |
| `503 server_busy` | All slots for password hashing are taken. Try again after two seconds. |

On `password_mismatch`, let the user try again and offer "forgot password". The [reset](/docs/passwords/#reset) sets a
new password and confirms the address as well.

Until the address is confirmed, a sign-in with the right password answers `403 email_not_verified`. With a wrong
password it is `401 invalid_credentials` as always.

## Why the link needs the password {#why-the-password}

Anybody can register an address that is not theirs. If the link alone confirmed the address, its owner could activate an
account with a password that somebody else chose. With the password, only the person who registered can finish, and only
with access to the mailbox.

An owner who gets such a mail and wants the account uses "forgot password". That replaces the password, confirms the
address, and removes passkeys and providers that were added before. [ADR
9](https://github.com/johnnycube/authkit/blob/main/docs/adr/0009-verification-needs-the-password.md) has the details.

## Accounts that are never confirmed

The [hourly job](/docs/database/#jobs) deletes them seven days after the first registration (`UnverifiedTTL`). Sending
the link again or registering again does not extend that time. `OnUserDeleted` runs for these accounts too.

An account that is not confirmed is also deleted when the link that [undoes an email change](/docs/email-change/#revert)
needs its address.

## Close the registration

There is no setting for it in this version. To run a service with invited users only, answer `POST /auth/register`
yourself. The more specific pattern wins over `/auth/`:

```go
auth.Mount(mux)
mux.HandleFunc("POST /auth/register", func(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, `{"error":"registration_closed"}`, http.StatusForbidden)
})
```

This closes the form only. An [OAuth provider](/docs/oauth/) still creates accounts for people who sign in with it for
the first time.
