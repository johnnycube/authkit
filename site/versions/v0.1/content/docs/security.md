---
title: Security model of authkit for Go
linkTitle: Security model
seoTitle: Security model and its limits
description: Which attacks on accounts authkit for Go stops and how, what it expects from your deployment, and which threats it leaves to you.
weight: 190
---

This page says what authkit protects, by which means, and where that ends. To report a vulnerability, use GitHub's
[private reporting](https://github.com/johnnycube/authkit/security/advisories/new) and not a public issue. Fixes go into
the latest release.

authkit has had no external audit.

## What it assumes

- The frontend and the API are on [one site](/docs/production/#hosts) and use HTTPS.
- Only your service reaches Postgres. Whoever can write to the database can open sessions and change accounts.
- The four keys are random, different from each other, and not in the database.
- `TRUSTED_PROXY_CIDRS` has [your proxies and nothing else](/docs/production/#proxies).
- The server's clock is right to within a few seconds.

## Sessions and requests

| Threat | What authkit does |
| --- | --- |
| A script in the page reads the session | The cookie is `HttpOnly`. The script can still act as the user while the page is open. While [sudo mode](/docs/sessions/#sudo) is open, which includes the first five minutes after a sign-in with a password or a passkey, it can also add a passkey or link a provider and so keep access to the account. |
| Another site sends requests for the user | `SameSite=Lax`, the origin check of Go's `http.CrossOriginProtection`, and a CSRF token on every request that changes something, also on your routes behind [`RequireUser`](/docs/sessions/) |
| Another host below your domain sets a cookie | The prefix `__Host-` |
| A stolen session | It can be ended at once, and ends after 30 days without use or 90 days in any case. authkit does not tie a session to an IP address or a device. |
| Somebody finds a browser that is signed in | Deletion, email change, export, passkeys, TOTP and providers need sudo mode, and a password change needs the current password. A provider opens sudo mode only when its ID token shows [a new login](/docs/oauth/#sudo), and a passkey only when the device verified the user. |
| A request that is under way while the password is reset | It [fails](/docs/sessions/#overtaken). Before it writes, it compares the state of the account with the one it read before it checked the password or the session. |
| An API answer in a frame, or read as another type | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `no-store` on authkit's routes |

## Guessing {#guessing}

| Threat | What authkit does |
| --- | --- |
| Guessing a password | Limits per client IP, a proof of work after three failures per address or IP, and a [delay](/docs/rate-limits/) for the IP up to five minutes |
| An attack from many addresses at once | The proof of work makes each attempt cost computing time. There is no limit for the account as a whole. |
| Locking somebody out on purpose | Wrong passwords do not lock an account. |
| Guessing a TOTP code | Five attempts per sign-in. Then a proof of work and a delay up to 15 minutes [per account](/docs/totp/#failures). Each code works once. |
| Trying passwords with a verification link | Ten attempts per account in five minutes, and only a valid link gets a password checked |
| Using up somebody's mails, so that a reset does not arrive | "Forgot password" and "send the link again" have [separate limits](/docs/rate-limits/) per address, and a request counts only after its proof of work. Three solved ones still use up the resets of an hour, but the latest of those mails gives the owner a link that works. |
| Using up the memory with sign-ins | At most four password hashes at a time, then `503`. Bodies are limited to 64 KiB. |

## Finding out who has an account {#enumeration}

Registration, "forgot password", "send the link again" and the request to change the address give the same answer for
every address, and give it before the work starts, so its time says nothing. Sign-in does not tell an unknown address
from a wrong password and computes a hash in both cases.

Some answers do tell. Somebody can register an address and then sign in with the password they chose: the answer is `403
email_not_verified`, but `401 invalid_credentials` if the address already has a confirmed account. Each try needs a
proof of work, counts against ten registrations an hour per client IP, and sends a mail to the address. An OAuth sign-in
says `account_exists`, but only to somebody whose provider confirmed the address. Your own pages and mails can give it
away as well.

## Taking over an account

| Threat | What authkit does |
| --- | --- |
| A link from a mail in a log or a `Referer` header | The token is behind `#`, which browsers do not send. It has 256 random bits, works once, and expires. |
| Registering an address that belongs to somebody else | The link in the mail confirms it only [together with the password](/docs/registration/#why-the-password), so the owner's click does not activate a password of somebody else. "Forgot password" gives the address to its owner and removes passkeys and providers that were added before. |
| Moving an account to somebody else's address | The link in the mail works only [with a session of the account that asked](/docs/email-change/#confirm), so a click of the address's owner changes nothing. This does not help an owner who passes the link on, or confirms it in a browser where the other person is signed in. |
| Changing the address to lock the owner out | It needs sudo mode and the new mailbox, and the old one can [undo it for seven days](/docs/email-change/#revert). Registering the old address without confirming it does not stop that, and an account that goes back by hand leaves no link to the address in between. An owner who moves the account by hand to a third address, or goes back after the seven days, does leave a link there. |
| An account at a provider with somebody else's address | Accounts are [never joined by address](/docs/oauth/#linking), and created only from addresses that the provider confirms. This is as good as the provider. |
| A forged or repeated OAuth answer | State, PKCE and, with OpenID Connect, a nonce, all tied to the browser by a cookie and usable once |
| Access to the user's mailbox | With it, anybody can reset the password. Only a second factor still stops them. |
| Somebody else was signed in to the account | A [password reset](/docs/passwords/#reset) ends every session, and requests under way fail. Passkeys and linked providers stay and still sign in, so the user has to check both lists. |

## A copy of the database {#database}

| Content | Form |
| --- | --- |
| Passwords | argon2id, 19 MiB, 2 iterations |
| Sessions, links in mails, pending sign-ins, recovery codes | HMAC-SHA256 with `SESSION_KEY` |
| TOTP secrets | AES-256-GCM with `TOTP_ENCRYPTION_KEY`, tied to the user's ID |
| Passkeys | Public keys, which are of no use to sign in |
| Addresses, languages, user agents, names of passkeys, times | Plain |
| Linked identities: provider, the user's ID and address there | Plain |
| State, nonce and PKCE verifier of OAuth sign-ins | Plain. They are valid for ten minutes. If the user does not come back, they stay until the next [hourly job](/docs/database/#jobs), and without `RunJobs` for good. |

A copy without the keys gives nobody a session. Weak passwords can be guessed from the hashes.

## What is left to you {#yours}

- The frontend against injected scripts: a content security policy, and care with what you render. This is the largest
  gap that authkit cannot close.
- [Shared limits](/docs/rate-limits/#replicas) with more than one replica.
- Permissions. authkit says who the user is. Each query of yours has to check what belongs to them.
- TLS, updates, backups, and the protection of the keys.
- The pages that mails link to. The one for a new address has to [name the signed-in account and wait for a
  click](/docs/email-change/#confirm).
- How long you keep logs and what is in them.
- Passwords that have leaked elsewhere. authkit does not compare with such lists.
- Telling users about new passkeys, factors or devices. authkit sends mails for changes of the password and the address
  and for a deletion, and [no others](/docs/mail/#kinds).
- Phishing. TOTP codes can be passed on by a fake page within seconds. Passkeys cannot, because the browser ties them to
  your domain.

## Not supported, on purpose

Codes by mail or SMS are no second factor here: they are weaker than TOTP and passkeys. Wrong passwords do not lock an
account, because anybody could then shut out its owner by typing them. Bearer tokens and JWTs are missing because a
session that can be ended at once needs the database anyway, as [ADR
2](https://github.com/johnnycube/authkit/blob/main/docs/adr/0002-server-side-sessions-over-jwt.md) explains.
