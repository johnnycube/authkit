---
title: Troubleshooting authkit
linkTitle: Troubleshooting
seoTitle: Troubleshooting and error messages
description: "Error messages of authkit for Go and what to do: origin_forbidden, csrf_failed, a session that does not stick, config errors, OAuth and mail problems."
weight: 200
---

Look for the message you see. An answer of the API with `internal` has its cause in the log of the service, in a line
that starts with `authkit:`.

## Requests from the browser

### origin_forbidden {#origin_forbidden}

The page that sent the request is not on `FRONTEND_ORIGIN`. Compare it with `location.origin` in the console of the
browser: scheme, host and port all count, and `localhost` is another host than `127.0.0.1`.

### csrf_failed {#csrf_failed}

The header `X-CSRF-Token` is missing, or its cookie did not arrive. The TypeScript client repeats the request once with
a new token, so if you see this error with it, the cookie is the problem:

- The service runs on plain HTTP without `DEV_INSECURE_COOKIES`, so the browser drops the cookie.
- The frontend and the API are [not on the same site](/docs/production/#hosts).
- A request of your own lacks `credentials: "include"`. [`auth.fetch`](/docs/typescript-client/#fetch) has it.

A route of yours behind `RequireUser` needs the token as well.

### blocked by CORS policy: No 'Access-Control-Allow-Origin' header is present on the requested resource {#cors}

Wrap the whole mux in `auth.CORS(…)`, not single routes, since the browser first sends an `OPTIONS` request to the same
path. Then check `FRONTEND_ORIGIN`. Other origins get no CORS headers. The message also appears when a proxy answers
with an error page of its own.

### Sign-in works, and the next request answers unauthorized {#unauthorized}

The browser did not keep or did not send the session cookie. The causes are the same as for [csrf_failed](#csrf_failed).
Look at the answer to `POST /auth/login` in the developer tools: next to a `Set-Cookie` header that was refused, the
browser shows the reason.

A server that renders pages at `example.org` does not get the cookie of `api.example.org`. Load the account in the
browser.

### reauth_required {#reauth_required}

The call needs [sudo mode](/docs/sessions/#sudo). Ask for the password and call `POST /account/reauth`, or use
[`withReauth`](/docs/typescript-client/#reauth).

Right after a sign-in through an OAuth provider this is normal since 0.1.1: such a sign-in [usually does not open sudo
mode](/docs/oauth/#sudo). A user without a password sets one with "forgot password" and signs in with it.

### rate_limited {#rate_limited}

`Retry-After` says how long to wait, and `rule` in the audit log says which [limit](/docs/rate-limits/) it was. If all
users get it at the same time, they share an address: set [`TRUSTED_PROXY_CIDRS`](/docs/production/#proxies). In browser
tests, set `DEV_DISABLE_RATE_LIMITS=true`.

### altcha_required and altcha_invalid {#altcha}

The request needs a [proof of work](/docs/rate-limits/#altcha), or the one it has does not count: it was used already,
is older than ten minutes, or was made with another `ALTCHA_HMAC_KEY`. Solve a new one for each request, also when the
same form is sent twice.

### server_busy {#server_busy}

More passwords are being checked than [`MaxConcurrentHashes`](/docs/production/#memory) allows. Repeat the request after
two seconds. If it happens often, give the service more memory and raise the value.

### invalid_request {#invalid_request}

The body is not valid JSON or has a field the endpoint does not know. Compare the names with the [HTTP
API](/docs/http-api/). On the verification page it means that the service still runs authkit 0.1.0, which does not know
the field `password`: [put both live together](/docs/upgrading/#together).

## Accounts

### email_not_verified {#email_not_verified}

The password was right, but the link in the mail was not opened. Offer to [send it again](/docs/registration/#the-link).
Without SMTP, look for the mail in the log of your mailer.

### password_required {#password_required}

The page that confirms an address sent only the token. Since authkit 0.1.1 it has to [ask for the
password](/docs/typescript-client/#links) as well. The link is still valid.

### password_mismatch {#password_mismatch}

The password sent with a verification link is not the one of the account. Either it is a typing error, or somebody
registered the address again after this person, since the latest registration counts. The link stays valid. "Forgot
password" [sets a new password and confirms the address](/docs/registration/#the-link).

### wrong_account {#wrong_account}

The browser is signed in to another account than the one that asked for the [email change](/docs/email-change/#confirm).
Let the user sign in to the right one, with its old address, and send the token again. The same request without a
session answers `unauthorized`.

### invalid_token {#invalid_token}

The link was used already, has expired, or a newer one replaced it. For an email change, a password change in between
also voids it. A verification link is also void when a password reset has confirmed the address already. Some mail
scanners open links, and if your page for undoing an email change or keeping an account posts the token without a click,
the scanner uses it up.

### mfa_required after a passkey was added {#mfa_required}

This is intended: an account with a passkey [needs a second factor](/docs/passkeys/#second-factor) when it signs in with
the password or through OAuth. Call `loginWithPasskey()`.

### webauthn_failed {#webauthn_failed}

Look at the `cause` of the error. Most often the page's host does not match the [relying party
ID](/docs/passkeys/#rp-id), or the page is on plain HTTP and not on `localhost`.

### ceremony_expired {#ceremony_expired}

More than five minutes passed between the start of the passkey dialog and its end, or its result was sent twice. Start
again.

## OAuth

### state_invalid {#state_invalid}

The browser came back without the cookie that belongs to the sign-in. Check that `PUBLIC_API_URL` has the same host as
the `baseUrl` of the client. The cookie belongs to the host that started the sign-in, and the provider returns to
`PUBLIC_API_URL`. It also happens after ten minutes, and when the user goes back and loads the callback again.

When somebody links a provider or re-authenticates with it, a password reset or change in the meantime has the same
effect.

### reauth_unsupported {#reauth_unsupported}

Re-authentication was started with a plain OAuth 2.0 provider such as GitHub. These cannot say when the user logged in,
so they [cannot open sudo mode](/docs/oauth/#sudo). Ask for the password, a code or a passkey, or offer "forgot
password".

### reauth_not_fresh {#reauth_not_fresh}

The provider sent the user back without a new login, or its ID token lacks the claim `auth_time`. With Microsoft, add
`auth_time` as an optional claim to the app registration. Google does not support it. If the claim is there, compare the
clocks of the service and the provider: more than a minute of difference is too much.

### provider_error {#provider_error}

The log has `authkit: oauth exchange failed` with the reason, such as a wrong client secret. If the sign-in fails before
it leaves your page, with `internal`, the discovery document under `Issuer` could not be loaded. authkit tries again at
the next sign-in.

### redirect_uri_mismatch {#redirect_uri_mismatch}

This comes from the provider. Register exactly `<PUBLIC_API_URL>/auth/oauth/<name>/callback` there. Other providers word
it differently.

### account_exists {#account_exists}

An account with that address exists, and authkit [does not join accounts by address](/docs/oauth/#linking). The user
signs in and links the provider in the settings.

## Start of the service

### FRONTEND_ORIGIN "https://example.org/" must be an https origin without a path {#frontend-origin}

Remove the slash at the end. For `http://localhost`, set `DEV_INSECURE_COOKIES=true`.

### missing required value: SMTP_HOST {#smtp-host}

`authkit.LoadEnv` always reads the SMTP settings. With a mailer of your own, use [`envconfig.Process(ctx,
&cfg)`](/docs/configuration/) instead.

### SessionKey: want 32 bytes, got 5 {#key-length}

The key is not 32 bytes in Base64. Make one with `openssl rand -base64 32`. `not base64` means the same for a value with
other characters, often quotes that were copied along.

### TrustedProxyCIDRs: 192.0.2.1: unexpected slice size {#cidr}

The address lacks its prefix length. Write `192.0.2.1/32`, or `/128` for a single IPv6 address.

### relation "authkit.users" does not exist {#relation}

`authkit.Migrate` did not run, ran on another database, or ran after your migrations. It comes first.

## Mail and background work

### authkit: send mail {#send-mail}

The line has the error from the mail server. authkit does not try again. What follows `dial failed:` says more:

- `target host does not support STARTTLS`: the server answers, but offers no encryption on this port. Use `SMTP_TLS=tls`
  with port 465.
- A timeout or `connection refused`: the server cannot be reached from here. Check host and port, and whether your
  hosting blocks port 587.

`send failed` with `RCPT TO` and a number such as `550` means that the server refused the recipient. The line names the
address.

### authkit: register {#register}

Creating an account failed after the answer was sent, for example because `OnUserCreated` returned an error. The user
sees "check your mail" and gets none. Fix the cause and let the user register again.

### secretbox: decryption failed {#secretbox}

`TOTP_ENCRYPTION_KEY` is not the one the TOTP secret was encrypted with. Put the old key back. If it is lost, see what a
[new key](/docs/production/#keys) means for users with TOTP.

### authkit: purge failed {#purge}

An account could not be deleted. Either `OnUserDeleted` returned an error, or a table of yours references
`authkit.users` without [`ON DELETE CASCADE`](/docs/database/#reference-users). The job tries again every hour.

## Something else

Search the [issues](https://github.com/johnnycube/authkit/issues) or open one with the version, the request and the log
line. For a security problem, use the [private form](https://github.com/johnnycube/authkit/security/advisories/new).
