---
title: Configuration reference
linkTitle: Configuration
description: Every environment variable and every field of authkit.Config for Go, with defaults and limits, from the public origin and keys to session lifetimes.
weight: 150
---

authkit is configured with a value of type `authkit.Config`. Addresses, keys and other things that differ between
servers come from environment variables, and the rest is set in code. A duration or number that is zero or negative
means the default.

```go
cfg, smtp, err := authkit.LoadEnv(ctx, envconfig.OsLookuper())
if err != nil {
	return err
}
cfg.ProductName = "Example Notes"
cfg.Languages = []string{"en", "de"}
cfg.SessionTTL = 14 * 24 * time.Hour
```

`LoadEnv` reads the variables of both tables below. If you [send mail in another way](/docs/mail/#send-in-another-way),
use `envconfig.Process(ctx, &cfg)` instead, which needs no `SMTP_HOST`. `authkit.New` checks the result and names every
mistake at once.

## Environment variables {#environment}

| Variable | Field | Meaning |
| --- | --- | --- |
| `FRONTEND_ORIGIN` | `FrontendOrigin` | Required. The origin of the frontend, such as `https://example.org`, without a path and without a slash at the end. Only pages from there and from the API's own origin may call the API. |
| `PUBLIC_API_URL` | `PublicAPIURL` | Required. The address under which browsers reach the API, such as `https://api.example.org`. OAuth callbacks go there. Leave out a slash at the end: authkit accepts it, but then sends `https://api.example.org//auth/oauth/…` to the provider, which is not the address you registered. |
| `SMTP_FROM` | `MailFrom` | Required. The sender, such as `Example Notes <noreply@example.org>`. |
| `SESSION_KEY` | `SessionKey` | Required. Key for the hashes of sessions, mail links, pending sign-ins and recovery codes. |
| `CSRF_KEY` | `CSRFKey` | Required. Key for CSRF tokens. |
| `TOTP_ENCRYPTION_KEY` | `TOTPEncryptionKey` | Required. Encrypts TOTP secrets. |
| `ALTCHA_HMAC_KEY` | `AltchaHMACKey` | Required. Signs ALTCHA challenges. |
| `WEBAUTHN_RP_ID` | `WebAuthnRPID` | The [domain of passkeys](/docs/passkeys/#rp-id). Default: the host of `FRONTEND_ORIGIN`. |
| `TRUSTED_PROXY_CIDRS` | `TrustedProxyCIDRs` | The [proxies](/docs/production/#proxies) in front of the service, separated by commas, each with a prefix length: `192.0.2.10/32,2001:db8::/64`. Default: none. |
| `DEV_INSECURE_COOKIES` | `DevInsecureCookies` | `true` allows `http` addresses and cookies without `Secure` and without the `__Host-` prefix, and sends no HSTS. For your own machine only. |
| `DEV_DISABLE_RATE_LIMITS` | `DevDisableRateLimits` | `true` turns off [rate limits](/docs/rate-limits/). Refused without `DEV_INSECURE_COOKIES`. For browser tests only. |

Each key is 32 random bytes in Base64. Make four different ones with `openssl rand -base64 32`. A [new
key](/docs/production/#keys) has consequences for existing accounts.

## SMTP {#smtp}

These belong to `mail.SMTPConfig`.

| Variable | Field | Meaning |
| --- | --- | --- |
| `SMTP_HOST` | `Host` | Required. The server. |
| `SMTP_PORT` | `Port` | Default `587` |
| `SMTP_USERNAME` | `Username` | Signs in to the server if set |
| `SMTP_PASSWORD` | `Password` | Its password |
| `SMTP_TLS` | `TLS` | `starttls` (default, no mail without it), `tls` (TLS from the start, mostly port 465) or `none` (for a mail catcher on your machine) |
| `SMTP_TIMEOUT` | `Timeout` | Limit for the connection and for each command. Default `15s`. |

`TLSConfig` is set in code, for example for a certificate authority of your own.

## Product and languages

| Field | Meaning | Default |
| --- | --- | --- |
| `ProductName` | Required. In mails, in the authenticator app, and in the passkey dialog. | none |
| `AccentColor` | The button in mails | `#2563eb` |
| `Languages` | Languages users may choose | all nine: `en`, `de`, `fr`, `es`, `it`, `pt`, `ja`, `nb`, `zh` |
| `DefaultLanguage` | For requests without a known language. Has to be in `Languages`. | `en` |
| `MailOverlay` | Files that [replace mail texts](/docs/mail/#overlay) | none |
| `OAuthProviders` | [OAuth and OpenID Connect providers](/docs/oauth/) | none |

## Addresses in the frontend {#links}

Mails and OAuth lead to pages of your frontend. `Paths` changes the path of single ones. `{lang}` stands for the user's
language.

```go
cfg.Paths = map[authkit.LinkKind]string{
	authkit.LinkVerify: "/{lang}/confirm",
	authkit.LinkReset:  "/{lang}/new-password",
}
```

| Kind | Default path |
| --- | --- |
| `LinkVerify` | `/verify` |
| `LinkLogin` | `/login` |
| `LinkReset` | `/reset-password` |
| `LinkEmailChange` | `/email-change` |
| `LinkEmailRevert` | `/email-revert` |
| `LinkDeletionCancel` | `/cancel-deletion` |
| `LinkOAuthResult` | `/oauth/callback` |

If paths are not enough, set `Link` to a function that gets the kind and the language and returns the whole address.
authkit appends `#token=…`, or `?status=…` for the OAuth page, so return an address without either.

## Lifetimes

| Field | Meaning | Default |
| --- | --- | --- |
| `SessionTTL` | A session ends after this time without a request | 30 days |
| `SessionMaxAge` | A session ends this long after the sign-in in any case | 90 days |
| `ReauthWindow` | How long [sudo mode](/docs/sessions/#sudo) stays open | 5 minutes |
| `PendingTTL` | Time for the second factor, for the passkey dialog, and for restoring an account | 5 minutes |
| `VerifyTTL` | Link to confirm an address | 24 hours |
| `ResetTTL` | Link to reset a password | 1 hour |
| `EmailChangeTTL` | Link to confirm a new address | 24 hours |
| `RevertTTL` | Link to undo an email change | 7 days |
| `UnverifiedTTL` | Accounts that were never confirmed are deleted after this time | 7 days |
| `DeletionGrace` | Time between the request and the deletion of an account | 14 days |
| `JobInterval` | Time between runs of the [jobs](/docs/database/#jobs) | 1 hour |

## Limits

| Field | Meaning | Default |
| --- | --- | --- |
| `PasswordMinLength` | Characters in a new password. The maximum is always 256 bytes. | 10 |
| `MaxBodyBytes` | Size of a request body on authkit's routes | 64 KiB |
| `MaxConcurrentHashes` | Password hashes at the same time, 19 MiB each | 4 |
| `HashQueueTimeout` | Wait for a slot before the answer is `503 server_busy` | 3 seconds |
| `AltchaFailures` | Failed sign-ins before a [proof of work](/docs/rate-limits/#altcha) and delays begin | 3 |
| `AltchaCost` | PBKDF2 rounds for each try | 5000 |
| `AltchaMaxCounter` | Upper bound of the number to find. The lower one is half of it. | 10000 |

The [rate limits](/docs/rate-limits/) themselves have no setting.

## Dependencies

`authkit.New` takes a second value of type `authkit.Deps`:

| Field | Meaning | Default |
| --- | --- | --- |
| `Pool` | Required. A `*pgxpool.Pool` of pgx v5 | none |
| `Mailer` | Required. [Sends the mails](/docs/mail/). | none |
| `Logger` | A `*slog.Logger` for [audit events](/docs/hooks/#audit) and errors | `slog.Default()` |
| `Hooks`, `Observer` | [Your code](/docs/hooks/) for events | none |
| `Limiter`, `Failures` | [Shared limits](/docs/rate-limits/#replicas) | in the memory of the process |
| `Now` | The clock, for tests | `time.Now` |
| `HTTPClient` | For requests to OAuth providers | a client with a limit of 10 seconds |
