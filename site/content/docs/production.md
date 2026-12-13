---
title: Running authkit in production
linkTitle: Running in production
seoTitle: Running in production
description: "What a Go service with authkit needs on a server: hosts on one site, TLS, trusted proxies, memory for hashing, keys, backups and a clean shutdown."
weight: 180
---

authkit is part of your service, so you deploy it with your service. This page has what differs from the setup in
[Getting started](/docs/getting-started/).

## Checklist

1. `FRONTEND_ORIGIN` and `PUBLIC_API_URL` are `https` addresses on the same site.
2. `DEV_INSECURE_COOKIES` and `DEV_DISABLE_RATE_LIMITS` are not set.
3. Four different keys are in your secret store, and in a backup.
4. `TRUSTED_PROXY_CIDRS` has your proxies.
5. `WEBAUTHN_RP_ID` is decided, before the first user adds a passkey.
6. `auth.RunJobs` runs.
7. With more than one replica, the [rate limits are shared](/docs/rate-limits/#replicas).
8. The frontend has a content security policy.

## Hosts {#hosts}

The frontend and the API need the same site, that is the same scheme and the same registrable domain:

| Frontend | API | Works |
| --- | --- | --- |
| `https://example.org` | `https://api.example.org` | yes |
| `https://app.example.org` | `https://api.example.org` | yes |
| `https://example.org` | `https://example.org`, with `/auth/`, `/account` and `/account/` sent to the service | yes |
| `https://example.org` | `https://example.net` | no, the browser does not send the cookies |
| `https://notes.github.io` | any other host | no, `github.io` counts as a suffix like `.org` |

There is one frontend origin. If the site answers at `example.org` and at `www.example.org`, redirect one to the other.

The session cookie belongs to the host of the API alone. A server that renders pages at `example.org` does not receive
it when the API is at `api.example.org`, so the account is loaded in the browser, or both share a host.

## TLS and proxies {#proxies}

Terminate TLS at your proxy or in the Go server. authkit does not look at how a request arrived. It marks its cookies
`Secure` and sends HSTS for a year with `includeSubDomains`, which covers the host of the API and the names below it.

The client's IP address decides about [rate limits](/docs/rate-limits/). Behind a proxy, every connection comes from the
proxy. Tell authkit which addresses these are:

```sh
TRUSTED_PROXY_CIDRS=192.0.2.10/32,2001:db8:1::/64
```

If a request comes from one of them, authkit reads `X-Forwarded-For` from the right and takes the first address that is
not in the list. Other headers are not used. List all your proxies and nothing else:

- Too few, and all users share the limit of one address. Soon everybody gets `429`.
- Too many, and a client inside the list can write any address into the header and escape the limits.

## Replicas

Sessions, pending sign-ins, links, wrong TOTP codes and used ALTCHA challenges are in Postgres, so any replica can
answer any request. Sticky sessions are not needed. The other counters are [per process](/docs/rate-limits/#replicas).

A new release only adds to the schema, so old and new replicas can run side by side during a rollout. [Stability and
upgrades](/docs/upgrading/) has the rules, and [what is different with 0.1.1](/docs/upgrading/#v0-1-1).

## Memory and CPU {#memory}

Each password hash takes 19 MiB while it is computed. With the default of four at a time, plan 76 MiB on top of what
your service needs, per replica. Raise `MaxConcurrentHashes` together with the memory limit when the
[event](/docs/hooks/#audit) `hash_busy` turns up.

## Keys {#keys}

There is one key for each purpose, and no way to have an old and a new one at the same time. Replacing a key takes
effect at the next start:

| Key | What stops working |
| --- | --- |
| `SESSION_KEY` | All sessions, all links in mails that are under way, pending sign-ins, and **all recovery codes**. Users sign in again. Those with TOTP should create new recovery codes. |
| `CSRF_KEY` | Open pages get `403 csrf_failed` once. The TypeScript client fetches a new token and repeats the request. |
| `TOTP_ENCRYPTION_KEY` | All TOTP secrets. Sign-in with a code answers `500`. Users get in with a recovery code, turn TOTP off and on again, and those without a code or a passkey are locked out. |
| `ALTCHA_HMAC_KEY` | Challenges that are being solved. The next try works. |

Replace `SESSION_KEY` if the database and the key may have leaked together. Do not replace `TOTP_ENCRYPTION_KEY` without
a plan for the users who have TOTP.

## Backups

A backup of the database is enough to restore all accounts if you also have the keys. Keep the two apart: a dump without
keys [has no usable sessions, links or TOTP secrets](/docs/security/#database). The password hashes in it can still be
attacked offline.

After a restore, sessions that were ended since the backup are open again. Run `DELETE FROM authkit.sessions` or replace
`SESSION_KEY` if that matters. Accounts that were deleted since are back as well.

## Shutdown

Stop the HTTP server first and authkit second:

```go
shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
return errors.Join(srv.Shutdown(shutdownCtx), auth.Close(shutdownCtx))
```

Registration, reset requests, email changes and mails go on after their answer was sent. `Close` waits for them. Without
it, a user who registered a moment before the restart has no account and no mail.

## Health and metrics

authkit has no endpoints for either. For a health check, ping the pool in a handler of yours. For metrics, count in the
[observer](/docs/hooks/#observer). Useful to watch: `login_failed`, `rate_limited`, `hash_busy`, failed mails, and
`JobReport.PurgeFailed`.
