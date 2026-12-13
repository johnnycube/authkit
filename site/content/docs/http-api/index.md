---
title: HTTP API reference
linkTitle: HTTP API
description: Every endpoint authkit for Go mounts under /auth and /account, with request fields, answers and error codes, from its OpenAPI 3.1 file.
weight: 160
---
authkit serves the routes below on the host you mount it on. The page is made from the OpenAPI 3.1 file that the project
tests against its route table: [openapi.yaml](openapi.yaml). In the browser, use the [TypeScript
client](/docs/typescript-client/), which has a method for every endpoint.

## Rules for every request {#rules}

- Send cookies. In the browser that is `fetch(url, { credentials: "include" })`.
- Fetch the CSRF token with [`GET /auth/csrf`](#getcsrftoken) and send it as `X-CSRF-Token` with every `POST`, `PATCH`
  and `DELETE`. The token belongs to the cookie that the same answer sets.
- A request that a browser sends from a page has to come from `FRONTEND_ORIGIN` or from the API's own origin.
- Bodies are JSON, at most 64 KiB. A field the endpoint does not know is an error.

A call with `curl` against the service from [Getting started](/docs/getting-started/), which uses the cookie names for
development:

```sh
curl -s -c jar http://localhost:8080/auth/csrf
# {"csrf_token":"VmG4…"}
curl -s -b jar -c jar http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' -H 'X-CSRF-Token: VmG4…' \
  -d '{"email":"ada@example.org","password":"correct horse battery"}'
# {"status":"ok","user":{"id":"…","email":"ada@example.org", …}}
```

## Errors {#errors}

An error is `{"error": "<code>"}`. The tables below name the codes an endpoint has for itself. These can come from any
endpoint:

| Status | Code | Reason |
| --- | --- | --- |
| 400 | `invalid_request` | The body is not JSON or has an unknown field. |
| 403 | `csrf_failed` | `X-CSRF-Token` is missing or does not belong to the CSRF cookie. |
| 403 | `origin_forbidden` | The page that sent the request is not on `FRONTEND_ORIGIN`. |
| 404 | `not_found` | There is no such route or no such object. |
| 413 | `body_too_large` | The body is over `MaxBodyBytes`, 64 KiB by default. |
| 429 | `rate_limited` | A [rate limit](/docs/rate-limits/) or a delay applies. `Retry-After` has the seconds. |
| 500 | `internal` | The log of the service has the cause. |
| 503 | `server_busy` | All slots for password hashing are taken. `Retry-After` is 2. |

Endpoints under `/account` and `POST /auth/email/confirm` answer `401 unauthorized` without a session. Those that need
[sudo mode](/docs/sessions/#sudo) answer `403 reauth_required` when the last sign-in or re-authentication is more than
five minutes ago, or when the sign-in went through a provider that confirmed no new login.

{{% openapi %}}
