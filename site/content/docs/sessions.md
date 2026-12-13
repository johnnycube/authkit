---
title: Sessions and cookies in authkit
linkTitle: Sessions and cookies
seoTitle: Sessions, cookies, CSRF and sudo mode
description: How long an authkit session lasts, which cookies it uses, how RequireUser, CSRF and CORS protect your Go routes, and what sudo mode asks for.
weight: 30
---

authkit keeps sessions in Postgres. The browser holds a random token in a cookie, the table `authkit.sessions` holds a
keyed hash of it, and every request looks the session up. Ending a session therefore works at once. There are no JWTs,
and nothing about the user is in the cookie.

## Lifetime

| Event | Effect |
| --- | --- |
| Sign-in | A new session, valid for 30 days. A session this browser had before ends. |
| A request, at most once a minute | The 30 days start again (`SessionTTL`). |
| 90 days after the sign-in | The session ends, however active it was (`SessionMaxAge`). |
| Sign-out | This session ends. |
| `POST /account/logout-all` | Every session ends, this one included, and a pending email change is void. |
| [Password change](/docs/passwords/) | Every other session ends. This one stays. |
| [Password reset](/docs/passwords/#reset), [email revert](/docs/email-change/#revert), deletion request | Every session ends. |

Expired rows are deleted by the [hourly jobs](/docs/database/#jobs).

### Requests under way {#overtaken}

A request can be under way while the owner resets or changes the password, signs out everywhere, undoes an email change
or asks for the deletion. It must not undo that, so it fails: a sign-in, a password change, or adding a passkey or TOTP
answers `401`, as if the password were wrong or the session gone. A sign-in through a provider, or linking one, ends
with `?error=state_invalid`.

## Cookies

| Name | Purpose | Lifetime |
| --- | --- | --- |
| `__Host-authkit_session` | The session | 30 days, renewed with the session |
| `__Host-authkit_csrf` | The value the CSRF token is made from | 1 year |
| `__Host-authkit_pending` | A sign-in that waits for its second factor, or for the decision to keep an account | 5 minutes (`PendingTTL`) |
| `__Host-authkit_oauth` | A sign-in that is at an OAuth provider | 10 minutes |

All of them are `HttpOnly`, `Secure`, `SameSite=Lax` and have `Path=/`. The prefix `__Host-` makes browsers refuse a
cookie of that name from another host, such as a sibling subdomain. With `DEV_INSECURE_COOKIES` the prefix and `Secure`
are left out, for plain HTTP on your own machine.

`SameSite=Lax` means that the frontend and the API have to be on the same site, for example `https://example.org` and
`https://api.example.org`. With `example.org` and `example.net` the browser does not send the cookie.

## Protect your routes

`RequireUser` wraps any `http.Handler`. Without a valid session it answers `401 {"error":"unauthorized"}`. On methods
other than `GET`, `HEAD` and `OPTIONS` it also checks the origin and the CSRF token. `OptionalUser` does the same checks
and lets visitors without a session through.

```go
mux := http.NewServeMux()
auth.Mount(mux)

mux.Handle("GET /notes", auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	user, _ := authkit.UserFromContext(r.Context())
	fmt.Fprintln(w, "notes of", user.ID) // scope every query to user.ID
})))

mux.Handle("GET /welcome", auth.OptionalUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if user, ok := authkit.UserFromContext(r.Context()); ok {
		fmt.Fprintln(w, "Hello", user.Email)
		return
	}
	fmt.Fprintln(w, "Hello")
})))

handler := auth.CORS(auth.SecurityHeaders(mux))
```

`User` has the ID, the address, whether it is confirmed, the language and the creation time. The ID never changes, the
address can. Reference the ID in your tables.

A handler that changes data must not use `GET`: the CSRF check does not run there.

The other pieces of middleware:

| Function | What it does |
| --- | --- |
| `auth.Protect(h)` | Origin and CSRF check without a session, for example for a public form |
| `auth.CORS(h)` | Lets `FRONTEND_ORIGIN` call with cookies. Wrap the whole mux, so that it also answers preflight requests. |
| `auth.SecurityHeaders(h)` | `Cache-Control: no-store`, `nosniff`, HSTS and a content security policy that allows nothing |
| `auth.ClientIP(r)` | The client's address, from `X-Forwarded-For` if the peer is a [trusted proxy](/docs/production/#proxies) |

authkit sets the security headers on its own routes. Wrap your mux in them only if it serves an API: the policy
`default-src 'none'` stops HTML pages from loading their scripts and styles.

`auth.CORS` allows the request headers `Content-Type`, `X-CSRF-Token`, `Connect-Protocol-Version` and
`Connect-Timeout-Ms`. If your frontend sends others, use a CORS middleware of your own with the same origin and
`credentials`.

## CSRF and origin

Two checks run before a request may change something.

1. Go's `http.CrossOriginProtection` reads the headers `Sec-Fetch-Site` and `Origin`. A page on an origin other than
   `FRONTEND_ORIGIN` or the API's own gets `403 origin_forbidden`. A request without these headers passes, because it
   does not come from a current browser.
2. `X-CSRF-Token` has to match the CSRF cookie, or the answer is `403 csrf_failed`. The token is an HMAC of the cookie's
   value with `CSRF_KEY`, and [`GET /auth/csrf`](/docs/http-api/#getcsrftoken) returns it.

The [TypeScript client](/docs/typescript-client/) does the second part for you, also for your own routes.

## Sudo mode {#sudo}

Some calls need a sign-in or a re-authentication within the last five minutes (`ReauthWindow`). Otherwise they answer
`403 reauth_required`:

- changing the address, requesting the deletion, exporting the data
- adding and removing passkeys
- turning TOTP on or off, creating new recovery codes
- linking and unlinking OAuth providers
- setting a first password on an account that has none

A sign-in with a password or a passkey opens sudo mode, and so does a second factor. A sign-in through an OAuth provider
does so only if the provider confirms that the user logged in there for it, which is [usually not the
case](/docs/oauth/#sudo).

To re-authenticate, the user enters the password, a TOTP code or a recovery code, which the page sends with `POST
/account/reauth`, or uses a passkey. One of them is enough: the password alone opens sudo mode on an account with TOTP.

For an account that has none of these, `auth.reauthWithOAuth(name)` sends the browser to a linked provider and back to
your [page for OAuth results](/docs/oauth/#results). That works with OpenID Connect providers that confirm a new login,
and not with GitHub or Google. The user then sets a password with "forgot password" and [signs in with
it](/docs/oauth/#sudo).

A password change needs the current password instead. Renaming a passkey, changing the language and ending sessions need
only the session.

Your own routes can ask for the same. `GET /account` has `reauthenticated_until` while sudo mode is open, but the Go API
has no function for it in this version.

## Show the user's sessions

`GET /account/sessions` lists them with the method of the sign-in, the user agent, and when they were last used. The
current one has `current: true`. `DELETE /account/sessions/{id}` ends one.

```ts
import { auth } from "./auth";

for (const s of await auth.listSessions()) {
  console.log(s.user_agent, s.last_seen_at, s.current ? "this browser" : "");
  if (!s.current) await auth.revokeSession(s.id);
}
```

authkit does not store IP addresses with a session.
