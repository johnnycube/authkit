---
title: Rate limits and ALTCHA
linkTitle: Rate limits and ALTCHA
description: Every rate limit, delay and proof of work in authkit for Go, with its numbers, and how to share the counters between several replicas.
weight: 120
---

authkit slows attackers down in three ways: fixed limits per client IP, a proof of work after failures, and a delay that
doubles. Wrong passwords never lock an account, because anybody could then shut out its owner by typing them.

## Fixed limits

Each limit allows a number of requests in a window. The window starts with the first request, and when it is over the
full number is available again. Beyond the limit the answer is `429 rate_limited`, and `Retry-After` has the seconds
until then.

| Rule | Limit | Counted per | Applies to |
| --- | --- | --- | --- |
| `login-ip` | 30 in 5 minutes | client IP | Sign-in with a password |
| `register-ip` | 10 an hour | client IP | Registration |
| `mail-ip` | 10 an hour | client IP | "Send the link again" and "forgot password" together |
| `mail-account` | 3 an hour | address, for each of the two requests on its own | The same two. Counted only after the proof of work was accepted. |
| `mail-account` | 3 an hour | user | Email change |
| `token-ip` | 30 in 5 minutes | client IP | The links from mails |
| `verify` | 10 in 5 minutes | user | Passwords sent with a [verification link](/docs/registration/#the-link). Counted only for a valid link. |
| `factor` | 10 in 5 minutes | user | Re-authentication, password change, confirming TOTP |
| `passkey-ip` | 30 in 5 minutes | client IP | Passkey sign-in (both requests), start of OAuth, ALTCHA challenges |

An IPv6 client is counted by its /64 network, since one subscriber usually has all of it. The numbers are not
configurable. A [limiter of your own](#replicas) sees each rule and can apply others.

Registration has no limit per address, only the one per client IP.

The limit per address counts after the proof of work, so nobody can use it up for free and keep the owner of an address
from getting mail. Somebody who solves three can still use up the resets of an hour, but the latest of those mails gives
the owner a link that works.

The client IP is only right if authkit knows your [proxies](/docs/production/#proxies). If it does not, all users share
one limit.

## Failed sign-ins

Failures with a wrong address or password are counted per address and per client IP, and forgotten after 15 minutes
without another one.

- After three failures for the address or the IP (`AltchaFailures`), every attempt needs a proof of work. The third
  `401` says `altcha_required: true`. An attempt without it gets `403 altcha_required`.
- After three failures from the IP, that IP also has to wait between attempts: one second after the third failure, then
  two, four and so on up to five minutes. An attempt that comes too early gets `429`.

A successful sign-in clears the count of the address, not the one of the IP. The delay belongs to the IP alone, so a
user whose address is under attack from elsewhere has to solve a proof of work but does not wait.

Wrong TOTP and recovery codes have a [counter of their own](/docs/totp/#failures), per account and in Postgres.

## Proof of work with ALTCHA {#altcha}

[ALTCHA](https://altcha.org) makes the browser compute something before authkit does the work of a request. It needs no
third party and shows no pictures to solve. Registration, "send the link again" and "forgot password" always need it.

1. `GET /auth/altcha` returns a signed challenge. It is valid for ten minutes.
2. The browser tries numbers until it finds the right one. Each try takes `AltchaCost` rounds of PBKDF2 with SHA-256,
   5000 by default. The number is between `AltchaMaxCounter / 2` and `AltchaMaxCounter`, by default between 5000 and
   10000.
3. The result goes into the field `altcha` of the request. It is valid once: used challenges are kept in
   `authkit.altcha_used` until they expire.

`auth.solveAltcha()` in the [TypeScript client](/docs/typescript-client/#altcha) does this. With the defaults, 15 runs
on a laptop with an AMD Ryzen 7 7840U and Chromium 158 took between 3 and 7 seconds each, 5 in the middle, while other
programs were running. Slower devices take longer. Try it on a phone, and lower `AltchaMaxCounter` if users wait too
long. A proof of work makes mass requests more expensive. It does not tell people from programs.

## Several replicas {#replicas}

The fixed limits and the counter of failed sign-ins are in the memory of the process. With three replicas, an attacker
gets up to three times the attempts, and a restart sets everything to zero. Everything else that has to be shared is in
Postgres: sessions, pending sign-ins, the counter for wrong codes, and used challenges.

To share the limits, implement the two interfaces of
[`ratelimit`](https://pkg.go.dev/github.com/johnnycube/authkit/ratelimit) and pass them in `Deps`. This limiter counts
in fixed windows in Postgres:

```go {filename="limiter.go"}
package main

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/johnnycube/authkit/ratelimit"
)

// Needs: CREATE UNLOGGED TABLE app.limits (key text, window_start timestamptz, n bigint, PRIMARY KEY (key, window_start));
type pgLimiter struct{ pool *pgxpool.Pool }

var _ ratelimit.Limiter = pgLimiter{}

func (l pgLimiter) Allow(ctx context.Context, rule ratelimit.Rule, key string) (bool, time.Duration, error) {
	start := time.Now().Truncate(rule.Interval)
	var n uint64
	err := l.pool.QueryRow(ctx, `
		INSERT INTO app.limits (key, window_start, n) VALUES ($1, $2, 1)
		ON CONFLICT (key, window_start) DO UPDATE SET n = limits.n + 1
		RETURNING n`, rule.Name+"/"+key, start).Scan(&n)
	if err != nil {
		return false, 0, err // the request answers 500
	}
	return n <= rule.Tokens, time.Until(start.Add(rule.Interval)), nil
}
```

Delete old windows from time to time. `ratelimit.FailureCounter` has three methods: `Add` records a failure, `Get`
returns how many there were in the window and when the last one was, `Reset` forgets them. Pass it as `Deps.Failures`.

An error from `Allow` or `Get` refuses the request with `500`, so a limiter that is down stops sign-in. Errors from
`Add` and `Reset` are dropped without a line in the log: if only writing fails, wrong passwords are no longer counted.

## Turn them off for browser tests

`DEV_DISABLE_RATE_LIMITS=true` removes the fixed limits, the delay and the proof of work after failed sign-ins. It works
only together with `DEV_INSECURE_COOKIES=true`. Registration and "forgot password" still need their proof of work, and
wrong codes are still counted.
