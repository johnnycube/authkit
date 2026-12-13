---
title: Docs
description: Documentation of authkit for Go, from a first service with Postgres to the reference of every setting, endpoint and limit.
weight: 1
sidebar:
  open: true
---

This is the documentation of authkit {{< version >}}, the Go module `github.com/johnnycube/authkit`. If you are new to
it, build the service in [Getting started](/docs/getting-started/) first: it has registration, sign-in and one protected
route, and every later page refers to it.

## Build

| Page | What is on it |
| --- | --- |
| [Getting started](/docs/getting-started/) | A Go service with Postgres and a small frontend, to copy and run |
| [TypeScript client](/docs/typescript-client/) | Install it, sign users in, call your own API with it |
| [Hooks and events](/docs/hooks/) | Run your code when an account changes, count events, read the audit log |
| [Mail](/docs/mail/) | SMTP, your own delivery, texts, languages and layout |
| [Testing](/docs/testing/) | Test routes behind `RequireUser` with `authkittest` |

## Features

| Page | What is on it |
| --- | --- |
| [Sessions and cookies](/docs/sessions/) | Lifetime, middleware, CSRF, CORS, sudo mode |
| [Registration](/docs/registration/) | Sign-up, confirming the address, why the answer is always the same |
| [Passwords](/docs/passwords/) | Rules, change and reset |
| [Email change](/docs/email-change/) | Changing the address, the page that confirms it, and how the old address takes it back |
| [Passkeys](/docs/passkeys/) | Sign-in without a password, or as second factor |
| [TOTP and recovery codes](/docs/totp/) | Codes from an authenticator app |
| [OAuth and OpenID Connect](/docs/oauth/) | Providers, linking, results, sudo mode |
| [Account deletion and export](/docs/account-deletion/) | The grace period, the purge, the data export |
| [Rate limits and ALTCHA](/docs/rate-limits/) | Every limit and delay, and how to share them between replicas |

## Run

| Page | What is on it |
| --- | --- |
| [Configuration](/docs/configuration/) | Every environment variable and every field of `Config` |
| [Database and migrations](/docs/database/) | Who owns which schema, what is in the tables |
| [Running in production](/docs/production/) | Hosts, proxies, replicas, memory, keys, shutdown |
| [Security model](/docs/security/) | What authkit stops and what it leaves to you |
| [Troubleshooting](/docs/troubleshooting/) | Messages and what to do about them |
| [Stability and upgrades](/docs/upgrading/) | What may change between releases, and what to do for 0.1.1 |

## Reference

The [HTTP API reference](/docs/http-api/) lists every endpoint. The exported Go symbols, with runnable examples, are on
[pkg.go.dev](https://pkg.go.dev/github.com/johnnycube/authkit). The reasons behind the larger choices are in the
[decision records](https://github.com/johnnycube/authkit/tree/main/docs/adr) in the repository.
