---
title: authkit
description: authkit for Go is a library that adds accounts to a net/http service, with passwords, passkeys, TOTP, OAuth and sessions stored in Postgres.

# The home page is laid out by layouts/home.html from these values. Strings are inline Markdown.

statement: authkit is a Go library that puts accounts and sign-in into your own service.
lead: >-
  Passwords, passkeys, TOTP, OAuth and OpenID Connect, sessions and account deletion as `net/http` handlers, with
  their data in your Postgres. There is no identity server to run beside it.
get: go get github.com/johnnycube/authkit@v{version}
name: >-
  The module is `github.com/johnnycube/authkit`. It has nothing to do with WorkOS AuthKit, 0xProject/AuthKit or other
  software of that name.

# The sign-in as a ledger. Recorded from authkit 0.1.1 on Postgres 19 with the production cookie names: the requests,
# the main statements on the database in their order, the difference in rows per table, and the Set-Cookie headers. Left
# out: the read of the user by ID, the same read with a lock before the session is stored, the reset of the counter of
# wrong codes, and the reads for the answer with the account.
#   methods: id, name, note; trips: request, answer, lines. A line has text, and in or out where a row is inserted or
#   deleted or a cookie is set or cleared; own: true where the password sign-in has no such entry; away: true for what
#   happens outside of the service.
ledger:
  title: One sign-in, entry by entry
  intro: >-
    What authkit does between the click and the open session, for an account that exists, in a browser without cookies.
    Rows and cookies that are created count as in, what is deleted counts as out.
  legend: marks an entry that the sign-in with a password does not have.
  source: >-
    Recorded from authkit 0.1.1 and Postgres 19: every request, every row and cookie that comes or goes, and the main
    reads and updates, in their order.
  methods:
    - id: password
      name: Password
      note: The account has no second factor, so one request signs in.
      trips:
        - request: GET /auth/csrf
          answer: "200"
          lines:
            - { text: "cookie `__Host-authkit_csrf`, and the CSRF token in the answer", in: 1 }
        - request: POST /auth/login
          answer: 200 ok
          lines:
            - { text: "`Origin` and `X-CSRF-Token` checked" }
            - { text: "rate limit `login-ip`: 30 in 5 minutes per client IP" }
            - { text: "`users` read by address, password compared with argon2id" }
            - { text: "`webauthn_credentials` read: no second factor" }
            - { text: "`sessions`: hash of the token, valid for 30 days", in: 1 }
            - { text: "`users`: `last_login_at` updated" }
            - { text: "cookie `__Host-authkit_session`", in: 1 }
    - id: totp
      name: Password and TOTP
      note: The password opens a pending sign-in for five minutes. The session starts only after the code.
      trips:
        - request: GET /auth/csrf
          answer: "200"
          lines:
            - { text: "cookie `__Host-authkit_csrf`, and the CSRF token in the answer", in: 1 }
        - request: POST /auth/login
          answer: 200 mfa_required
          lines:
            - { text: "`Origin` and `X-CSRF-Token` checked" }
            - { text: "rate limit `login-ip`: 30 in 5 minutes per client IP" }
            - { text: "`users` read by address, password compared with argon2id" }
            - { text: "`flows`: a pending sign-in, valid for 5 minutes", in: 1, own: true }
            - { text: "cookie `__Host-authkit_pending`", in: 1, own: true }
        - request: POST /auth/login/totp
          answer: 200 ok
          lines:
            - { text: "`Origin` and `X-CSRF-Token` checked" }
            - { text: "`flows.attempts` counted: this is 1 of 5", own: true }
            - { text: "code compared, its 30 seconds used up: `users.totp_last_step`", own: true }
            - { text: "`flows`: the pending sign-in", out: 1, own: true }
            - { text: "`sessions`: hash of the token, valid for 30 days", in: 1 }
            - { text: "`users`: `last_login_at` updated" }
            - { text: "cookie `__Host-authkit_session`", in: 1 }
            - { text: "cookie `__Host-authkit_pending`", out: 1, own: true }
    - id: passkey
      name: Passkey
      note: No address and no password is sent. The device checks the finger or the PIN, which counts as both factors.
      trips:
        - request: GET /auth/csrf
          answer: "200"
          lines:
            - { text: "cookie `__Host-authkit_csrf`, and the CSRF token in the answer", in: 1 }
        - request: POST /auth/passkey/begin
          answer: "200"
          lines:
            - { text: "`Origin` and `X-CSRF-Token` checked" }
            - { text: "rate limit `passkey-ip`: 30 in 5 minutes per client IP", own: true }
            - { text: "`flows`: the challenge, valid for 5 minutes", in: 1, own: true }
            - { text: "The browser asks for the passkey and signs the challenge.", away: true }
        - request: POST /auth/passkey/finish
          answer: 200 ok
          lines:
            - { text: "`Origin` and `X-CSRF-Token` checked" }
            - { text: "rate limit `passkey-ip`: 30 in 5 minutes per client IP", own: true }
            - { text: "`flows`: the challenge, deleted as it is read", out: 1, own: true }
            - { text: "signature checked with the key in `webauthn_credentials`", own: true }
            - { text: "`webauthn_credentials`: `last_used_at` updated", own: true }
            - { text: "`sessions`: hash of the token, valid for 30 days", in: 1 }
            - { text: "`users`: `last_login_at` updated" }
            - { text: "cookie `__Host-authkit_session`", in: 1 }
    - id: oauth
      name: OAuth
      note: An OpenID Connect provider named `google` that is linked to the account. The session starts in the callback.
      trips:
        - request: GET /auth/csrf
          answer: "200"
          lines:
            - { text: "cookie `__Host-authkit_csrf`, and the CSRF token in the answer", in: 1 }
        - request: POST /auth/oauth/google/start
          answer: "200"
          lines:
            - { text: "`Origin` and `X-CSRF-Token` checked" }
            - { text: "rate limit `passkey-ip`: 30 in 5 minutes per client IP", own: true }
            - { text: "`flows`: state, nonce, PKCE verifier, for 10 minutes", in: 1, own: true }
            - { text: "cookie `__Host-authkit_oauth`", in: 1, own: true }
            - { text: "The browser goes to the provider and comes back.", away: true }
        - request: GET /auth/oauth/google/callback
          answer: 303 ?status=ok
          lines:
            - { text: "cookie `__Host-authkit_oauth`", out: 1, own: true }
            - { text: "`flows`: deleted as it is read, state compared", out: 1, own: true }
            - { text: "code exchanged, ID token and nonce checked", own: true }
            - { text: "`oauth_identities` found by subject, `last_used_at` updated", own: true }
            - { text: "`webauthn_credentials` read: no second factor" }
            - { text: "`sessions`: hash of the token, valid for 30 days", in: 1 }
            - { text: "`users`: `last_login_at` updated" }
            - { text: "cookie `__Host-authkit_session`", in: 1 }
  balance: "What stays: one row in `authkit.sessions`, the CSRF and the session cookie"

code:
  title: The Go side of it
  text: >-
    These lines serve every request in the ledger. Your own routes sit on the same mux, and `RequireUser` lets only
    signed-in users through.
  source: |
    // pool is a *pgxpool.Pool. This creates or
    // updates the schema "authkit".
    if err := authkit.Migrate(ctx, pool); err != nil {
        return err
    }

    auth, err := authkit.New(cfg, authkit.Deps{
        Pool:   pool,
        Mailer: mailer,
    })
    if err != nil {
        return err
    }
    go func() { _ = auth.RunJobs(ctx) }()

    mux := http.NewServeMux()
    auth.Mount(mux) // /auth/* and /account/*
    mux.Handle("GET /notes",
        auth.RequireUser(http.HandlerFunc(listNotes)))

    handler := auth.CORS(auth.SecurityHeaders(mux))
  links:
    - { text: "The whole service, with Postgres and a login page", link: /docs/getting-started }
    - { text: "Every setting of `cfg`", link: /docs/configuration }

covers:
  title: What it covers
  rows:
    - term: Sign-in
      text: >-
        [Passwords](/docs/registration/), [passkeys](/docs/passkeys/) with or without a password before them,
        [TOTP and recovery codes](/docs/totp/), [OAuth 2.0 and OpenID Connect](/docs/oauth/) with a preset for GitHub.
    - term: Accounts
      text: >-
        Registration with a confirmed address, [password reset](/docs/passwords/),
        [email change](/docs/email-change/) that the old address can undo for seven days,
        [deletion](/docs/account-deletion/) after 14 days of grace, and a data export.
    - term: Sessions
      text: >-
        Random tokens in a `__Host-` cookie, stored as keyed hashes. The user sees
        [every session](/docs/sessions/) and can end it at once. No JWTs.
    - term: Abuse
      text: >-
        [Rate limits](/docs/rate-limits/) per client IP, a proof of work with ALTCHA after three failures, and a growing
        delay. Wrong passwords do not lock an account.
    - term: Mail
      text: >-
        Ten [messages](/docs/mail/) in nine languages, sent over SMTP or by a function of yours. You can replace any
        text and the layout.
    - term: Browser
      text: >-
        A [TypeScript client](/docs/typescript-client/) with one method per endpoint, generated from the
        [OpenAPI file](/docs/http-api/). You build the pages.
    - term: Tests
      text: >-
        A package for [your own tests](/docs/testing/): a mailer that records, a clock you set, a client that signs up.

border:
  title: What belongs to whom
  authkit:
    name: authkit
    items:
      - The Postgres schema `authkit` and its migrations
      - The routes `/auth/*` and `/account/*`
      - The cookies that start with `__Host-authkit_`
      - Password hashes, tokens, keys of passkeys, encrypted TOTP secrets
      - The text of the mails, until you replace it
  host:
    name: Your service
    items:
      - Your tables, which reference `authkit.users(id)`, and your routes
      - The HTTP server, TLS, health checks and metrics
      - The login, settings and mail-link pages of the frontend
      - Four secret keys and an SMTP account
      - Shared rate limits, when you run more than one replica

not:
  title: When to use something else
  items:
    - >-
      Several applications share one login, or others sign in through you. That takes an identity server such as
      Keycloak, ZITADEL or authentik. authkit is a library inside one service.
    - >-
      Your clients are native apps or scripts that expect bearer tokens. authkit knows only its session cookie and a
      CSRF header.
    - You need SAML, Sign in with Apple, Microsoft accounts of any tenant, or codes by SMS. None of them is supported.
    - You need roles, organizations or permissions. authkit says who the user is, not what the user may do.
    - Your database is not Postgres, or the frontend lives on another site than the API.

status:
  title: Where it stands
  text: >-
    The first public release is from November 2026, the current one is {version}. It needs Go 1.27 and Postgres 16 or
    newer. Until 1.0, a minor release may change the Go API or the HTTP contract. A patch does so only where a security
    fix needs it, as in 0.1.1. The changelog names every such change. [Stability and upgrades](/docs/upgrading/) says
    what counts as public, the [security model](/docs/security/) which threats are left to you.
---
