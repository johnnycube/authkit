---
title: Testing code behind authkit
linkTitle: Testing
seoTitle: Testing routes behind a sign-in
description: Test Go routes behind RequireUser with authkittest, which brings a mailer that records, a clock you set, a client that signs up, and fixtures.
weight: 140
---

The package `github.com/johnnycube/authkit/authkittest` helps you test a service that uses authkit. Your tests run
against the real handlers and a real Postgres, without a mail server and without waiting.

## An example

These tests belong to the service from [Getting started](/docs/getting-started/) and go next to its `main.go`:

```go {filename="notes_test.go"}
package main

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/johnnycube/authkit"
	"github.com/johnnycube/authkit/authkittest"
)

const frontend = "https://example.org"

type testEnv struct {
	pool   *pgxpool.Pool
	cfg    authkit.Config
	mailer *authkittest.Mailer
	clock  *authkittest.Clock
	auth   *authkit.Auth
	srv    *httptest.Server
}

// newTestEnv starts the service on an empty database. TEST_DATABASE_URL must not point to one you need.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS notes, authkit CASCADE"); err != nil {
		t.Fatal(err)
	}
	if err := authkit.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	migrations, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := authkit.MigrateFS(ctx, pool, "notes", migrations); err != nil {
		t.Fatal(err)
	}

	e := &testEnv{pool: pool, mailer: authkittest.NewMailer(), clock: authkittest.NewClock(time.Now())}
	e.cfg = authkit.Config{
		ProductName: "Example Notes", FrontendOrigin: frontend, PublicAPIURL: "https://api.example.org",
		MailFrom: "noreply@example.org", AltchaCost: 1, AltchaMaxCounter: 20, // a proof of work that costs nothing
		SessionKey: authkittest.Key(), CSRFKey: authkittest.Key(),
		TOTPEncryptionKey: authkittest.Key(), AltchaHMACKey: authkittest.Key(),
	}
	e.auth, err = authkit.New(e.cfg, authkit.Deps{Pool: pool, Mailer: e.mailer, Now: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	app := &app{pool: pool}
	mux := http.NewServeMux()
	e.auth.Mount(mux)
	mux.Handle("GET /notes", e.auth.RequireUser(http.HandlerFunc(app.listNotes)))
	mux.Handle("POST /notes", e.auth.RequireUser(http.HandlerFunc(app.addNote)))
	e.srv = httptest.NewTLSServer(mux) // TLS, because the cookies are Secure
	t.Cleanup(func() {
		e.srv.Close()
		_ = e.auth.Close(context.Background())
	})
	return e
}

// client stands in for a browser: it keeps cookies and sends the origin and the CSRF token.
func (e *testEnv) client(t *testing.T) *authkittest.Client {
	return authkittest.NewClient(t, e.srv.URL, frontend, e.srv.Client())
}

func TestNotesBelongToTheirUser(t *testing.T) {
	e := newTestEnv(t)
	ada, bob := e.client(t), e.client(t)
	for email, c := range map[string]*authkittest.Client{"ada@example.org": ada, "bob@example.org": bob} {
		c.SignUp(e.mailer, email, "correct horse battery", "en") // registers and confirms the address with the mailed link
		c.Login(email, "correct horse battery")
	}
	ada.Expect("POST", "/notes", map[string]string{"body": "Water the plants"}, http.StatusCreated, nil)

	var notes []string
	if bob.Expect("GET", "/notes", nil, http.StatusOK, &notes); len(notes) != 0 {
		t.Fatalf("bob sees %v", notes)
	}
	e.client(t).Expect("GET", "/notes", nil, http.StatusUnauthorized, nil)
}

func TestSessionExpires(t *testing.T) {
	e := newTestEnv(t)
	c := e.client(t)
	c.SignUp(e.mailer, "ada@example.org", "correct horse battery", "en")
	c.Login("ada@example.org", "correct horse battery")

	e.clock.Advance(31 * 24 * time.Hour)
	c.Expect("GET", "/notes", nil, http.StatusUnauthorized, nil)
}

func TestWithFixtures(t *testing.T) {
	e := newTestEnv(t)
	id := authkittest.CreateUser(t, e.pool, authkittest.User{Email: "ada@example.org"})
	cookie := authkittest.Session(t, e.pool, e.cfg.SessionKey, id, authkittest.SessionOptions{Now: e.clock.Now()})

	req := httptest.NewRequest("GET", "/notes", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
}
```

```sh
docker exec notes-db createdb -U notes notes_test
TEST_DATABASE_URL=postgres://notes:notes@127.0.0.1:5432/notes_test go test ./...
```

`AltchaCost: 1` and `AltchaMaxCounter: 20` keep the proof of work, which registration always needs, but make it take no
time. Set them in tests only.

Each `authkit.New` has its own counters for [rate limits](/docs/rate-limits/), so tests with their own instance do not
run into them together. Within one test, the eleventh registration in an hour is refused, because all clients come from
`127.0.0.1`.

## What is in the package

| Name | Use |
| --- | --- |
| `NewMailer()` | A mailer that keeps the messages. `Token(t, kind, to)` waits for a mail and returns the token from its link, `Link` the whole address. `Find`, `Count` and `Messages` look without waiting. `SetFailure(err)` makes delivery fail. |
| `NewClock(start)` | A clock for `Deps.Now` that moves only with `Advance` and `Set`. The fixed rate limits go by the real time. |
| `NewClient(t, baseURL, origin, base)` | An HTTP client with cookies, `Origin` and the CSRF token. `Expect` sends a request and checks the status. `SignUp`, `Login` and `Altcha` do the longer steps. `SignUp` sends the password with the token, as `POST /auth/verify` demands. |
| `CreateUser(t, pool, user)` | Inserts an account directly. This is faster than `SignUp`, but `OnUserCreated` does not run. |
| `Session(t, pool, key, userID, options)` | Opens a session and returns its cookie. Pass your `SessionKey`, and the time of your clock if you set one. |
| `Key()` | 32 random bytes |

[pkg.go.dev](https://pkg.go.dev/github.com/johnnycube/authkit/authkittest) has the signatures. Use the package instead
of SQL against the schema `authkit`, whose tables [may change](/docs/database/) in any release.

## Browser tests

For tests with Playwright or a similar tool, start the service with `DEV_INSECURE_COOKIES=true` and
`DEV_DISABLE_RATE_LIMITS=true`, and use a mailer that your test can read, for example Mailpit with `SMTP_TLS=none`.
Chromium has a virtual authenticator for [passkeys](/docs/passkeys/) in its DevTools protocol.
