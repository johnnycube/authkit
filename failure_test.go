package authkit

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/johnnycube/authkit/internal/db"
)

type failCase struct {
	method, path string
	body         any
}

// TestStorageFailures drops a table in the test's own database and checks that every affected endpoint fails closed with 500.
func TestStorageFailures(t *testing.T) {
	groups := map[string][]failCase{
		"webauthn_credentials": {
			{"GET", "/account", nil}, {"GET", "/account/passkeys", nil}, {"POST", "/account/passkeys/begin", nil},
			{"POST", "/account/reauth/passkey/begin", nil}, {"GET", "/account/export", nil},
			{"PATCH", "/account/passkeys/00000000-0000-0000-0000-000000000001", map[string]string{"name": "x"}},
			{"DELETE", "/account/passkeys/00000000-0000-0000-0000-000000000001", nil},
		},
		"oauth_identities": {
			{"GET", "/account/identities", nil}, {"DELETE", "/account/identities/00000000-0000-0000-0000-000000000001", nil},
		},
		"recovery_codes": {
			{"GET", "/account", nil}, {"DELETE", "/account/totp", nil},
		},
		"email_tokens": {
			{"POST", "/account/email", map[string]string{"email": "new@example.test"}}, {"POST", "/account/deletion", nil},
			{"POST", "/auth/verify", map[string]string{"token": strings.Repeat("A", 43), "password": testPassword}},
		},
		"flows": {
			{"POST", "/auth/passkey/begin", nil}, {"POST", "/account/passkeys/begin", nil},
		},
		"altcha_used": {
			{"POST", "/auth/register", nil},
		},
	}
	for table, cases := range groups {
		t.Run(table, func(t *testing.T) {
			e := newEnv(t)
			c, _ := e.loggedIn()
			if _, err := e.pool.Exec(context.Background(), "DROP TABLE authkit."+table+" CASCADE"); err != nil {
				t.Fatal(err)
			}
			for _, fc := range cases {
				body := fc.body
				if fc.path == "/auth/register" {
					body = map[string]string{"email": uniqueEmail(), "password": testPassword, "altcha": c.altcha()}
				}
				if r := c.do(fc.method, fc.path, body); r.StatusCode != http.StatusInternalServerError || r.errCode() != "internal" {
					t.Errorf("%s %s: %d %s", fc.method, fc.path, r.StatusCode, r.body)
				}
			}
			if !strings.Contains(e.logs.String(), "authkit: internal error") {
				t.Error("error not logged")
			}
		})
	}
}

func TestSessionStoreFailure(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	e.pool.Close()
	for _, fc := range []failCase{
		{"GET", "/account", nil}, {"GET", "/api/maybe", nil}, {"POST", "/auth/logout", nil},
		{"POST", "/auth/login", map[string]string{"email": email, "password": testPassword}},
		{"POST", "/auth/password/reset", map[string]string{"email": email}},
	} {
		if r := c.do(fc.method, fc.path, fc.body); r.StatusCode < 403 {
			t.Errorf("%s %s: %d", fc.method, fc.path, r.StatusCode)
		}
	}
	if _, err := e.a.RunJobsOnce(context.Background()); err == nil {
		t.Error("jobs ran without a database")
	}
}

func TestMailerFailureIsLogged(t *testing.T) {
	e := newEnv(t)
	e.mailer.SetFailure(errors.New("smtp down"))
	c := e.client()
	c.expect("POST", "/auth/register", map[string]string{"email": uniqueEmail(), "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	e.drainMail()
	if !strings.Contains(e.logs.String(), "authkit: send mail") {
		t.Fatal("mail failure not logged")
	}
}

func TestMigrateDownAndUp(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := db.MigrateDown(ctx, e.pool); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'authkit' AND table_name = 'users'").Scan(&n)
	if n != 0 {
		t.Fatal("users table survived down migration")
	}
	if err := Migrate(ctx, e.pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, e.pool); err != nil {
		t.Fatalf("second up: %v", err)
	}
}

func TestCloseTimesOut(t *testing.T) {
	e := newEnv(t)
	block := make(chan struct{})
	e.a.mailer = mailerFunc(func() { <-block })
	e.a.sendMail("verify_email", [16]byte{}, "en", "x@example.test", mailData())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := e.a.Close(ctx); err == nil {
		t.Fatal("Close ignored the deadline")
	}
	close(block)
}
