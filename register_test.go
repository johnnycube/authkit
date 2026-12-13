package authkit

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/johnnycube/authkit/mail"
)

func TestRegisterVerifyLogin(t *testing.T) {
	e := newEnv(t)
	var created []User
	e.hooks.OnUserCreated = func(_ context.Context, _ pgxTx, u User) error { created = append(created, u); return nil }
	c := e.client()
	email := uniqueEmail()
	c.expect("POST", "/auth/register", map[string]string{"email": " " + strings.ToUpper(email), "password": testPassword, "language": "de", "altcha": c.altcha()}, http.StatusAccepted, nil)
	if len(created) != 1 || created[0].Email != email || created[0].Language != "de" {
		t.Fatalf("hook: %+v", created)
	}
	r := c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusForbidden, nil)
	if r.errCode() != "email_not_verified" {
		t.Fatalf("login before verify: %s", r.body)
	}
	m := e.waitMail(mail.KindVerifyEmail, email)
	if m.Language != "de" || m.From != "Example <noreply@example.test>" || !strings.Contains(m.Text, testOrigin+"/verify#token=") {
		t.Fatalf("mail: %+v", m)
	}
	tok := e.mailToken(mail.KindVerifyEmail, email)
	c.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}, http.StatusNoContent, nil)
	if r := c.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}, http.StatusBadRequest, nil); r.errCode() != "invalid_token" {
		t.Fatal("token reused")
	}
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	var lr loginResponse
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	if lr.Status != "ok" || lr.User.Email != email || !lr.User.EmailVerified || !lr.User.HasPassword || lr.User.SessionMethod != "password" || lr.User.ReauthenticatedUntil == nil {
		t.Fatalf("login: %+v", lr)
	}
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if !acct.HasPassword || acct.SessionMethod != "password" || acct.ReauthenticatedUntil == nil {
		t.Fatalf("account: %+v", acct)
	}
	var me User
	c.expect("GET", "/api/me", nil, http.StatusOK, &me)
	if me.Email != email {
		t.Fatalf("me: %+v", me)
	}
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	c.expect("GET", "/api/me", nil, http.StatusUnauthorized, nil)
}

func TestRegisterExistingAccountsAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := e.signup(c)
	r := c.expect("POST", "/auth/register", map[string]string{"email": email, "password": "another password", "altcha": c.altcha()}, http.StatusAccepted, nil)
	fresh := c.expect("POST", "/auth/register", map[string]string{"email": uniqueEmail(), "password": "another password", "altcha": c.altcha()}, http.StatusAccepted, nil)
	if string(r.body) != string(fresh.body) {
		t.Fatalf("responses differ: %s vs %s", r.body, fresh.body)
	}
	m := e.waitMail(mail.KindAccountExists, email)
	if !strings.Contains(m.Text, testOrigin+"/login") || m.Language != "de" {
		t.Fatalf("account exists mail: %s", m.Text)
	}
	// The old password still works: a register attempt never changes a verified account.
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
}

func TestReRegisterUnverifiedReplacesPassword(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := uniqueEmail()
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": "first password!", "altcha": c.altcha()}, http.StatusAccepted, nil)
	first := e.mailToken(mail.KindVerifyEmail, email)
	e.mailer.Reset()
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": testPassword, "language": "fr", "altcha": c.altcha()}, http.StatusAccepted, nil)
	second := e.mailToken(mail.KindVerifyEmail, email)
	c.expect("POST", "/auth/verify", map[string]string{"token": first, "password": testPassword}, http.StatusBadRequest, nil)
	c.expect("POST", "/auth/verify", map[string]string{"token": second, "password": testPassword}, http.StatusNoContent, nil)
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": "first password!"}, http.StatusUnauthorized, nil)
	var lr loginResponse
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	if lr.User.Language != "fr" {
		t.Fatalf("language %s", lr.User.Language)
	}
}

func TestRegisterValidation(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	cases := []struct {
		name string
		body any
		code string
	}{
		{"no altcha", map[string]string{"email": uniqueEmail(), "password": testPassword}, "altcha_required"},
		{"bad altcha", map[string]string{"email": uniqueEmail(), "password": testPassword, "altcha": "bm9wZQ=="}, "altcha_invalid"},
		{"bad email", map[string]string{"email": "not-an-email", "password": testPassword, "altcha": c.altcha()}, "invalid_email"},
		{"display name", map[string]string{"email": "Bob <bob@example.test>", "password": testPassword, "altcha": c.altcha()}, "invalid_email"},
		{"short password", map[string]string{"email": uniqueEmail(), "password": "short", "altcha": c.altcha()}, "weak_password"},
		{"long password", map[string]string{"email": uniqueEmail(), "password": strings.Repeat("x", 300), "altcha": c.altcha()}, "weak_password"},
		{"unknown field", `{"email":"a@b.test","nope":1}`, "invalid_request"},
		{"trailing data", `{"email":"a@b.test"} {}`, "invalid_request"},
		{"not json", `xx`, "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := c.do("POST", "/auth/register", tc.body)
			if r.errCode() != tc.code {
				t.Fatalf("got %d %s, want %s", r.StatusCode, r.body, tc.code)
			}
		})
	}
	big := `{"email":"` + strings.Repeat("a", 70<<10) + `"}`
	if r := c.do("POST", "/auth/register", big); r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("big body: %d", r.StatusCode)
	}
}

func TestAltchaReplayRejected(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	payload := c.altcha()
	c.expect("POST", "/auth/register", map[string]string{"email": uniqueEmail(), "password": testPassword, "altcha": payload}, http.StatusAccepted, nil)
	r := c.expect("POST", "/auth/register", map[string]string{"email": uniqueEmail(), "password": testPassword, "altcha": payload}, http.StatusForbidden, nil)
	if r.errCode() != "altcha_invalid" {
		t.Fatalf("replay: %s", r.body)
	}
}

func TestResendVerification(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := uniqueEmail()
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	e.waitMail(mail.KindVerifyEmail, email)
	c.expect("POST", "/auth/verify/resend", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/verify/resend", map[string]string{"email": uniqueEmail(), "altcha": c.altcha()}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/verify/resend", map[string]string{"email": "garbage", "altcha": c.altcha()}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/verify/resend", map[string]string{"email": email}, http.StatusForbidden, nil)
	e.drainMail()
	if n := e.mailer.Count(mail.KindVerifyEmail, email); n != 2 {
		t.Fatalf("verify mails %d", n)
	}
	c.expect("POST", "/auth/verify", map[string]string{"token": e.mailToken(mail.KindVerifyEmail, email), "password": testPassword}, http.StatusNoContent, nil)
	c.expect("POST", "/auth/verify/resend", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	e.drainMail()
	if n := e.mailer.Count(mail.KindVerifyEmail, email); n != 2 {
		t.Fatalf("verified account got another verify mail: %d", n)
	}
}

func TestVerifyTokenExpires(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := uniqueEmail()
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	tok := e.mailToken(mail.KindVerifyEmail, email)
	e.clock.Advance(25 * time.Hour)
	c.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}, http.StatusBadRequest, nil)
	c.expect("POST", "/auth/verify", map[string]string{"token": "short", "password": testPassword}, http.StatusBadRequest, nil)
}

func TestOnUserCreatedErrorRollsBack(t *testing.T) {
	e := newEnv(t)
	e.hooks.OnUserCreated = func(context.Context, pgxTx, User) error { return errors.New("project refused") }
	c := e.client()
	email := uniqueEmail()
	// The answer does not depend on the hook (it runs after the response); the account is not created.
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	if _, err := e.a.q.GetUserByEmail(context.Background(), email); err == nil {
		t.Fatal("user persisted despite hook error")
	}
	if !strings.Contains(e.logs.String(), "authkit: register") || e.mailer.Count(mail.KindVerifyEmail, email) != 0 {
		t.Fatal("hook failure not logged or mail sent anyway")
	}
}
