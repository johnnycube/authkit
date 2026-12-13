package authkit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/johnnycube/authkit/mail"
)

func TestObserver(t *testing.T) {
	var mu sync.Mutex
	events, mails := map[string]int{}, map[mail.Kind]int{}
	var jobs []JobReport
	e := newEnv(t, func(_ *Config, d *Deps) {
		d.Observer = Observer{
			Event: func(_ context.Context, ev string) { mu.Lock(); events[ev]++; mu.Unlock() },
			Mail:  func(_ context.Context, k mail.Kind, err error) { mu.Lock(); mails[k]++; mu.Unlock() },
			Jobs:  func(_ context.Context, rep JobReport, err error) { mu.Lock(); jobs = append(jobs, rep); mu.Unlock() },
		}
	})
	e.loggedIn()
	if _, err := e.a.RunJobsOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.drainMail()
	mu.Lock()
	defer mu.Unlock()
	if events["login"] != 1 || events["user_registered"] != 1 || mails[mail.KindVerifyEmail] != 1 || len(jobs) != 1 {
		t.Fatalf("events %v mails %v jobs %v", events, mails, jobs)
	}
}

func TestDevInsecureCookiesAndHandler(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.DevInsecureCookies = true })
	srv := httptest.NewServer(e.a.SecurityHeaders(e.a.Handler()))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/auth/csrf")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.Header.Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS in dev mode")
	}
	ck := res.Cookies()
	if len(ck) != 1 || ck[0].Name != "authkit_csrf" || ck[0].Secure {
		t.Fatalf("cookies %+v", ck)
	}
}

func TestPendingEdgeCases(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	enableTOTP(t, e, c)
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	if r := c.expect("POST", "/auth/login/passkey/begin", nil, http.StatusBadRequest, nil); r.errCode() != "no_passkeys" {
		t.Fatalf("got %s", r.body)
	}
	// A pending MFA login cannot be used to restore.
	c.expect("POST", "/auth/login/restore", nil, http.StatusUnauthorized, nil)
	// A failing pending store fails the login closed.
	if _, err := e.pool.Exec(context.Background(), "DROP TABLE authkit.flows CASCADE"); err != nil {
		t.Fatal(err)
	}
	other := e.client()
	other.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusInternalServerError, nil)
}

func TestTokenEndpointsRejectBadTokens(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	for _, path := range []string{"/auth/email/confirm", "/auth/email/revert", "/auth/deletion/cancel", "/auth/password/reset/confirm"} {
		body := map[string]string{"token": strings.Repeat("A", 43)}
		if strings.HasSuffix(path, "confirm") && strings.Contains(path, "password") {
			body["password"] = testPassword
		}
		if r := c.expect("POST", path, body, http.StatusBadRequest, nil); r.errCode() != "invalid_token" {
			t.Fatalf("%s: %s", path, r.body)
		}
	}
	e.client().expect("PATCH", "/account", "{", http.StatusUnauthorized, nil)
	c.expect("PATCH", "/account", "{", http.StatusBadRequest, nil)
}

func TestEmailRevertConflict(t *testing.T) {
	e := newEnv(t)
	c, oldEmail := e.loggedIn()
	newEmail := uniqueEmail()
	c.expect("POST", "/account/email", map[string]string{"email": newEmail}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/email/confirm", map[string]string{"token": e.mailToken(mail.KindEmailChangeVerify, newEmail)}, http.StatusNoContent, nil)
	revert := e.mailToken(mail.KindEmailChangeNotice, oldEmail)
	// Someone takes the old address in the meantime and confirms it.
	r := e.client()
	r.register(oldEmail, testPassword)
	r.expect("POST", "/auth/verify", map[string]string{"token": e.mailToken(mail.KindVerifyEmail, oldEmail), "password": testPassword}, http.StatusNoContent, nil)
	for range 2 { // the link is not used up
		r.expect("POST", "/auth/email/revert", map[string]string{"token": revert}, http.StatusConflict, nil)
	}
}

func TestResetTokenBoundToEmail(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	c.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	reset := e.mailToken(mail.KindPasswordReset, email)
	newEmail := uniqueEmail()
	c.expect("POST", "/account/email", map[string]string{"email": newEmail}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/email/confirm", map[string]string{"token": e.mailToken(mail.KindEmailChangeVerify, newEmail)}, http.StatusNoContent, nil)
	// A reset link sent to the old address no longer works after the address changed.
	c.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": reset, "password": "brand new password"}, http.StatusBadRequest, nil)
}
