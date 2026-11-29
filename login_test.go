package authkit

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestLoginFailuresRequireAltcha(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := e.signup(c)
	var f loginFailure
	for i := range 3 {
		c.expect("POST", "/auth/login", map[string]string{"email": email, "password": "wrong password"}, http.StatusUnauthorized, &f)
		if f.AltchaRequired != (i == 2) {
			t.Fatalf("attempt %d: altcha_required=%v", i, f.AltchaRequired)
		}
	}
	// The IP waits a second after the third failure.
	if r := c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusTooManyRequests, nil); r.Header.Get("Retry-After") != "1" {
		t.Fatalf("backoff retry-after %q", r.Header.Get("Retry-After"))
	}
	e.clock.Advance(time.Second)
	r := c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusForbidden, nil)
	if r.errCode() != "altcha_required" {
		t.Fatalf("got %s", r.body)
	}
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword, "altcha": c.altcha()}, http.StatusOK, nil)
	// Unknown accounts behave the same, so failures do not reveal which emails exist.
	ghost := uniqueEmail()
	for range 3 {
		e.clock.Advance(maxLoginBackoff)
		c.expect("POST", "/auth/login", map[string]string{"email": ghost, "password": "wrong password", "altcha": c.altcha()}, http.StatusUnauthorized, &f)
	}
	if !f.AltchaRequired {
		t.Fatal("unknown account did not escalate to ALTCHA")
	}
	e.clock.Advance(maxLoginBackoff)
	c.expect("POST", "/auth/login", map[string]string{"email": "not an email", "password": "x", "altcha": c.altcha()}, http.StatusUnauthorized, nil)
	if !strings.Contains(e.logs.String(), `"event":"login_failed"`) || strings.Contains(e.logs.String(), email) {
		t.Fatal("audit log missing or leaking the email")
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.AltchaFailures = 1000 })
	c := e.client()
	email := uniqueEmail()
	var r resp
	for range ruleLoginIP.Tokens + 1 {
		r = c.do("POST", "/auth/login", map[string]string{"email": email, "password": "wrong password"})
	}
	if r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") == "" {
		t.Fatalf("status %d", r.StatusCode)
	}
}

func TestTOTPLoginAndRecoveryCodes(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	secret, codes := enableTOTP(t, e, c)
	if len(codes) != 10 {
		t.Fatalf("codes %d", len(codes))
	}
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)

	var lr loginResponse
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	if lr.Status != "mfa_required" || strings.Join(lr.Methods, ",") != "totp,recovery_code" {
		t.Fatalf("login: %+v", lr)
	}
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil)
	e.clock.Advance(30 * time.Second)
	code := totpCode(t, e, secret)
	c.expect("POST", "/auth/login/totp", map[string]string{"code": code}, http.StatusOK, &lr)
	if lr.Status != "ok" {
		t.Fatalf("totp: %+v", lr)
	}
	c.expect("GET", "/account", nil, http.StatusOK, nil)
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)

	// The same code is never accepted twice.
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	c.expect("POST", "/auth/login/totp", map[string]string{"code": code}, http.StatusUnauthorized, nil)
	c.expect("POST", "/auth/login/totp", map[string]string{"recovery_code": strings.ToUpper(codes[0])}, http.StatusOK, &lr)
	if lr.Status != "ok" {
		t.Fatalf("recovery: %+v", lr)
	}
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	c.expect("POST", "/auth/login/totp", map[string]string{"recovery_code": codes[0]}, http.StatusUnauthorized, nil)
	c.expect("POST", "/auth/login/totp", map[string]string{"recovery_code": "short"}, http.StatusUnauthorized, nil)
	var acct accountResponse
	c.expect("POST", "/auth/login/totp", map[string]string{"recovery_code": codes[1]}, http.StatusOK, nil)
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.RecoveryCodesLeft != 8 || !acct.TOTPEnabled {
		t.Fatalf("account %+v", acct)
	}
}

func TestPendingLoginLimitsAttempts(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	enableTOTP(t, e, c)
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	for range maxFactorAttempts {
		c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil)
	}
	r := c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil)
	if r.errCode() != "pending_expired" {
		t.Fatalf("got %s", r.body)
	}
	c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil)
	// A pending login also expires.
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	e.clock.Advance(6 * time.Minute)
	if r := c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil); r.errCode() != "pending_expired" {
		t.Fatalf("got %s", r.body)
	}
	if r := e.client().expect("POST", "/auth/login/restore", nil, http.StatusUnauthorized, nil); r.errCode() != "pending_expired" {
		t.Fatalf("restore without pending: %s", r.body)
	}
}

func TestTOTPManagement(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	c.expect("POST", "/account/totp/confirm", map[string]string{"code": "123456"}, http.StatusConflict, nil)
	c.expect("POST", "/account/totp/recovery-codes", nil, http.StatusConflict, nil)
	secret, first := enableTOTP(t, e, c)
	c.expect("POST", "/account/totp/enroll", nil, http.StatusConflict, nil)
	var rc struct {
		Codes []string `json:"recovery_codes"`
	}
	c.expect("POST", "/account/totp/recovery-codes", nil, http.StatusOK, &rc)
	if len(rc.Codes) != 10 || rc.Codes[0] == first[0] {
		t.Fatal("codes not regenerated")
	}
	e.clock.Advance(6 * time.Minute)
	c.expect("DELETE", "/account/totp", nil, http.StatusForbidden, nil)
	e.clock.Advance(30 * time.Second)
	c.expect("POST", "/account/reauth", map[string]string{"code": totpCode(t, e, secret)}, http.StatusOK, nil)
	c.expect("DELETE", "/account/totp", nil, http.StatusNoContent, nil)
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.TOTPEnabled || acct.RecoveryCodesLeft != 0 {
		t.Fatalf("account %+v", acct)
	}
}

func enableTOTP(t *testing.T, e *env, c *client) (string, []string) {
	t.Helper()
	var enr struct {
		Secret string `json:"secret"`
		URL    string `json:"otpauth_url"`
	}
	c.expect("POST", "/account/totp/enroll", nil, http.StatusOK, &enr)
	if !strings.HasPrefix(enr.URL, "otpauth://totp/Example:") {
		t.Fatalf("url %s", enr.URL)
	}
	c.expect("POST", "/account/totp/confirm", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil)
	var rc struct {
		Codes []string `json:"recovery_codes"`
	}
	c.expect("POST", "/account/totp/confirm", map[string]string{"code": totpCode(t, e, enr.Secret)}, http.StatusOK, &rc)
	return enr.Secret, rc.Codes
}

func totpCode(t *testing.T, e *env, secret string) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, e.clock.Now(), totpOpts)
	if err != nil {
		t.Fatal(err)
	}
	return code
}
