package authkit

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/sethvargo/go-envconfig/v2"
	"golang.org/x/text/unicode/norm"

	"github.com/johnnycube/authkit/authkittest"
	"github.com/johnnycube/authkit/mail"
)

// Regression tests for issues fixed before v0.1.0; each failed before its fix.

func withProxy(c *Config, _ *Deps) {
	c.TrustedProxyCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
}

func (e *env) clientFrom(ip string) *client {
	c := e.client()
	c.xff = ip
	return c
}

// a pending email change dies with the owner's recovery actions.
func TestEmailChangeVoidedByRecovery(t *testing.T) {
	recoveries := map[string]func(e *env, victim *client, email string){
		"password reset": func(e *env, victim *client, email string) {
			victim.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": victim.altcha()}, http.StatusAccepted, nil)
			victim.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": e.mailToken(mail.KindPasswordReset, email), "password": "brand new secret"}, http.StatusNoContent, nil)
		},
		"password change": func(_ *env, victim *client, _ string) {
			victim.expect("POST", "/account/password", map[string]string{"current_password": testPassword, "new_password": "brand new secret"}, http.StatusNoContent, nil)
		},
		"logout all": func(_ *env, victim *client, _ string) {
			victim.expect("POST", "/account/logout-all", nil, http.StatusNoContent, nil)
		},
	}
	for name, recover := range recoveries {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			attacker, email := e.loggedIn()
			evil := uniqueEmail()
			attacker.expect("POST", "/account/email", map[string]string{"email": evil}, http.StatusAccepted, nil)
			changeTok := e.mailToken(mail.KindEmailChangeVerify, evil)

			victim := e.client()
			victim.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
			recover(e, victim, email)
			attacker.expect("GET", "/account", nil, http.StatusUnauthorized, nil)

			// Nor does it work for whoever signs in again.
			again, password := e.client(), "brand new secret"
			if name == "logout all" {
				password = testPassword
			}
			again.expect("POST", "/auth/login", map[string]string{"email": email, "password": password}, http.StatusOK, nil)
			r := again.do("POST", "/auth/email/confirm", map[string]string{"token": changeTok})
			if r.StatusCode != http.StatusBadRequest || r.errCode() != "invalid_token" {
				t.Fatalf("confirm after %s: %d %s", name, r.StatusCode, r.body)
			}
			if e.user(email).Email != email {
				t.Fatal("address moved")
			}
		})
	}
}

// a token stays bound to the address and security version it was requested under, even if not deleted.
func TestEmailChangeTokenBoundToSecurityVersion(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	next := uniqueEmail()
	c.expect("POST", "/account/email", map[string]string{"email": next}, http.StatusAccepted, nil)
	tok := e.mailToken(mail.KindEmailChangeVerify, next)
	if _, err := e.pool.Exec(t.Context(), "UPDATE authkit.users SET security_version = security_version + 1 WHERE email = $1", email); err != nil {
		t.Fatal(err)
	}
	if r := c.do("POST", "/auth/email/confirm", map[string]string{"token": tok}); r.errCode() != "invalid_token" {
		t.Fatalf("stale version accepted: %s", r.body)
	}
}

// the revert link evicts whoever changed the address: no password, no sessions, no factors added since.
func TestEmailRevertEvictsAttacker(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	owner, email := e.loggedIn()
	ownerSecret, _ := enableTOTP(t, e, owner) // the owner's own factor predates the change and survives the revert
	_ = ownerSecret
	e.clock.Advance(time.Minute)

	attacker := e.client()
	attacker.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	attacker.expect("POST", "/auth/login/totp", map[string]string{"code": totpCode(t, e, ownerSecret)}, http.StatusOK, nil)
	evil := uniqueEmail()
	attacker.expect("POST", "/account/email", map[string]string{"email": evil}, http.StatusAccepted, nil)
	e.clock.Advance(time.Second)
	registerPasskey(t, attacker, "attacker key")
	m.signIn(mockIdentity{Sub: "attacker-sub", Email: evil, Verified: true})
	if q := oauthFlow(t, attacker, "mock", "link"); q.Get("status") != "linked" {
		t.Fatalf("link %v", q)
	}
	attacker.expect("POST", "/auth/email/confirm", map[string]string{"token": e.mailToken(mail.KindEmailChangeVerify, evil)}, http.StatusNoContent, nil)

	e.client().expect("POST", "/auth/email/revert", map[string]string{"token": e.mailToken(mail.KindEmailChangeNotice, email)}, http.StatusNoContent, nil)

	u := e.user(email)
	if u.PasswordHash != nil {
		t.Fatal("password survived the revert")
	}
	if u.TotpEnabledAt == nil {
		t.Fatal("TOTP enabled before the change request was removed")
	}
	if pk, _ := e.a.q.ListWebAuthnCredentials(t.Context(), u.ID); len(pk) != 0 {
		t.Fatalf("attacker passkey survived: %d", len(pk))
	}
	if ids, _ := e.a.q.ListOAuthIdentities(t.Context(), u.ID); len(ids) != 0 {
		t.Fatalf("attacker identity survived: %d", len(ids))
	}
	attacker.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	owner.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	again := e.client()
	if r := again.do("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}); r.StatusCode == http.StatusOK {
		t.Fatalf("attacker logs straight back in: %s", r.body)
	}
	// The identity is detached: signing in with it now only creates the attacker's own, separate account.
	m.signIn(mockIdentity{Sub: "attacker-sub", Email: evil, Verified: true})
	probe := e.client()
	oauthFlow(t, probe, "mock", "login")
	var acct accountResponse
	if r := probe.do("GET", "/account", nil); r.StatusCode == http.StatusOK {
		r.json(t, &acct)
		if acct.ID == u.ID {
			t.Fatal("attacker identity still signs into the victim's account")
		}
	}
	notice := e.waitMail(mail.KindEmailReverted, email)
	if !strings.Contains(notice.Text, evil) {
		t.Fatalf("security notice: %s", notice.Text)
	}
	// The reset link in the notice belongs to the restored mailbox only.
	e.client().expect("POST", "/auth/password/reset/confirm", map[string]string{"token": e.mailToken(mail.KindEmailReverted, email), "password": "owner again 123"}, http.StatusNoContent, nil)
}

// chaining a second change does not void the first owner's revert link, and a newer link cannot undo it.
func TestChainedEmailChangeKeepsFirstRevert(t *testing.T) {
	e := newEnv(t)
	c, a := e.loggedIn()
	b, cc := uniqueEmail(), uniqueEmail()
	c.expect("POST", "/account/email", map[string]string{"email": b}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/email/confirm", map[string]string{"token": e.mailToken(mail.KindEmailChangeVerify, b)}, http.StatusNoContent, nil)
	revertA := e.mailToken(mail.KindEmailChangeNotice, a)
	c.expect("POST", "/account/email", map[string]string{"email": cc}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/email/confirm", map[string]string{"token": e.mailToken(mail.KindEmailChangeVerify, cc)}, http.StatusNoContent, nil)
	revertB := e.mailToken(mail.KindEmailChangeNotice, b)

	e.client().expect("POST", "/auth/email/revert", map[string]string{"token": revertA}, http.StatusNoContent, nil)
	if e.user(a).Email != a {
		t.Fatal("first owner's address not restored")
	}
	e.client().expect("POST", "/auth/email/revert", map[string]string{"token": revertB}, http.StatusBadRequest, nil)
}

// argon2id runs behind a bounded queue; unknown accounts queue the same way.
func TestPasswordHashingIsBounded(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.MaxConcurrentHashes = 1; c.HashQueueTimeout = 30 * time.Millisecond })
	c := e.client()
	email := e.signup(c)
	e.a.hashSem <- struct{}{} // a long-running hash holds the only slot
	for _, who := range []string{email, uniqueEmail()} {
		r := c.do("POST", "/auth/login", map[string]string{"email": who, "password": testPassword})
		if r.StatusCode != http.StatusServiceUnavailable || r.errCode() != "server_busy" || r.Header.Get("Retry-After") == "" {
			t.Fatalf("%s: %d %s", who, r.StatusCode, r.body)
		}
	}
	// A junk reset token is rejected before any hashing.
	r := c.do("POST", "/auth/password/reset/confirm", map[string]string{"token": strings.Repeat("A", 43), "password": testPassword})
	if r.errCode() != "invalid_token" {
		t.Fatalf("reset confirm hashed first: %s", r.body)
	}
	<-e.a.hashSem
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)

	// Concurrent hashes never exceed the bound.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = c.do("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x"}) })
	}
	wg.Wait()
	if len(e.a.hashSem) != 0 {
		t.Fatal("hash slot leaked")
	}
}

// failed logins escalate to ALTCHA and a per-IP delay, never to an account lockout.
func TestLoginFailuresNeverLockOutOwner(t *testing.T) {
	e := newEnv(t, withProxy)
	email := e.signup(e.client())
	attacker := e.clientFrom("203.0.113.7")
	for range 10 {
		_ = attacker.do("POST", "/auth/login", map[string]string{"email": email, "password": "wrong password", "altcha": ""})
	}
	for range 12 {
		e.clock.Advance(maxLoginBackoff)
		attacker.expect("POST", "/auth/login", map[string]string{"email": email, "password": "wrong password", "altcha": attacker.altcha()}, http.StatusUnauthorized, nil)
	}
	owner := e.clientFrom("198.51.100.9")
	if r := owner.do("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}); r.errCode() != "altcha_required" {
		t.Fatalf("owner without altcha: %d %s", r.StatusCode, r.body)
	}
	owner.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword, "altcha": owner.altcha()}, http.StatusOK, nil)
	// Behind the attacker's own address the owner only waits out the capped delay.
	sameIP := e.clientFrom("203.0.113.7")
	if r := sameIP.do("POST", "/auth/login", map[string]string{"email": email, "password": testPassword, "altcha": sameIP.altcha()}); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("shared IP: %d", r.StatusCode)
	}
	e.clock.Advance(maxLoginBackoff)
	sameIP.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword, "altcha": sameIP.altcha()}, http.StatusOK, nil)
}

// the per-IP delay doubles and caps.
func TestLoginBackoffGrowsPerIP(t *testing.T) {
	e := newEnv(t, withProxy)
	c := e.clientFrom("203.0.113.8")
	retry := func() string {
		r := c.do("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x", "altcha": c.altcha()})
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("no backoff: %d %s", r.StatusCode, r.body)
		}
		return r.Header.Get("Retry-After")
	}
	for i := range 12 {
		e.clock.Advance(maxLoginBackoff)
		c.expect("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x", "altcha": c.altcha()}, http.StatusUnauthorized, nil)
		if i == 2 {
			if got := retry(); got != "1" {
				t.Fatalf("after 3 failures: %s", got)
			}
		}
		if i == 4 {
			if got := retry(); got != "4" {
				t.Fatalf("after 5 failures: %s", got)
			}
		}
	}
	if got := retry(); got != "300" {
		t.Fatalf("cap: %s", got)
	}
	// Another IP is not affected.
	e.clientFrom("198.51.100.10").expect("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x"}, http.StatusUnauthorized, nil)
}

// IPv6 clients share their /64.
func TestIPv6KeyedBySlash64(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8:1:2:3:4:5:6":   "ip:2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1":   "ip:2001:db8:1:2::/64",
		"203.0.113.9":            "ip:203.0.113.9",
		"::ffff:203.0.113.9":     "ip:203.0.113.9",
		"2001:db8:1:3::1":        "ip:2001:db8:1:3::/64",
		"fe80::1234:5678:9abc:1": "ip:fe80::/64",
	} {
		ip := netip.MustParseAddr(in).Unmap()
		if got := ipKeyOf(ip); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	e := newEnv(t, withProxy)
	for i := range 3 {
		c := e.clientFrom("2001:db8:7:7::" + string(rune('a'+i)))
		c.expect("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x"}, http.StatusUnauthorized, nil)
	}
	if r := e.clientFrom("2001:db8:7:7:dead::1").do("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x"}); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rotated address in the same /64 escaped the backoff: %d", r.StatusCode)
	}
}

// second-factor guesses escalate per account to ALTCHA plus a growing delay, across pending logins.
func TestTOTPFailuresEscalatePerAccount(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	secret, _ := enableTOTP(t, e, c)
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	login := func() {
		c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	}
	login()
	var f factorFailure
	for i := range mfaAltchaAfter {
		c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusUnauthorized, &f)
		if f.AltchaRequired != (i == mfaAltchaAfter-1) {
			t.Fatalf("attempt %d altcha_required=%v", i, f.AltchaRequired)
		}
	}
	// A fresh pending login does not reset the account's count.
	login()
	r := c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusTooManyRequests, nil)
	if r.Header.Get("Retry-After") != "1" {
		t.Fatalf("retry %s", r.Header.Get("Retry-After"))
	}
	e.clock.Advance(time.Second)
	if r := c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000"}, http.StatusForbidden, nil); r.errCode() != "altcha_required" {
		t.Fatalf("got %s", r.body)
	}
	c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000", "altcha": c.altcha()}, http.StatusUnauthorized, nil)
	if r := c.expect("POST", "/auth/login/totp", map[string]string{"code": "000000", "altcha": c.altcha()}, http.StatusTooManyRequests, nil); r.Header.Get("Retry-After") != "2" {
		t.Fatalf("delay did not double: %s", r.Header.Get("Retry-After"))
	}
	// Sudo by TOTP shares the counter.
	e.clock.Advance(30 * time.Second)
	code := totpCode(t, e, secret)
	c.expect("POST", "/auth/login/totp", map[string]string{"code": code, "altcha": c.altcha()}, http.StatusOK, nil)
	if n := e.user(email).MfaFailures; n != 0 {
		t.Fatalf("success kept %d failures", n)
	}
	// A code is never accepted twice, even within its window.
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	login()
	c.expect("POST", "/auth/login/totp", map[string]string{"code": code}, http.StatusUnauthorized, nil)
	// The count decays after a day without failures.
	e.clock.Advance(mfaDecay + time.Minute)
	if got := e.a.mfaFailures(e.user(email)); got != 0 {
		t.Fatalf("no decay: %d", got)
	}
}

// TOTP reauth uses the same per-account counter.
func TestReauthTOTPFailuresCount(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	enableTOTP(t, e, c)
	for range mfaAltchaAfter {
		c.expect("POST", "/account/reauth", map[string]string{"code": "000000"}, http.StatusUnauthorized, nil)
	}
	if n := e.user(email).MfaFailures; n != mfaAltchaAfter {
		t.Fatalf("failures %d", n)
	}
	c.expect("POST", "/account/reauth", map[string]string{"code": "000000"}, http.StatusTooManyRequests, nil)
}

// registration answers before the account work (and the host hook) runs.
func TestRegisterAnswersBeforeAccountWork(t *testing.T) {
	e := newEnv(t)
	release := make(chan struct{})
	e.hooks.OnUserCreated = func(context.Context, pgxTx, User) error { <-release; return nil }
	c := e.client()
	body := map[string]string{"email": uniqueEmail(), "password": testPassword, "altcha": c.altcha()}
	start := time.Now()
	go func() {
		time.Sleep(500 * time.Millisecond)
		close(release)
	}()
	r := c.doNoWait("POST", "/auth/register", body)
	if r.StatusCode != http.StatusAccepted || time.Since(start) > 400*time.Millisecond {
		t.Fatalf("register waited for the hook: %d after %v", r.StatusCode, time.Since(start))
	}
	e.a.bg.Wait()
}

// An unverified provider email gets email_unverified whether or not an account exists.
func TestOAuthUnverifiedEmailDoesNotRevealAccounts(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	_, existing := e.loggedIn()
	for _, addr := range []string{existing, uniqueEmail()} {
		m.signIn(mockIdentity{Sub: "probe-" + addr, Email: addr})
		if q := oauthFlow(t, e.client(), "mock", "login"); q.Get("error") != "email_unverified" {
			t.Fatalf("%s: %v", addr, q)
		}
	}
}

// sessions end SessionMaxAge after login, however active.
func TestSessionMaxAge(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	for range 4 {
		e.clock.Advance(20 * 24 * time.Hour)
		c.expect("GET", "/account", nil, http.StatusOK, nil)
	}
	var ss struct {
		Sessions []sessionView `json:"sessions"`
	}
	c.expect("GET", "/account/sessions", nil, http.StatusOK, &ss)
	if len(ss.Sessions) != 1 || ss.Sessions[0].ExpiresAt.Sub(ss.Sessions[0].CreatedAt) != 90*24*time.Hour {
		t.Fatalf("expiry not clamped: %+v", ss.Sessions)
	}
	e.clock.Advance(10 * 24 * time.Hour)
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
}

// one address, one rate-limit key, whatever its Unicode spelling.
func TestAccountKeyNormalises(t *testing.T) {
	nfc := norm.NFC.String("jürgen@example.test")
	nfd := norm.NFD.String("JÜRGEN@example.test")
	if nfc == strings.ToLower(nfd) || accountKey(nfc) != accountKey(" "+nfd) {
		t.Fatal("NFC and NFD spellings get different keys")
	}
	if accountKey("not an email") != accountKey(" NOT AN EMAIL ") {
		t.Fatal("fallback key")
	}
}

// one failing user neither blocks the others nor the cleanup steps.
func TestPurgeIsolatesFailingUser(t *testing.T) {
	e := newEnv(t)
	userA, emailA := e.loggedIn()
	userA.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)
	e.clock.Advance(time.Hour)
	userB, emailB := e.loggedIn()
	userB.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)
	idA := e.user(emailA).ID
	stale := authkittest.CreateUser(t, e.pool, authkittest.User{Email: uniqueEmail()})
	authkittest.Session(t, e.pool, e.a.cfg.SessionKey, stale, authkittest.SessionOptions{Now: e.clock.Now(), TTL: time.Hour})
	e.clock.Advance(15 * 24 * time.Hour)
	e.hooks.OnUserDeleted = func(_ context.Context, _ pgxTx, u User) error {
		if u.ID == idA {
			return errors.New("project cleanup failed for A")
		}
		return nil
	}
	for run := range 2 {
		rep, err := e.a.RunJobsOnce(t.Context())
		if err == nil || !strings.Contains(err.Error(), "cleanup failed for A") || rep.PurgeFailed != 1 {
			t.Fatalf("run %d: %+v %v", run, rep, err)
		}
		if run == 0 && (rep.DeletedPurged != 1 || rep.SessionsExpired != 1) {
			t.Fatalf("others not processed: %+v", rep)
		}
	}
	if _, err := e.a.q.GetUserByEmail(t.Context(), emailB); err == nil {
		t.Fatal("healthy user B was not purged")
	}
	e.user(emailA)
	e.hooks.OnUserDeleted = nil
	if rep, err := e.a.RunJobsOnce(t.Context()); err != nil || rep.DeletedPurged != 1 {
		t.Fatalf("retry: %+v %v", rep, err)
	}
}

// a batch made only of failing users does not loop.
func TestPurgeCursorPassesFailingBatch(t *testing.T) {
	e := newEnv(t)
	for range purgeBatch + 5 {
		authkittest.CreateUser(t, e.pool, authkittest.User{Email: uniqueEmail(), Unverified: true})
	}
	e.clock.Advance(8 * 24 * time.Hour)
	e.hooks.OnUserDeleted = func(context.Context, pgxTx, User) error { return errors.New("nope") }
	rep, err := e.a.RunJobsOnce(t.Context())
	if err == nil || rep.PurgeFailed != purgeBatch+5 || rep.UnverifiedPurged != 0 {
		t.Fatalf("%+v", rep)
	}
}

// rate limits can be switched off for local e2e suites only.
func TestDevDisableRateLimits(t *testing.T) {
	cfg := testConfig()
	cfg.PublicAPIURL = "https://api.example.test"
	cfg.DevDisableRateLimits = true
	if _, err := New(cfg, Deps{Pool: nil, Mailer: authkittest.NewMailer()}); err == nil || !strings.Contains(err.Error(), "DEV_DISABLE_RATE_LIMITS") {
		t.Fatalf("accepted without DEV_INSECURE_COOKIES: %v", err)
	}
	e := newEnv(t, func(c *Config, _ *Deps) { c.DevInsecureCookies, c.DevDisableRateLimits = true, true })
	if !strings.Contains(e.logs.String(), "DEV_DISABLE_RATE_LIMITS") {
		t.Fatal("no warning logged")
	}
	c := e.client()
	for range ruleLoginIP.Tokens + 5 {
		c.expect("POST", "/auth/login", map[string]string{"email": uniqueEmail(), "password": "x"}, http.StatusUnauthorized, nil)
	}
}

// the environment contract loads in one call, including the dev switches.
func TestLoadEnv(t *testing.T) {
	key := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	cfg, smtp, err := LoadEnv(t.Context(), envconfig.MapLookuper(map[string]string{
		"FRONTEND_ORIGIN": "http://localhost:4321", "PUBLIC_API_URL": "http://localhost:8080", "SMTP_FROM": "noreply@example.com",
		"SESSION_KEY": key, "CSRF_KEY": key, "TOTP_ENCRYPTION_KEY": key, "ALTCHA_HMAC_KEY": key,
		"SMTP_HOST": "mail.example.com", "DEV_INSECURE_COOKIES": "true", "DEV_DISABLE_RATE_LIMITS": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DevInsecureCookies || !cfg.DevDisableRateLimits || smtp.Host != "mail.example.com" || smtp.Port != 587 {
		t.Fatalf("cfg %+v smtp %+v", cfg, smtp)
	}
	cfg.ProductName = "Example"
	cfg.setDefaults()
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadEnv(t.Context(), envconfig.MapLookuper(nil)); err == nil {
		t.Fatal("missing required vars accepted")
	}
}

// link kinds and default paths are read-only.
func TestLinkKindsAndDefaultPaths(t *testing.T) {
	kinds := LinkKinds()
	if len(kinds) != len(defaultPaths) {
		t.Fatalf("LinkKinds %v", kinds)
	}
	for _, k := range kinds {
		if !strings.HasPrefix(DefaultPath(k), "/") {
			t.Fatalf("%s: %q", k, DefaultPath(k))
		}
	}
	kinds[0] = "x"
	if LinkKinds()[0] != LinkVerify || DefaultPath("nope") != "" {
		t.Fatal("LinkKinds shares its slice")
	}
}

// authkittest's fixtures produce sessions authkit accepts.
func TestAuthkittestFixtures(t *testing.T) {
	e := newEnv(t)
	email := uniqueEmail()
	id := authkittest.CreateUser(t, e.pool, authkittest.User{Email: email, Password: testPassword, Language: "de"})
	ck := authkittest.Session(t, e.pool, e.a.cfg.SessionKey, id, authkittest.SessionOptions{Now: e.clock.Now()})
	if ck.Name != e.a.cookieName(cookieSession) || authkittest.SessionCookieName(true) != cookieSession {
		t.Fatalf("cookie name %s", ck.Name)
	}
	c := e.client()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/me", nil)
	req.AddCookie(ck)
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("session fixture rejected: %d", res.StatusCode)
	}
	// The password fixture logs in through the API.
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	if e.user(email).ID != id || id == uuid.Nil {
		t.Fatal("ids differ")
	}
}

// host projects migrate their own schema with authkit's goose setup.
func TestMigrateFS(t *testing.T) {
	e := newEnv(t)
	fsys := fstest.MapFS{"00001_init.sql": {Data: []byte("-- +goose Up\nCREATE TABLE app.notes (user_id uuid NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE);\n-- +goose Down\nDROP TABLE app.notes;\n")}}
	for range 2 {
		if err := MigrateFS(t.Context(), e.pool, "app", fsys); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := e.pool.QueryRow(t.Context(), "SELECT count(*) FROM app.goose_db_version WHERE version_id = 1").Scan(&n); err != nil || n != 1 {
		t.Fatalf("version table: %d %v", n, err)
	}
	if err := MigrateFS(t.Context(), e.pool, "App; DROP", fsys); err == nil {
		t.Fatal("bad schema name accepted")
	}
}
