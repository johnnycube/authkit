package authkit

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/authkittest"
	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

// Regression tests for issues fixed after v0.1.0; each failed before its fix.

const ownerPassword = "the owner's own secret"

func (c *client) register(email, password string) {
	c.e.t.Helper()
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": password, "altcha": c.altcha()}, http.StatusAccepted, nil)
}

func (c *client) resetPassword(email, password string) {
	c.e.t.Helper()
	c.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": c.e.mailToken(mail.KindPasswordReset, email), "password": password}, http.StatusNoContent, nil)
}

// a verification link never activates a password that somebody else set for the address.
func TestVerifyNeverActivatesForeignPassword(t *testing.T) {
	for _, variant := range []string{"owner registered first", "only the attacker registered", "owner asks for a new link"} {
		t.Run(variant, func(t *testing.T) {
			e := newEnv(t)
			owner, attacker, email := e.client(), e.client(), uniqueEmail()
			if variant != "only the attacker registered" {
				owner.register(email, ownerPassword)
			}
			attacker.register(email, testPassword)
			if variant == "owner asks for a new link" {
				owner.expect("POST", "/auth/verify/resend", map[string]string{"email": email, "altcha": owner.altcha()}, http.StatusAccepted, nil)
			}
			tok := e.mailToken(mail.KindVerifyEmail, email)

			// A client that still sends only the token verifies nothing.
			if r := owner.do("POST", "/auth/verify", map[string]string{"token": tok}); r.StatusCode != http.StatusBadRequest || r.errCode() != "password_required" {
				t.Fatalf("token only: %d %s", r.StatusCode, r.body)
			}
			// The owner's password is not the account's, so nothing is verified and the link stays usable.
			for range 2 {
				if r := owner.do("POST", "/auth/verify", map[string]string{"token": tok, "password": ownerPassword}); r.StatusCode != http.StatusUnauthorized || r.errCode() != "password_mismatch" {
					t.Fatalf("owner's password: %d %s", r.StatusCode, r.body)
				}
			}
			if e.user(email).EmailVerifiedAt != nil {
				t.Fatal("verified with a foreign password")
			}
			if r := attacker.do("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}); r.errCode() != "email_not_verified" {
				t.Fatalf("attacker login: %d %s", r.StatusCode, r.body)
			}

			// "Forgot password" proves the mailbox and ends the other person's access.
			owner.resetPassword(email, ownerPassword)
			attacker.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusUnauthorized, nil)
			owner.ak().Login(email, ownerPassword)
			if r := attacker.do("POST", "/auth/verify", map[string]string{"token": tok, "password": ownerPassword}); r.errCode() != "invalid_token" {
				t.Fatalf("link of a verified account: %d %s", r.StatusCode, r.body)
			}
		})
	}
}

// a registration between the comparison and the update is not verified by the older password.
func TestVerifyLosesAgainstNewerRegistration(t *testing.T) {
	e := newEnv(t)
	c, email := e.client(), uniqueEmail()
	c.register(email, ownerPassword)
	raw := e.mailToken(mail.KindVerifyEmail, email)
	h, err := e.a.tokens.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.a.q.PeekEmailToken(t.Context(), db.PeekEmailTokenParams{TokenHash: h, Purpose: purposeVerify, Now: e.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	compared := *e.user(email).PasswordHash
	newer := "replaced"
	if _, err := e.a.q.UpdateUnverifiedRegistration(t.Context(), db.UpdateUnverifiedRegistrationParams{ID: tok.UserID, PasswordHash: &newer, Language: "en", Now: e.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := e.a.verifyEmail(t.Context(), tok, compared); !errors.Is(err, errPasswordReplaced) {
		t.Fatalf("stale comparison accepted: %v", err)
	}
	if e.user(email).EmailVerifiedAt != nil {
		t.Fatal("newer password verified")
	}
	// The token is rolled back with it, and works once for the password the account has.
	if err := e.a.verifyEmail(t.Context(), tok, newer); err != nil {
		t.Fatal(err)
	}
	if err := e.a.verifyEmail(t.Context(), tok, newer); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("token used twice: %v", err)
	}
}

// the password limit counts per account, needs a live link and spends no argon2id run on junk tokens.
func TestVerifyPasswordAttemptsAreLimited(t *testing.T) {
	e := newEnv(t, withProxy, func(c *Config, _ *Deps) { c.MaxConcurrentHashes = 1; c.HashQueueTimeout = 30 * time.Millisecond })
	email := uniqueEmail()
	e.client().register(email, testPassword)
	tok := e.mailToken(mail.KindVerifyEmail, email)

	e.a.hashSem <- struct{}{} // the only hashing slot is taken
	junk := e.clientFrom("203.0.113.1")
	for range ruleVerify.Tokens + 1 {
		if r := junk.do("POST", "/auth/verify", map[string]string{"token": strings.Repeat("A", 43), "password": testPassword}); r.errCode() != "invalid_token" {
			t.Fatalf("junk token: %d %s", r.StatusCode, r.body)
		}
	}
	if r := junk.do("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}); r.errCode() != "server_busy" {
		t.Fatalf("live token without a hashing slot: %d %s", r.StatusCode, r.body)
	}
	<-e.a.hashSem

	// The attempts add up across addresses.
	for i := range int(ruleVerify.Tokens) - 1 {
		c := e.clientFrom("198.51.100." + strconv.Itoa(i+1))
		c.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": "wrong password"}, http.StatusUnauthorized, nil)
	}
	last := e.clientFrom("192.0.2.1")
	last.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}, http.StatusTooManyRequests, nil)
}

// an account without a password has nothing to prove, so only a reset link verifies it.
func TestVerifyNeedsAPassword(t *testing.T) {
	e := newEnv(t)
	c, email := e.client(), uniqueEmail()
	authkittest.CreateUser(t, e.pool, authkittest.User{Email: email, Unverified: true})
	c.expect("POST", "/auth/verify/resend", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	tok := e.mailToken(mail.KindVerifyEmail, email)
	if r := c.do("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}); r.errCode() != "password_mismatch" {
		t.Fatalf("no password set: %d %s", r.StatusCode, r.body)
	}
	c.resetPassword(email, ownerPassword)
	c.ak().Login(email, ownerPassword)
}

// anybody may ask for mail to an address, so only a solved proof of work counts against that address.
func TestMailLimitNeedsProofOfWork(t *testing.T) {
	for _, path := range []string{"/auth/password/reset", "/auth/verify/resend"} {
		t.Run(path, func(t *testing.T) {
			e := newEnv(t, withProxy)
			email := uniqueEmail()
			attacker := e.clientFrom("203.0.113.7")
			for range ruleMailAccount.Tokens + 1 {
				attacker.expect("POST", path, map[string]string{"email": email}, http.StatusForbidden, nil)
				attacker.expect("POST", path, map[string]string{"email": email, "altcha": "bm9wZQ=="}, http.StatusForbidden, nil)
			}
			owner := e.clientFrom("198.51.100.9")
			for range ruleMailAccount.Tokens {
				owner.expect("POST", path, map[string]string{"email": email, "altcha": owner.altcha()}, http.StatusAccepted, nil)
			}
			owner.expect("POST", path, map[string]string{"email": email, "altcha": owner.altcha()}, http.StatusTooManyRequests, nil)
		})
	}
}

// resends for a verified account send nothing, so they must not use up the owner's password resets in silence.
func TestMailLimitsAreSeparate(t *testing.T) {
	paths := []string{"/auth/verify/resend", "/auth/password/reset"}
	for i, path := range paths {
		e := newEnv(t, withProxy)
		email := e.signup(e.client())
		attacker, owner := e.clientFrom("203.0.113.7"), e.clientFrom("198.51.100.9")
		for range ruleMailAccount.Tokens {
			attacker.expect("POST", path, map[string]string{"email": email, "altcha": attacker.altcha()}, http.StatusAccepted, nil)
		}
		attacker.expect("POST", path, map[string]string{"email": email, "altcha": attacker.altcha()}, http.StatusTooManyRequests, nil)
		owner.expect("POST", paths[1-i], map[string]string{"email": email, "altcha": owner.altcha()}, http.StatusAccepted, nil)
	}
}

// typing the password on the verification page takes nothing from sudo mode.
func TestVerifyAttemptsHaveTheirOwnLimit(t *testing.T) {
	e := newEnv(t)
	c, email := e.client(), uniqueEmail()
	c.register(email, testPassword)
	tok := e.mailToken(mail.KindVerifyEmail, email)
	for range ruleVerify.Tokens - 1 {
		c.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": "wrong password"}, http.StatusUnauthorized, nil)
	}
	c.expect("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}, http.StatusNoContent, nil)
	c.ak().Login(email, testPassword)
	for range ruleFactor.Tokens {
		c.expect("POST", "/account/reauth", map[string]string{"password": testPassword}, http.StatusOK, nil)
	}
}

// the fate of the older link does not tell whether the newer address is taken.
func TestEmailChangeDropsOlderLink(t *testing.T) {
	e := newEnv(t)
	taken := e.signup(e.client())
	for name, to := range map[string]string{"taken": taken, "free": uniqueEmail()} {
		c, _ := e.loggedIn()
		older := uniqueEmail()
		c.expect("POST", "/account/email", map[string]string{"email": older}, http.StatusAccepted, nil)
		link := e.mailToken(mail.KindEmailChangeVerify, older)
		c.expect("POST", "/account/email", map[string]string{"email": to}, http.StatusAccepted, nil)
		if r := c.do("POST", "/auth/email/confirm", map[string]string{"token": link}); r.errCode() != "invalid_token" {
			t.Errorf("%s: older link answers %d %s", name, r.StatusCode, r.body)
		}
	}
}

// a key that only notices a touch is no second factor; it would open sudo mode after a provider's old login.
func TestSecondFactorPasskeyVerifiesTheUser(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	pk := registerPasskey(t, c, "key")
	c = e.client()
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	for _, tc := range []struct {
		touchOnly bool
		want      int
	}{{true, http.StatusUnauthorized}, {false, http.StatusOK}} {
		var begin struct {
			Options json.RawMessage `json:"options"`
		}
		c.expect("POST", "/auth/login/passkey/begin", nil, http.StatusOK, &begin)
		if !strings.Contains(string(begin.Options), `"userVerification":"required"`) {
			t.Errorf("options %s", begin.Options)
		}
		pk.auth.Options.UserNotVerified = tc.touchOnly
		c.expect("POST", "/auth/login/passkey/finish", map[string]any{"credential": pk.assert(t, begin.Options)}, tc.want, nil)
	}
}

// the email change answers before the work that only a free address causes.
func TestEmailChangeAnswersBeforeTheWork(t *testing.T) {
	e := newEnv(t)
	taken := e.signup(e.client())
	c, _ := e.loggedIn()
	for name, to := range map[string]string{"taken": taken, "free": uniqueEmail()} {
		t.Run(name, func(t *testing.T) {
			// Holding the token table stops the work, not the answer.
			tx, err := e.pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			if _, err := tx.Exec(t.Context(), "LOCK TABLE authkit.email_tokens IN ACCESS EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			done := make(chan resp, 1)
			go func() { done <- c.doNoWait("POST", "/account/email", map[string]string{"email": to}) }()
			select {
			case r := <-done:
				if r.StatusCode != http.StatusAccepted {
					t.Fatalf("%d %s", r.StatusCode, r.body)
				}
			case <-time.After(5 * time.Second):
				t.Error("the answer waits for the account work")
				_ = tx.Rollback(t.Context())
				<-done
			}
		})
	}
}

// a recovery that overtakes the deferred work voids the change like one that follows it.
func TestEmailChangeVoidedWhileDeferred(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	requested := e.user(email)
	c.expect("POST", "/account/logout-all", nil, http.StatusNoContent, nil)
	next := uniqueEmail()
	if err := e.a.sendEmailChange(t.Context(), requested, next); err != nil {
		t.Fatal(err)
	}
	e.a.bg.Wait()
	if e.mailer.Count(mail.KindEmailChangeVerify, next) != 0 {
		t.Fatal("change confirmed after logout-all")
	}
}

// the deferred work cannot answer any more, so its failures are logged.
func TestEmailChangeFailureIsLogged(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	if _, err := e.pool.Exec(t.Context(), "DROP TABLE authkit.email_tokens CASCADE"); err != nil {
		t.Fatal(err)
	}
	c.expect("POST", "/account/email", map[string]string{"email": uniqueEmail()}, http.StatusAccepted, nil)
	if !strings.Contains(e.logs.String(), "authkit: email change request") {
		t.Fatal("failure not logged")
	}
}

// liveProvider is an identity provider whose session in this browser is a month old.
func liveProvider(t *testing.T, e func() *env) *mockProvider {
	m := newMockProvider(t)
	m.now = func() time.Time { return e().clock.Now() }
	m.loggedInAt = time.Now().Add(-30 * 24 * time.Hour)
	return m
}

// re-authentication through a provider needs a login that happened for it.
func TestOAuthReauthNeedsFreshLogin(t *testing.T) {
	cases := []struct {
		name  string
		setup func(m *mockProvider, now time.Time)
		want  string
	}{
		{"provider asks again", func(*mockProvider, time.Time) {}, "reauthenticated"},
		{"provider keeps its session", func(m *mockProvider, _ time.Time) { m.ignoreAge = true }, "reauth_not_fresh"},
		{"no auth_time", func(m *mockProvider, _ time.Time) { m.authTime = noAuthTime }, "reauth_not_fresh"},
		{"auth_time is not a number", func(m *mockProvider, _ time.Time) { m.authTime = "now" }, "reauth_not_fresh"},
		{"provider clock slightly behind", func(m *mockProvider, now time.Time) { m.authTime = now.Add(-authTimeLeeway + 5*time.Second).Unix() }, "reauthenticated"},
		{"login before the flow", func(m *mockProvider, now time.Time) { m.authTime = now.Add(-authTimeLeeway - 5*time.Second).Unix() }, "reauth_not_fresh"},
		{"login in the future", func(m *mockProvider, now time.Time) { m.authTime = now.Add(time.Hour).Unix() }, "reauth_not_fresh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var e *env
			m := liveProvider(t, func() *env { return e })
			e = newEnv(t, withProviders(oidcProvider(m)))
			c, _ := e.loggedIn()
			m.signIn(mockIdentity{Sub: "s1", Email: uniqueEmail(), Verified: true})
			if q := oauthFlow(t, c, "mock", "link"); q.Get("status") != "linked" {
				t.Fatalf("link %v", q)
			}
			e.clock.Advance(time.Hour)
			tc.setup(m, e.clock.Now())
			q := oauthFlow(t, c, "mock", "reauth")
			if got := q.Get("status") + q.Get("error"); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
			if m.lastAuth.Get("max_age") != "0" {
				t.Fatalf("no fresh login requested: %v", m.lastAuth)
			}
			want := http.StatusForbidden
			if tc.want == "reauthenticated" {
				want = http.StatusOK
			}
			c.expect("GET", "/account/export", nil, want, nil)
		})
	}
}

// signing in through a live provider session is no detour into sudo mode.
func TestOAuthLoginOpensSudoOnlyWhenFresh(t *testing.T) {
	var e *env
	m := liveProvider(t, func() *env { return e })
	e = newEnv(t, withProviders(oidcProvider(m)))
	email := uniqueEmail()
	m.signIn(mockIdentity{Sub: "s1", Email: email, Verified: true})

	c := e.client()
	if q := oauthFlow(t, c, "mock", "login"); q.Get("status") != "ok" {
		t.Fatalf("login %v", q)
	}
	if m.lastAuth.Has("max_age") {
		t.Fatal("an ordinary login asks for fresh credentials")
	}
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.ReauthenticatedUntil != nil {
		t.Fatal("account view claims sudo mode")
	}
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusForbidden, nil)
	if q := oauthFlow(t, c, "mock", "reauth"); q.Get("status") != "reauthenticated" {
		t.Fatalf("reauth %v", q)
	}
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusOK, nil)

	// A restored account gets no sudo mode on the way either.
	c.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)
	m.loggedInAt = e.clock.Now().Add(-time.Hour)
	c = e.client()
	if q := oauthFlow(t, c, "mock", "login"); q.Get("status") != "restore_required" {
		t.Fatalf("restore offer %v", q)
	}
	c.expect("POST", "/auth/login/restore", nil, http.StatusOK, nil)
	c.expect("GET", "/account/export", nil, http.StatusForbidden, nil)

	// A login typed at the provider just now counts, and so does a second factor checked here.
	m.loggedInAt = time.Time{}
	c = e.client()
	oauthFlow(t, c, "mock", "login")
	secret, _ := enableTOTP(t, e, c)
	m.loggedInAt = e.clock.Now().Add(-time.Hour)
	e.clock.Advance(30 * time.Second)
	c = e.client()
	if q := oauthFlow(t, c, "mock", "login"); q.Get("status") != "mfa_required" {
		t.Fatalf("second factor %v", q)
	}
	c.expect("POST", "/auth/login/totp", map[string]string{"code": totpCode(t, e, secret)}, http.StatusOK, nil)
	c.expect("GET", "/account/export", nil, http.StatusOK, nil)
}

// a plain OAuth 2.0 provider cannot prove a login; an account with nothing else gets on with a password set by mail.
func TestPlainOAuthAccountLeavesSudoDeadEndByMail(t *testing.T) {
	m := newMockProvider(t)
	plain := OAuthProvider{Name: "plain", ClientID: "client", ClientSecret: "secret", AuthURL: m.srv.URL + "/authorize",
		TokenURL: m.srv.URL + "/token", UserInfoURL: m.srv.URL + "/userinfo", SubjectClaim: "id", EmailClaim: "mail", EmailVerifiedClaim: "verified"}
	e := newEnv(t, withProviders(plain))
	c, email := e.client(), uniqueEmail()
	m.signIn(mockIdentity{Sub: "gh", Email: email})
	if q := oauthFlow(t, c, "plain", "login"); q.Get("status") != "ok" {
		t.Fatalf("login %v", q)
	}
	if r := c.do("POST", "/auth/oauth/plain/start", map[string]string{"mode": "reauth"}); r.StatusCode != http.StatusBadRequest || r.errCode() != "reauth_unsupported" {
		t.Fatalf("reauth: %d %s", r.StatusCode, r.body)
	}
	c.expect("POST", "/account/password", map[string]string{"new_password": testPassword}, http.StatusForbidden, nil)
	c.expect("POST", "/account/deletion", nil, http.StatusForbidden, nil)

	c.resetPassword(email, testPassword)
	c.ak().Login(email, testPassword)
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if !acct.HasPassword || acct.Identities != 1 {
		t.Fatalf("account after the reset %+v", acct)
	}
	c.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)
}
