package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/mail"
)

// A request proves a credential first and writes later. These tests let a password reset, or another change, commit
// in between: the change holds the row the request needs, waits until the request stands behind it, and commits.

// overtake runs change in a transaction that request has to wait for, and returns the request's answer.
func (e *env) overtake(lock string, arg any, change func(tx pgx.Tx) error, request func() string) string {
	e.t.Helper()
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, lock, arg); err != nil {
		e.t.Fatal(err)
	}
	answer := make(chan string, 1)
	go func() { answer <- request() }()
	for waiting := 0; waiting == 0; {
		select {
		case got := <-answer:
			e.t.Fatalf("the request did not wait: %s", got)
		case <-time.After(5 * time.Millisecond):
		}
		if err := e.pool.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&waiting); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := change(tx); err != nil {
		e.t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatal(err)
	}
	return <-answer
}

// overtakenByReset resets the password of email while request is under way. It returns the request's answer, and fails
// the test if the request changed what the reset had left.
func (e *env) overtakenByReset(email string, request func() string) string {
	e.t.Helper()
	u := e.user(email)
	var want string
	got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR UPDATE", u.ID, func(tx pgx.Tx) error {
		err := e.a.applyReset(context.Background(), e.a.q.WithTx(tx), u, "set by the owner")
		want = e.credentials(tx, email)
		return err
	}, request)
	if have := e.credentials(e.pool, email); have != want {
		e.t.Errorf("the request changed the account after the reset\nleft by the reset %s\nnow               %s", want, have)
	}
	return got
}

// credentials describes everything that gives access to the account, and whether it waits for deletion.
func (e *env) credentials(q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, email string) string {
	e.t.Helper()
	var s string
	err := q.QueryRow(context.Background(), `SELECT concat_ws('|', password_hash, encode(totp_secret, 'hex'), totp_enabled_at, deletion_requested_at,
		(SELECT count(*) FROM authkit.sessions WHERE user_id = u.id),
		(SELECT string_agg(id::text, ',' ORDER BY id) FROM authkit.webauthn_credentials WHERE user_id = u.id),
		(SELECT string_agg(id::text, ',' ORDER BY id) FROM authkit.oauth_identities WHERE user_id = u.id),
		(SELECT md5(string_agg(code_hash::text, ',' ORDER BY code_hash)) FROM authkit.recovery_codes WHERE user_id = u.id))
		FROM authkit.users u WHERE email = $1`, email).Scan(&s)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// send returns a request that answers with its error code, or the status of a success.
func (c *client) send(method, path string, body any) func() string {
	return func() string {
		r := c.doNoWait(method, path, body)
		if code := r.errCode(); code != "" {
			return code
		}
		return r.Status
	}
}

// callback takes an OAuth flow up to the provider's answer and returns the request that delivers it.
func (c *client) callback(mode string) func() string {
	c.e.t.Helper()
	var start struct {
		URL string `json:"redirect_url"`
	}
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": mode}, http.StatusOK, &start)
	res, err := c.http.Get(start.URL)
	if err != nil {
		c.e.t.Fatal(err)
	}
	_ = res.Body.Close()
	return func() string {
		res, err := c.http.Get(res.Header.Get("Location"))
		if err != nil {
			return err.Error()
		}
		_ = res.Body.Close()
		loc, _ := url.Parse(res.Header.Get("Location"))
		return loc.Query().Get("status") + loc.Query().Get("error")
	}
}

type ceremony struct {
	CeremonyID string          `json:"ceremony_id"`
	Options    json.RawMessage `json:"options"`
}

// a request that proved an old credential, or used a session from before, does nothing once the password is reset.
func TestResetOvertakesRequests(t *testing.T) {
	type setup func(t *testing.T, e *env, c *client, email string) func() string
	cases := []struct {
		name, want string
		prepare    setup
	}{
		{"password change", "invalid_credentials", func(_ *testing.T, _ *env, c *client, _ string) func() string {
			return c.send("POST", "/account/password", map[string]string{"current_password": testPassword, "new_password": "another password"})
		}},
		{"first password", "invalid_credentials", func(t *testing.T, e *env, c *client, email string) func() string {
			if _, err := e.pool.Exec(t.Context(), "UPDATE authkit.users SET password_hash = NULL WHERE email = $1", email); err != nil {
				t.Fatal(err)
			}
			return c.send("POST", "/account/password", map[string]string{"new_password": "another password"})
		}},
		{"password login", "invalid_credentials", func(_ *testing.T, e *env, _ *client, email string) func() string {
			return e.client().send("POST", "/auth/login", map[string]string{"email": email, "password": testPassword})
		}},
		{"passkey login", "passkey_invalid", func(t *testing.T, e *env, c *client, _ string) func() string {
			pk, c := registerPasskey(t, c, "key"), e.client()
			var begin ceremony
			c.expect("POST", "/auth/passkey/begin", nil, http.StatusOK, &begin)
			return c.send("POST", "/auth/passkey/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": pk.assert(t, begin.Options)})
		}},
		{"TOTP as second factor", "pending_expired", func(t *testing.T, e *env, c *client, email string) func() string {
			secret, _ := enableTOTP(t, e, c)
			e.clock.Advance(30 * time.Second)
			c = e.client()
			c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
			return c.send("POST", "/auth/login/totp", map[string]string{"code": totpCode(t, e, secret)})
		}},
		{"passkey as second factor", "pending_expired", func(t *testing.T, e *env, c *client, email string) func() string {
			pk, c := registerPasskey(t, c, "key"), e.client()
			c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
			var begin ceremony
			c.expect("POST", "/auth/login/passkey/begin", nil, http.StatusOK, &begin)
			return c.send("POST", "/auth/login/passkey/finish", map[string]any{"credential": pk.assert(t, begin.Options)})
		}},
		{"restore", "pending_expired", func(_ *testing.T, e *env, c *client, email string) func() string {
			c.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)
			c = e.client()
			c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
			return c.send("POST", "/auth/login/restore", nil)
		}},
		{"OAuth login", "state_invalid", func(t *testing.T, e *env, c *client, _ string) func() string {
			oauthFlow(t, c, "mock", "link")
			return e.client().callback("login")
		}},
		{"OAuth link", "state_invalid", func(_ *testing.T, _ *env, c *client, _ string) func() string {
			return c.callback("link")
		}},
		{"add a passkey", "unauthorized", func(t *testing.T, _ *env, c *client, _ string) func() string {
			var begin ceremony
			c.expect("POST", "/account/passkeys/begin", nil, http.StatusOK, &begin)
			opts, err := virtualwebauthn.ParseAttestationOptions(string(begin.Options))
			if err != nil {
				t.Fatal(err)
			}
			a := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: []byte(opts.UserID)})
			att := virtualwebauthn.CreateAttestationResponse(testRP, a, virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2), *opts)
			return c.send("POST", "/account/passkeys/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": json.RawMessage(att)})
		}},
		{"remove a passkey", "unauthorized", func(t *testing.T, e *env, c *client, _ string) func() string {
			registerPasskey(t, c, "key")
			var list struct {
				Passkeys []passkey `json:"passkeys"`
			}
			c.expect("GET", "/account/passkeys", nil, http.StatusOK, &list)
			return c.send("DELETE", "/account/passkeys/"+list.Passkeys[0].ID.String(), nil)
		}},
		{"enroll TOTP", "unauthorized", func(_ *testing.T, _ *env, c *client, _ string) func() string {
			return c.send("POST", "/account/totp/enroll", nil)
		}},
		{"confirm TOTP", "unauthorized", func(t *testing.T, e *env, c *client, _ string) func() string {
			var enr struct {
				Secret string `json:"secret"`
			}
			c.expect("POST", "/account/totp/enroll", nil, http.StatusOK, &enr)
			return c.send("POST", "/account/totp/confirm", map[string]string{"code": totpCode(t, e, enr.Secret)})
		}},
		{"disable TOTP", "unauthorized", func(t *testing.T, e *env, c *client, _ string) func() string {
			enableTOTP(t, e, c)
			return c.send("DELETE", "/account/totp", nil)
		}},
		{"new recovery codes", "unauthorized", func(t *testing.T, e *env, c *client, _ string) func() string {
			enableTOTP(t, e, c)
			return c.send("POST", "/account/totp/recovery-codes", nil)
		}},
		{"deletion request", "unauthorized", func(_ *testing.T, _ *env, c *client, _ string) func() string {
			return c.send("POST", "/account/deletion", nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockProvider(t)
			e := newEnv(t, withProviders(oidcProvider(m)))
			m.now = e.clock.Now
			m.signIn(mockIdentity{Sub: "s1", Email: uniqueEmail(), Verified: true})
			c, email := e.loggedIn()
			if got := e.overtakenByReset(email, tc.prepare(t, e, c, email)); got != tc.want {
				t.Errorf("answer %s, want %s", got, tc.want)
			}
		})
	}
}

// a reset between the two factors ends the login, also when the login is stored only after the reset.
func TestResetOvertakesSecondFactor(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	secret, _ := enableTOTP(t, e, c)
	e.clock.Advance(30 * time.Second)
	c = e.client()
	e.overtakenByReset(email, c.send("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}))
	if got := c.send("POST", "/auth/login/totp", map[string]string{"code": totpCode(t, e, secret)})(); got != "pending_expired" {
		t.Fatalf("second factor after the reset: %s", got)
	}
}

// an identity that is unlinked while its login is under way signs nobody in.
func TestUnlinkOvertakesOAuthLogin(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	m.now = e.clock.Now
	m.signIn(mockIdentity{Sub: "s1", Email: uniqueEmail(), Verified: true})
	c, email := e.loggedIn()
	oauthFlow(t, c, "mock", "link")
	id := e.user(email).ID
	const del = "DELETE FROM authkit.oauth_identities WHERE user_id = $1"
	if got := e.overtake(del, id, func(pgx.Tx) error { return nil }, e.client().callback("login")); got != "state_invalid" {
		t.Fatalf("login answers %s", got)
	}
}

// hostTables creates tables that reference the users like the README says.
func (e *env) hostTables() {
	e.t.Helper()
	for _, table := range []string{"notes", "profiles"} {
		if _, err := e.pool.Exec(e.t.Context(), "CREATE TABLE public."+table+" (user_id uuid NOT NULL REFERENCES authkit.users(id) ON DELETE CASCADE, public bool)"); err != nil {
			e.t.Fatal(err)
		}
	}
}

// a host transaction that has inserted a row for the user does not hold up the account.
func TestHostTransactionDoesNotBlockTheUser(t *testing.T) {
	e := newEnv(t)
	e.hostTables()
	c, email := e.loggedIn()
	other := e.client()
	other.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": other.altcha()}, http.StatusAccepted, nil)
	tok := e.mailToken(mail.KindPasswordReset, email)
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "INSERT INTO public.notes (user_id) VALUES ($1)", e.user(email).ID); err != nil {
		t.Fatal(err)
	}
	for _, rq := range []struct {
		name string
		send func() string
		want string
	}{
		{"login", other.send("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}), "200 OK"},
		{"password change", c.send("POST", "/account/password", map[string]string{"current_password": testPassword, "new_password": "another password"}), "204 No Content"},
		{"password reset", other.send("POST", "/auth/password/reset/confirm", map[string]string{"token": tok, "password": ownerPassword}), "204 No Content"},
	} {
		answer := make(chan string, 1)
		go func() { answer <- rq.send() }()
		select {
		case got := <-answer:
			if got != rq.want {
				t.Errorf("%s: %s, want %s", rq.name, got, rq.want)
			}
		case <-time.After(10 * time.Second):
			_ = tx.Rollback(ctx)
			t.Fatalf("%s waits for the host's transaction", rq.name)
		}
	}
}

// OnDeletionRequested may wait for a host transaction that goes on to insert a row for the same user.
func TestDeletionHookDoesNotDeadlockWithHost(t *testing.T) {
	ctx := context.Background()
	inHook := make(chan struct{})
	e := newEnv(t, func(_ *Config, d *Deps) {
		d.Hooks.OnDeletionRequested = func(ctx context.Context, tx pgx.Tx, u User) error {
			close(inHook)
			_, err := tx.Exec(ctx, "UPDATE public.profiles SET public = false WHERE user_id = $1", u.ID)
			return err
		}
	})
	e.hostTables()
	c, email := e.loggedIn()
	id := e.user(email).ID
	if _, err := e.pool.Exec(ctx, "INSERT INTO public.profiles VALUES ($1, true)", id); err != nil {
		t.Fatal(err)
	}
	got := e.overtake("UPDATE public.profiles SET public = true WHERE user_id = $1", id, func(tx pgx.Tx) error {
		<-inHook
		_, err := tx.Exec(ctx, "INSERT INTO public.notes (user_id) VALUES ($1)", id)
		return err
	}, c.send("POST", "/account/deletion", nil))
	if got != "202 Accepted" {
		t.Fatalf("deletion request: %s", got)
	}
}

// sign out everywhere waits for a writer that goes on to the user's mail tokens, instead of holding them itself.
func TestLogoutAllWaitsForOtherWriters(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c, email := e.loggedIn()
	c.expect("POST", "/account/email", map[string]string{"email": uniqueEmail()}, http.StatusAccepted, nil)
	id := e.user(email).ID
	got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR NO KEY UPDATE", id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM authkit.email_tokens WHERE user_id = $1", id)
		return err
	}, c.send("POST", "/account/logout-all", nil))
	if got != "204 No Content" {
		t.Fatalf("sign out everywhere: %s", got)
	}
}

// a verification that meets the purge of its account finds neither, like one that comes after it.
func TestPurgeOvertakesVerification(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c, email := e.client(), uniqueEmail()
	c.register(email, testPassword)
	tok := e.mailToken(mail.KindVerifyEmail, email)
	id := e.user(email).ID
	got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR UPDATE", id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM authkit.users WHERE id = $1", id)
		return err
	}, c.send("POST", "/auth/verify", map[string]string{"token": tok, "password": testPassword}))
	if got != "invalid_token" {
		t.Fatalf("verification: %s", got)
	}
}

// a reset that meets the deletion of its account finds no account, like one that comes after it.
func TestPurgeOvertakesReset(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	c.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	tok := e.mailToken(mail.KindPasswordReset, email)
	id := e.user(email).ID
	got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR UPDATE", id, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), "DELETE FROM authkit.users WHERE id = $1", id)
		return err
	}, c.send("POST", "/auth/password/reset/confirm", map[string]string{"token": tok, "password": "brand new secret"}))
	if got != "invalid_token" {
		t.Fatalf("reset: %s", got)
	}
}

// a hook's "no rows" is a failure like any other, not a user who is gone.
func TestPurgeReportsTheHooksNoRows(t *testing.T) {
	e := newEnv(t)
	email := uniqueEmail()
	e.client().register(email, testPassword)
	e.hooks.OnUserDeleted = func(context.Context, pgx.Tx, User) error { return fmt.Errorf("no profile: %w", pgx.ErrNoRows) }
	e.clock.Advance(8 * 24 * time.Hour)
	rep, err := e.a.RunJobsOnce(t.Context())
	if rep.PurgeFailed != 1 || rep.UnverifiedPurged != 0 || !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("report %+v, error %v", rep, err)
	}
	if e.user(email).Email != email {
		t.Fatal("deleted although the hook failed")
	}
}
