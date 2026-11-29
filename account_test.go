package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/johnnycube/authkit/mail"
)

func TestSessionsAndLogoutAll(t *testing.T) {
	e := newEnv(t)
	c1, email := e.loggedIn()
	c2 := e.client()
	c2.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	var list struct {
		Sessions []sessionView `json:"sessions"`
	}
	c1.expect("GET", "/account/sessions", nil, http.StatusOK, &list)
	if len(list.Sessions) != 2 {
		t.Fatalf("sessions %d", len(list.Sessions))
	}
	var other string
	for _, s := range list.Sessions {
		if !s.Current {
			other = s.ID.String()
		}
	}
	c1.expect("DELETE", "/account/sessions/"+other, nil, http.StatusNoContent, nil)
	c1.expect("DELETE", "/account/sessions/"+other, nil, http.StatusNotFound, nil)
	c1.expect("DELETE", "/account/sessions/nope", nil, http.StatusNotFound, nil)
	c2.expect("GET", "/account", nil, http.StatusUnauthorized, nil)

	// A user cannot revoke another user's session.
	c3, _ := e.loggedIn()
	c3.expect("GET", "/account/sessions", nil, http.StatusOK, &list)
	c1.expect("DELETE", "/account/sessions/"+list.Sessions[0].ID.String(), nil, http.StatusNotFound, nil)

	c2.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	c1.expect("POST", "/account/logout-all", nil, http.StatusNoContent, nil)
	c1.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	c2.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	c3.expect("GET", "/account", nil, http.StatusOK, nil)

	// Revoking the current session logs it out.
	c3.expect("GET", "/account/sessions", nil, http.StatusOK, &list)
	c3.expect("DELETE", "/account/sessions/"+list.Sessions[0].ID.String(), nil, http.StatusNoContent, nil)
	c3.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
}

func TestLoginReplacesPreviousSession(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	var list struct {
		Sessions []sessionView `json:"sessions"`
	}
	c.expect("GET", "/account/sessions", nil, http.StatusOK, &list)
	if len(list.Sessions) != 1 {
		t.Fatalf("sessions %d", len(list.Sessions))
	}
}

func TestSessionSlidingExpiry(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	e.clock.Advance(20 * 24 * time.Hour)
	c.expect("GET", "/account", nil, http.StatusOK, nil)
	e.clock.Advance(20 * 24 * time.Hour)
	c.expect("GET", "/account", nil, http.StatusOK, nil)
	e.clock.Advance(31 * 24 * time.Hour)
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	rep, err := e.a.RunJobsOnce(context.Background())
	if err != nil || rep.SessionsExpired != 1 {
		t.Fatalf("jobs %+v %v", rep, err)
	}
}

func TestReauthAndSudo(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	c.expect("GET", "/account/export", nil, http.StatusOK, nil)
	e.clock.Advance(5*time.Minute + time.Second)
	if r := c.expect("GET", "/account/export", nil, http.StatusForbidden, nil); r.errCode() != "reauth_required" {
		t.Fatalf("got %s", r.body)
	}
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.ReauthenticatedUntil != nil {
		t.Fatal("sudo still reported")
	}
	c.expect("POST", "/account/reauth", map[string]string{"password": "wrong password"}, http.StatusUnauthorized, nil)
	c.expect("POST", "/account/reauth", map[string]string{"code": "123456"}, http.StatusUnauthorized, nil)
	var out map[string]time.Time
	c.expect("POST", "/account/reauth", map[string]string{"password": testPassword}, http.StatusOK, &out)
	if !out["reauthenticated_until"].After(e.clock.Now()) {
		t.Fatalf("until %v", out)
	}
	c.expect("GET", "/account/export", nil, http.StatusOK, nil)
}

func TestAccountUpdateLanguage(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.Languages = []string{"en", "de"} })
	c, _ := e.loggedIn()
	var u User
	c.expect("PATCH", "/account", map[string]string{"language": "en"}, http.StatusOK, &u)
	if u.Language != "en" {
		t.Fatalf("language %s", u.Language)
	}
	c.expect("PATCH", "/account", map[string]string{"language": "ja"}, http.StatusBadRequest, nil)
}

func TestPasswordChange(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	other := e.client()
	other.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	c.expect("POST", "/account/password", map[string]string{"current_password": "wrong password", "new_password": "a new password"}, http.StatusUnauthorized, nil)
	c.expect("POST", "/account/password", map[string]string{"current_password": testPassword, "new_password": "short"}, http.StatusBadRequest, nil)
	c.expect("POST", "/account/password", map[string]string{"current_password": testPassword, "new_password": "a new password"}, http.StatusNoContent, nil)
	c.expect("GET", "/account", nil, http.StatusOK, nil)
	other.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	m := e.waitMail(mail.KindPasswordChanged, email)
	if !strings.Contains(m.Text, testOrigin+"/reset-password") {
		t.Fatalf("mail %s", m.Text)
	}
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": "a new password"}, http.StatusOK, nil)
}

func TestPasswordReset(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	anon := e.client()
	anon.expect("POST", "/auth/password/reset", map[string]string{"email": email}, http.StatusForbidden, nil)
	r1 := anon.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": anon.altcha()}, http.StatusAccepted, nil)
	r2 := anon.expect("POST", "/auth/password/reset", map[string]string{"email": uniqueEmail(), "altcha": anon.altcha()}, http.StatusAccepted, nil)
	if string(r1.body) != string(r2.body) {
		t.Fatal("reset responses differ")
	}
	tok := e.mailToken(mail.KindPasswordReset, email)
	anon.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": tok, "password": "x"}, http.StatusBadRequest, nil)
	anon.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": tok, "password": "brand new password"}, http.StatusNoContent, nil)
	anon.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": tok, "password": "brand new password"}, http.StatusBadRequest, nil)
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	anon.expect("POST", "/auth/login", map[string]string{"email": email, "password": "brand new password"}, http.StatusOK, nil)

	// Links expire after an hour.
	anon.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": anon.altcha()}, http.StatusAccepted, nil)
	e.drainMail()
	tok = e.mailToken(mail.KindPasswordReset, email)
	e.clock.Advance(61 * time.Minute)
	anon.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": tok, "password": "another password"}, http.StatusBadRequest, nil)
}

func TestPasswordResetVerifiesUnverifiedAccount(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := uniqueEmail()
	c.expect("POST", "/auth/register", map[string]string{"email": email, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
	c.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": e.mailToken(mail.KindPasswordReset, email), "password": "brand new password"}, http.StatusNoContent, nil)
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": "brand new password"}, http.StatusOK, nil)
}

func TestEmailChangeAndRevert(t *testing.T) {
	e := newEnv(t)
	c, oldEmail := e.loggedIn()
	_, taken := e.loggedIn()
	newEmail := uniqueEmail()
	c.expect("POST", "/account/email", map[string]string{"email": "bad"}, http.StatusBadRequest, nil)
	c.expect("POST", "/account/email", map[string]string{"email": oldEmail}, http.StatusBadRequest, nil)
	c.expect("POST", "/account/email", map[string]string{"email": taken}, http.StatusAccepted, nil)
	c.expect("POST", "/account/email", map[string]string{"email": newEmail}, http.StatusAccepted, nil)
	e.drainMail()
	if _, ok := e.mailer.Find(mail.KindEmailChangeVerify, taken); ok {
		t.Fatal("mail sent to a taken address")
	}
	tok := e.mailToken(mail.KindEmailChangeVerify, newEmail)
	anon := e.client()
	anon.expect("POST", "/auth/email/confirm", map[string]string{"token": tok}, http.StatusNoContent, nil)
	var u User
	c.expect("GET", "/account", nil, http.StatusOK, &u)
	if u.Email != newEmail {
		t.Fatalf("email %s", u.Email)
	}
	notice := e.waitMail(mail.KindEmailChangeNotice, oldEmail)
	if !strings.Contains(notice.Text, newEmail) || !strings.Contains(notice.Text, "/email-revert#token=") {
		t.Fatalf("notice %s", notice.Text)
	}
	anon.expect("POST", "/auth/email/revert", map[string]string{"token": e.mailToken(mail.KindEmailChangeNotice, oldEmail)}, http.StatusNoContent, nil)
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	// The revert removed the password; the restored mailbox sets a new one.
	anon.expect("POST", "/auth/login", map[string]string{"email": oldEmail, "password": testPassword}, http.StatusUnauthorized, nil)
	reverted := e.waitMail(mail.KindEmailReverted, oldEmail)
	if !strings.Contains(reverted.Text, newEmail) || !strings.Contains(reverted.Text, "/reset-password#token=") {
		t.Fatalf("reverted mail %s", reverted.Text)
	}
	anon.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": e.mailToken(mail.KindEmailReverted, oldEmail), "password": "a fresh password"}, http.StatusNoContent, nil)
	e.clock.Advance(maxLoginBackoff)
	anon.expect("POST", "/auth/login", map[string]string{"email": oldEmail, "password": "a fresh password"}, http.StatusOK, nil)

	// Sudo is required.
	e.clock.Advance(6 * time.Minute)
	anon.expect("POST", "/account/email", map[string]string{"email": uniqueEmail()}, http.StatusForbidden, nil)
}

func TestEmailChangeConflict(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	target := uniqueEmail()
	c.expect("POST", "/account/email", map[string]string{"email": target}, http.StatusAccepted, nil)
	tok := e.mailToken(mail.KindEmailChangeVerify, target)
	// Someone registers the target address before the link is used.
	r := e.client()
	r.expect("POST", "/auth/register", map[string]string{"email": target, "password": testPassword, "altcha": r.altcha()}, http.StatusAccepted, nil)
	r.expect("POST", "/auth/email/confirm", map[string]string{"token": tok}, http.StatusConflict, nil)
}

func TestDeletionCancelByLink(t *testing.T) {
	e := newEnv(t)
	var requested, cancelled []User
	e.hooks.OnDeletionRequested = func(_ context.Context, _ pgxTx, u User) error { requested = append(requested, u); return nil }
	e.hooks.OnDeletionCancelled = func(_ context.Context, _ pgxTx, u User) error { cancelled = append(cancelled, u); return nil }
	e.a.hooks.OnDeletionRequested, e.a.hooks.OnDeletionCancelled = e.hooks.OnDeletionRequested, e.hooks.OnDeletionCancelled
	c, email := e.loggedIn()
	var out map[string]time.Time
	c.expect("POST", "/account/deletion", nil, http.StatusAccepted, &out)
	if d := out["deletion_scheduled_for"].Sub(e.clock.Now()); d < 13*24*time.Hour || len(requested) != 1 || requested[0].DeletionRequestedAt == nil {
		t.Fatalf("scheduled %v hooks %+v", d, requested)
	}
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	m := e.waitMail(mail.KindDeletionScheduled, email)
	if !strings.Contains(m.Text, out["deletion_scheduled_for"].UTC().Format("2006-01-02")) {
		t.Fatalf("mail %s", m.Text)
	}
	anon := e.client()
	anon.expect("POST", "/auth/deletion/cancel", map[string]string{"token": e.mailToken(mail.KindDeletionScheduled, email)}, http.StatusNoContent, nil)
	if len(cancelled) != 1 {
		t.Fatal("cancel hook not called")
	}
	var lr loginResponse
	anon.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	if lr.Status != "ok" {
		t.Fatalf("login %+v", lr)
	}
}

func TestDeletionRestoreOnLoginAndPurge(t *testing.T) {
	e := newEnv(t)
	var deleted []User
	e.hooks.OnUserDeleted = func(_ context.Context, _ pgxTx, u User) error { deleted = append(deleted, u); return nil }
	c, email := e.loggedIn()
	secret, _ := enableTOTP(t, e, c)
	c.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)

	// Login during the grace period passes MFA, then offers a restore.
	var lr loginResponse
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	e.clock.Advance(30 * time.Second)
	c.expect("POST", "/auth/login/totp", map[string]string{"code": totpCode(t, e, secret)}, http.StatusOK, &lr)
	if lr.Status != "restore_required" || lr.DeletionScheduledFor == nil {
		t.Fatalf("login %+v", lr)
	}
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	c.expect("POST", "/auth/login/restore", nil, http.StatusOK, &lr)
	if lr.Status != "ok" || lr.User.DeletionRequestedAt != nil {
		t.Fatalf("restore %+v", lr)
	}
	c.expect("GET", "/account", nil, http.StatusOK, nil)

	// Delete again and let the grace period run out.
	c.expect("POST", "/account/deletion", nil, http.StatusAccepted, nil)
	e.clock.Advance(13 * 24 * time.Hour)
	if rep, _ := e.a.RunJobsOnce(context.Background()); rep.DeletedPurged != 0 {
		t.Fatal("purged early")
	}
	e.clock.Advance(24*time.Hour + time.Minute)
	rep, err := e.a.RunJobsOnce(context.Background())
	if err != nil || rep.DeletedPurged != 1 || len(deleted) != 1 || deleted[0].Email != email {
		t.Fatalf("purge %+v %v %+v", rep, err, deleted)
	}
	e.waitMail(mail.KindDeletionCompleted, email)
	if _, err := e.a.q.GetUserByEmail(context.Background(), email); err == nil {
		t.Fatal("user still exists")
	}
}

func TestPurgeUnverifiedAndHookFailure(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	stale, fresh := uniqueEmail(), uniqueEmail()
	c.expect("POST", "/auth/register", map[string]string{"email": stale, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	e.clock.Advance(6 * 24 * time.Hour)
	c.expect("POST", "/auth/register", map[string]string{"email": fresh, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
	verified := e.signup(c)
	e.clock.Advance(24*time.Hour + time.Minute)
	e.hooks.OnUserDeleted = func(context.Context, pgxTx, User) error { return errors.New("project cleanup failed") }
	if _, err := e.a.RunJobsOnce(context.Background()); err == nil {
		t.Fatal("hook error swallowed")
	}
	e.user(stale)
	e.hooks.OnUserDeleted = nil
	rep, err := e.a.RunJobsOnce(context.Background())
	if err != nil || rep.UnverifiedPurged != 1 {
		t.Fatalf("purge %+v %v", rep, err)
	}
	e.user(fresh)
	e.user(verified)
}

func TestJobsSkipWhileLocked(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	conn, err := e.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", jobLockKey); err != nil {
		t.Fatal(err)
	}
	rep, err := e.a.RunJobsOnce(ctx)
	if err != nil || !rep.Skipped {
		t.Fatalf("not skipped: %+v %v", rep, err)
	}
	_, _ = conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", jobLockKey)
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := e.a.RunJobs(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RunJobs: %v", err)
	}
}

func TestExport(t *testing.T) {
	e := newEnv(t, func(_ *Config, d *Deps) {
		d.Hooks.Export = func(_ context.Context, u User) (any, error) {
			return map[string]any{"goals": []string{"climb"}, "owner": u.ID}, nil
		}
	})
	c, email := e.loggedIn()
	registerPasskey(t, c, "Laptop")
	r := c.expect("GET", "/account/export", nil, http.StatusOK, nil)
	if !strings.Contains(r.Header.Get("Content-Disposition"), "attachment") {
		t.Fatal("not an attachment")
	}
	var doc map[string]json.RawMessage
	r.json(t, &doc)
	for _, k := range []string{"account", "sessions", "passkeys", "identities", "project"} {
		if _, ok := doc[k]; !ok {
			t.Fatalf("missing %s in %s", k, r.body)
		}
	}
	if !strings.Contains(string(doc["account"]), email) || !strings.Contains(string(doc["project"]), "climb") {
		t.Fatalf("doc %s", r.body)
	}
	if strings.Contains(string(r.body), "token_hash") || strings.Contains(string(r.body), "argon2") {
		t.Fatal("export leaks secrets")
	}
}
