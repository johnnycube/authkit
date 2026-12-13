package authkit

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/mail"
)

// Confirming an email change needs the mailed link and a session of the account that asked for it (ADR 0011).

// requestEmailChange asks for a change to next and returns the link's token.
func (c *client) requestEmailChange(next string) string {
	c.e.t.Helper()
	c.expect("POST", "/account/email", map[string]string{"email": next}, http.StatusAccepted, nil)
	return c.e.mailToken(mail.KindEmailChangeVerify, next)
}

func (c *client) confirmEmail(tok string) resp {
	c.e.t.Helper()
	return c.do("POST", "/auth/email/confirm", map[string]string{"token": tok})
}

// whoever asks for a change to another person's address gets neither their click nor a way back to an account of
// theirs, whoever is signed in where the link is opened.
func TestEmailChangeNeedsTheRequestingAccount(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(e *env) *client // the browser of the mailbox's owner
		want int
		code string
	}{
		{"signed out", func(e *env) *client { return e.client() }, http.StatusUnauthorized, "unauthorized"},
		{"signed in to an own account", func(e *env) *client { c, _ := e.loggedIn(); return c }, http.StatusForbidden, "wrong_account"},
		{"session ended", func(e *env) *client {
			c, _ := e.loggedIn()
			c.ak().Expect("POST", "/account/logout-all", nil, http.StatusNoContent, nil)
			return c
		}, http.StatusUnauthorized, "unauthorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			attacker, attackerMail := e.loggedIn()
			pk := registerPasskey(t, attacker, "key")
			victimMail := uniqueEmail()
			tok := attacker.requestEmailChange(victimMail)

			victim := tc.open(e)
			for range 2 { // a refused call does not use the link up
				r := victim.confirmEmail(tok)
				if r.StatusCode != tc.want || r.errCode() != tc.code {
					t.Fatalf("confirm: %d %s, want %d %s", r.StatusCode, r.body, tc.want, tc.code)
				}
				for _, secret := range []string{attackerMail, victimMail, e.user(attackerMail).ID.String()} {
					if strings.Contains(string(r.body), secret) {
						t.Fatalf("the answer names the account: %s", r.body)
					}
				}
			}
			if n := e.mailer.Count(mail.KindEmailChangeNotice, attackerMail); n != 0 {
				t.Fatalf("the attacker got %d revert links", n)
			}

			// The address is still free: its owner signs up, and nothing of the attacker's opens that account.
			owner := e.client()
			owner.ak().SignUp(e.mailer, victimMail, ownerPassword, "en")
			owner.ak().Login(victimMail, ownerPassword)
			var mine, theirs User
			owner.expect("GET", "/account", nil, http.StatusOK, &mine)
			e.client().expect("POST", "/auth/login", map[string]string{"email": victimMail, "password": testPassword}, http.StatusUnauthorized, nil)
			again := e.client()
			passkeyLogin(t, again, pk, http.StatusOK)
			again.expect("GET", "/account", nil, http.StatusOK, &theirs)
			if theirs.ID == mine.ID || theirs.Email != attackerMail {
				t.Fatalf("the attacker's passkey opens %s", theirs.Email)
			}
			// Even with the link, the attacker cannot take the address any more.
			if r := attacker.confirmEmail(tok); r.errCode() != "email_in_use" {
				t.Fatalf("late confirm: %d %s", r.StatusCode, r.body)
			}
		})
	}
}

// the requester may open the link anywhere, as long as they sign in there with the address the account still has.
func TestEmailChangeConfirmedAfterSigningIn(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	next := uniqueEmail()
	tok := c.requestEmailChange(next)
	phone := e.client()
	if r := phone.confirmEmail(tok); r.errCode() != "unauthorized" {
		t.Fatalf("signed out: %d %s", r.StatusCode, r.body)
	}
	phone.ak().Login(email, testPassword)
	e.clock.Advance(time.Hour) // no sudo mode needed: the request had it
	if r := phone.confirmEmail(tok); r.StatusCode != http.StatusNoContent {
		t.Fatalf("signed in: %d %s", r.StatusCode, r.body)
	}
	if r := phone.confirmEmail(tok); r.errCode() != "invalid_token" {
		t.Fatalf("second use: %d %s", r.StatusCode, r.body)
	}
	var u User
	c.expect("GET", "/account", nil, http.StatusOK, &u)
	if u.Email != next {
		t.Fatalf("address %s", u.Email)
	}

	// The old mailbox takes the account back without a session.
	e.client().expect("POST", "/auth/email/revert", map[string]string{"token": e.mailToken(mail.KindEmailChangeNotice, email)}, http.StatusNoContent, nil)
	phone.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	if e.user(email).Email != email {
		t.Fatal("address not restored")
	}
}

// a session that ran out counts as none, and a page elsewhere cannot use the one of its visitor.
func TestEmailChangeNeedsALiveSessionAndTheFrontend(t *testing.T) {
	e := newEnv(t, func(c *Config, _ *Deps) { c.SessionTTL = 2 * time.Hour })
	c, email := e.loggedIn()
	next := uniqueEmail()
	tok := c.requestEmailChange(next)
	foreign := c.ak()
	foreign.Origin = "https://evil.example"
	if r := foreign.Do("POST", "/auth/email/confirm", map[string]string{"token": tok}); r.StatusCode != http.StatusForbidden || r.ErrorCode() != "origin_forbidden" {
		t.Fatalf("foreign origin: %d %s", r.StatusCode, r.Body)
	}
	e.clock.Advance(2*time.Hour + time.Second)
	if r := c.confirmEmail(tok); r.StatusCode != http.StatusUnauthorized || r.errCode() != "unauthorized" {
		t.Fatalf("expired session: %d %s", r.StatusCode, r.body)
	}
	c.ak().Login(email, testPassword)
	if r := c.confirmEmail(tok); r.StatusCode != http.StatusNoContent {
		t.Fatalf("signed in again: %d %s", r.StatusCode, r.body)
	}
}

// a deletion request that overtakes the confirmation wins: its cancel link went to the old address.
func TestDeletionOvertakesEmailConfirm(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	tok := c.requestEmailChange(uniqueEmail())
	id := e.user(email).ID
	got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR UPDATE", id, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "UPDATE authkit.users SET deletion_requested_at = now() WHERE id = $1", id)
		return err
	}, c.send("POST", "/auth/email/confirm", map[string]string{"token": tok}))
	if got != "invalid_token" || e.user(email).ID != id {
		t.Fatalf("confirm: %s", got)
	}
}

// only somebody who holds a live link learns that it belongs to another account.
func TestEmailChangeAnswersUnknownTokens(t *testing.T) {
	e := newEnv(t)
	other, _ := e.loggedIn()
	c, _ := e.loggedIn()
	tok := other.requestEmailChange(uniqueEmail())
	other.expect("POST", "/account/logout-all", nil, http.StatusNoContent, nil)
	for name, raw := range map[string]string{"unknown": strings.Repeat("A", 43), "malformed": "x", "voided": tok} {
		if r := c.confirmEmail(raw); r.StatusCode != http.StatusBadRequest || r.errCode() != "invalid_token" {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	c.csrf = ""
	if r := c.confirmEmail(tok); r.errCode() != "csrf_failed" {
		t.Errorf("without the CSRF token: %d %s", r.StatusCode, r.body)
	}
}

// a reset that overtakes the confirmation wins; the link is dead, so signing in again would not help.
func TestResetOvertakesEmailConfirm(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	tok := c.requestEmailChange(uniqueEmail())
	got := e.overtakenByReset(email, c.send("POST", "/auth/email/confirm", map[string]string{"token": tok}))
	if got != "invalid_token" {
		t.Fatalf("confirm: %s", got)
	}
	if e.user(email).Email != email {
		t.Fatal("address moved after the reset")
	}
}

// the confirmation takes the account before the link, like every other transaction.
func TestEmailConfirmLocksTheUserFirst(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	tok := c.requestEmailChange(uniqueEmail())
	id := e.user(email).ID
	got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR NO KEY UPDATE", id, func(tx pgx.Tx) error {
		var used bool
		if err := tx.QueryRow(t.Context(), "SELECT used_at IS NOT NULL FROM authkit.email_tokens WHERE user_id = $1 AND purpose = 'email_change' FOR UPDATE", id).Scan(&used); err != nil {
			return err
		}
		if used {
			t.Error("the link was used up before the account was locked")
		}
		return nil
	}, c.send("POST", "/auth/email/confirm", map[string]string{"token": tok}))
	if got != "204 No Content" {
		t.Fatalf("confirm: %s", got)
	}
}
