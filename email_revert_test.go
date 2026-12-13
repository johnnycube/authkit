package authkit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/johnnycube/authkit/mail"
)

// The old mailbox gets the account back, whatever whoever moved it does meanwhile (ADR 0006, ADR 0012).

// moveTo changes the address and returns the revert link's token, or "" if the old address got a notice without one.
func (c *client) moveTo(next string) string {
	c.e.t.Helper()
	var u User
	c.expect("GET", "/account", nil, http.StatusOK, &u)
	links, plain := c.e.mailer.Count(mail.KindEmailChangeNotice, u.Email), c.e.mailer.Count(mail.KindEmailChangedBack, u.Email)
	c.expect("POST", "/auth/email/confirm", map[string]string{"token": c.requestEmailChange(next)}, http.StatusNoContent, nil)
	c.e.clock.Advance(time.Minute)
	switch {
	case c.e.mailer.Count(mail.KindEmailChangeNotice, u.Email) == links+1:
		return c.e.mailToken(mail.KindEmailChangeNotice, u.Email)
	case c.e.mailer.Count(mail.KindEmailChangedBack, u.Email) == plain+1:
		return ""
	}
	c.e.t.Fatalf("%s got no notice", u.Email)
	return ""
}

func withoutLimits(c *Config, _ *Deps) { c.DevInsecureCookies, c.DevDisableRateLimits = true, true }

func (e *env) revert(tok string) string {
	e.t.Helper()
	r := e.client().do("POST", "/auth/email/revert", map[string]string{"token": tok})
	if code := r.errCode(); code != "" {
		return code
	}
	return r.Status
}

// moving the account and registering the old address, unverified, does not keep the owner out.
func TestRevertDeletesAnUnverifiedAccount(t *testing.T) {
	e := newEnv(t)
	var deleted []uuid.UUID
	var hookErr error
	e.hooks.OnUserDeleted = func(_ context.Context, _ pgx.Tx, u User) error {
		deleted = append(deleted, u.ID)
		return hookErr
	}
	owner, a := e.loggedIn()
	id := e.user(a).ID
	link := owner.moveTo(uniqueEmail())
	e.client().register(a, "squatter password")
	squatter := e.user(a).ID
	verify := e.mailToken(mail.KindVerifyEmail, a)

	// A failing hook undoes everything, and the link can be used again. Its error is the host's, also if it looks like
	// one of authkit's own.
	for _, hookErr = range []error{errors.New("no disk"), fmt.Errorf("no profile: %w", pgx.ErrNoRows), &pgconn.PgError{Code: "23505", Message: "no tag"}} {
		e.logs.Reset()
		if got := e.revert(link); got != "internal" {
			t.Fatalf("with a hook failing with %q: %s", hookErr, got)
		}
		if e.user(a).ID != squatter || !strings.Contains(e.logs.String(), hookErr.Error()[:7]) {
			t.Fatalf("after %q: account %s, log %s", hookErr, e.user(a).ID, e.logs)
		}
	}
	hookErr, deleted = nil, nil
	if got := e.revert(link); got != "204 No Content" {
		t.Fatalf("revert: %s", got)
	}
	if u := e.user(a); u.ID != id || u.EmailVerifiedAt == nil {
		t.Fatalf("%s belongs to %s, want %s", a, u.ID, id)
	}
	if len(deleted) != 1 || deleted[0] != squatter {
		t.Fatalf("OnUserDeleted ran for %v, want the unverified account", deleted)
	}
	e.client().expect("POST", "/auth/verify", map[string]string{"token": verify, "password": "squatter password"}, http.StatusBadRequest, nil)
	if got := e.revert(link); got != "invalid_token" {
		t.Fatalf("second use: %s", got)
	}
}

// the revert and the owner of the other account meet: whoever comes first wins, and the link is not lost.
func TestRevertMeetsVerification(t *testing.T) {
	setup := func(t *testing.T) (e *env, a, link, verify string, squatter uuid.UUID) {
		e = newEnv(t)
		c, a := e.loggedIn()
		link = c.moveTo(uniqueEmail())
		e.client().register(a, ownerPassword)
		return e, a, link, e.mailToken(mail.KindVerifyEmail, a), e.user(a).ID
	}
	t.Run("verified first", func(t *testing.T) {
		e, a, link, _, squatter := setup(t)
		c := e.client()
		got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR UPDATE", squatter, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), "UPDATE authkit.users SET email_verified_at = now() WHERE id = $1", squatter)
			return err
		}, c.send("POST", "/auth/email/revert", map[string]string{"token": link}))
		if got != "email_in_use" || e.user(a).ID != squatter {
			t.Fatalf("revert: %s", got)
		}
		if _, err := e.pool.Exec(t.Context(), "DELETE FROM authkit.users WHERE id = $1", squatter); err != nil {
			t.Fatal(err)
		}
		if got := e.revert(link); got != "204 No Content" {
			t.Fatalf("with the address free: %s", got)
		}
	})
	t.Run("reverted first", func(t *testing.T) {
		e, a, link, verify, squatter := setup(t)
		tok, err := e.a.tokens.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		var owner uuid.UUID
		if err := e.pool.QueryRow(t.Context(), "SELECT user_id FROM authkit.email_tokens WHERE token_hash = $1", tok).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		// The verification waits for the revert, which has already deleted its account.
		got := e.overtake("SELECT 1 FROM authkit.users WHERE id = $1 FOR UPDATE", squatter, func(tx pgx.Tx) error {
			_, err := e.a.freeAddress(t.Context(), e.a.q.WithTx(tx), tx, a)
			return err
		}, e.client().send("POST", "/auth/verify", map[string]string{"token": verify, "password": ownerPassword}))
		if got != "invalid_token" {
			t.Fatalf("verify: %s", got)
		}
		if got := e.revert(link); got != "204 No Content" || e.user(a).ID != owner {
			t.Fatalf("revert: %s", got)
		}
	})
}

// an address that is registered between the check and the change is taken back as well.
func TestRevertMeetsRegistration(t *testing.T) {
	e := newEnv(t)
	c, a := e.loggedIn()
	id := e.user(a).ID
	link := c.moveTo(uniqueEmail())
	got := e.overtake("INSERT INTO authkit.users (id, email, language, created_at, updated_at) VALUES (gen_random_uuid(), $1, 'en', now(), now())", a,
		func(pgx.Tx) error { return nil }, e.client().send("POST", "/auth/email/revert", map[string]string{"token": link}))
	if got != "204 No Content" || e.user(a).ID != id {
		t.Fatalf("revert: %s", got)
	}
}

// reverts, registrations, verifications, confirmations and the purge at once: no deadlock, no 500, no lost link.
func TestRevertStorm(t *testing.T) {
	e := newEnv(t, withoutLimits)
	var mu sync.Mutex
	answers := map[string]int{}
	for round := range 12 {
		type account struct{ a, link, verify string }
		var accounts [2]account
		var reqs []func() string
		for i := range accounts {
			c, a := e.loggedIn()
			link := c.moveTo(uniqueEmail())
			e.client().register(a, ownerPassword)
			accounts[i] = account{a, link, e.mailToken(mail.KindVerifyEmail, a)}
			reqs = append(reqs,
				e.client().send("POST", "/auth/email/revert", map[string]string{"token": link}),
				e.client().send("POST", "/auth/email/revert", map[string]string{"token": link}),
				e.client().send("POST", "/auth/verify", map[string]string{"token": accounts[i].verify, "password": ownerPassword}),
				e.client().send("POST", "/auth/register", map[string]string{"email": a, "password": "squatter password", "altcha": e.client().altcha()}),
				c.send("POST", "/auth/email/confirm", map[string]string{"token": c.requestEmailChange(uniqueEmail())}),
			)
		}
		reqs = append(reqs, func() string {
			if _, _, err := e.a.purge(context.Background(), e.clock.Now().Add(time.Hour), false); err != nil {
				return "purge failed: " + err.Error()
			}
			return "purged"
		})
		var wg sync.WaitGroup
		for i, req := range reqs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// The verification hashes a password first; give it a chance to win.
				delay := (i*5 + round*7) % 23
				if i%5 < 2 {
					delay += round % 3 * 40
				}
				time.Sleep(time.Duration(delay) * time.Millisecond)
				got := req()
				mu.Lock()
				answers[got]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		e.a.bg.Wait()
		for _, acc := range accounts {
			// Either the owner has the address back, or a verified account holds it and the link is still good.
			switch got := e.revert(acc.link); got {
			case "invalid_token":
				var n int
				if err := e.pool.QueryRow(t.Context(), "SELECT count(*) FROM authkit.email_tokens t JOIN authkit.users u ON u.id = t.user_id WHERE t.purpose = 'email_revert' AND t.email = $1 AND u.email = $1 AND t.used_at IS NOT NULL", acc.a).Scan(&n); err != nil || n == 0 {
					t.Errorf("round %d: the link is gone and the owner is out (%v)", round, err)
				}
			case "email_in_use", "204 No Content":
			default:
				t.Errorf("round %d: %s", round, got)
			}
		}
	}
	t.Log(answers)
	for got := range answers {
		if got == "internal" || len(got) > 12 && got[:12] == "purge failed" {
			t.Errorf("%s: %d times", got, answers[got])
		}
	}
}

// the owner moves the account back by hand: the attacker's address gets a notice, but no way back.
func TestMovingBackLeavesNoLinkInBetween(t *testing.T) {
	e := newEnv(t)
	attacker, a := e.loggedIn()
	owner := e.client()
	owner.ak().Login(a, testPassword)
	b := uniqueEmail()
	first := attacker.moveTo(b)
	registerPasskey(t, attacker, "attacker key")
	if link := owner.moveTo(a); link != "" {
		t.Fatal("the address in between got a link")
	}
	n := e.waitMail(mail.KindEmailChangedBack, b)
	if n.Text == "" || e.mailer.Count(mail.KindEmailChangeNotice, b) != 0 {
		t.Fatalf("notice %q", n.Text)
	}
	// The passkey is still there. Moving the account again gives the owner a link again, and the first one, which also
	// removes the passkey, stays.
	if link := attacker.moveTo(b); link == "" {
		t.Fatal("no link after the second change")
	}
	if got := e.revert(first); got != "204 No Content" {
		t.Fatalf("the owner's first link: %s", got)
	}
	u := e.user(a)
	if keys, err := e.a.q.ListWebAuthnCredentials(t.Context(), u.ID); err != nil || len(keys) != 0 {
		t.Fatalf("%d passkeys survived (%v)", len(keys), err)
	}
}

// whatever the attacker does with addresses of their own, the owner's link works and theirs do not afterwards.
func TestOwnersLinkSurvivesEveryChange(t *testing.T) {
	for _, path := range []string{"B", "BC", "BCB", "BCBC", "BCDB", "BCDCB", "BCBDBC"} {
		t.Run(path, func(t *testing.T) {
			e := newEnv(t, withoutLimits)
			c, a := e.loggedIn()
			addr := map[rune]string{'B': uniqueEmail(), 'C': uniqueEmail(), 'D': uniqueEmail()}
			var owners string
			var others []string
			for i, p := range path {
				e.reauth(c)
				link := c.moveTo(addr[p])
				if i == 0 {
					owners = link
				} else if link != "" {
					others = append(others, link)
				}
			}
			if got := e.revert(owners); got != "204 No Content" || e.user(a).Email != a {
				t.Fatalf("the owner's link: %s", got)
			}
			for _, link := range others {
				if got := e.revert(link); got != "invalid_token" {
					t.Errorf("a later link: %s", got)
				}
			}
		})
	}
}

// returning to an address drops only the links issued since the account left it.
func TestMovingBackInAChain(t *testing.T) {
	for _, tc := range []struct{ path, open string }{
		{"BCA", "A"}, {"BA", "A"}, {"BAB", "AA"}, {"BABA", "A"}, {"BCB", "AB"}, {"BCBA", "A"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			e := newEnv(t, withoutLimits)
			c, a := e.loggedIn()
			id := e.user(a).ID
			addr := map[rune]string{'A': a, 'B': uniqueEmail(), 'C': uniqueEmail()}
			for _, p := range tc.path {
				e.reauth(c)
				c.moveTo(addr[p])
			}
			rows, err := e.pool.Query(t.Context(), "SELECT email FROM authkit.email_tokens WHERE user_id = $1 AND purpose = 'email_revert' AND used_at IS NULL ORDER BY created_at", id)
			if err != nil {
				t.Fatal(err)
			}
			open, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, to := range open {
				for name, address := range addr {
					if address == to {
						got += string(name)
					}
				}
			}
			if got != tc.open {
				t.Fatalf("open links to %q, want %q", got, tc.open)
			}
		})
	}
}

// which link is the older one does not depend on the clock: with replicas that disagree, or two changes in one instant,
// the owner's link would count as the later one and go.
func TestOwnersLinkIsTheOldestOnAnyClock(t *testing.T) {
	for name, step := range map[string]time.Duration{"standing still": 0, "set back": -time.Hour} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, withoutLimits)
			c, a := e.loggedIn()
			b := uniqueEmail()
			change := func(to string) {
				c.expect("POST", "/auth/email/confirm", map[string]string{"token": c.requestEmailChange(to)}, http.StatusNoContent, nil)
			}
			change(b)
			owners := e.mailToken(mail.KindEmailChangeNotice, a)
			e.clock.Advance(step)
			change(uniqueEmail())
			change(b) // back by hand: drops the links issued after the one to b
			if got := e.revert(owners); got != "204 No Content" || e.user(a).Email != a {
				t.Fatalf("the owner's link: %s", got)
			}
			if n := e.mailer.Count(mail.KindEmailChangeNotice, b); n != 1 {
				t.Fatalf("%d links to the second address", n)
			}
			if got := e.revert(e.mailToken(mail.KindEmailChangeNotice, b)); got != "invalid_token" {
				t.Fatalf("the later link: %s", got)
			}
		})
	}
}

// reauth opens sudo mode again; the tests advance the clock with every change.
func (e *env) reauth(c *client) {
	e.t.Helper()
	c.expect("POST", "/account/reauth", map[string]string{"password": testPassword}, http.StatusOK, nil)
}
