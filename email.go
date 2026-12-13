package authkit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

func (a *Auth) handleEmailChange(w http.ResponseWriter, r *http.Request, p *principal) {
	var req emailRequest
	if !decode(w, r, &req) || !a.requireSudo(w, p) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email")
		return
	}
	if email == p.user.Email {
		writeError(w, http.StatusBadRequest, "email_unchanged")
		return
	}
	if !a.allow(w, r, ruleMailAccount, "user:"+p.user.ID.String()) {
		return
	}
	// After the response, so neither the answer nor its timing reveals whether the new address is taken.
	a.background(r.Context(), func(ctx context.Context) {
		if err := a.sendEmailChange(ctx, p.user, email); err != nil {
			a.log.ErrorContext(ctx, "authkit: email change request", slog.Any("err", err))
		}
	})
	a.audit(r.Context(), "email_change_requested", p.user.ID)
	writeJSON(w, http.StatusAccepted, accepted)
}

// sendEmailChange mails a confirmation link to a free address; a taken one gets no mail.
func (a *Auth) sendEmailChange(ctx context.Context, u db.AuthkitUser, email string) error {
	var tok string
	err := a.inTx(ctx, func(q *db.Queries, _ pgx.Tx) error {
		cur, err := q.LockUser(ctx, u.ID)
		if err != nil {
			return err
		}
		// A reset, password change or logout-all since the request voids it, like a token issued before.
		if cur.SecurityVersion != u.SecurityVersion || cur.Email != u.Email {
			return errStaleToken
		}
		// The older link dies in both cases; if it survived only for a taken address, it would tell the two apart.
		if err := q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: u.ID, Purpose: purposeEmailChange}); err != nil {
			return err
		}
		if _, err := q.GetUserByEmail(ctx, email); !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		tok, err = a.newEmailToken(ctx, q, u.ID, purposeEmailChange, email)
		return err
	})
	if errors.Is(err, errStaleToken) || errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil || tok == "" {
		return err
	}
	a.sendMail(mail.KindEmailChangeVerify, u.ID, u.Language, email, mail.Data{
		Link: a.cfg.tokenLink(LinkEmailChange, u.Language, tok), NewEmail: email, ValidFor: a.cfg.EmailChangeTTL})
	return nil
}

// handleEmailConfirm needs a session of the account that asked for the change: the link alone proves the mailbox, and a
// click by somebody whose address another person entered would put it on that person's account. Both checks come before
// the token is used up, so the link still works after signing in. See docs/adr/0011-email-change-needs-the-session.md.
func (a *Auth) handleEmailConfirm(w http.ResponseWriter, r *http.Request, p *principal) {
	var req tokenRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleTokenIP, a.ipKey(r)) {
		return
	}
	t, ok := a.peekToken(w, r, req.Token, purposeEmailChange)
	if !ok {
		return
	}
	// Only who holds the mailed link gets here, so a code of its own gives nothing away and lets the page offer to
	// switch accounts. It must not say which account or address is meant.
	if t.UserID != p.user.ID {
		writeError(w, http.StatusForbidden, "wrong_account")
		return
	}
	ctx := r.Context()
	revert, err := a.confirmEmail(ctx, p.user, t)
	switch {
	// A reset, password change or logout-all since the request voids the link, so signing in again would not help.
	case errors.Is(err, errStaleUser), errors.Is(err, errStaleToken), errors.Is(err, pgx.ErrNoRows):
		writeError(w, http.StatusBadRequest, "invalid_token")
		return
	case isUniqueViolation(err):
		writeError(w, http.StatusConflict, "email_in_use")
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "email_changed", p.user.ID)
	d := mail.Data{Email: p.user.Email, NewEmail: t.Email}
	if revert == "" {
		a.sendMail(mail.KindEmailChangedBack, p.user.ID, p.user.Language, p.user.Email, d)
	} else {
		d.Link, d.ValidFor = a.cfg.tokenLink(LinkEmailRevert, p.user.Language, revert), a.cfg.RevertTTL
		a.sendMail(mail.KindEmailChangeNotice, p.user.ID, p.user.Language, p.user.Email, d)
	}
	w.WriteHeader(http.StatusNoContent)
}

// confirmEmail uses the link up and moves u to the new address. It returns a revert token for the old one, or none if
// the account only goes back to an address it left a short time ago.
func (a *Auth) confirmEmail(ctx context.Context, u db.AuthkitUser, t db.AuthkitEmailToken) (string, error) {
	var revert string
	err := a.inUserTx(ctx, u, func(q *db.Queries, _ pgx.Tx) error {
		if _, err := q.ConsumeEmailToken(ctx, db.ConsumeEmailTokenParams{TokenHash: t.TokenHash, Purpose: purposeEmailChange, Now: a.now()}); err != nil {
			return err
		}
		if t.SecurityVersion != u.SecurityVersion || t.PreviousEmail == nil || *t.PreviousEmail != u.Email {
			return errStaleToken
		}
		if err := q.UpdateUserEmail(ctx, db.UpdateUserEmailParams{ID: u.ID, Email: t.Email, Now: a.now()}); err != nil {
			return err
		}
		if err := q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: u.ID, Purpose: purposeEmailChange}); err != nil {
			return err
		}
		back, err := q.GetOldestEmailTokenFor(ctx, db.GetOldestEmailTokenForParams{UserID: u.ID, Purpose: purposeEmailRevert, Email: t.Email, Now: a.now()})
		switch {
		case err == nil:
			// The owner takes the address back by hand. The addresses in between may be somebody else's, so their links
			// die. The one that is kept is the owner's and still removes whatever was added since the first change.
			return q.DeleteEmailTokensSince(ctx, db.DeleteEmailTokensSinceParams{UserID: u.ID, Purpose: purposeEmailRevert, Since: back.CreatedAt, Keep: back.TokenHash})
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		revert, err = a.issueEmailToken(ctx, q, u.ID, purposeEmailRevert, u.Email, &t.CreatedAt)
		return err
	})
	return revert, err
}

// handleEmailRevert hands the account back to the old mailbox, without a session because its owner may have lost
// access: it restores the address, signs out everywhere, removes the password and every passkey, TOTP and OAuth link
// added since the change was requested, and mails a password link to the restored address. See
// docs/adr/0006-email-change-and-revert.md and docs/adr/0012-protect-the-revert-link.md.
func (a *Auth) handleEmailRevert(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleTokenIP, a.ipKey(r)) {
		return
	}
	t, ok := a.peekToken(w, r, req.Token, purposeEmailRevert)
	if !ok {
		return
	}
	ctx := r.Context()
	u, reset, err := a.useRevertToken(ctx, t)
	if errors.Is(err, errAddressTaken) { // perhaps only since this moment, by a registration nobody confirmed
		u, reset, err = a.useRevertToken(ctx, t)
	}
	switch {
	case errors.Is(err, errStaleToken):
		writeError(w, http.StatusBadRequest, "invalid_token")
		return
	case errors.Is(err, errAddressTaken):
		writeError(w, http.StatusConflict, "email_in_use")
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "email_reverted", u.ID)
	a.sendMail(mail.KindEmailReverted, u.ID, u.Language, t.Email, mail.Data{
		Link: a.cfg.tokenLink(LinkReset, u.Language, reset), Email: t.Email, NewEmail: u.Email, ValidFor: a.cfg.ResetTTL})
	w.WriteHeader(http.StatusNoContent)
}

// useRevertToken uses the link up and reverts the change in one transaction, so a refused revert leaves the link
// usable. It returns the account as it was before and a password reset token. It fails with errStaleToken or
// errAddressTaken; any other error, even a database one, may be the host's from OnUserDeleted.
func (a *Auth) useRevertToken(ctx context.Context, t db.AuthkitEmailToken) (u db.AuthkitUser, reset string, err error) {
	var freed uuid.UUID
	err = a.inTx(ctx, func(q *db.Queries, tx pgx.Tx) error {
		var err error
		if u, err = q.LockUser(ctx, t.UserID); err == nil {
			_, err = q.ConsumeEmailToken(ctx, db.ConsumeEmailTokenParams{TokenHash: t.TokenHash, Purpose: purposeEmailRevert, Now: a.now()})
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return errStaleToken
		}
		if err != nil {
			return err
		}
		if u.Email != t.Email {
			if freed, err = a.freeAddress(ctx, q, tx, t.Email); err != nil {
				return err
			}
		}
		if reset, err = a.revertEmail(ctx, q, u, t); isUniqueViolation(err) {
			return errAddressTaken
		}
		return err
	})
	if err == nil && freed != uuid.Nil {
		a.audit(ctx, "user_purged", freed, slog.Bool("requested", false))
	}
	return u, reset, err
}

var errAddressTaken = errors.New("another account holds the address")

// freeAddress deletes an unverified account that holds email and returns its id, or fails with errAddressTaken. Only
// the mailbox gets a revert link, so a registration that the mailbox never confirmed must not block it; without this
// somebody who moved an account could register the old address and keep its owner out.
//
// The caller holds another user's row. That cannot deadlock: that account is verified, the one locked here was not, and
// nobody locks them in the other order.
func (a *Auth) freeAddress(ctx context.Context, q *db.Queries, tx pgx.Tx, email string) (uuid.UUID, error) {
	u, err := q.GetUserByEmail(ctx, email)
	if err == nil && u.EmailVerifiedAt == nil {
		u, err = q.LockUserForPurge(ctx, u.ID) // it may have been verified meanwhile
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return uuid.Nil, nil
	case err != nil:
		return uuid.Nil, err
	case u.EmailVerifiedAt != nil:
		return uuid.Nil, errAddressTaken
	}
	return u.ID, a.deleteUser(ctx, q, tx, u)
}

// revertEmail applies a revert inside a transaction and returns a password reset token for the restored address.
func (a *Auth) revertEmail(ctx context.Context, q *db.Queries, u db.AuthkitUser, t db.AuthkitEmailToken) (string, error) {
	now := a.now()
	since := t.CreatedAt.Add(-a.cfg.EmailChangeTTL) // tokens from before ChangeRequestedAt existed
	if t.ChangeRequestedAt != nil {
		since = *t.ChangeRequestedAt
	}
	steps := []func() error{
		func() error {
			return q.UpdateUserEmail(ctx, db.UpdateUserEmailParams{ID: u.ID, Email: t.Email, Now: now})
		},
		func() error {
			return q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{ID: u.ID, PasswordHash: nil, Now: now})
		},
		func() error {
			_, err := q.DeleteWebAuthnCredentialsCreatedAfter(ctx, db.DeleteWebAuthnCredentialsCreatedAfterParams{UserID: u.ID, After: since})
			return err
		},
		func() error {
			_, err := q.DeleteOAuthIdentitiesCreatedAfter(ctx, db.DeleteOAuthIdentitiesCreatedAfterParams{UserID: u.ID, After: since})
			return err
		},
		func() error {
			n, err := q.DisableTOTPEnabledAfter(ctx, db.DisableTOTPEnabledAfterParams{ID: u.ID, After: since, Now: now})
			if err != nil || n == 0 {
				return err
			}
			return q.DeleteRecoveryCodes(ctx, u.ID)
		},
		func() error { return q.DeleteUserSessions(ctx, u.ID) },
		func() error { return a.revokeCredentialsState(ctx, q, u.ID) },
		func() error {
			return q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: u.ID, Purpose: purposeReset})
		},
		// Revert links issued after this one (a chained change) die; older ones stay with their owners.
		func() error {
			return q.DeleteEmailTokensSince(ctx, db.DeleteEmailTokensSinceParams{UserID: u.ID, Purpose: purposeEmailRevert, Since: t.CreatedAt, Keep: t.TokenHash})
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return "", err
		}
	}
	return a.newEmailToken(ctx, q, u.ID, purposeReset, t.Email)
}
