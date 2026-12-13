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

func (a *Auth) handleResetRequest(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if !decode(w, r, &req) {
		return
	}
	if !a.allow(w, r, ruleMailIP, a.ipKey(r)) || !a.allow(w, r, ruleMailAccount, accountKey(req.Email)) || !a.requireAltcha(w, r, req.Altcha) {
		return
	}
	if email, ok := normalizeEmail(req.Email); ok {
		// After the response, so timing does not reveal whether the account exists.
		a.background(r.Context(), func(ctx context.Context) {
			if err := a.sendReset(ctx, email); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				a.log.ErrorContext(ctx, "authkit: password reset request", slog.Any("err", err))
			}
		})
	}
	writeJSON(w, http.StatusAccepted, accepted)
}

func (a *Auth) sendReset(ctx context.Context, email string) error {
	u, err := a.q.GetUserByEmail(ctx, email)
	if err != nil {
		return err
	}
	tok, err := a.newEmailToken(ctx, a.q, u.ID, purposeReset, u.Email)
	if err != nil {
		return err
	}
	a.sendMail(mail.KindPasswordReset, u.ID, u.Language, u.Email, mail.Data{Link: a.cfg.tokenLink(LinkReset, u.Language, tok), ValidFor: a.cfg.ResetTTL})
	a.audit(ctx, "password_reset_requested", u.ID)
	return nil
}

type resetConfirmRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (a *Auth) handleResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req resetConfirmRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleTokenIP, a.ipKey(r)) {
		return
	}
	if !a.validPassword(req.Password) {
		writeError(w, http.StatusBadRequest, "weak_password")
		return
	}
	// Only a live token earns an argon2id run; junk tokens cost a lookup.
	if _, ok := a.peekToken(w, r, req.Token, purposeReset); !ok {
		return
	}
	ctx := r.Context()
	hash, err := a.hashPassword(ctx, req.Password)
	if err != nil {
		a.hashError(w, r, err)
		return
	}
	t, ok := a.consumeToken(w, r, req.Token, purposeReset)
	if !ok {
		return
	}
	u, err := a.resetPassword(ctx, t, hash)
	if errors.Is(err, errStaleToken) || errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "invalid_token")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "password_reset", u.ID)
	a.sendMail(mail.KindPasswordChanged, u.ID, u.Language, u.Email, mail.Data{Link: a.cfg.link(LinkReset, u.Language)})
	w.WriteHeader(http.StatusNoContent)
}

// resetPassword sets the new hash, verifies the mailbox the link proved, revokes every session and cancels a
// pending email change. An account that was still unverified loses factors nobody proved the mailbox for.
func (a *Auth) resetPassword(ctx context.Context, t db.AuthkitEmailToken, hash string) (db.AuthkitUser, error) {
	var u db.AuthkitUser
	err := a.inTx(ctx, func(q *db.Queries, _ pgx.Tx) error {
		var err error
		if u, err = q.LockUser(ctx, t.UserID); err != nil {
			return err
		}
		if u.Email != t.Email {
			return errStaleToken
		}
		return a.applyReset(ctx, q, u, hash)
	})
	return u, err
}

func (a *Auth) applyReset(ctx context.Context, q *db.Queries, u db.AuthkitUser, hash string) error {
	now := a.now()
	if err := q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{ID: u.ID, PasswordHash: &hash, Now: now}); err != nil {
		return err
	}
	n, err := q.MarkEmailVerified(ctx, db.MarkEmailVerifiedParams{ID: u.ID, Email: u.Email, Now: now})
	if err != nil {
		return err
	}
	if n == 1 {
		if err := dropUnprovenFactors(ctx, q, u.ID); err != nil {
			return err
		}
	}
	return runSteps(
		func() error {
			return q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: u.ID, Purpose: purposeReset})
		},
		func() error { return a.revokeCredentialsState(ctx, q, u.ID) },
		func() error { return q.ResetMFAFailures(ctx, u.ID) },
		func() error { return q.DeleteUserSessions(ctx, u.ID) },
	)
}

// runSteps runs fns in order and stops at the first error.
func runSteps(fns ...func() error) error {
	for _, fn := range fns {
		if err := fn(); err != nil {
			return err
		}
	}
	return nil
}

// dropUnprovenFactors removes sign-in methods attached to an account before its address was verified.
func dropUnprovenFactors(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	if err := q.DeleteUserOAuthIdentities(ctx, userID); err != nil {
		return err
	}
	return q.DeleteUserWebAuthnCredentials(ctx, userID)
}

// revokeCredentialsState cancels a pending email change, drops pending logins and ceremonies, and bumps the
// security version that outstanding email-change tokens were bound to.
func (a *Auth) revokeCredentialsState(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	if err := q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: userID, Purpose: purposeEmailChange}); err != nil {
		return err
	}
	if err := q.DeleteUserFlows(ctx, &userID); err != nil {
		return err
	}
	return q.BumpSecurityVersion(ctx, db.BumpSecurityVersionParams{ID: userID, Now: a.now()})
}

var errStaleToken = errors.New("token no longer matches the account")

// mayChangePassword checks the current password, or sudo when the account has none yet (a new login method).
func (a *Auth) mayChangePassword(w http.ResponseWriter, r *http.Request, p *principal, current string) bool {
	if p.user.PasswordHash == nil {
		return a.requireSudo(w, p)
	}
	ok, err := a.checkPassword(r.Context(), current, p.user.PasswordHash)
	if err != nil {
		a.hashError(w, r, err)
		return false
	}
	if !ok {
		a.audit(r.Context(), "password_change_failed", p.user.ID)
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
	}
	return ok
}

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (a *Auth) handlePasswordChange(w http.ResponseWriter, r *http.Request, p *principal) {
	var req passwordChangeRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleFactor, "user:"+p.user.ID.String()) {
		return
	}
	if !a.mayChangePassword(w, r, p, req.CurrentPassword) {
		return
	}
	if !a.validPassword(req.NewPassword) {
		writeError(w, http.StatusBadRequest, "weak_password")
		return
	}
	ctx := r.Context()
	hash, err := a.hashPassword(ctx, req.NewPassword)
	if err != nil {
		a.hashError(w, r, err)
		return
	}
	err = a.inUserTx(ctx, p.user, func(q *db.Queries, _ pgx.Tx) error {
		now := a.now()
		if err := q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{ID: p.user.ID, PasswordHash: &hash, Now: now}); err != nil {
			return err
		}
		if err := a.revokeCredentialsState(ctx, q, p.user.ID); err != nil {
			return err
		}
		if err := q.SetSessionReauth(ctx, db.SetSessionReauthParams{ID: p.session.ID, Now: now}); err != nil {
			return err
		}
		return q.DeleteUserSessionsExcept(ctx, db.DeleteUserSessionsExceptParams{UserID: p.user.ID, KeepID: p.session.ID})
	})
	if errors.Is(err, errStaleUser) {
		a.audit(ctx, "password_change_failed", p.user.ID)
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "password_changed", p.user.ID)
	a.sendMail(mail.KindPasswordChanged, p.user.ID, p.user.Language, p.user.Email, mail.Data{Link: a.cfg.link(LinkReset, p.user.Language)})
	w.WriteHeader(http.StatusNoContent)
}
