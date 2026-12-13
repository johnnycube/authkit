package authkit

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

func (a *Auth) handleDeletionRequest(w http.ResponseWriter, r *http.Request, p *principal) {
	if !a.requireSudo(w, p) {
		return
	}
	ctx := r.Context()
	now := a.now()
	var tok string
	err := a.inUserTx(ctx, p.user, func(q *db.Queries, tx pgx.Tx) error {
		if _, err := q.RequestDeletion(ctx, db.RequestDeletionParams{ID: p.user.ID, Now: now}); err != nil {
			return err
		}
		if err := q.DeleteUserSessions(ctx, p.user.ID); err != nil {
			return err
		}
		var err error
		if tok, err = a.newEmailToken(ctx, q, p.user.ID, purposeDeletionCancel, p.user.Email); err != nil {
			return err
		}
		if a.hooks.OnDeletionRequested != nil {
			u := p.user
			u.DeletionRequestedAt = &now
			return a.hooks.OnDeletionRequested(ctx, tx, publicUser(u))
		}
		return nil
	})
	if err != nil {
		a.sessionError(w, r, err)
		return
	}
	at := now.Add(a.cfg.DeletionGrace)
	a.audit(ctx, "deletion_requested", p.user.ID)
	a.sendMail(mail.KindDeletionScheduled, p.user.ID, p.user.Language, p.user.Email, mail.Data{
		Link: a.cfg.tokenLink(LinkDeletionCancel, p.user.Language, tok), Date: at})
	a.clearCookie(w, cookieSession)
	writeJSON(w, http.StatusAccepted, map[string]time.Time{"deletion_scheduled_for": at})
}

func (a *Auth) handleDeletionCancel(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleTokenIP, a.ipKey(r)) {
		return
	}
	t, ok := a.consumeToken(w, r, req.Token, purposeDeletionCancel)
	if !ok {
		return
	}
	ctx := r.Context()
	err := a.inTx(ctx, func(q *db.Queries, tx pgx.Tx) error {
		u, err := q.GetUserByID(ctx, t.UserID)
		if err != nil {
			return err
		}
		return a.cancelDeletion(ctx, q, tx, u)
	})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// cancelDeletion lifts a pending deletion inside tx and runs OnDeletionCancelled.
func (a *Auth) cancelDeletion(ctx context.Context, q *db.Queries, tx pgx.Tx, u db.AuthkitUser) error {
	n, err := q.CancelDeletion(ctx, db.CancelDeletionParams{ID: u.ID, Now: a.now()})
	if err != nil || n == 0 {
		return err
	}
	if err := q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: u.ID, Purpose: purposeDeletionCancel}); err != nil {
		return err
	}
	a.audit(ctx, "deletion_cancelled", u.ID)
	if a.hooks.OnDeletionCancelled != nil {
		u.DeletionRequestedAt = nil
		return a.hooks.OnDeletionCancelled(ctx, tx, publicUser(u))
	}
	return nil
}
