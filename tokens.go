package authkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
)

const (
	purposeVerify         = "verify"
	purposeReset          = "reset"
	purposeEmailChange    = "email_change"
	purposeEmailRevert    = "email_revert"
	purposeDeletionCancel = "deletion_cancel"
)

func (a *Auth) tokenTTL(purpose string) time.Duration {
	switch purpose {
	case purposeVerify:
		return a.cfg.VerifyTTL
	case purposeReset:
		return a.cfg.ResetTTL
	case purposeEmailChange:
		return a.cfg.EmailChangeTTL
	case purposeEmailRevert:
		return a.cfg.RevertTTL
	default:
		return a.cfg.DeletionGrace
	}
}

// newEmailToken replaces the user's open tokens of purpose with a fresh one bound to email.
func (a *Auth) newEmailToken(ctx context.Context, q *db.Queries, userID uuid.UUID, purpose, email string) (string, error) {
	return a.issueEmailToken(ctx, q, userID, purpose, email, nil)
}

// issueEmailToken stores a token bound to email and to the account's current address and security version.
// Revert tokens accumulate: a chained second email change must not void the first owner's revert link.
func (a *Auth) issueEmailToken(ctx context.Context, q *db.Queries, userID uuid.UUID, purpose, email string, changeRequestedAt *time.Time) (string, error) {
	if purpose != purposeEmailRevert {
		if err := q.DeleteUserEmailTokens(ctx, db.DeleteUserEmailTokensParams{UserID: userID, Purpose: purpose}); err != nil {
			return "", err
		}
	}
	tok, h := a.tokens.New()
	now := a.now()
	err := q.CreateEmailToken(ctx, db.CreateEmailTokenParams{TokenHash: h, UserID: userID, Purpose: purpose, Email: email,
		Now: now, ExpiresAt: now.Add(a.tokenTTL(purpose)), ChangeRequestedAt: changeRequestedAt})
	return tok, err
}

// consumeToken marks a mail token used or answers 400 invalid_token.
func (a *Auth) consumeToken(w http.ResponseWriter, r *http.Request, raw, purpose string) (db.AuthkitEmailToken, bool) {
	return a.findToken(w, r, raw, func(h []byte) (db.AuthkitEmailToken, error) {
		return a.q.ConsumeEmailToken(r.Context(), db.ConsumeEmailTokenParams{TokenHash: h, Purpose: purpose, Now: a.now()})
	})
}

// peekToken returns a live mail token without using it up, or answers 400 invalid_token.
func (a *Auth) peekToken(w http.ResponseWriter, r *http.Request, raw, purpose string) (db.AuthkitEmailToken, bool) {
	return a.findToken(w, r, raw, func(h []byte) (db.AuthkitEmailToken, error) {
		return a.q.PeekEmailToken(r.Context(), db.PeekEmailTokenParams{TokenHash: h, Purpose: purpose, Now: a.now()})
	})
}

func (a *Auth) findToken(w http.ResponseWriter, r *http.Request, raw string, find func(hash []byte) (db.AuthkitEmailToken, error)) (db.AuthkitEmailToken, bool) {
	var t db.AuthkitEmailToken
	h, err := a.tokens.Parse(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_token")
		return t, false
	}
	t, err = find(h)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "invalid_token")
		return t, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return t, false
	}
	return t, true
}

// accountKey is the rate limit key of an email address, whether or not an account exists; it normalises like the
// account lookup so spellings of one address share a key.
func accountKey(email string) string {
	norm, ok := normalizeEmail(email)
	if !ok {
		norm = strings.ToLower(strings.TrimSpace(email))
	}
	h := sha256.Sum256([]byte(norm))
	return "acct:" + hex.EncodeToString(h[:16])
}
