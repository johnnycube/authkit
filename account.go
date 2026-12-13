package authkit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
)

type accountResponse struct {
	User
	HasPassword           bool       `json:"has_password"`
	TOTPEnabled           bool       `json:"totp_enabled"`
	RecoveryCodesLeft     int64      `json:"recovery_codes_left"`
	Passkeys              int        `json:"passkeys"`
	Identities            int        `json:"identities"`
	SessionMethod         string     `json:"session_method"`
	ReauthenticatedUntil  *time.Time `json:"reauthenticated_until,omitempty"`
	AvailableOAuthClients []string   `json:"oauth_providers"`
}

func (a *Auth) handleAccount(w http.ResponseWriter, r *http.Request, p *principal) {
	resp, err := a.account(r.Context(), p.user, p.session)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// account is the GET /account view, also returned by a successful login.
func (a *Auth) account(ctx context.Context, u db.AuthkitUser, s db.AuthkitSession) (accountResponse, error) {
	pk, err := a.q.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return accountResponse{}, err
	}
	ids, err := a.q.ListOAuthIdentities(ctx, u.ID)
	if err != nil {
		return accountResponse{}, err
	}
	codes, err := a.q.CountUnusedRecoveryCodes(ctx, u.ID)
	if err != nil {
		return accountResponse{}, err
	}
	resp := accountResponse{User: publicUser(u), HasPassword: u.PasswordHash != nil, TOTPEnabled: u.TotpEnabledAt != nil,
		RecoveryCodesLeft: codes, Passkeys: len(pk), Identities: len(ids), SessionMethod: s.AuthMethod, AvailableOAuthClients: a.providerNames()}
	if a.sudo(&principal{session: s, user: u}) {
		until := s.ReauthAt.Add(a.cfg.ReauthWindow)
		resp.ReauthenticatedUntil = &until
	}
	return resp, nil
}

func (a *Auth) handleAccountUpdate(w http.ResponseWriter, r *http.Request, p *principal) {
	var req struct {
		Language string `json:"language"`
	}
	if !decode(w, r, &req) {
		return
	}
	lang := a.language(req.Language)
	if lang != req.Language {
		writeError(w, http.StatusBadRequest, "unsupported_language")
		return
	}
	if err := a.q.UpdateUserLanguage(r.Context(), db.UpdateUserLanguageParams{ID: p.user.ID, Language: lang, Now: a.now()}); err != nil {
		a.internalError(w, r, err)
		return
	}
	p.user.Language = lang
	writeJSON(w, http.StatusOK, publicUser(p.user))
}

type reauthRequest struct {
	Password     string `json:"password"`
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
	Altcha       string `json:"altcha"`
}

func (a *Auth) handleReauth(w http.ResponseWriter, r *http.Request, p *principal) {
	var req reauthRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleFactor, "user:"+p.user.ID.String()) {
		return
	}
	if req.Password == "" {
		fr := factorRequest{Code: req.Code, RecoveryCode: req.RecoveryCode, Altcha: req.Altcha}
		if a.mfaGate(w, r, p.user, req.Altcha) && a.verifyFactor(w, r, p.user, fr, "invalid_credentials") {
			a.markReauth(w, r, p)
		}
		return
	}
	ok, err := a.checkPassword(r.Context(), req.Password, p.user.PasswordHash)
	if err != nil {
		a.hashError(w, r, err)
		return
	}
	if !ok {
		a.audit(r.Context(), "reauth_failed", p.user.ID)
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	a.markReauth(w, r, p)
}

func (a *Auth) markReauth(w http.ResponseWriter, r *http.Request, p *principal) {
	now := a.now()
	if err := a.q.SetSessionReauth(r.Context(), db.SetSessionReauthParams{ID: p.session.ID, Now: now}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(r.Context(), "reauthenticated", p.user.ID)
	writeJSON(w, http.StatusOK, map[string]time.Time{"reauthenticated_until": now.Add(a.cfg.ReauthWindow)})
}

type sessionView struct {
	ID         uuid.UUID `json:"id"`
	AuthMethod string    `json:"auth_method"`
	UserAgent  string    `json:"user_agent"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Current    bool      `json:"current"`
}

func (a *Auth) listSessions(ctx context.Context, userID, current uuid.UUID) ([]sessionView, error) {
	rows, err := a.q.ListUserSessions(ctx, db.ListUserSessionsParams{UserID: userID, Now: a.now()})
	if err != nil {
		return nil, err
	}
	out := make([]sessionView, 0, len(rows))
	for _, s := range rows {
		out = append(out, sessionView{ID: s.ID, AuthMethod: s.AuthMethod, UserAgent: s.UserAgent, CreatedAt: s.CreatedAt,
			LastSeenAt: s.LastSeenAt, ExpiresAt: s.ExpiresAt, Current: s.ID == current})
	}
	return out, nil
}

func (a *Auth) handleSessions(w http.ResponseWriter, r *http.Request, p *principal) {
	out, err := a.listSessions(r.Context(), p.user.ID, p.session.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (a *Auth) handleSessionRevoke(w http.ResponseWriter, r *http.Request, p *principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	n, err := a.q.DeleteSession(r.Context(), db.DeleteSessionParams{ID: id, UserID: p.user.ID})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if id == p.session.ID {
		a.clearCookie(w, cookieSession)
	}
	a.audit(r.Context(), "session_revoked", p.user.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) handleLogoutAll(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	err := a.inTx(ctx, func(q *db.Queries, _ pgx.Tx) error {
		// Not inUserTx: signing out has to succeed whatever happened to the credentials.
		if _, err := q.LockUser(ctx, p.user.ID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := a.revokeCredentialsState(ctx, q, p.user.ID); err != nil {
			return err
		}
		return q.DeleteUserSessions(ctx, p.user.ID)
	})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.clearCookie(w, cookieSession)
	a.audit(r.Context(), "logout_all", p.user.ID)
	w.WriteHeader(http.StatusNoContent)
}

type identityView struct {
	ID         uuid.UUID  `json:"id"`
	Provider   string     `json:"provider"`
	Email      string     `json:"email"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

func (a *Auth) listIdentities(ctx context.Context, userID uuid.UUID) ([]identityView, error) {
	rows, err := a.q.ListOAuthIdentities(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]identityView, 0, len(rows))
	for _, i := range rows {
		out = append(out, identityView{ID: i.ID, Provider: i.Provider, Email: i.Email, CreatedAt: i.CreatedAt, LastUsedAt: i.LastUsedAt})
	}
	return out, nil
}

func (a *Auth) handleIdentities(w http.ResponseWriter, r *http.Request, p *principal) {
	out, err := a.listIdentities(r.Context(), p.user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"identities": out})
}

func (a *Auth) handleIdentityDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	a.removeLoginMethod(w, r, p, "identity_unlinked", func(ctx context.Context, q *db.Queries) (int64, error) {
		return q.DeleteOAuthIdentity(ctx, db.DeleteOAuthIdentityParams{ID: id, UserID: p.user.ID})
	})
}

var (
	errLastMethod = errors.New("last login method")
	errNotFound   = errors.New("not found")
)

// removeLoginMethod deletes a passkey or identity under sudo, refusing to remove the last way to sign in.
func (a *Auth) removeLoginMethod(w http.ResponseWriter, r *http.Request, p *principal, event string, del func(context.Context, *db.Queries) (int64, error)) {
	if !a.requireSudo(w, p) {
		return
	}
	ctx := r.Context()
	err := a.inTx(ctx, func(q *db.Queries, _ pgx.Tx) error {
		u, err := q.LockUser(ctx, p.user.ID)
		if err != nil {
			return err
		}
		if u.SecurityVersion != p.user.SecurityVersion {
			return errStaleUser
		}
		n, err := del(ctx, q)
		if err != nil {
			return err
		}
		if n == 0 {
			return errNotFound
		}
		left, err := countLoginMethods(ctx, q, u)
		if err != nil {
			return err
		}
		if left == 0 {
			return errLastMethod
		}
		return nil
	})
	switch {
	case errors.Is(err, errNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, errLastMethod):
		writeError(w, http.StatusConflict, "last_login_method")
	case err != nil:
		a.sessionError(w, r, err)
	default:
		a.audit(ctx, event, p.user.ID, slog.String("path", r.URL.Path))
		w.WriteHeader(http.StatusNoContent)
	}
}

func countLoginMethods(ctx context.Context, q *db.Queries, u db.AuthkitUser) (int, error) {
	n := 0
	if u.PasswordHash != nil {
		n++
	}
	pk, err := q.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	ids, err := q.ListOAuthIdentities(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	return n + len(pk) + len(ids), nil
}
