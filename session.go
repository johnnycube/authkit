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

type principal struct {
	session db.AuthkitSession
	user    db.AuthkitUser
}

type ctxKey struct{}

// UserFromContext returns the user that RequireUser or OptionalUser attached.
func UserFromContext(ctx context.Context) (User, bool) {
	p, ok := ctx.Value(ctxKey{}).(*principal)
	if !ok {
		return User{}, false
	}
	return publicUser(p.user), true
}

// RequireUser answers 401 without a valid session and enforces Origin and CSRF checks on state-changing requests.
func (a *Auth) RequireUser(next http.Handler) http.Handler {
	return a.Protect(a.withSession(func(w http.ResponseWriter, r *http.Request, _ *principal) {
		next.ServeHTTP(w, r)
	}))
}

// OptionalUser attaches the user when a valid session exists and enforces Origin and CSRF checks on state-changing requests.
func (a *Auth) OptionalUser(next http.Handler) http.Handler {
	return a.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := a.loadPrincipal(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if p != nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
		}
		next.ServeHTTP(w, r)
	}))
}

func (a *Auth) withSession(h func(http.ResponseWriter, *http.Request, *principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := a.loadPrincipal(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if p == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)), p)
	})
}

// loadPrincipal resolves the session cookie and slides its expiry; nil means no valid session.
func (a *Auth) loadPrincipal(w http.ResponseWriter, r *http.Request) (*principal, error) {
	h, ok := a.cookieToken(r, cookieSession)
	if !ok {
		return nil, nil
	}
	now := a.now()
	row, err := a.q.GetSessionByTokenHash(r.Context(), db.GetSessionByTokenHashParams{TokenHash: h, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		a.clearCookie(w, cookieSession)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if row.AuthkitUser.DeletionRequestedAt != nil || row.AuthkitUser.EmailVerifiedAt == nil {
		return nil, nil
	}
	if now.Sub(row.AuthkitSession.CreatedAt) >= a.cfg.SessionMaxAge {
		if err := a.q.DeleteSessionByTokenHash(r.Context(), h); err != nil {
			return nil, err
		}
		a.clearCookie(w, cookieSession)
		return nil, nil
	}
	if now.Sub(row.AuthkitSession.LastSeenAt) > time.Minute {
		exp := a.sessionExpiry(row.AuthkitSession.CreatedAt, now)
		if err := a.q.TouchSession(r.Context(), db.TouchSessionParams{ID: row.AuthkitSession.ID, Now: now, ExpiresAt: exp}); err != nil {
			return nil, err
		}
		row.AuthkitSession.LastSeenAt, row.AuthkitSession.ExpiresAt = now, exp
		if c, err := r.Cookie(a.cookieName(cookieSession)); err == nil {
			a.setCookie(w, cookieSession, c.Value, exp.Sub(now))
		}
	}
	return &principal{session: row.AuthkitSession, user: row.AuthkitUser}, nil
}

// sessionExpiry slides by SessionTTL but never past SessionMaxAge after creation.
func (a *Auth) sessionExpiry(created, now time.Time) time.Time {
	exp := now.Add(a.cfg.SessionTTL)
	if limit := created.Add(a.cfg.SessionMaxAge); exp.After(limit) {
		return limit
	}
	return exp
}

// createSession starts a session for u, in sudo mode if the user just authenticated, and sets the cookie. It ends in
// errStaleUser if a password reset or the like ended all sessions since u was read.
func (a *Auth) createSession(ctx context.Context, w http.ResponseWriter, r *http.Request, u db.AuthkitUser, method string, sudo bool) (db.AuthkitSession, error) {
	// A login always replaces the browser's previous session.
	if old, ok := a.cookieToken(r, cookieSession); ok {
		if err := a.q.DeleteSessionByTokenHash(ctx, old); err != nil {
			return db.AuthkitSession{}, err
		}
	}
	tok, h := a.tokens.New()
	now := a.now()
	ua := r.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	sess := db.AuthkitSession{ID: uuid.New(), TokenHash: h, UserID: u.ID, AuthMethod: method, UserAgent: ua,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: a.sessionExpiry(now, now), ReauthAt: time.Unix(0, 0)}
	if sudo {
		sess.ReauthAt = now
	}
	err := a.inUserTx(ctx, u, func(q *db.Queries, _ pgx.Tx) error {
		return q.CreateSession(ctx, db.CreateSessionParams{ID: sess.ID, TokenHash: h, UserID: u.ID, AuthMethod: method,
			UserAgent: ua, Now: now, ExpiresAt: sess.ExpiresAt, ReauthAt: sess.ReauthAt})
	})
	if err != nil {
		return sess, err
	}
	if err := a.q.SetLastLogin(ctx, db.SetLastLoginParams{ID: u.ID, Now: now}); err != nil {
		return sess, err
	}
	a.setCookie(w, cookieSession, tok, sess.ExpiresAt.Sub(now))
	a.audit(ctx, "login", u.ID, slog.String("method", method))
	return sess, nil
}

// sudo reports whether the session re-authenticated within the window.
func (a *Auth) sudo(p *principal) bool {
	return a.now().Sub(p.session.ReauthAt) <= a.cfg.ReauthWindow
}

func (a *Auth) requireSudo(w http.ResponseWriter, p *principal) bool {
	if a.sudo(p) {
		return true
	}
	writeError(w, http.StatusForbidden, "reauth_required")
	return false
}

func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if h, ok := a.cookieToken(r, cookieSession); ok {
		if err := a.q.DeleteSessionByTokenHash(r.Context(), h); err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	a.clearCookie(w, cookieSession)
	w.WriteHeader(http.StatusNoContent)
}
