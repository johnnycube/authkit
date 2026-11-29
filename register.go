package authkit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Language string `json:"language"`
	Altcha   string `json:"altcha"`
}

var accepted = map[string]string{"status": "accepted"}

func (a *Auth) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleRegisterIP, a.ipKey(r)) || !a.requireAltcha(w, r, req.Altcha) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email")
		return
	}
	if !a.validPassword(req.Password) {
		writeError(w, http.StatusBadRequest, "weak_password")
		return
	}
	hash, err := a.hashPassword(r.Context(), req.Password)
	if err != nil {
		a.hashError(w, r, err)
		return
	}
	// The account work runs after the response so its timing cannot tell new and existing addresses apart.
	lang := a.language(req.Language)
	a.background(r.Context(), func(ctx context.Context) {
		if err := a.register(ctx, email, hash, lang); err != nil {
			a.log.ErrorContext(ctx, "authkit: register", slog.Any("err", err))
		}
	})
	writeJSON(w, http.StatusAccepted, accepted)
}

// register creates or refreshes an unverified account, or tells the owner of a verified one; callers cannot tell which.
func (a *Auth) register(ctx context.Context, email, hash, lang string) error {
	u, err := a.q.GetUserByEmail(ctx, email)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		u, err = a.createUser(ctx, email, &hash, lang, false, nil)
		if isUniqueViolation(err) {
			return nil
		}
		if err != nil {
			return err
		}
		a.audit(ctx, "user_registered", u.ID)
		return a.sendVerification(ctx, u)
	case err != nil:
		return err
	case u.EmailVerifiedAt == nil:
		// The newest registration wins: older links, the old password and any attached sign-in methods are dropped.
		err := a.inTx(ctx, func(q *db.Queries, _ pgx.Tx) error {
			n, err := q.UpdateUnverifiedRegistration(ctx, db.UpdateUnverifiedRegistrationParams{ID: u.ID, PasswordHash: &hash, Language: lang, Now: a.now()})
			if err != nil || n == 0 {
				return err
			}
			return dropUnprovenFactors(ctx, q, u.ID)
		})
		if err != nil {
			return err
		}
		u.Language = lang
		return a.sendVerification(ctx, u)
	default:
		a.sendMail(mail.KindAccountExists, u.ID, u.Language, u.Email, mail.Data{Link: a.cfg.link(LinkLogin, u.Language)})
		return nil
	}
}

// createUser inserts a user and runs OnUserCreated in the same transaction; extra runs inside it too.
func (a *Auth) createUser(ctx context.Context, email string, hash *string, lang string, verified bool, extra func(*db.Queries, db.AuthkitUser) error) (db.AuthkitUser, error) {
	var u db.AuthkitUser
	err := a.inTx(ctx, func(q *db.Queries, tx pgx.Tx) error {
		now := a.now()
		p := db.CreateUserParams{ID: uuid.New(), Email: email, PasswordHash: hash, Language: lang, Now: now}
		if verified {
			p.EmailVerifiedAt = &now
		}
		var err error
		if u, err = q.CreateUser(ctx, p); err != nil {
			return err
		}
		if extra != nil {
			if err := extra(q, u); err != nil {
				return err
			}
		}
		if a.hooks.OnUserCreated != nil {
			return a.hooks.OnUserCreated(ctx, tx, publicUser(u))
		}
		return nil
	})
	return u, err
}

func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func (a *Auth) sendVerification(ctx context.Context, u db.AuthkitUser) error {
	tok, err := a.newEmailToken(ctx, a.q, u.ID, purposeVerify, u.Email)
	if err != nil {
		return err
	}
	a.sendMail(mail.KindVerifyEmail, u.ID, u.Language, u.Email, mail.Data{Link: a.cfg.tokenLink(LinkVerify, u.Language, tok), ValidFor: a.cfg.VerifyTTL})
	return nil
}

type tokenRequest struct {
	Token string `json:"token"`
}

func (a *Auth) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleTokenIP, a.ipKey(r)) {
		return
	}
	t, ok := a.consumeToken(w, r, req.Token, purposeVerify)
	if !ok {
		return
	}
	n, err := a.q.MarkEmailVerified(r.Context(), db.MarkEmailVerifiedParams{ID: t.UserID, Email: t.Email, Now: a.now()})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if n == 0 {
		writeError(w, http.StatusBadRequest, "invalid_token")
		return
	}
	a.audit(r.Context(), "email_verified", t.UserID)
	w.WriteHeader(http.StatusNoContent)
}

type emailRequest struct {
	Email  string `json:"email"`
	Altcha string `json:"altcha"`
}

func (a *Auth) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if !decode(w, r, &req) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !a.allow(w, r, ruleMailIP, a.ipKey(r)) || !a.allow(w, r, ruleMailAccount, accountKey(req.Email)) || !a.requireAltcha(w, r, req.Altcha) {
		return
	}
	if ok {
		a.background(r.Context(), func(ctx context.Context) {
			u, err := a.q.GetUserByEmail(ctx, email)
			if err == nil && u.EmailVerifiedAt == nil {
				err = a.sendVerification(ctx, u)
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				a.log.ErrorContext(ctx, "authkit: resend verification", slog.Any("err", err))
			}
		})
	}
	a.audit(r.Context(), "verification_resend_requested", uuid.Nil, slog.Bool("valid_email", ok))
	writeJSON(w, http.StatusAccepted, accepted)
}
