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

type verifyRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// handleVerify needs the mailed token and the account's password: the link alone would let the owner of a mailbox
// activate a password that somebody else registered. See docs/adr/0009-verification-needs-the-password.md.
func (a *Auth) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req verifyRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleTokenIP, a.ipKey(r)) {
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password_required")
		return
	}
	t, ok := a.peekToken(w, r, req.Token, purposeVerify)
	if !ok {
		return
	}
	ctx := r.Context()
	u, err := a.q.GetUserByID(ctx, t.UserID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if err != nil || u.EmailVerifiedAt != nil || u.Email != t.Email {
		writeError(w, http.StatusBadRequest, "invalid_token")
		return
	}
	// Only a live token earns an argon2id run, and each account only a few.
	if !a.allow(w, r, ruleVerify, "user:"+u.ID.String()) {
		return
	}
	ok, err = a.checkPassword(ctx, req.Password, u.PasswordHash)
	if err != nil {
		a.hashError(w, r, err)
		return
	}
	if ok {
		err = a.verifyEmail(ctx, t, *u.PasswordHash)
	}
	switch {
	case !ok, errors.Is(err, errPasswordReplaced):
		a.audit(ctx, "email_verification_failed", u.ID)
		writeError(w, http.StatusUnauthorized, "password_mismatch")
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, http.StatusBadRequest, "invalid_token")
	case err != nil:
		a.internalError(w, r, err)
	default:
		a.audit(ctx, "email_verified", u.ID)
		w.WriteHeader(http.StatusNoContent)
	}
}

var errPasswordReplaced = errors.New("password replaced since it was compared")

// verifyEmail uses up the token and verifies the address together, unless the password is no longer the compared one.
func (a *Auth) verifyEmail(ctx context.Context, t db.AuthkitEmailToken, hash string) error {
	return a.inTx(ctx, func(q *db.Queries, _ pgx.Tx) error {
		now := a.now()
		if _, err := q.LockUser(ctx, t.UserID); err != nil {
			return err
		}
		if _, err := q.ConsumeEmailToken(ctx, db.ConsumeEmailTokenParams{TokenHash: t.TokenHash, Purpose: purposeVerify, Now: now}); err != nil {
			return err
		}
		n, err := q.VerifyEmailWithPassword(ctx, db.VerifyEmailWithPasswordParams{ID: t.UserID, Email: t.Email, PasswordHash: &hash, Now: now})
		if err == nil && n == 0 {
			return errPasswordReplaced
		}
		return err
	})
}

type emailRequest struct {
	Email  string `json:"email"`
	Altcha string `json:"altcha"`
}

// allowMail admits an anonymous request for a mail with a token of purpose. The proof of work comes before the
// per-address limit, or anybody could use that limit up for free and keep the owner from getting mail. Each purpose
// has its own: resends for a verified account send nothing, so nobody would notice them blocking the reset.
func (a *Auth) allowMail(w http.ResponseWriter, r *http.Request, req emailRequest, purpose string) bool {
	return a.allow(w, r, ruleMailIP, a.ipKey(r)) && a.requireAltcha(w, r, req.Altcha) &&
		a.allow(w, r, ruleMailAccount, purpose+":"+accountKey(req.Email))
}

func (a *Auth) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if !decode(w, r, &req) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !a.allowMail(w, r, req, purposeVerify) {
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
