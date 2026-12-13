package authkit

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/johnnycube/authkit/internal/db"
)

const (
	totpPeriod        = 30
	recoveryCodeCount = 10
)

var totpOpts = totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

func (a *Auth) totpSecret(u db.AuthkitUser) (string, error) {
	pt, err := a.totpBox.Open(u.TotpSecret, u.ID[:])
	return string(pt), err
}

// checkTOTP accepts a code from the previous, current or next step, each step at most once.
func (a *Auth) checkTOTP(ctx context.Context, u db.AuthkitUser, code string) (bool, error) {
	step, ok, err := a.matchTOTP(u, code)
	if err != nil || !ok {
		return false, err
	}
	n, err := a.q.AdvanceTOTPStep(ctx, db.AdvanceTOTPStepParams{ID: u.ID, Step: step})
	return n == 1, err
}

func (a *Auth) matchTOTP(u db.AuthkitUser, code string) (int64, bool, error) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 || u.TotpSecret == nil {
		return 0, false, nil
	}
	secret, err := a.totpSecret(u)
	if err != nil {
		return 0, false, err
	}
	now := a.now().Unix() / totpPeriod
	for _, step := range []int64{now - 1, now, now + 1} {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*totpPeriod, 0), totpOpts)
		if err != nil {
			return 0, false, err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true, nil
		}
	}
	return 0, false, nil
}

func (a *Auth) handleTOTPEnroll(w http.ResponseWriter, r *http.Request, p *principal) {
	if !a.requireSudo(w, p) {
		return
	}
	if p.user.TotpEnabledAt != nil {
		writeError(w, http.StatusConflict, "totp_enabled")
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: a.cfg.ProductName, AccountName: p.user.Email, Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	enc := a.totpBox.Seal([]byte(key.Secret()), p.user.ID[:])
	err = a.inUserTx(r.Context(), p.user, func(q *db.Queries, _ pgx.Tx) error {
		_, err := q.SetTOTPPending(r.Context(), db.SetTOTPPendingParams{ID: p.user.ID, TotpSecret: enc, Now: a.now()})
		return err
	})
	if err != nil {
		a.sessionError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": key.Secret(), "otpauth_url": key.URL()})
}

func (a *Auth) handleTOTPConfirm(w http.ResponseWriter, r *http.Request, p *principal) {
	var req factorRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleFactor, "user:"+p.user.ID.String()) {
		return
	}
	if p.user.TotpEnabledAt != nil || p.user.TotpSecret == nil {
		writeError(w, http.StatusConflict, "totp_not_pending")
		return
	}
	step, ok, err := a.matchTOTP(p.user, req.Code)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_code")
		return
	}
	var codes []string
	err = a.inUserTx(r.Context(), p.user, func(q *db.Queries, _ pgx.Tx) error {
		n, err := q.EnableTOTP(r.Context(), db.EnableTOTPParams{ID: p.user.ID, Step: step, Now: a.now()})
		if err != nil || n == 0 {
			return err
		}
		codes, err = a.replaceRecoveryCodes(r.Context(), q, p.user)
		return err
	})
	if err != nil {
		a.sessionError(w, r, err)
		return
	}
	a.audit(r.Context(), "totp_enabled", p.user.ID)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (a *Auth) handleTOTPDisable(w http.ResponseWriter, r *http.Request, p *principal) {
	if !a.requireSudo(w, p) {
		return
	}
	err := a.inUserTx(r.Context(), p.user, func(q *db.Queries, _ pgx.Tx) error {
		if err := q.DisableTOTP(r.Context(), db.DisableTOTPParams{ID: p.user.ID, Now: a.now()}); err != nil {
			return err
		}
		return q.DeleteRecoveryCodes(r.Context(), p.user.ID)
	})
	if err != nil {
		a.sessionError(w, r, err)
		return
	}
	a.audit(r.Context(), "totp_disabled", p.user.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) handleRecoveryCodes(w http.ResponseWriter, r *http.Request, p *principal) {
	if !a.requireSudo(w, p) {
		return
	}
	if p.user.TotpEnabledAt == nil {
		writeError(w, http.StatusConflict, "totp_disabled")
		return
	}
	var codes []string
	err := a.inUserTx(r.Context(), p.user, func(q *db.Queries, _ pgx.Tx) error {
		var err error
		codes, err = a.replaceRecoveryCodes(r.Context(), q, p.user)
		return err
	})
	if err != nil {
		a.sessionError(w, r, err)
		return
	}
	a.audit(r.Context(), "recovery_codes_regenerated", p.user.ID)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

var recoveryEncoding = base32.NewEncoding("abcdefghijkmnpqrstuvwxyz23456789").WithPadding(base32.NoPadding)

func (a *Auth) replaceRecoveryCodes(ctx context.Context, q *db.Queries, u db.AuthkitUser) ([]string, error) {
	if err := q.DeleteRecoveryCodes(ctx, u.ID); err != nil {
		return nil, err
	}
	codes := make([]string, 0, recoveryCodeCount)
	for range recoveryCodeCount {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		c := recoveryEncoding.EncodeToString(b)[:12]
		if err := q.InsertRecoveryCode(ctx, db.InsertRecoveryCodeParams{UserID: u.ID, CodeHash: a.tokens.Hash(c)}); err != nil {
			return nil, err
		}
		codes = append(codes, c[:6]+"-"+c[6:])
	}
	return codes, nil
}

func (a *Auth) useRecoveryCode(ctx context.Context, u db.AuthkitUser, code string) (bool, error) {
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(c) != 12 {
		return false, nil
	}
	n, err := a.q.UseRecoveryCode(ctx, db.UseRecoveryCodeParams{UserID: u.ID, CodeHash: a.tokens.Hash(c), Now: a.now()})
	if n == 1 {
		a.audit(ctx, "recovery_code_used", u.ID)
	}
	return n == 1, err
}
