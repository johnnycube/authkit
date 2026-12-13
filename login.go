package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
)

const (
	flowPending  = "pending"
	flowWebAuthn = "webauthn"
	flowOAuth    = "oauth"

	stageMFA     = "mfa"
	stageRestore = "restore"

	maxFactorAttempts = 5

	// maxLoginBackoff caps the per-IP delay between failed password logins.
	maxLoginBackoff = 5 * time.Minute
	// After mfaAltchaAfter failed second-factor attempts per account, each attempt needs an ALTCHA and waits a
	// doubling delay up to maxMFABackoff; the count decays after mfaDecay without failures.
	mfaAltchaAfter = 5
	maxMFABackoff  = 15 * time.Minute
	mfaDecay       = 24 * time.Hour
)

type pendingData struct {
	Stage    string                `json:"stage"`
	Method   string                `json:"method"`
	Sudo     bool                  `json:"sudo"`
	Version  int64                 `json:"version"` // security version when the first factor was checked
	WebAuthn *webauthn.SessionData `json:"webauthn,omitempty"`
}

type loginResponse struct {
	Status               string           `json:"status"`
	User                 *accountResponse `json:"user,omitempty"`
	Methods              []string         `json:"methods,omitempty"`
	DeletionScheduledFor *time.Time       `json:"deletion_scheduled_for,omitempty"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Altcha   string `json:"altcha"`
}

type loginFailure struct {
	Error          string `json:"error"`
	AltchaRequired bool   `json:"altcha_required"`
}

func (a *Auth) needsAltcha(ctx context.Context, keys ...string) (bool, error) {
	for _, k := range keys {
		f, err := a.failures.Get(ctx, k)
		if err != nil {
			return false, err
		}
		if f.Count >= a.cfg.AltchaFailures {
			return true, nil
		}
	}
	return false, nil
}

// backoff doubles from one second per failure beyond free, capped at limit; it returns how long is left.
func (a *Auth) backoff(failures, free int, last time.Time, limit time.Duration) time.Duration {
	if failures < free {
		return 0
	}
	d := limit
	if shift := failures - free; shift < 20 {
		d = min(time.Second<<shift, limit)
	}
	return last.Add(d).Sub(a.now())
}

// handleLogin escalates failed logins without locking the owner out: after AltchaFailures failures per account
// or IP every attempt needs an ALTCHA, and the IP (not the account) waits a growing delay between attempts.
func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	ctx, ip, acct := r.Context(), a.ipKey(r), accountKey(req.Email)
	if !a.loginGate(w, r, ip, acct, req.Altcha) {
		return
	}
	var u db.AuthkitUser
	var hash *string
	var err error
	if email, ok := normalizeEmail(req.Email); ok {
		u, err = a.q.GetUserByEmail(ctx, email)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			a.internalError(w, r, err)
			return
		}
		hash = u.PasswordHash
	}
	ok, err := a.checkPassword(ctx, req.Password, hash)
	if err != nil {
		a.hashError(w, r, err)
		return
	}
	if !ok {
		now := a.now()
		_ = a.failures.Add(ctx, ip, now)
		_ = a.failures.Add(ctx, acct, now)
		a.audit(ctx, "login_failed", u.ID)
		need, _ := a.needsAltcha(ctx, ip, acct)
		writeJSON(w, http.StatusUnauthorized, loginFailure{Error: "invalid_credentials", AltchaRequired: need})
		return
	}
	_ = a.failures.Reset(ctx, acct)
	if u.EmailVerifiedAt == nil {
		writeError(w, http.StatusForbidden, "email_not_verified")
		return
	}
	a.respondLogin(w, r, u, "password", false, true, "invalid_credentials")
}

// loginGate applies the per-IP bucket and backoff, then demands an ALTCHA once failures pile up.
func (a *Auth) loginGate(w http.ResponseWriter, r *http.Request, ip, acct, altchaPayload string) bool {
	if !a.allow(w, r, ruleLoginIP, ip) {
		return false
	}
	ipf, err := a.failures.Get(r.Context(), ip)
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	if wait := a.backoff(ipf.Count, a.cfg.AltchaFailures, ipf.Last, maxLoginBackoff); wait > 0 {
		a.rateLimited(w, r, "login-backoff", wait)
		return false
	}
	need, err := a.needsAltcha(r.Context(), ip, acct)
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	return !need || a.requireAltcha(w, r, altchaPayload)
}

// respondLogin answers with proceed's result, or with 401 and the code stale if the credentials were replaced meanwhile.
func (a *Auth) respondLogin(w http.ResponseWriter, r *http.Request, u db.AuthkitUser, method string, mfaDone, sudo bool, stale string) {
	resp, err := a.proceed(r.Context(), w, r, u, method, mfaDone, sudo)
	if errors.Is(err, errStaleUser) {
		a.audit(r.Context(), "login_failed", u.ID)
		writeJSON(w, http.StatusUnauthorized, loginFailure{Error: stale})
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// proceed takes a user past the first factor: second factor, restore offer or session. sudo says whether a factor
// was checked just now, which a provider's older login session does not show.
func (a *Auth) proceed(ctx context.Context, w http.ResponseWriter, r *http.Request, u db.AuthkitUser, method string, mfaDone, sudo bool) (loginResponse, error) {
	if !mfaDone {
		methods, err := a.mfaMethods(ctx, u)
		if err != nil {
			return loginResponse{}, err
		}
		if len(methods) > 0 {
			return loginResponse{Status: "mfa_required", Methods: methods}, a.startPending(ctx, w, u, pendingData{Stage: stageMFA, Method: method})
		}
	}
	if u.DeletionRequestedAt != nil {
		at := u.DeletionRequestedAt.Add(a.cfg.DeletionGrace)
		return loginResponse{Status: "restore_required", DeletionScheduledFor: &at}, a.startPending(ctx, w, u, pendingData{Stage: stageRestore, Method: method, Sudo: sudo})
	}
	sess, err := a.createSession(ctx, w, r, u, method, sudo)
	if err != nil {
		return loginResponse{}, err
	}
	acct, err := a.account(ctx, u, sess)
	if err != nil {
		return loginResponse{}, err
	}
	return loginResponse{Status: "ok", User: &acct}, nil
}

func (a *Auth) mfaMethods(ctx context.Context, u db.AuthkitUser) ([]string, error) {
	var m []string
	if u.TotpEnabledAt != nil {
		m = append(m, "totp", "recovery_code")
	}
	creds, err := a.q.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if len(creds) > 0 {
		m = append(m, "passkey")
	}
	return m, nil
}

func (a *Auth) startPending(ctx context.Context, w http.ResponseWriter, u db.AuthkitUser, d pendingData) error {
	d.Version = u.SecurityVersion
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	tok, h := a.tokens.New()
	now := a.now()
	if err := a.q.CreateFlow(ctx, db.CreateFlowParams{TokenHash: h, Kind: flowPending, UserID: &u.ID, Data: data, Now: now, ExpiresAt: now.Add(a.cfg.PendingTTL)}); err != nil {
		return err
	}
	a.setCookie(w, cookiePending, tok, a.cfg.PendingTTL)
	return nil
}

type pending struct {
	flow db.AuthkitFlow
	data pendingData
	user db.AuthkitUser
}

// loadPending resolves the pending-login cookie at stage or answers 401 pending_expired.
func (a *Auth) loadPending(w http.ResponseWriter, r *http.Request, stage string) (*pending, bool) {
	fail := func() (*pending, bool) {
		a.clearCookie(w, cookiePending)
		writeError(w, http.StatusUnauthorized, "pending_expired")
		return nil, false
	}
	h, ok := a.cookieToken(r, cookiePending)
	if !ok {
		return fail()
	}
	f, err := a.q.GetFlow(r.Context(), db.GetFlowParams{TokenHash: h, Kind: flowPending, Now: a.now()})
	if errors.Is(err, pgx.ErrNoRows) {
		return fail()
	}
	if err != nil {
		a.internalError(w, r, err)
		return nil, false
	}
	p := &pending{flow: f}
	if err := json.Unmarshal(f.Data, &p.data); err != nil || p.data.Stage != stage || f.UserID == nil {
		return fail()
	}
	if p.user, err = a.q.GetUserByID(r.Context(), *f.UserID); err != nil || p.user.SecurityVersion != p.data.Version {
		return fail()
	}
	return p, true
}

// countAttempt bounds second-factor guesses per pending login; the flow is dropped after maxFactorAttempts.
func (a *Auth) countAttempt(w http.ResponseWriter, r *http.Request, p *pending) bool {
	n, err := a.q.IncrementFlowAttempts(r.Context(), p.flow.TokenHash)
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	if n > maxFactorAttempts {
		_ = a.q.DeleteFlow(r.Context(), p.flow.TokenHash)
		a.clearCookie(w, cookiePending)
		writeError(w, http.StatusUnauthorized, "pending_expired")
		return false
	}
	return true
}

// pendingError answers a failed step of a pending login, which ends if the credentials were replaced meanwhile.
func (a *Auth) pendingError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errStaleUser) {
		a.clearCookie(w, cookiePending)
		writeError(w, http.StatusUnauthorized, "pending_expired")
		return
	}
	a.internalError(w, r, err)
}

func (a *Auth) finishSecondFactor(w http.ResponseWriter, r *http.Request, p *pending) {
	if err := a.q.DeleteFlow(r.Context(), p.flow.TokenHash); err != nil {
		a.internalError(w, r, err)
		return
	}
	resp, err := a.proceed(r.Context(), w, r, p.user, p.data.Method, true, true)
	if err != nil {
		a.pendingError(w, r, err)
		return
	}
	if resp.Status == "ok" {
		a.clearCookie(w, cookiePending)
	}
	writeJSON(w, http.StatusOK, resp)
}

type factorRequest struct {
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
	Altcha       string `json:"altcha"`
}

type factorFailure struct {
	Error          string `json:"error"`
	AltchaRequired bool   `json:"altcha_required"`
}

func (a *Auth) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	var req factorRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := a.loadPending(w, r, stageMFA)
	if !ok || !a.countAttempt(w, r, p) || !a.mfaGate(w, r, p.user, req.Altcha) {
		return
	}
	if !a.verifyFactor(w, r, p.user, req, "invalid_code") {
		return
	}
	a.finishSecondFactor(w, r, p)
}

func (a *Auth) mfaFailures(u db.AuthkitUser) int {
	if u.MfaFailedAt == nil || a.now().Sub(*u.MfaFailedAt) > mfaDecay {
		return 0
	}
	return int(u.MfaFailures)
}

// mfaGate applies the per-account delay and ALTCHA after repeated second-factor failures.
func (a *Auth) mfaGate(w http.ResponseWriter, r *http.Request, u db.AuthkitUser, altchaPayload string) bool {
	n := a.mfaFailures(u)
	if n < mfaAltchaAfter {
		return true
	}
	if wait := a.backoff(n, mfaAltchaAfter, *u.MfaFailedAt, maxMFABackoff); wait > 0 {
		a.rateLimited(w, r, "mfa-backoff", wait)
		return false
	}
	return a.requireAltcha(w, r, altchaPayload)
}

// verifyFactor checks a TOTP or recovery code, counting failures per account; it answers 401 failCode on a wrong code.
func (a *Auth) verifyFactor(w http.ResponseWriter, r *http.Request, u db.AuthkitUser, req factorRequest, failCode string) bool {
	ctx := r.Context()
	valid, err := a.checkFactor(ctx, u, req)
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	if valid {
		if err := a.q.ResetMFAFailures(ctx, u.ID); err != nil {
			a.internalError(w, r, err)
			return false
		}
		return true
	}
	now := a.now()
	n, err := a.q.RecordMFAFailure(ctx, db.RecordMFAFailureParams{ID: u.ID, Now: now, DecayBefore: now.Add(-mfaDecay)})
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	a.audit(ctx, "mfa_failed", u.ID)
	writeJSON(w, http.StatusUnauthorized, factorFailure{Error: failCode, AltchaRequired: int(n) >= mfaAltchaAfter})
	return false
}

// checkFactor verifies a TOTP code or a recovery code.
func (a *Auth) checkFactor(ctx context.Context, u db.AuthkitUser, req factorRequest) (bool, error) {
	if u.TotpEnabledAt == nil {
		return false, nil
	}
	if req.RecoveryCode != "" {
		return a.useRecoveryCode(ctx, u, req.RecoveryCode)
	}
	return a.checkTOTP(ctx, u, req.Code)
}

func (a *Auth) handleLoginPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	p, ok := a.loadPending(w, r, stageMFA)
	if !ok {
		return
	}
	wu, err := a.loadWebAuthnUser(r.Context(), p.user)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(wu.creds) == 0 {
		writeError(w, http.StatusBadRequest, "no_passkeys")
		return
	}
	// It opens sudo mode, so possession of the key alone is not enough, as in handleReauthPasskeyBegin.
	opts, sess, err := a.wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	p.data.WebAuthn = sess
	data, _ := json.Marshal(p.data)
	if err := a.q.UpdateFlowData(r.Context(), db.UpdateFlowDataParams{TokenHash: p.flow.TokenHash, Data: data}); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyResponse{Options: opts})
}

func (a *Auth) handleLoginPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var req ceremonyRequest
	if !decode(w, r, &req) {
		return
	}
	p, ok := a.loadPending(w, r, stageMFA)
	if !ok || !a.countAttempt(w, r, p) {
		return
	}
	if p.data.WebAuthn == nil {
		writeError(w, http.StatusBadRequest, "ceremony_missing")
		return
	}
	if !a.validateAssertion(w, r, p.user, *p.data.WebAuthn, req.Credential) {
		return
	}
	a.finishSecondFactor(w, r, p)
}

func (a *Auth) handleLoginRestore(w http.ResponseWriter, r *http.Request) {
	p, ok := a.loadPending(w, r, stageRestore)
	if !ok {
		return
	}
	ctx := r.Context()
	err := a.inUserTx(ctx, p.user, func(q *db.Queries, tx pgx.Tx) error {
		if err := a.cancelDeletion(ctx, q, tx, p.user); err != nil {
			return err
		}
		return q.DeleteFlow(ctx, p.flow.TokenHash)
	})
	if err != nil {
		a.pendingError(w, r, err)
		return
	}
	p.user.DeletionRequestedAt = nil
	a.clearCookie(w, cookiePending)
	a.respondLogin(w, r, p.user, p.data.Method, true, p.data.Sudo, "pending_expired")
}
