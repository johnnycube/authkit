package authkit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
)

type webauthnUser struct {
	u     db.AuthkitUser
	creds []webauthn.Credential
}

func (w webauthnUser) WebAuthnID() []byte                         { return w.u.ID[:] }
func (w webauthnUser) WebAuthnName() string                       { return w.u.Email }
func (w webauthnUser) WebAuthnDisplayName() string                { return w.u.Email }
func (w webauthnUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func (a *Auth) loadWebAuthnUser(ctx context.Context, u db.AuthkitUser) (webauthnUser, error) {
	rows, err := a.q.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return webauthnUser{}, err
	}
	wu := webauthnUser{u: u}
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(row.Data, &c); err != nil {
			return wu, err
		}
		wu.creds = append(wu.creds, c)
	}
	return wu, nil
}

type ceremonyResponse struct {
	CeremonyID string `json:"ceremony_id,omitempty"`
	Options    any    `json:"options"`
}

type ceremonyRequest struct {
	CeremonyID string          `json:"ceremony_id"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

type ceremonyData struct {
	Purpose string               `json:"purpose"`
	Session webauthn.SessionData `json:"session"`
}

const (
	ceremonyLogin    = "login"
	ceremonyReauth   = "reauth"
	ceremonyRegister = "register"
)

func (a *Auth) startCeremony(ctx context.Context, userID *uuid.UUID, purpose string, sess *webauthn.SessionData) (string, error) {
	data, err := json.Marshal(ceremonyData{Purpose: purpose, Session: *sess})
	if err != nil {
		return "", err
	}
	tok, h := a.tokens.New()
	now := a.now()
	return tok, a.q.CreateFlow(ctx, db.CreateFlowParams{TokenHash: h, Kind: flowWebAuthn, UserID: userID, Data: data, Now: now, ExpiresAt: now.Add(a.cfg.PendingTTL)})
}

// takeCeremony consumes a ceremony of purpose or answers 400 ceremony_expired.
func (a *Auth) takeCeremony(w http.ResponseWriter, r *http.Request, id, purpose string) (db.AuthkitFlow, ceremonyData, bool) {
	var cd ceremonyData
	h, err := a.tokens.Parse(id)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return db.AuthkitFlow{}, cd, false
	}
	f, err := a.q.TakeFlow(r.Context(), db.TakeFlowParams{TokenHash: h, Kind: flowWebAuthn, Now: a.now()})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return f, cd, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return f, cd, false
	}
	if err := json.Unmarshal(f.Data, &cd); err != nil || cd.Purpose != purpose {
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return f, cd, false
	}
	return f, cd, true
}

func (a *Auth) passkeyRejected(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	a.audit(r.Context(), "passkey_failed", userID)
	writeError(w, http.StatusUnauthorized, "passkey_invalid")
}

// validateAssertion checks an assertion for a known user and stores the new sign count.
func (a *Auth) validateAssertion(w http.ResponseWriter, r *http.Request, u db.AuthkitUser, sess webauthn.SessionData, raw []byte) bool {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		a.passkeyRejected(w, r, u.ID)
		return false
	}
	wu, err := a.loadWebAuthnUser(r.Context(), u)
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	cred, err := a.wa.ValidateLogin(wu, sess, parsed)
	if err != nil || cred.Authenticator.CloneWarning {
		a.passkeyRejected(w, r, u.ID)
		return false
	}
	if err := a.saveCredentialUse(r.Context(), cred); err != nil {
		a.internalError(w, r, err)
		return false
	}
	return true
}

func (a *Auth) saveCredentialUse(ctx context.Context, c *webauthn.Credential) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return a.q.UpdateWebAuthnCredentialData(ctx, db.UpdateWebAuthnCredentialDataParams{CredentialID: c.ID, Data: data, Now: a.now()})
}

func (a *Auth) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, rulePasskeyIP, a.ipKey(r)) {
		return
	}
	opts, sess, err := a.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, err := a.startCeremony(r.Context(), nil, ceremonyLogin, sess)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyResponse{CeremonyID: id, Options: opts})
}

func (a *Auth) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req ceremonyRequest
	if !decode(w, r, &req) || !a.allow(w, r, rulePasskeyIP, a.ipKey(r)) {
		return
	}
	_, cd, ok := a.takeCeremony(w, r, req.CeremonyID, ceremonyLogin)
	if !ok {
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		a.passkeyRejected(w, r, uuid.Nil)
		return
	}
	var found webauthnUser
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		id, err := uuid.FromBytes(userHandle)
		if err != nil {
			return nil, err
		}
		u, err := a.q.GetUserByID(r.Context(), id)
		if err != nil {
			return nil, err
		}
		found, err = a.loadWebAuthnUser(r.Context(), u)
		return found, err
	}
	cred, err := a.wa.ValidateDiscoverableLogin(handler, cd.Session, parsed)
	if err != nil || cred.Authenticator.CloneWarning || found.u.EmailVerifiedAt == nil {
		a.passkeyRejected(w, r, found.u.ID)
		return
	}
	if err := a.saveCredentialUse(r.Context(), cred); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.respondLogin(w, r, found.u, "passkey", true, true, "passkey_invalid")
}

func (a *Auth) handleReauthPasskeyBegin(w http.ResponseWriter, r *http.Request, p *principal) {
	wu, err := a.loadWebAuthnUser(r.Context(), p.user)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(wu.creds) == 0 {
		writeError(w, http.StatusBadRequest, "no_passkeys")
		return
	}
	opts, sess, err := a.wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, err := a.startCeremony(r.Context(), &p.user.ID, ceremonyReauth, sess)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyResponse{CeremonyID: id, Options: opts})
}

func (a *Auth) handleReauthPasskeyFinish(w http.ResponseWriter, r *http.Request, p *principal) {
	var req ceremonyRequest
	if !decode(w, r, &req) || !a.allow(w, r, ruleFactor, "user:"+p.user.ID.String()) {
		return
	}
	f, cd, ok := a.takeCeremony(w, r, req.CeremonyID, ceremonyReauth)
	if !ok {
		return
	}
	if f.UserID == nil || *f.UserID != p.user.ID {
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return
	}
	if !a.validateAssertion(w, r, p.user, cd.Session, req.Credential) {
		return
	}
	a.markReauth(w, r, p)
}

func (a *Auth) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request, p *principal) {
	if !a.requireSudo(w, p) {
		return
	}
	wu, err := a.loadWebAuthnUser(r.Context(), p.user)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	excl := make([]protocol.CredentialDescriptor, 0, len(wu.creds))
	for _, c := range wu.creds {
		excl = append(excl, c.Descriptor())
	}
	opts, sess, err := a.wa.BeginRegistration(wu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}),
		webauthn.WithExclusions(excl))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, err := a.startCeremony(r.Context(), &p.user.ID, ceremonyRegister, sess)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyResponse{CeremonyID: id, Options: opts})
}

func (a *Auth) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request, p *principal) {
	var req ceremonyRequest
	if !decode(w, r, &req) {
		return
	}
	f, cd, ok := a.takeCeremony(w, r, req.CeremonyID, ceremonyRegister)
	if !ok {
		return
	}
	if f.UserID == nil || *f.UserID != p.user.ID {
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey_invalid")
		return
	}
	wu, err := a.loadWebAuthnUser(r.Context(), p.user)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	cred, err := a.wa.CreateCredential(wu, cd.Session, parsed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey_invalid")
		return
	}
	data, _ := json.Marshal(cred)
	pk := passkey{ID: uuid.New(), Name: passkeyName(req.Name), CreatedAt: a.now()}
	err = a.inUserTx(r.Context(), p.user, func(q *db.Queries, _ pgx.Tx) error {
		return q.CreateWebAuthnCredential(r.Context(), db.CreateWebAuthnCredentialParams{ID: pk.ID, UserID: p.user.ID, CredentialID: cred.ID, Name: pk.Name, Data: data, Now: pk.CreatedAt})
	})
	if isUniqueViolation(err) {
		writeError(w, http.StatusConflict, "passkey_exists")
		return
	}
	if err != nil {
		a.sessionError(w, r, err)
		return
	}
	a.audit(r.Context(), "passkey_added", p.user.ID)
	writeJSON(w, http.StatusCreated, pk)
}

func passkeyName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "Passkey"
	}
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	return s
}

type passkey struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

func (a *Auth) listPasskeys(ctx context.Context, userID uuid.UUID) ([]passkey, error) {
	rows, err := a.q.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]passkey, 0, len(rows))
	for _, c := range rows {
		out = append(out, passkey{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt})
	}
	return out, nil
}

func (a *Auth) handlePasskeys(w http.ResponseWriter, r *http.Request, p *principal) {
	out, err := a.listPasskeys(r.Context(), p.user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

func (a *Auth) handlePasskeyRename(w http.ResponseWriter, r *http.Request, p *principal) {
	var req struct {
		Name string `json:"name"`
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if !decode(w, r, &req) {
		return
	}
	n, err := a.q.RenameWebAuthnCredential(r.Context(), db.RenameWebAuthnCredentialParams{ID: id, UserID: p.user.ID, Name: passkeyName(req.Name)})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	a.removeLoginMethod(w, r, p, "passkey_removed", func(ctx context.Context, q *db.Queries) (int64, error) {
		return q.DeleteWebAuthnCredential(ctx, db.DeleteWebAuthnCredentialParams{ID: id, UserID: p.user.ID})
	})
}
