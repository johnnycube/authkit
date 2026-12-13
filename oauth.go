package authkit

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/johnnycube/authkit/internal/db"
)

// OAuthProvider configures one OAuth2 or OpenID Connect provider. With Issuer set, endpoints come from discovery
// and the ID token is verified; otherwise AuthURL, TokenURL and UserInfoURL describe a plain OAuth2 provider.
type OAuthProvider struct {
	// Name is the URL slug, e.g. google.
	Name string `json:"name"`
	// DisplayName is shown to users, e.g. Google.
	DisplayName string `json:"display_name"`
	// ClientID is the OAuth client ID registered with the provider.
	ClientID string `json:"client_id"`
	// ClientSecret is the OAuth client secret.
	ClientSecret string `json:"client_secret"`
	// Issuer selects OpenID Connect: endpoints come from its discovery document and ID tokens are verified.
	Issuer string `json:"issuer"`
	// AuthURL is the authorization endpoint of a plain OAuth2 provider (no Issuer).
	AuthURL string `json:"auth_url"`
	// TokenURL is the token endpoint of a plain OAuth2 provider (no Issuer).
	TokenURL string `json:"token_url"`
	// UserInfoURL returns the subject and email claims of a plain OAuth2 provider (no Issuer).
	UserInfoURL string `json:"userinfo_url"`
	// Scopes requested at the provider; with Issuer the default is openid and email.
	Scopes []string `json:"scopes"`
	// SubjectClaim names the stable user ID in the userinfo response of a plain OAuth2 provider; default sub.
	SubjectClaim string `json:"subject_claim"`
	// EmailClaim names the address claim of a plain OAuth2 provider; default email.
	EmailClaim string `json:"email_claim"`
	// EmailVerifiedClaim names the verified flag of a plain OAuth2 provider; default email_verified.
	EmailVerifiedClaim string `json:"email_verified_claim"`
	// EmailsURL is a GitHub-style endpoint listing the user's addresses as [{email, primary, verified}]; when set,
	// the primary address and its verified flag replace the userinfo email claims.
	EmailsURL string `json:"emails_url"`
}

// GitHub returns the provider configuration for GitHub OAuth apps. The account address is the user's primary
// email, and only when GitHub reports it verified.
func GitHub(clientID, clientSecret string) OAuthProvider {
	//nolint:gosec // G101 matches the token URL; the secret is the caller's argument
	return OAuthProvider{
		Name: "github", DisplayName: "GitHub", ClientID: clientID, ClientSecret: clientSecret,
		AuthURL: "https://github.com/login/oauth/authorize", TokenURL: "https://github.com/login/oauth/access_token",
		UserInfoURL: "https://api.github.com/user", EmailsURL: "https://api.github.com/user/emails",
		Scopes: []string{"read:user", "user:email"}, SubjectClaim: "id",
	}
}

var providerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (p OAuthProvider) validate() error {
	if !providerName.MatchString(p.Name) {
		return fmt.Errorf("oauth provider name %q must be a lower-case slug", p.Name)
	}
	if p.ClientID == "" {
		return fmt.Errorf("oauth provider %q needs a client id", p.Name)
	}
	if p.Issuer == "" && (p.AuthURL == "" || p.TokenURL == "" || p.UserInfoURL == "") {
		return fmt.Errorf("oauth provider %q needs an issuer or auth, token and userinfo URLs", p.Name)
	}
	return nil
}

type oauthProvider struct {
	OAuthProvider
	mu       sync.Mutex
	config   *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// setup resolves endpoints once; failed discovery is retried on the next request.
func (a *Auth) setup(ctx context.Context, p *oauthProvider) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.config != nil {
		return p.config, p.verifier, nil
	}
	cfg := &oauth2.Config{ClientID: p.ClientID, ClientSecret: p.ClientSecret, Scopes: p.Scopes,
		RedirectURL: a.cfg.PublicAPIURL + "/auth/oauth/" + p.Name + "/callback",
		Endpoint:    oauth2.Endpoint{AuthURL: p.AuthURL, TokenURL: p.TokenURL}}
	if p.Issuer != "" {
		prov, err := oidc.NewProvider(oidc.ClientContext(ctx, a.http), p.Issuer)
		if err != nil {
			return nil, nil, fmt.Errorf("oidc discovery %s: %w", p.Name, err)
		}
		cfg.Endpoint = prov.Endpoint()
		if len(cfg.Scopes) == 0 {
			cfg.Scopes = []string{oidc.ScopeOpenID, "email"}
		}
		p.verifier = prov.Verifier(&oidc.Config{ClientID: p.ClientID})
	}
	p.config = cfg
	return p.config, p.verifier, nil
}

func (a *Auth) providerNames() []string {
	names := make([]string, 0, len(a.oauth))
	for n := range a.oauth {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func (a *Auth) handleOAuthProviders(w http.ResponseWriter, _ *http.Request) {
	type view struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
	}
	out := []view{}
	for _, n := range a.providerNames() {
		out = append(out, view{Name: n, DisplayName: a.oauth[n].DisplayName})
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out})
}

const (
	oauthTTL = 10 * time.Minute
	// authTimeLeeway bounds how far a provider's clock may be off when its auth_time is compared with a flow's start.
	authTimeLeeway = time.Minute
)

const (
	oauthLogin  = "login"
	oauthLink   = "link"
	oauthReauth = "reauth"
)

type oauthState struct {
	Provider  string     `json:"provider"`
	State     string     `json:"state"`
	Nonce     string     `json:"nonce"`
	Verifier  string     `json:"verifier"`
	Mode      string     `json:"mode"`
	Language  string     `json:"language"`
	SessionID *uuid.UUID `json:"session_id,omitempty"`
	Version   int64      `json:"version"` // security version of the signed-in user at the start
}

type oauthStartRequest struct {
	Mode     string `json:"mode"`
	Language string `json:"language"`
}

// oauthPrincipal returns the signed-in user a link or reauth flow is for, or answers why it cannot start.
func (a *Auth) oauthPrincipal(w http.ResponseWriter, r *http.Request, p *oauthProvider, mode string) (*principal, bool) {
	pr, err := a.loadPrincipal(w, r)
	if err != nil {
		a.internalError(w, r, err)
		return nil, false
	}
	if pr == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return nil, false
	}
	// Only an ID token can say when the user logged in at the provider.
	if mode == oauthReauth && p.Issuer == "" {
		writeError(w, http.StatusBadRequest, "reauth_unsupported")
		return nil, false
	}
	return pr, mode != oauthLink || a.requireSudo(w, pr)
}

func (a *Auth) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	var req oauthStartRequest
	if !decode(w, r, &req) || !a.allow(w, r, rulePasskeyIP, a.ipKey(r)) {
		return
	}
	p, ok := a.oauth[r.PathValue("provider")]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown_provider")
		return
	}
	st := oauthState{Provider: p.Name, Mode: req.Mode, Language: a.language(req.Language), Verifier: oauth2.GenerateVerifier()}
	var userID *uuid.UUID
	switch req.Mode {
	case oauthLogin:
	case oauthLink, oauthReauth:
		pr, ok := a.oauthPrincipal(w, r, p, req.Mode)
		if !ok {
			return
		}
		st.SessionID, userID, st.Language, st.Version = &pr.session.ID, &pr.user.ID, pr.user.Language, pr.user.SecurityVersion
	default:
		writeError(w, http.StatusBadRequest, "invalid_mode")
		return
	}
	cfg, _, err := a.setup(r.Context(), p)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	st.State, _ = a.tokens.New()
	st.Nonce, _ = a.tokens.New()
	data, _ := json.Marshal(st)
	tok, h := a.tokens.New()
	now := a.now()
	if err := a.q.CreateFlow(r.Context(), db.CreateFlowParams{TokenHash: h, Kind: flowOAuth, UserID: userID, Data: data, Now: now, ExpiresAt: now.Add(oauthTTL)}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.setCookie(w, cookieOAuth, tok, oauthTTL)
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(st.Verifier), oidc.Nonce(st.Nonce)}
	if req.Mode == oauthReauth {
		// The same as prompt=login, which Google does not offer, but it also makes auth_time mandatory.
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"))
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect_url": cfg.AuthCodeURL(st.State, opts...)})
}

type oauthClaims struct {
	Subject       string
	Email         string
	EmailVerified bool
	AuthTime      float64 // seconds since the epoch; 0 when the provider does not say
}

// freshLogin reports whether the user logged in at the provider for the flow that began at start, rather than being
// waved through by an older session there.
func (a *Auth) freshLogin(c oauthClaims, start time.Time) bool {
	return c.AuthTime >= float64(start.Add(-authTimeLeeway).Unix()) && c.AuthTime <= float64(a.now().Add(authTimeLeeway).Unix())
}

// redirectResult sends the browser to the frontend's OAuth result page.
func (a *Auth) redirectResult(w http.ResponseWriter, r *http.Request, lang, key, value string) {
	http.Redirect(w, r, a.cfg.link(LinkOAuthResult, lang)+"?"+url.Values{key: {value}}.Encode(), http.StatusSeeOther)
}

func (a *Auth) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	h, ok := a.cookieToken(r, cookieOAuth)
	a.clearCookie(w, cookieOAuth)
	if !ok {
		a.redirectResult(w, r, a.cfg.DefaultLanguage, "error", "state_invalid")
		return
	}
	f, err := a.q.TakeFlow(ctx, db.TakeFlowParams{TokenHash: h, Kind: flowOAuth, Now: a.now()})
	var st oauthState
	if err == nil {
		err = json.Unmarshal(f.Data, &st)
	}
	q := r.URL.Query()
	if err != nil || st.Provider != r.PathValue("provider") || subtle.ConstantTimeCompare([]byte(st.State), []byte(q.Get("state"))) != 1 {
		a.redirectResult(w, r, a.cfg.DefaultLanguage, "error", "state_invalid")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		a.redirectResult(w, r, st.Language, "error", "access_denied")
		return
	}
	claims, err := a.exchange(ctx, a.oauth[st.Provider], st, q.Get("code"))
	if err != nil {
		a.log.WarnContext(ctx, "authkit: oauth exchange failed", "provider", st.Provider, "err", err)
		a.redirectResult(w, r, st.Language, "error", "provider_error")
		return
	}
	switch st.Mode {
	case oauthLogin:
		a.oauthLogin(w, r, st, claims, a.freshLogin(claims, f.CreatedAt))
	case oauthLink:
		a.oauthLink(w, r, st, f.UserID, claims)
	default:
		a.oauthReauth(w, r, st, f.UserID, claims, a.freshLogin(claims, f.CreatedAt))
	}
}

func (a *Auth) exchange(ctx context.Context, p *oauthProvider, st oauthState, code string) (oauthClaims, error) {
	cfg, verifier, err := a.setup(ctx, p)
	if err != nil {
		return oauthClaims{}, err
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, a.http)
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return oauthClaims{}, err
	}
	if verifier != nil {
		raw, ok := tok.Extra("id_token").(string)
		if !ok {
			return oauthClaims{}, errors.New("no id_token")
		}
		idt, err := verifier.Verify(ctx, raw)
		if err != nil {
			return oauthClaims{}, err
		}
		if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.Nonce)) != 1 {
			return oauthClaims{}, errors.New("nonce mismatch")
		}
		var c struct {
			Email         string `json:"email"`
			EmailVerified any    `json:"email_verified"`
			AuthTime      any    `json:"auth_time"`
		}
		if err := idt.Claims(&c); err != nil {
			return oauthClaims{}, err
		}
		authTime, _ := c.AuthTime.(float64)
		return oauthClaims{Subject: idt.Subject, Email: c.Email, EmailVerified: truthy(c.EmailVerified), AuthTime: authTime}, nil
	}
	return a.userInfo(ctx, p, cfg, tok)
}

// getJSON fetches url with the user's access token and decodes the JSON body into v.
func getJSON(ctx context.Context, hc *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (a *Auth) userInfo(ctx context.Context, p *oauthProvider, cfg *oauth2.Config, tok *oauth2.Token) (oauthClaims, error) {
	hc := cfg.Client(ctx, tok)
	var m map[string]any
	if err := getJSON(ctx, hc, p.UserInfoURL, &m); err != nil {
		return oauthClaims{}, fmt.Errorf("userinfo: %w", err)
	}
	claim := func(name, def string) any {
		if name == "" {
			name = def
		}
		return m[name]
	}
	c := oauthClaims{EmailVerified: truthy(claim(p.EmailVerifiedClaim, "email_verified"))}
	switch v := claim(p.SubjectClaim, "sub").(type) {
	case string:
		c.Subject = v
	case float64:
		c.Subject = fmt.Sprintf("%.0f", v)
	}
	c.Email, _ = claim(p.EmailClaim, "email").(string)
	if c.Subject == "" {
		return c, errors.New("userinfo: no subject")
	}
	if p.EmailsURL != "" {
		var list []struct {
			Email    string `json:"email"`
			Primary  bool   `json:"primary"`
			Verified bool   `json:"verified"`
		}
		if err := getJSON(ctx, hc, p.EmailsURL, &list); err != nil {
			return c, fmt.Errorf("emails: %w", err)
		}
		c.Email, c.EmailVerified = "", false
		for _, e := range list {
			if e.Primary {
				c.Email, c.EmailVerified = e.Email, e.Verified
			}
		}
	}
	return c, nil
}

// truthy reads email_verified, which some providers send as a string.
func truthy(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return b == "true"
	}
	return false
}

func (a *Auth) oauthLogin(w http.ResponseWriter, r *http.Request, st oauthState, c oauthClaims, fresh bool) {
	ctx := r.Context()
	method := "oauth:" + st.Provider
	ident, err := a.q.GetOAuthIdentity(ctx, db.GetOAuthIdentityParams{Provider: st.Provider, Subject: c.Subject})
	if err == nil {
		a.oauthKnownIdentity(w, r, ident, c.Email, method, fresh)
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	email, ok := normalizeEmail(c.Email)
	if !ok {
		a.redirectResult(w, r, st.Language, "error", "email_required")
		return
	}
	// An address the provider does not vouch for never creates an account (pre-account takeover, ADR 0007); checked
	// before the lookup so the answer does not reveal accounts either.
	if !c.EmailVerified {
		a.redirectResult(w, r, st.Language, "error", "email_unverified")
		return
	}
	// Never link by email: an existing account must sign in and link explicitly.
	if _, err := a.q.GetUserByEmail(ctx, email); err == nil {
		a.redirectResult(w, r, st.Language, "error", "account_exists")
		return
	} else if !errors.Is(err, pgx.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	u, err := a.createUser(ctx, email, nil, st.Language, true, func(q *db.Queries, u db.AuthkitUser) error {
		return q.CreateOAuthIdentity(ctx, db.CreateOAuthIdentityParams{ID: uuid.New(), UserID: u.ID, Provider: st.Provider, Subject: c.Subject, Email: c.Email, Now: a.now()})
	})
	if isUniqueViolation(err) {
		a.redirectResult(w, r, st.Language, "error", "account_exists")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "user_registered", u.ID, slog.String("method", method))
	a.oauthProceed(w, r, u, method, fresh)
}

func (a *Auth) oauthKnownIdentity(w http.ResponseWriter, r *http.Request, ident db.AuthkitOauthIdentity, email, method string, fresh bool) {
	ctx := r.Context()
	u, err := a.q.GetUserByID(ctx, ident.UserID)
	var n int64
	if err == nil {
		n, err = a.q.TouchOAuthIdentity(ctx, db.TouchOAuthIdentityParams{ID: ident.ID, Email: email, Now: a.now()})
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if n == 0 { // unlinked or deleted since it was looked up
		a.redirectResult(w, r, a.cfg.DefaultLanguage, "error", "state_invalid")
		return
	}
	if u.EmailVerifiedAt == nil {
		a.redirectResult(w, r, u.Language, "status", "verification_required")
		return
	}
	a.oauthProceed(w, r, u, method, fresh)
}

func (a *Auth) oauthProceed(w http.ResponseWriter, r *http.Request, u db.AuthkitUser, method string, fresh bool) {
	resp, err := a.proceed(r.Context(), w, r, u, method, false, fresh)
	if errors.Is(err, errStaleUser) {
		a.redirectResult(w, r, u.Language, "error", "state_invalid")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.redirectResult(w, r, u.Language, "status", resp.Status)
}

func (a *Auth) oauthLink(w http.ResponseWriter, r *http.Request, st oauthState, userID *uuid.UUID, c oauthClaims) {
	ctx := r.Context()
	if userID == nil {
		a.redirectResult(w, r, st.Language, "error", "state_invalid")
		return
	}
	ident, err := a.q.GetOAuthIdentity(ctx, db.GetOAuthIdentityParams{Provider: st.Provider, Subject: c.Subject})
	switch {
	case err == nil && ident.UserID == *userID:
		a.redirectResult(w, r, st.Language, "status", "linked")
		return
	case err == nil:
		a.redirectResult(w, r, st.Language, "error", "identity_in_use")
		return
	case !errors.Is(err, pgx.ErrNoRows):
		a.internalError(w, r, err)
		return
	}
	err = a.inUserTx(ctx, db.AuthkitUser{ID: *userID, SecurityVersion: st.Version}, func(q *db.Queries, _ pgx.Tx) error {
		return q.CreateOAuthIdentity(ctx, db.CreateOAuthIdentityParams{ID: uuid.New(), UserID: *userID, Provider: st.Provider, Subject: c.Subject, Email: c.Email, Now: a.now()})
	})
	if errors.Is(err, errStaleUser) {
		a.redirectResult(w, r, st.Language, "error", "state_invalid")
		return
	}
	if isUniqueViolation(err) {
		a.redirectResult(w, r, st.Language, "error", "identity_in_use")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "identity_linked", *userID, slog.String("provider", st.Provider))
	a.redirectResult(w, r, st.Language, "status", "linked")
}

func (a *Auth) oauthReauth(w http.ResponseWriter, r *http.Request, st oauthState, userID *uuid.UUID, c oauthClaims, fresh bool) {
	ctx := r.Context()
	ident, err := a.q.GetOAuthIdentity(ctx, db.GetOAuthIdentityParams{Provider: st.Provider, Subject: c.Subject})
	if err != nil || userID == nil || st.SessionID == nil || ident.UserID != *userID {
		a.redirectResult(w, r, st.Language, "error", "identity_mismatch")
		return
	}
	if !fresh {
		a.audit(ctx, "reauth_failed", *userID, slog.String("provider", st.Provider))
		a.redirectResult(w, r, st.Language, "error", "reauth_not_fresh")
		return
	}
	if err := a.q.SetSessionReauth(ctx, db.SetSessionReauthParams{ID: *st.SessionID, Now: a.now()}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "reauthenticated", *userID, slog.String("provider", st.Provider))
	a.redirectResult(w, r, st.Language, "status", "reauthenticated")
}
