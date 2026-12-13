package authkit

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/johnnycube/authkit/authkittest"
	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

// mockProvider is an OpenID Connect provider that signs in whichever identity the test sets.
type mockProvider struct {
	t      *testing.T
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	next   mockIdentity
	codes  map[string]mockGrant
	nonce  string // overrides the nonce in ID tokens when set
	failID bool   // omit the id_token
	emails []map[string]any

	now        func() time.Time // the provider's clock; default time.Now
	loggedInAt time.Time        // the browser's live provider session; zero asks for a login
	ignoreAge  bool             // ignores max_age and prompt, like Google
	authTime   any              // overrides auth_time in ID tokens when set; noAuthTime omits it
	lastAuth   url.Values       // the latest authorization request
}

const noAuthTime = "omit"

type mockIdentity struct {
	Sub      string
	Email    string
	Verified bool
}

type mockGrant struct {
	id        mockIdentity
	challenge string
	nonce     string
	redirect  string
	authTime  any
}

func newMockProvider(t *testing.T) *mockProvider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockProvider{t: t, key: key, codes: map[string]mockGrant{}, now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": m.srv.URL, "authorization_endpoint": m.srv.URL + "/authorize", "token_endpoint": m.srv.URL + "/token",
			"jwks_uri": m.srv.URL + "/jwks", "userinfo_endpoint": m.srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"}, "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", m.authorize)
	mux.HandleFunc("POST /token", m.token)
	mux.HandleFunc("GET /userinfo", m.userinfo)
	mux.HandleFunc("GET /user/emails", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer at-") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.emails == nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, m.emails)
	})
	m.srv = httptest.NewTLSServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockProvider) signIn(id mockIdentity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next = id
}

func (m *mockProvider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("client_id") != "client" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.lastAuth = q
	if fresh := q.Get("max_age") == "0" || q.Get("prompt") == "login"; m.loggedInAt.IsZero() || (fresh && !m.ignoreAge) {
		m.loggedInAt = m.now()
	}
	at := m.authTime
	if at == nil {
		at = m.loggedInAt.Unix()
	}
	code := randomHex(8)
	m.codes[code] = mockGrant{id: m.next, challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri"), authTime: at}
	m.mu.Unlock()
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
}

func (m *mockProvider) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	m.mu.Lock()
	g, ok := m.codes[r.Form.Get("code")]
	delete(m.codes, r.Form.Get("code"))
	nonce, failID := m.nonce, m.failID
	m.mu.Unlock()
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	user, pass, _ := r.BasicAuth()
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.Form.Get("redirect_uri") != g.redirect || user != "client" || pass != "secret" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	if nonce == "" {
		nonce = g.nonce
	}
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: m.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	now := time.Now()
	claims := map[string]any{
		"iss": m.srv.URL, "sub": g.id.Sub, "aud": "client", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"nonce": nonce, "email": g.id.Email, "email_verified": g.id.Verified,
	}
	if g.authTime != noAuthTime {
		claims["auth_time"] = g.authTime
	}
	idt, _ := jwt.Signed(signer).Claims(claims).Serialize()
	body := map[string]any{"access_token": "at-" + g.id.Sub, "token_type": "Bearer", "expires_in": 3600}
	if !failID {
		body["id_token"] = idt
	}
	writeJSON(w, http.StatusOK, body)
}

func (m *mockProvider) userinfo(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer at-")
	if sub == "" || sub == r.Header.Get("Authorization") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	m.mu.Lock()
	id := m.next
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"id": 4711, "login": sub, "mail": id.Email, "verified": "true"})
}

func oidcProvider(m *mockProvider) OAuthProvider {
	return OAuthProvider{Name: "mock", DisplayName: "Mock ID", ClientID: "client", ClientSecret: "secret", Issuer: m.srv.URL}
}

func withProviders(ps ...OAuthProvider) envOption {
	return func(c *Config, _ *Deps) { c.OAuthProviders = ps }
}

// oauthFlow runs start, the provider round trip and the callback; it returns the frontend redirect query.
func oauthFlow(t *testing.T, c *client, provider, mode string) url.Values {
	t.Helper()
	var start struct {
		URL string `json:"redirect_url"`
	}
	c.expect("POST", "/auth/oauth/"+provider+"/start", map[string]string{"mode": mode, "language": "es"}, http.StatusOK, &start)
	res, err := c.http.Get(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", res.StatusCode)
	}
	return followCallback(t, c, res.Header.Get("Location"))
}

func followCallback(t *testing.T, c *client, callback string) url.Values {
	t.Helper()
	res, err := c.http.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: %d", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Scheme+"://"+loc.Host != testOrigin || loc.Path != "/oauth/callback" {
		t.Fatalf("redirect %s", loc)
	}
	return loc.Query()
}

func TestOAuthDisabledByDefault(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	var out struct {
		Providers []any `json:"providers"`
	}
	c.expect("GET", "/auth/oauth/providers", nil, http.StatusOK, &out)
	if len(out.Providers) != 0 {
		t.Fatal("providers enabled")
	}
	c.expect("POST", "/auth/oauth/google/start", map[string]string{"mode": "login"}, http.StatusNotFound, nil)
}

func TestOAuthSignupLoginLinkUnlink(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	m.now = e.clock.Now
	c := e.client()
	var list struct {
		Providers []struct {
			Name        string `json:"name"`
			DisplayName string `json:"display_name"`
		} `json:"providers"`
	}
	c.expect("GET", "/auth/oauth/providers", nil, http.StatusOK, &list)
	if len(list.Providers) != 1 || list.Providers[0].DisplayName != "Mock ID" {
		t.Fatalf("providers %+v", list)
	}

	// A new verified identity creates a verified account without a password.
	email := uniqueEmail()
	m.signIn(mockIdentity{Sub: "s1", Email: strings.ToUpper(email), Verified: true})
	if q := oauthFlow(t, c, "mock", "login"); q.Get("status") != "ok" {
		t.Fatalf("signup %v", q)
	}
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.Email != email || acct.HasPassword || acct.Identities != 1 || acct.Language != "es" || acct.SessionMethod != "oauth:mock" {
		t.Fatalf("account %+v", acct)
	}

	// Signing in again reuses the identity.
	c2 := e.client()
	if q := oauthFlow(t, c2, "mock", "login"); q.Get("status") != "ok" {
		t.Fatalf("login %v", q)
	}

	// The last login method cannot be unlinked; after setting a password it can.
	var ids struct {
		Identities []identityView `json:"identities"`
	}
	c.expect("GET", "/account/identities", nil, http.StatusOK, &ids)
	idPath := "/account/identities/" + ids.Identities[0].ID.String()
	if r := c.expect("DELETE", idPath, nil, http.StatusConflict, nil); r.errCode() != "last_login_method" {
		t.Fatalf("got %s", r.body)
	}
	c.expect("POST", "/account/password", map[string]string{"new_password": testPassword}, http.StatusNoContent, nil)
	c.expect("DELETE", idPath, nil, http.StatusNoContent, nil)
	c.expect("DELETE", idPath, nil, http.StatusNotFound, nil)
	c.expect("DELETE", "/account/identities/nope", nil, http.StatusNotFound, nil)

	// Explicit linking from a signed-in session needs sudo.
	e.clock.Advance(6 * time.Minute)
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": "link"}, http.StatusForbidden, nil)
	c.expect("POST", "/account/reauth", map[string]string{"password": testPassword}, http.StatusOK, nil)
	if q := oauthFlow(t, c, "mock", "link"); q.Get("status") != "linked" {
		t.Fatalf("link %v", q)
	}
	if q := oauthFlow(t, c, "mock", "link"); q.Get("status") != "linked" {
		t.Fatalf("relink %v", q)
	}

	// OAuth re-authentication refreshes sudo mode.
	e.clock.Advance(6 * time.Minute)
	c.expect("GET", "/account/export", nil, http.StatusForbidden, nil)
	if q := oauthFlow(t, c, "mock", "reauth"); q.Get("status") != "reauthenticated" {
		t.Fatalf("reauth %v", q)
	}
	c.expect("GET", "/account/export", nil, http.StatusOK, nil)

	// The identity cannot be linked to a second account.
	other, _ := e.loggedIn()
	if q := oauthFlow(t, other, "mock", "link"); q.Get("error") != "identity_in_use" {
		t.Fatalf("steal %v", q)
	}
	if q := oauthFlow(t, other, "mock", "reauth"); q.Get("error") != "identity_mismatch" {
		t.Fatalf("foreign reauth %v", q)
	}
}

func TestOAuthNeverLinksByEmail(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	_, email := e.loggedIn()
	c := e.client()
	m.signIn(mockIdentity{Sub: "attacker", Email: email, Verified: true})
	if q := oauthFlow(t, c, "mock", "login"); q.Get("error") != "account_exists" {
		t.Fatalf("auto-linked: %v", q)
	}
	c.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	m.signIn(mockIdentity{Sub: "noemail"})
	if q := oauthFlow(t, c, "mock", "login"); q.Get("error") != "email_required" {
		t.Fatalf("no email: %v", q)
	}
}

// TestOAuthUnverifiedEmailNeverCreatesAccount is the regression test for the pre-account hijack: an
// identity whose address the provider does not vouch for must not end up signing into the real owner's account.
func TestOAuthUnverifiedEmailNeverCreatesAccount(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	victimEmail := uniqueEmail()

	attacker := e.client()
	m.signIn(mockIdentity{Sub: "attacker-sub", Email: victimEmail, Verified: false})
	if q := oauthFlow(t, attacker, "mock", "login"); q.Get("error") != "email_unverified" {
		t.Fatalf("attacker signup %v", q)
	}
	if _, err := e.a.q.GetUserByEmail(t.Context(), victimEmail); err == nil {
		t.Fatal("account created from an unverified provider email")
	}
	if e.mailer.Count(mail.KindVerifyEmail, victimEmail) != 0 {
		t.Fatal("victim mailed for an attacker's signup")
	}

	victim := e.client()
	victim.expect("POST", "/auth/register", map[string]string{"email": victimEmail, "password": testPassword, "altcha": victim.altcha()}, http.StatusAccepted, nil)
	victim.expect("POST", "/auth/verify", map[string]string{"token": e.mailToken(mail.KindVerifyEmail, victimEmail), "password": testPassword}, http.StatusNoContent, nil)
	victim.expect("POST", "/auth/login", map[string]string{"email": victimEmail, "password": testPassword}, http.StatusOK, nil)

	attacker2 := e.client()
	q := oauthFlow(t, attacker2, "mock", "login")
	attacker2.expect("GET", "/account", nil, http.StatusUnauthorized, nil)
	if q.Get("status") == "ok" || q.Get("error") != "email_unverified" {
		t.Fatalf("attacker's OAuth login after the owner registered: %v", q)
	}
}

// TestUnverifiedAccountDropsAttachedFactors covers identities attached to an account before its address was
// verified (accounts created by older versions): re-registration or a reset link removes them.
func TestUnverifiedAccountDropsAttachedFactors(t *testing.T) {
	for _, via := range []string{"register", "reset"} {
		t.Run(via, func(t *testing.T) {
			m := newMockProvider(t)
			e := newEnv(t, withProviders(oidcProvider(m)))
			email := uniqueEmail()
			id := authkittest.CreateUser(t, e.pool, authkittest.User{Email: email, Unverified: true})
			if err := e.a.q.CreateOAuthIdentity(t.Context(), db.CreateOAuthIdentityParams{ID: uuid.New(), UserID: id, Provider: "mock", Subject: "legacy", Email: email, Now: e.clock.Now()}); err != nil {
				t.Fatal(err)
			}
			c := e.client()
			if via == "register" {
				c.expect("POST", "/auth/register", map[string]string{"email": email, "password": testPassword, "altcha": c.altcha()}, http.StatusAccepted, nil)
				c.expect("POST", "/auth/verify", map[string]string{"token": e.mailToken(mail.KindVerifyEmail, email), "password": testPassword}, http.StatusNoContent, nil)
			} else {
				c.expect("POST", "/auth/password/reset", map[string]string{"email": email, "altcha": c.altcha()}, http.StatusAccepted, nil)
				c.expect("POST", "/auth/password/reset/confirm", map[string]string{"token": e.mailToken(mail.KindPasswordReset, email), "password": testPassword}, http.StatusNoContent, nil)
			}
			ids, err := e.a.q.ListOAuthIdentities(t.Context(), id)
			if err != nil || len(ids) != 0 {
				t.Fatalf("identities left: %d %v", len(ids), err)
			}
			m.signIn(mockIdentity{Sub: "legacy", Email: email, Verified: false})
			if q := oauthFlow(t, e.client(), "mock", "login"); q.Get("status") == "ok" {
				t.Fatal("legacy identity still signs in")
			}
		})
	}
}

func TestOAuthLoginRequiresSecondFactor(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	c, email := e.loggedIn()
	m.signIn(mockIdentity{Sub: "s2", Email: "elsewhere@example.test", Verified: true})
	oauthFlow(t, c, "mock", "link")
	secret, _ := enableTOTP(t, e, c)
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	if q := oauthFlow(t, c, "mock", "login"); q.Get("status") != "mfa_required" {
		t.Fatalf("got %v", q)
	}
	e.clock.Advance(30 * time.Second)
	var lr loginResponse
	c.expect("POST", "/auth/login/totp", map[string]string{"code": totpCode(t, e, secret)}, http.StatusOK, &lr)
	if lr.Status != "ok" || lr.User.Email != email {
		t.Fatalf("mfa %+v", lr)
	}
}

func TestOAuthStateAndErrors(t *testing.T) {
	m := newMockProvider(t)
	e := newEnv(t, withProviders(oidcProvider(m)))
	c := e.client()
	m.signIn(mockIdentity{Sub: "x", Email: uniqueEmail(), Verified: true})
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": "bogus"}, http.StatusBadRequest, nil)
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": "link"}, http.StatusUnauthorized, nil)

	// A callback without the browser's state cookie (login CSRF) is rejected.
	var start struct {
		URL string `json:"redirect_url"`
	}
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": "login"}, http.StatusOK, &start)
	res, _ := c.http.Get(start.URL)
	_ = res.Body.Close()
	victim := e.client()
	if q := followCallback(t, victim, res.Header.Get("Location")); q.Get("error") != "state_invalid" {
		t.Fatalf("csrf %v", q)
	}
	// Tampered state.
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": "login"}, http.StatusOK, &start)
	res, _ = c.http.Get(start.URL)
	_ = res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	q := loc.Query()
	q.Set("state", "forged")
	loc.RawQuery = q.Encode()
	if q := followCallback(t, c, loc.String()); q.Get("error") != "state_invalid" {
		t.Fatalf("forged %v", q)
	}
	// Provider error.
	c.expect("POST", "/auth/oauth/mock/start", map[string]string{"mode": "login"}, http.StatusOK, &start)
	res, _ = c.http.Get(start.URL)
	_ = res.Body.Close()
	loc, _ = url.Parse(res.Header.Get("Location"))
	q = loc.Query()
	q.Del("code")
	q.Set("error", "access_denied")
	loc.RawQuery = q.Encode()
	if q := followCallback(t, c, loc.String()); q.Get("error") != "access_denied" {
		t.Fatalf("denied %v", q)
	}
	// Nonce mismatch and missing ID token fail the exchange.
	m.mu.Lock()
	m.nonce = "wrong"
	m.mu.Unlock()
	if q := oauthFlow(t, c, "mock", "login"); q.Get("error") != "provider_error" {
		t.Fatalf("nonce %v", q)
	}
	m.mu.Lock()
	m.nonce, m.failID = "", true
	m.mu.Unlock()
	if q := oauthFlow(t, c, "mock", "login"); q.Get("error") != "provider_error" {
		t.Fatalf("no id token %v", q)
	}
}

func TestOAuthPlainProviderUserinfo(t *testing.T) {
	m := newMockProvider(t)
	plain := OAuthProvider{Name: "plain", ClientID: "client", ClientSecret: "secret", AuthURL: m.srv.URL + "/authorize",
		TokenURL: m.srv.URL + "/token", UserInfoURL: m.srv.URL + "/userinfo", Scopes: []string{"user:email"},
		SubjectClaim: "id", EmailClaim: "mail", EmailVerifiedClaim: "verified"}
	e := newEnv(t, withProviders(plain))
	c := e.client()
	email := uniqueEmail()
	m.signIn(mockIdentity{Sub: "gh", Email: email})
	if q := oauthFlow(t, c, "plain", "login"); q.Get("status") != "ok" {
		t.Fatalf("plain %v", q)
	}
	var ids struct {
		Identities []identityView `json:"identities"`
	}
	c.expect("GET", "/account/identities", nil, http.StatusOK, &ids)
	if len(ids.Identities) != 1 || ids.Identities[0].Provider != "plain" || ids.Identities[0].Email != email {
		t.Fatalf("identities %+v", ids)
	}
	var stored string
	_ = e.pool.QueryRow(t.Context(), "SELECT subject FROM authkit.oauth_identities").Scan(&stored)
	if stored != "4711" {
		t.Fatalf("subject %q", stored)
	}
}

func TestOAuthDiscoveryFailure(t *testing.T) {
	e := newEnv(t, withProviders(OAuthProvider{Name: "down", ClientID: "c", Issuer: "https://127.0.0.1:1"}))
	c := e.client()
	c.expect("POST", "/auth/oauth/down/start", map[string]string{"mode": "login"}, http.StatusInternalServerError, nil)
}

func TestOAuthProviderConfigValidation(t *testing.T) {
	cases := []OAuthProvider{
		{Name: "Bad Name", ClientID: "c", Issuer: "https://x"},
		{Name: "ok"},
		{Name: "ok", ClientID: "c"},
		{Name: "ok", ClientID: "c", AuthURL: "https://x"},
	}
	for _, p := range cases {
		if p.validate() == nil {
			t.Fatalf("accepted %+v", p)
		}
	}
	cfg := testConfig()
	cfg.PublicAPIURL = "https://api.example.test"
	cfg.OAuthProviders = []OAuthProvider{{Name: "a", ClientID: "c", Issuer: "https://x"}, {Name: "a", ClientID: "c", Issuer: "https://x"}}
	cfg.setDefaults()
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("duplicate provider: %v", err)
	}
	if !truthy("true") || truthy("yes") || truthy(1) || !truthy(true) {
		t.Fatal("truthy")
	}
}

func TestOAuthGitHubPrimaryVerifiedEmail(t *testing.T) {
	m := newMockProvider(t)
	gh := GitHub("client", "secret")
	if gh.Name != "github" || gh.EmailsURL == "" || gh.validate() != nil {
		t.Fatalf("preset %+v", gh)
	}
	gh.AuthURL, gh.TokenURL, gh.UserInfoURL, gh.EmailsURL = m.srv.URL+"/authorize", m.srv.URL+"/token", m.srv.URL+"/userinfo", m.srv.URL+"/user/emails"
	e := newEnv(t, withProviders(gh))
	primary, other := uniqueEmail(), uniqueEmail()
	set := func(list ...map[string]any) {
		m.mu.Lock()
		m.emails = list
		m.mu.Unlock()
	}
	m.signIn(mockIdentity{Sub: "octocat"})
	// The primary address is unverified: no account, even when another verified address exists.
	set(map[string]any{"email": primary, "primary": true, "verified": false}, map[string]any{"email": other, "primary": false, "verified": true})
	if q := oauthFlow(t, e.client(), "github", "login"); q.Get("error") != "email_unverified" {
		t.Fatalf("unverified primary: %v", q)
	}
	set(map[string]any{"email": other, "primary": false, "verified": true})
	if q := oauthFlow(t, e.client(), "github", "login"); q.Get("error") != "email_required" {
		t.Fatalf("no primary: %v", q)
	}
	set()
	if q := oauthFlow(t, e.client(), "github", "login"); q.Get("error") != "provider_error" {
		t.Fatalf("emails endpoint down: %v", q)
	}
	set(map[string]any{"email": primary, "primary": true, "verified": true})
	c := e.client()
	if q := oauthFlow(t, c, "github", "login"); q.Get("status") != "ok" {
		t.Fatalf("verified primary: %v", q)
	}
	var acct accountResponse
	c.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.Email != primary || !acct.EmailVerified {
		t.Fatalf("account %+v", acct)
	}
}
