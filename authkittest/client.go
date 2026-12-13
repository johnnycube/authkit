package authkittest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/alexedwards/argon2id"
	altcha "github.com/altcha-org/altcha-lib-go/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/internal/token"
	"github.com/johnnycube/authkit/mail"
)

// Client is a browser stand-in: a cookie jar, the frontend Origin and the CSRF header on every request.
type Client struct {
	// T fails the test on unexpected responses.
	T testing.TB
	// HTTP carries the cookie jar and does not follow redirects.
	HTTP *http.Client
	// BaseURL is the API origin without a trailing slash.
	BaseURL string
	// Origin is sent as the Origin header, i.e. the frontend origin.
	Origin string
	// CSRF is sent as X-CSRF-Token on state-changing requests.
	CSRF string
}

// NewClient returns a client for the API at baseURL that claims origin (authkit's FrontendOrigin); base may be nil
// or e.g. an httptest TLS server's Client. It fetches a CSRF token right away.
func NewClient(t testing.TB, baseURL, origin string, base *http.Client) *Client {
	t.Helper()
	hc := &http.Client{}
	if base != nil {
		cp := *base
		hc = &cp
	}
	hc.Jar, _ = cookiejar.New(nil)
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &Client{T: t, HTTP: hc, BaseURL: strings.TrimSuffix(baseURL, "/"), Origin: origin}
	var body struct {
		Token string `json:"csrf_token"`
	}
	c.Expect(http.MethodGet, "/auth/csrf", nil, http.StatusOK, &body)
	c.CSRF = body.Token
	return c
}

// Response is a finished response with its body read.
type Response struct {
	*http.Response
	// Body is the complete response body.
	Body []byte
}

// JSON decodes the body into v or fails the test.
func (r *Response) JSON(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("authkittest: decode %s: %v", r.Body, err)
	}
}

// ErrorCode returns the "error" field of an authkit error body.
func (r *Response) ErrorCode() string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(r.Body, &e)
	return e.Error
}

// Do sends a request; body is JSON-encoded unless it is a string or nil.
func (c *Client) Do(method, path string, body any) *Response {
	c.T.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			c.T.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.BaseURL+path, rd)
	if err != nil {
		c.T.Fatal(err)
	}
	req.Header.Set("Origin", c.Origin)
	req.Header.Set("Content-Type", "application/json")
	if c.CSRF != "" {
		req.Header.Set("X-CSRF-Token", c.CSRF)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		c.T.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return &Response{Response: res, Body: b}
}

// Expect sends a request, fails the test unless the status matches, and decodes the body into out when non-nil.
func (c *Client) Expect(method, path string, body any, status int, out any) *Response {
	c.T.Helper()
	r := c.Do(method, path, body)
	if r.StatusCode != status {
		c.T.Fatalf("authkittest: %s %s: status %d, want %d: %s", method, path, r.StatusCode, status, r.Body)
	}
	if out != nil {
		r.JSON(c.T, out)
	}
	return r
}

// Altcha fetches a challenge and solves it like the widget does, returning the payload for the altcha field.
func (c *Client) Altcha() string {
	c.T.Helper()
	var ch altcha.Challenge
	c.Expect(http.MethodGet, "/auth/altcha", nil, http.StatusOK, &ch)
	sol, err := altcha.SolveChallenge(altcha.SolveChallengeOptions{Challenge: ch, DeriveKey: altcha.DeriveKeyPBKDF2()})
	if err != nil || sol == nil {
		c.T.Fatalf("authkittest: solve altcha: %v", err)
	}
	raw, _ := json.Marshal(altcha.Payload{Challenge: ch, Solution: *sol})
	return base64.StdEncoding.EncodeToString(raw)
}

// SignUp registers email through the API and confirms it with the mailed token and the password, running every hook
// on the way.
// Keep AltchaCost low in tests (e.g. AltchaCost 1, AltchaMaxCounter 20).
func (c *Client) SignUp(m *Mailer, email, password, language string) {
	c.T.Helper()
	c.Expect(http.MethodPost, "/auth/register", map[string]string{"email": email, "password": password, "language": language, "altcha": c.Altcha()}, http.StatusAccepted, nil)
	c.Expect(http.MethodPost, "/auth/verify", map[string]string{"token": m.Token(c.T, mail.KindVerifyEmail, email), "password": password}, http.StatusNoContent, nil)
}

// Login signs in with a password; it fails the test unless the login completes without a second factor.
func (c *Client) Login(email, password string) {
	c.T.Helper()
	var out struct {
		Status string `json:"status"`
	}
	c.Expect(http.MethodPost, "/auth/login", map[string]string{"email": email, "password": password}, http.StatusOK, &out)
	if out.Status != "ok" {
		c.T.Fatalf("authkittest: login status %q", out.Status)
	}
}

// User describes a fixture account.
type User struct {
	// Email is the fixture's address.
	Email string
	// Password is optional; without one the account can only sign in through a Session fixture.
	Password string
	// Language defaults to en.
	Language string
	// Unverified leaves the address unconfirmed, so password login is refused.
	Unverified bool
}

// CreateUser inserts an account directly, which is fast but skips authkit's hooks (OnUserCreated does not run);
// use Client.SignUp when the host's hook must run. It returns the user id.
func CreateUser(t testing.TB, pool *pgxpool.Pool, u User) uuid.UUID {
	t.Helper()
	now := time.Now()
	p := db.CreateUserParams{ID: uuid.New(), Email: strings.ToLower(u.Email), Language: u.Language, Now: now}
	if p.Language == "" {
		p.Language = "en"
	}
	if !u.Unverified {
		p.EmailVerifiedAt = &now
	}
	if u.Password != "" {
		h, err := argon2id.CreateHash(u.Password, argon2id.DefaultParams)
		if err != nil {
			t.Fatal(err)
		}
		p.PasswordHash = &h
	}
	if _, err := db.New(pool).CreateUser(context.Background(), p); err != nil {
		t.Fatalf("authkittest: create user: %v", err)
	}
	return p.ID
}

// SessionOptions tune a Session fixture.
type SessionOptions struct {
	// InsecureCookies must match authkit's Config.DevInsecureCookies (it decides the cookie name).
	InsecureCookies bool
	// Now is the session's creation time; default time.Now. Pass the fake clock's time when authkit uses one.
	Now time.Time
	// TTL defaults to 30 days.
	TTL time.Duration
}

// SessionCookieName is the name of authkit's session cookie.
func SessionCookieName(insecureCookies bool) string {
	if insecureCookies {
		return "authkit_session"
	}
	return "__Host-authkit_session"
}

// Session creates a signed-in session for userID and returns its cookie; sessionKey is authkit's Config.SessionKey.
// Add the cookie to a request, or to a Client's jar for the API URL. The session counts as freshly reauthenticated.
func Session(t testing.TB, pool *pgxpool.Pool, sessionKey []byte, userID uuid.UUID, o SessionOptions) *http.Cookie {
	t.Helper()
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.TTL <= 0 {
		o.TTL = 30 * 24 * time.Hour
	}
	tok, h := token.NewHasher(sessionKey).New()
	err := db.New(pool).CreateSession(context.Background(), db.CreateSessionParams{ID: uuid.New(), TokenHash: h, UserID: userID,
		AuthMethod: "test", UserAgent: "authkittest", Now: o.Now, ExpiresAt: o.Now.Add(o.TTL), ReauthAt: o.Now})
	if err != nil {
		t.Fatalf("authkittest: create session: %v", err)
	}
	return &http.Cookie{Name: SessionCookieName(o.InsecureCookies), Value: tok, Path: "/", HttpOnly: true, Secure: !o.InsecureCookies, SameSite: http.SameSiteLaxMode} //nolint:gosec // nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure -- Secure follows authkit.Config.DevInsecureCookies
}
