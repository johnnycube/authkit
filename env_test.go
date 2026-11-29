package authkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/johnnycube/authkit/authkittest"
	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

const (
	testOrigin   = "https://app.example.test"
	testPassword = "correct horse battery"
	pgImage      = "docker.io/library/postgres:19-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"
)

var (
	adminURL    string
	setupOnce   sync.Once
	setupErr    error
	terminateDB func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	if terminateDB != nil {
		terminateDB()
	}
	os.Exit(code)
}

// database starts Postgres once (or uses AUTHKIT_TEST_DATABASE_URL) and migrates a template database.
func database(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test")
	}
	setupOnce.Do(func() { adminURL, setupErr = startPostgres() })
	if setupErr != nil {
		t.Fatalf("postgres: %v", setupErr)
	}
	ctx := context.Background()
	name := "t_" + randomHex(8)
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name+" TEMPLATE authkit_tmpl"); err != nil {
		t.Fatal(err)
	}
	return withDatabase(adminURL, name)
}

func startPostgres() (string, error) {
	ctx := context.Background()
	u := os.Getenv("AUTHKIT_TEST_DATABASE_URL")
	if u == "" {
		if os.Getenv("DOCKER_HOST") == "" {
			if sock := fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid()); fileExists(sock) {
				_ = os.Setenv("DOCKER_HOST", "unix://"+sock)
				_ = os.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
			}
		}
		c, err := postgres.Run(ctx, pgImage, postgres.WithDatabase("authkit"), postgres.WithUsername("authkit"), postgres.WithPassword("authkit"),
			testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2*time.Minute)))
		if err != nil {
			return "", err
		}
		terminateDB = func() { _ = c.Terminate(context.Background()) }
		if u, err = c.ConnectionString(ctx, "sslmode=disable"); err != nil {
			return "", err
		}
	}
	admin, err := pgxpool.New(ctx, u)
	if err != nil {
		return "", err
	}
	defer admin.Close()
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS authkit_tmpl")
	if _, err := admin.Exec(ctx, "CREATE DATABASE authkit_tmpl"); err != nil {
		return "", err
	}
	tmpl, err := pgxpool.New(ctx, withDatabase(u, "authkit_tmpl"))
	if err != nil {
		return "", err
	}
	defer tmpl.Close()
	return u, Migrate(ctx, tmpl)
}

func withDatabase(raw, name string) string {
	u, _ := url.Parse(raw)
	u.Path = "/" + name
	return u.String()
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type env struct {
	t      *testing.T
	a      *Auth
	srv    *httptest.Server
	mailer *authkittest.Mailer
	clock  *authkittest.Clock
	pool   *pgxpool.Pool
	logs   *bytes.Buffer
	hooks  *Hooks
}

func testKey(b byte) Key { return Key(bytes.Repeat([]byte{b}, 32)) }

func testConfig() Config {
	return Config{
		FrontendOrigin: testOrigin, MailFrom: "Example <noreply@example.test>", ProductName: "Example",
		SessionKey: testKey(1), CSRFKey: testKey(2), TOTPEncryptionKey: testKey(3), AltchaHMACKey: testKey(4),
		AltchaCost: 1, AltchaMaxCounter: 20,
	}
}

type envOption func(*Config, *Deps)

func newEnv(t *testing.T, opts ...envOption) *env {
	t.Helper()
	dsn := database(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	e := &env{t: t, mailer: authkittest.NewMailer(), clock: authkittest.NewClock(time.Now()), pool: pool, logs: &bytes.Buffer{}, hooks: &Hooks{}}
	h := http.NotFoundHandler()
	e.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	cfg := testConfig()
	cfg.PublicAPIURL = e.srv.URL
	deps := Deps{Pool: pool, Mailer: e.mailer, Now: e.clock.Now, HTTPClient: e.srv.Client(),
		Logger: slog.New(slog.NewJSONHandler(&lockedWriter{w: e.logs}, nil))}
	for _, o := range opts {
		o(&cfg, &deps)
	}
	deps.Hooks = mergeHooks(deps.Hooks, e.hooks)
	e.a, err = New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.a.Close(context.Background()) })
	mux := http.NewServeMux()
	e.a.Mount(mux)
	mux.Handle("/api/me", e.a.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, u)
	})))
	mux.Handle("/api/maybe", e.a.OptionalUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ok := UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]bool{"user": ok})
	})))
	h = e.a.CORS(mux)
	return e
}

// mergeHooks lets tests set hooks after construction through e.hooks.
func mergeHooks(base Hooks, live *Hooks) Hooks {
	if base.OnUserCreated == nil {
		base.OnUserCreated = func(ctx context.Context, tx pgxTx, u User) error {
			if live.OnUserCreated != nil {
				return live.OnUserCreated(ctx, tx, u)
			}
			return nil
		}
	}
	if base.OnUserDeleted == nil {
		base.OnUserDeleted = func(ctx context.Context, tx pgxTx, u User) error {
			if live.OnUserDeleted != nil {
				return live.OnUserDeleted(ctx, tx, u)
			}
			return nil
		}
	}
	return base
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

type client struct {
	e    *env
	http *http.Client
	csrf string
	xff  string // X-Forwarded-For, honoured with withProxy
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	hc := *e.srv.Client()
	hc.Jar = jar
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c := &client{e: e, http: &hc}
	var body struct {
		Token string `json:"csrf_token"`
	}
	c.expect("GET", "/auth/csrf", nil, http.StatusOK, &body)
	c.csrf = body.Token
	return c
}

type resp struct {
	*http.Response
	body []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

func (r resp) errCode() string {
	var e errorBody
	_ = json.Unmarshal(r.body, &e)
	return e.Error
}

func (c *client) do(method, path string, body any) resp {
	c.e.t.Helper()
	r := c.doNoWait(method, path, body)
	// Registration and mail run after the response; settle them so tests see a deterministic state.
	c.e.a.bg.Wait()
	return r
}

// doNoWait sends a request without waiting for the background work it started.
func (c *client) doNoWait(method, path string, body any) resp {
	c.e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+path, rd)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		req.Header.Set(csrfHeader, c.csrf)
	}
	if c.xff != "" {
		req.Header.Set("X-Forwarded-For", c.xff)
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return resp{Response: res, body: b}
}

func (c *client) expect(method, path string, body any, status int, out any) resp {
	c.e.t.Helper()
	r := c.do(method, path, body)
	if r.StatusCode != status {
		c.e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, r.StatusCode, status, r.body)
	}
	if out != nil {
		r.json(c.e.t, out)
	}
	return r
}

// altcha fetches and solves a challenge like the widget does.
func (c *client) altcha() string {
	c.e.t.Helper()
	return c.ak().Altcha()
}

// mailToken waits for an async mail and returns the token in its link.
func (e *env) mailToken(kind mail.Kind, to string) string {
	e.t.Helper()
	return e.mailer.Token(e.t, kind, to)
}

func (e *env) waitMail(kind mail.Kind, to string) mail.Message {
	e.t.Helper()
	return e.mailer.Wait(e.t, kind, to)
}

func (e *env) drainMail() {
	_ = e.a.Close(context.Background())
}

func uniqueEmail() string { return "u" + randomHex(6) + "@example.test" }

// ak returns the authkittest client sharing c's cookie jar and CSRF token.
func (c *client) ak() *authkittest.Client {
	return &authkittest.Client{T: c.e.t, HTTP: c.http, BaseURL: c.e.srv.URL, Origin: testOrigin, CSRF: c.csrf}
}

// signup registers and verifies an account and returns its email.
func (e *env) signup(c *client) string {
	e.t.Helper()
	email := uniqueEmail()
	c.ak().SignUp(e.mailer, email, testPassword, "de")
	e.a.bg.Wait()
	return email
}

// loggedIn returns a client with a fresh session of a new account.
func (e *env) loggedIn() (*client, string) {
	e.t.Helper()
	c := e.client()
	email := e.signup(c)
	c.ak().Login(email, testPassword)
	return c, email
}

func (e *env) user(email string) db.AuthkitUser {
	e.t.Helper()
	u, err := e.a.q.GetUserByEmail(context.Background(), email)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}
