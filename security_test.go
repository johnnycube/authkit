package authkit

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/sethvargo/go-envconfig/v2"

	"github.com/johnnycube/authkit/internal/token"
)

func TestCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	saved := c.csrf
	c.csrf = ""
	if r := c.do("POST", "/account/logout-all", nil); r.errCode() != "csrf_failed" {
		t.Fatalf("no token: %s", r.body)
	}
	c.csrf = "forged"
	if r := c.do("POST", "/account/logout-all", nil); r.errCode() != "csrf_failed" {
		t.Fatalf("bad token: %s", r.body)
	}
	if r := c.do("POST", "/api/me", nil); r.errCode() != "csrf_failed" {
		t.Fatalf("RequireUser: %s", r.body)
	}
	// A token from another browser does not match this browser's cookie.
	c.csrf = e.client().csrf
	if r := c.do("POST", "/auth/logout", nil); r.errCode() != "csrf_failed" {
		t.Fatalf("foreign token: %s", r.body)
	}
	c.csrf = saved

	req, _ := http.NewRequest("POST", e.srv.URL+"/auth/logout", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set(csrfHeader, c.csrf)
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("evil origin: %d", res.StatusCode)
	}
	c.expect("GET", "/account", nil, http.StatusOK, nil)
	// The CSRF cookie is reused, so the token stays stable for a browser.
	var tok struct {
		Token string `json:"csrf_token"`
	}
	c.expect("GET", "/auth/csrf", nil, http.StatusOK, &tok)
	if tok.Token != c.csrf {
		t.Fatal("token changed")
	}
}

func TestCORSAndHeaders(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	req, _ := http.NewRequest("OPTIONS", e.srv.URL+"/auth/login", nil)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type,x-csrf-token")
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != testOrigin || res.Header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("preflight headers %v", res.Header)
	}
	req.Header.Set("Origin", "https://evil.example")
	res, _ = c.http.Do(req)
	_ = res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("evil origin allowed")
	}
	r := c.expect("GET", "/auth/csrf", nil, http.StatusOK, nil)
	if got := r.Header.Get("Access-Control-Expose-Headers"); !strings.Contains(got, "Retry-After") || !strings.Contains(got, "Content-Disposition") {
		t.Fatalf("expose headers %q", got)
	}
	for _, h := range []string{"Cache-Control", "X-Content-Type-Options", "Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options"} {
		if r.Header.Get(h) == "" {
			t.Fatalf("missing %s", h)
		}
	}
	fresh, err := e.srv.Client().Get(e.srv.URL + "/auth/csrf")
	if err != nil {
		t.Fatal(err)
	}
	_ = fresh.Body.Close()
	var cookie *http.Cookie
	for _, ck := range fresh.Cookies() {
		if ck.Name == "__Host-authkit_csrf" {
			cookie = ck
		}
	}
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Fatalf("cookie %+v", cookie)
	}
	c.expect("GET", "/auth/nope", nil, http.StatusNotFound, nil)
	c.expect("GET", "/account/nope", nil, http.StatusNotFound, nil)
	var maybe map[string]bool
	c.expect("GET", "/api/maybe", nil, http.StatusOK, &maybe)
	if maybe["user"] {
		t.Fatal("anonymous user attached")
	}
	lc, _ := e.loggedIn()
	lc.expect("GET", "/api/maybe", nil, http.StatusOK, &maybe)
	if !maybe["user"] {
		t.Fatal("user not attached")
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	email := e.signup(c)
	r := c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, nil)
	for _, ck := range r.Cookies() {
		if ck.Name == "__Host-authkit_session" {
			if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 30*24*3600 || len(ck.Value) != 43 {
				t.Fatalf("session cookie %+v", ck)
			}
			var stored int
			_ = e.pool.QueryRow(t.Context(), "SELECT count(*) FROM authkit.sessions WHERE token_hash = $1", e.a.tokens.Hash(ck.Value)).Scan(&stored)
			if stored != 1 {
				t.Fatal("session not stored hashed")
			}
			var plain int
			_ = e.pool.QueryRow(t.Context(), "SELECT count(*) FROM authkit.sessions WHERE token_hash = $1", []byte(ck.Value)).Scan(&plain)
			if plain != 0 {
				t.Fatal("token stored in plain")
			}
			return
		}
	}
	t.Fatal("no session cookie")
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"untrusted peer ignores header", "203.0.113.9:1234", []string{"1.2.3.4"}, "203.0.113.9"},
		{"trusted peer", "10.0.0.5:80", []string{"198.51.100.7"}, "198.51.100.7"},
		{"skips trusted hops", "10.0.0.5:80", []string{"198.51.100.7, 10.1.1.1"}, "198.51.100.7"},
		{"spoofed left entries", "10.0.0.5:80", []string{"6.6.6.6, 198.51.100.7"}, "198.51.100.7"},
		{"multiple headers", "10.0.0.5:80", []string{"6.6.6.6", "198.51.100.8"}, "198.51.100.8"},
		{"garbage hop", "10.0.0.5:80", []string{"nope"}, "10.0.0.5"},
		{"all trusted", "10.0.0.5:80", []string{"10.2.2.2"}, "10.2.2.2"},
		{"ipv6", "[fd00::1]:80", []string{"2001:db8::1"}, "2001:db8::1"},
		{"mapped v4", "[::ffff:10.0.0.5]:80", []string{"198.51.100.9"}, "198.51.100.9"},
		{"no port", "203.0.113.1", nil, "203.0.113.1"},
		{"bad remote", "bogus", nil, "0.0.0.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clientIP(tc.remote, tc.xff, trusted).String(); got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}

func FuzzClientIP(f *testing.F) {
	f.Add("10.0.0.1:1", "1.2.3.4, 10.0.0.2")
	f.Add("[::1]:2", "")
	f.Fuzz(func(t *testing.T, remote, xff string) {
		ip := clientIP(remote, []string{xff}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
		if !ip.IsValid() {
			t.Fatalf("invalid address for %q %q", remote, xff)
		}
	})
}

func TestNormalizeEmail(t *testing.T) {
	cases := map[string]string{
		" Alice@Example.COM ":              "alice@example.com",
		"bob@example.test":                 "bob@example.test",
		"Bob <b@example.com>":              "",
		"no-at-sign":                       "",
		"a@localhost":                      "",
		"@example.com":                     "",
		strings.Repeat("a", 250) + "@x.de": "",
	}
	for in, want := range cases {
		got, ok := normalizeEmail(in)
		if got != want || ok != (want != "") {
			t.Errorf("normalizeEmail(%q) = %q %v", in, got, ok)
		}
	}
}

func FuzzCookieToken(f *testing.F) {
	a := &Auth{cfg: Config{SessionKey: testKey(1)}}
	a.tokens = token.NewHasher(a.cfg.SessionKey)
	tok, _ := a.tokens.New()
	f.Add(tok)
	f.Add("")
	f.Add("%%%")
	f.Fuzz(func(t *testing.T, v string) {
		req, _ := http.NewRequest("GET", "/", nil)
		req.Header.Set("Cookie", "__Host-authkit_session="+v)
		h, ok := a.cookieToken(req, cookieSession)
		if ok && len(h) != 32 {
			t.Fatalf("hash length %d", len(h))
		}
		if !ok {
			return
		}
		// net/http trims the cookie value; what was accepted must be exactly a valid token.
		c, err := req.Cookie("__Host-authkit_session")
		if err != nil || !token.Valid(c.Value) || string(h) != string(a.tokens.Hash(c.Value)) {
			t.Fatalf("accepted %q", v)
		}
	})
}

func TestKeyDecode(t *testing.T) {
	var k Key
	if err := k.EnvDecode(context.Background(), "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="); err != nil || len(k) != 32 {
		t.Fatalf("std: %v", err)
	}
	if err := k.EnvDecode(context.Background(), "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"); err != nil {
		t.Fatalf("raw url: %v", err)
	}
	if err := k.EnvDecode(context.Background(), "AQID"); err == nil {
		t.Fatal("short key accepted")
	}
	if err := k.EnvDecode(context.Background(), "***"); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestConfigFromEnv(t *testing.T) {
	key := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	env := map[string]string{
		"FRONTEND_ORIGIN": "https://example.com", "PUBLIC_API_URL": "https://api.example.com", "SMTP_FROM": "noreply@example.com",
		"TRUSTED_PROXY_CIDRS": "10.0.0.0/8,fd00::/8", "SESSION_KEY": key, "CSRF_KEY": key, "TOTP_ENCRYPTION_KEY": key, "ALTCHA_HMAC_KEY": key,
	}
	var cfg Config
	if err := envconfig.ProcessWith(context.Background(), &envconfig.Config{Target: &cfg, Lookuper: envconfig.MapLookuper(env)}); err != nil {
		t.Fatal(err)
	}
	cfg.ProductName = "Example"
	cfg.setDefaults()
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.WebAuthnRPID != "example.com" || len(cfg.TrustedProxyCIDRs) != 2 || cfg.SessionTTL != 30*24*3600e9 {
		t.Fatalf("cfg %+v", cfg)
	}
	if got := cfg.tokenLink(LinkVerify, "de", "T"); got != "https://example.com/verify#token=T" {
		t.Fatal(got)
	}
	cfg.Paths = map[LinkKind]string{LinkVerify: "/{lang}/bestaetigen"}
	if got := cfg.link(LinkVerify, "de"); got != "https://example.com/de/bestaetigen" {
		t.Fatal(got)
	}
	cfg.Link = func(k LinkKind, lang string) string { return "x:" + string(k) + lang }
	if cfg.link(LinkLogin, "en") != "x:loginen" {
		t.Fatal("Link override ignored")
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.FrontendOrigin = "http://example.com" },
		func(c *Config) { c.FrontendOrigin = "https://example.com/app" },
		func(c *Config) { c.PublicAPIURL = "ftp://x" },
		func(c *Config) { c.MailFrom = "" },
		func(c *Config) { c.ProductName = "" },
		func(c *Config) { c.CSRFKey = Key("short") },
		func(c *Config) { c.DefaultLanguage = "xx" },
	}
	for i, mut := range bad {
		cfg := testConfig()
		cfg.PublicAPIURL = "https://api.example.test"
		mut(&cfg)
		cfg.setDefaults()
		if cfg.validate() == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	dev := testConfig()
	dev.FrontendOrigin, dev.PublicAPIURL, dev.DevInsecureCookies = "http://localhost:5173", "http://localhost:8080", true
	dev.setDefaults()
	if err := dev.validate(); err != nil {
		t.Fatalf("dev: %v", err)
	}
	if _, err := New(testConfig(), Deps{}); err == nil {
		t.Fatal("New accepted an invalid config")
	}
	ok := testConfig()
	ok.PublicAPIURL = "https://api.example.test"
	if _, err := New(ok, Deps{}); err == nil {
		t.Fatal("New accepted missing deps")
	}
}
