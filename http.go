package authkit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/rs/cors"

	"github.com/johnnycube/authkit/internal/token"
	"github.com/johnnycube/authkit/ratelimit"
)

// Mount registers authkit's handlers under /auth/ and /account/ on mux.
func (a *Auth) Mount(mux *http.ServeMux) {
	mux.Handle("/auth/", a.handler)
	mux.Handle("/account", a.handler)
	mux.Handle("/account/", a.handler)
}

// Handler serves every /auth/* and /account/* route.
func (a *Auth) Handler() http.Handler { return a.handler }

func (a *Auth) routes() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range a.routeTable() {
		mux.Handle(rt.pattern, rt.handler)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, http.StatusNotFound, "not_found") })
	return a.SecurityHeaders(a.limitBody(a.Protect(mux)))
}

type route struct {
	pattern string
	handler http.Handler
}

// routeTable lists every endpoint; api/openapi.yaml documents exactly these (see TestOpenAPIMatchesRoutes).
func (a *Auth) routeTable() []route {
	pub := func(pattern string, h http.HandlerFunc) route { return route{pattern, h} }
	acct := func(pattern string, h func(http.ResponseWriter, *http.Request, *principal)) route {
		return route{pattern, a.withSession(h)}
	}
	return []route{
		pub("GET /auth/csrf", a.handleCSRF),
		pub("GET /auth/altcha", a.handleAltchaChallenge),
		pub("POST /auth/register", a.handleRegister),
		pub("POST /auth/verify", a.handleVerify),
		pub("POST /auth/verify/resend", a.handleResendVerification),
		pub("POST /auth/login", a.handleLogin),
		pub("POST /auth/login/totp", a.handleLoginTOTP),
		pub("POST /auth/login/passkey/begin", a.handleLoginPasskeyBegin),
		pub("POST /auth/login/passkey/finish", a.handleLoginPasskeyFinish),
		pub("POST /auth/login/restore", a.handleLoginRestore),
		pub("POST /auth/passkey/begin", a.handlePasskeyLoginBegin),
		pub("POST /auth/passkey/finish", a.handlePasskeyLoginFinish),
		pub("POST /auth/logout", a.handleLogout),
		pub("POST /auth/password/reset", a.handleResetRequest),
		pub("POST /auth/password/reset/confirm", a.handleResetConfirm),
		acct("POST /auth/email/confirm", a.handleEmailConfirm),
		pub("POST /auth/email/revert", a.handleEmailRevert),
		pub("POST /auth/deletion/cancel", a.handleDeletionCancel),
		pub("GET /auth/oauth/providers", a.handleOAuthProviders),
		pub("POST /auth/oauth/{provider}/start", a.handleOAuthStart),
		pub("GET /auth/oauth/{provider}/callback", a.handleOAuthCallback),
		acct("GET /account", a.handleAccount),
		acct("PATCH /account", a.handleAccountUpdate),
		acct("POST /account/reauth", a.handleReauth),
		acct("POST /account/reauth/passkey/begin", a.handleReauthPasskeyBegin),
		acct("POST /account/reauth/passkey/finish", a.handleReauthPasskeyFinish),
		acct("POST /account/password", a.handlePasswordChange),
		acct("POST /account/email", a.handleEmailChange),
		acct("GET /account/sessions", a.handleSessions),
		acct("DELETE /account/sessions/{id}", a.handleSessionRevoke),
		acct("POST /account/logout-all", a.handleLogoutAll),
		acct("POST /account/totp/enroll", a.handleTOTPEnroll),
		acct("POST /account/totp/confirm", a.handleTOTPConfirm),
		acct("DELETE /account/totp", a.handleTOTPDisable),
		acct("POST /account/totp/recovery-codes", a.handleRecoveryCodes),
		acct("GET /account/passkeys", a.handlePasskeys),
		acct("POST /account/passkeys/begin", a.handlePasskeyRegisterBegin),
		acct("POST /account/passkeys/finish", a.handlePasskeyRegisterFinish),
		acct("PATCH /account/passkeys/{id}", a.handlePasskeyRename),
		acct("DELETE /account/passkeys/{id}", a.handlePasskeyDelete),
		acct("GET /account/identities", a.handleIdentities),
		acct("DELETE /account/identities/{id}", a.handleIdentityDelete),
		acct("POST /account/deletion", a.handleDeletionRequest),
		acct("GET /account/export", a.handleExport),
	}
}

// SecurityHeaders sets restrictive headers suited to a JSON API.
func (a *Auth) SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cross-Origin-Resource-Policy", "same-site")
		if !a.cfg.DevInsecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Auth) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, a.cfg.MaxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// CORS allows credentialed requests from FrontendOrigin only; wrap the host's whole mux with it.
func (a *Auth) CORS(next http.Handler) http.Handler {
	return cors.New(cors.Options{
		AllowedOrigins:   []string{a.cfg.FrontendOrigin},
		AllowedMethods:   []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete},
		AllowedHeaders:   []string{"Content-Type", csrfHeader, "Connect-Protocol-Version", "Connect-Timeout-Ms"},
		ExposedHeaders:   []string{"Retry-After", "Content-Disposition"},
		AllowCredentials: true,
		MaxAge:           600,
	}).Handler(next)
}

// Protect enforces the Origin check and the CSRF token on state-changing requests.
func (a *Auth) Protect(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	_ = cop.AddTrustedOrigin(a.cfg.FrontendOrigin) // validated in New
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "origin_forbidden")
	}))
	return cop.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUnsafe(r.Method) && !a.validCSRF(r) {
			writeError(w, http.StatusForbidden, "csrf_failed")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

const csrfHeader = "X-CSRF-Token"

func (a *Auth) csrfToken(cookieVal string) string {
	m := hmac.New(sha256.New, a.cfg.CSRFKey)
	m.Write([]byte("csrf\x00" + cookieVal))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *Auth) validCSRF(r *http.Request) bool {
	c, err := r.Cookie(a.cookieName(cookieCSRF))
	if err != nil || !token.Valid(c.Value) {
		return false
	}
	got := r.Header.Get(csrfHeader)
	return got != "" && hmac.Equal([]byte(got), []byte(a.csrfToken(c.Value)))
}

func (a *Auth) handleCSRF(w http.ResponseWriter, r *http.Request) {
	val := ""
	if c, err := r.Cookie(a.cookieName(cookieCSRF)); err == nil && token.Valid(c.Value) {
		val = c.Value
	} else {
		val, _ = a.tokens.New()
		a.setCookie(w, cookieCSRF, val, 365*24*time.Hour)
	}
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": a.csrfToken(val)})
}

const (
	cookieSession = "authkit_session"
	cookieCSRF    = "authkit_csrf"
	cookiePending = "authkit_pending"
	cookieOAuth   = "authkit_oauth"
)

func (a *Auth) cookieName(base string) string {
	if a.cfg.DevInsecureCookies {
		return base
	}
	return "__Host-" + base
}

func (a *Auth) setCookie(w http.ResponseWriter, base, val string, maxAge time.Duration) {
	http.SetCookie(w, a.cookie(base, val, int(maxAge/time.Second)))
}

func (a *Auth) clearCookie(w http.ResponseWriter, base string) {
	http.SetCookie(w, a.cookie(base, "", -1))
}

func (a *Auth) cookie(base, val string, maxAge int) *http.Cookie {
	c := &http.Cookie{Name: a.cookieName(base), Value: val, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode} //nolint:gosec // Secure is dropped only with DevInsecureCookies
	if a.cfg.DevInsecureCookies {
		c.Secure = false
	}
	return c
}

// cookieToken returns the hash of a well-formed token cookie.
func (a *Auth) cookieToken(r *http.Request, base string) ([]byte, bool) {
	c, err := r.Cookie(a.cookieName(base))
	if err != nil {
		return nil, false
	}
	h, err := a.tokens.Parse(c.Value)
	return h, err == nil
}

type errorBody struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorBody{Error: code})
}

func (a *Auth) internalError(w http.ResponseWriter, r *http.Request, err error) {
	a.log.ErrorContext(r.Context(), "authkit: internal error", slog.String("path", r.URL.Path), slog.Any("err", err))
	writeError(w, http.StatusInternalServerError, "internal")
}

var errBadJSON = errors.New("invalid request body")

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", errBadJSON, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errBadJSON
	}
	return nil
}

// decode reads a JSON body or answers 400/413.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := decodeJSON(r, v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request")
		}
		return false
	}
	return true
}

// Rate limit rules.
var (
	ruleLoginIP     = ratelimit.Rule{Name: "login-ip", Tokens: 30, Interval: 5 * time.Minute}
	ruleRegisterIP  = ratelimit.Rule{Name: "register-ip", Tokens: 10, Interval: time.Hour}
	ruleMailIP      = ratelimit.Rule{Name: "mail-ip", Tokens: 10, Interval: time.Hour}
	ruleMailAccount = ratelimit.Rule{Name: "mail-account", Tokens: 3, Interval: time.Hour}
	ruleTokenIP     = ratelimit.Rule{Name: "token-ip", Tokens: 30, Interval: 5 * time.Minute}
	ruleVerify      = ratelimit.Rule{Name: "verify", Tokens: 10, Interval: 5 * time.Minute}
	ruleFactor      = ratelimit.Rule{Name: "factor", Tokens: 10, Interval: 5 * time.Minute}
	rulePasskeyIP   = ratelimit.Rule{Name: "passkey-ip", Tokens: 30, Interval: 5 * time.Minute}
)

// allow takes a token for every key and answers 429 when one is exhausted.
func (a *Auth) allow(w http.ResponseWriter, r *http.Request, rule ratelimit.Rule, keys ...string) bool {
	for _, k := range keys {
		ok, retry, err := a.limiter.Allow(r.Context(), rule, k)
		if err != nil {
			a.internalError(w, r, err)
			return false
		}
		if !ok {
			a.rateLimited(w, r, rule.Name, retry)
			return false
		}
	}
	return true
}

func (a *Auth) rateLimited(w http.ResponseWriter, r *http.Request, rule string, retry time.Duration) {
	a.audit(r.Context(), "rate_limited", uuid.Nil, slog.String("rule", rule))
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int((retry+time.Second-1)/time.Second))))
	writeError(w, http.StatusTooManyRequests, "rate_limited")
}

// ipKey groups IPv6 clients by /64, the smallest prefix a single subscriber usually controls; IPv4 keys the address.
func (a *Auth) ipKey(r *http.Request) string { return ipKeyOf(a.ClientIP(r)) }

func ipKeyOf(ip netip.Addr) string {
	if ip.Is6() {
		return "ip:" + netip.PrefixFrom(ip, 64).Masked().String()
	}
	return "ip:" + ip.String()
}

// audit logs a security event; it carries the user id and never secrets or contact data.
func (a *Auth) audit(ctx context.Context, event string, userID uuid.UUID, attrs ...slog.Attr) {
	all := []slog.Attr{slog.String("event", event)}
	if userID != uuid.Nil {
		all = append(all, slog.String("user_id", userID.String()))
	}
	a.log.LogAttrs(ctx, slog.LevelInfo, "authkit.audit", append(all, attrs...)...)
	if a.observe.Event != nil {
		a.observe.Event(ctx, event)
	}
}
