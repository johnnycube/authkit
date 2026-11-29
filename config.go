package authkit

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sethvargo/go-envconfig/v2"

	"github.com/johnnycube/authkit/mail"
)

// Key is a 32-byte secret, base64-encoded in the environment.
type Key []byte

// EnvDecode implements envconfig.DecoderCtx.
func (k *Key) EnvDecode(_ context.Context, val string) error {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val))
	if err != nil {
		if b, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(val)); err != nil {
			return errors.New("not base64")
		}
	}
	if len(b) != 32 {
		return fmt.Errorf("want 32 bytes, got %d", len(b))
	}
	*k = b
	return nil
}

// LinkKind names a frontend page that mails link to.
type LinkKind string

// Frontend pages authkit links to.
const (
	LinkVerify         LinkKind = "verify"
	LinkLogin          LinkKind = "login"
	LinkReset          LinkKind = "reset"
	LinkEmailChange    LinkKind = "email_change"
	LinkEmailRevert    LinkKind = "email_revert"
	LinkDeletionCancel LinkKind = "deletion_cancel"
	LinkOAuthResult    LinkKind = "oauth_result"
)

var defaultPaths = map[LinkKind]string{
	LinkVerify:         "/verify",
	LinkLogin:          "/login",
	LinkReset:          "/reset-password",
	LinkEmailChange:    "/email-change",
	LinkEmailRevert:    "/email-revert",
	LinkDeletionCancel: "/cancel-deletion",
	LinkOAuthResult:    "/oauth/callback",
}

// LinkKinds returns every frontend page authkit links to, in a stable order.
func LinkKinds() []LinkKind {
	return []LinkKind{LinkVerify, LinkLogin, LinkReset, LinkEmailChange, LinkEmailRevert, LinkDeletionCancel, LinkOAuthResult}
}

// DefaultPath is the frontend path used when Config.Paths leaves kind out; {lang} is replaced by the language.
func DefaultPath(kind LinkKind) string { return defaultPaths[kind] }

// Config configures authkit. Tagged fields load from environment variables with sethvargo/go-envconfig (see
// LoadEnv); the rest are set in code by the host.
type Config struct {
	// FrontendOrigin is the only origin allowed for CORS and state-changing requests, e.g. https://example.com.
	FrontendOrigin string `env:"FRONTEND_ORIGIN, required"`
	// PublicAPIURL is the public base URL of the API host, used for OAuth callbacks.
	PublicAPIURL string `env:"PUBLIC_API_URL, required"`
	// WebAuthnRPID defaults to the host of FrontendOrigin.
	WebAuthnRPID string `env:"WEBAUTHN_RP_ID"`
	// MailFrom is the sender address, e.g. "Example <noreply@example.com>".
	MailFrom string `env:"SMTP_FROM, required"`
	// TrustedProxyCIDRs lists the proxies whose X-Forwarded-For is trusted.
	TrustedProxyCIDRs []netip.Prefix `env:"TRUSTED_PROXY_CIDRS"`
	// SessionKey keys the hashes of session, mail and flow tokens at rest.
	SessionKey Key `env:"SESSION_KEY, required"`
	// CSRFKey signs CSRF tokens.
	CSRFKey Key `env:"CSRF_KEY, required"`
	// TOTPEncryptionKey encrypts TOTP secrets at rest (AES-256-GCM).
	TOTPEncryptionKey Key `env:"TOTP_ENCRYPTION_KEY, required"`
	// AltchaHMACKey signs ALTCHA challenges.
	AltchaHMACKey Key `env:"ALTCHA_HMAC_KEY, required"`

	// ProductName appears in mails, TOTP issuer and WebAuthn RP name.
	ProductName string
	// AccentColor is the mail button colour.
	AccentColor string
	// Languages the host accepts for users; default all of mail.SupportedLanguages().
	Languages []string
	// DefaultLanguage is used when a request names none; default en.
	DefaultLanguage string
	// Paths overrides DefaultPath per link kind.
	Paths map[LinkKind]string
	// Link fully overrides how frontend links are built; it receives the kind and language and returns a URL.
	Link func(kind LinkKind, lang string) string
	// OAuthProviders lists enabled OAuth2/OIDC providers; none by default.
	OAuthProviders []OAuthProvider

	SessionTTL     time.Duration // default 30 days, sliding
	SessionMaxAge  time.Duration // default 90 days; absolute lifetime of a session, however active
	ReauthWindow   time.Duration // default 5 minutes
	VerifyTTL      time.Duration // default 24 hours
	ResetTTL       time.Duration // default 1 hour
	EmailChangeTTL time.Duration // default 24 hours
	RevertTTL      time.Duration // default 7 days
	UnverifiedTTL  time.Duration // default 7 days
	DeletionGrace  time.Duration // default 14 days
	PendingTTL     time.Duration // default 5 minutes, for MFA, restore and ceremonies
	JobInterval    time.Duration // default 1 hour

	// AltchaCost is the PBKDF2 iteration count per ALTCHA attempt; default 5000.
	AltchaCost int
	// AltchaMaxCounter bounds the ALTCHA work counter, drawn from [max/2, max); default 10000.
	AltchaMaxCounter int
	// AltchaFailures is the number of failed logins per account or IP after which ALTCHA is required; default 3.
	AltchaFailures int
	// PasswordMinLength defaults to 10; the maximum is 256 bytes.
	PasswordMinLength int
	// MaxBodyBytes caps request bodies; default 64 KiB.
	MaxBodyBytes int64
	// MaxConcurrentHashes bounds concurrent argon2id runs (19 MiB each) process-wide; default 4.
	MaxConcurrentHashes int
	// HashQueueTimeout is how long a request waits for a hashing slot before it gets 503 server_busy; default 3 s.
	HashQueueTimeout time.Duration
	// DevInsecureCookies drops Secure and the __Host- prefix for plain-HTTP local development. Never in production.
	DevInsecureCookies bool `env:"DEV_INSECURE_COOKIES"`
	// DevDisableRateLimits turns off rate limits, login backoff and the failed-login ALTCHA for local e2e suites.
	// It is refused unless DevInsecureCookies is set too.
	DevDisableRateLimits bool `env:"DEV_DISABLE_RATE_LIMITS"`
	// MailOverlay may hold <lang>.json and layout files overriding the built-in mail texts.
	MailOverlay fs.FS
}

func (c *Config) setDefaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	day := 24 * time.Hour
	def(&c.SessionTTL, 30*day)
	def(&c.SessionMaxAge, 90*day)
	def(&c.HashQueueTimeout, 3*time.Second)
	def(&c.ReauthWindow, 5*time.Minute)
	def(&c.VerifyTTL, day)
	def(&c.ResetTTL, time.Hour)
	def(&c.EmailChangeTTL, day)
	def(&c.RevertTTL, 7*day)
	def(&c.UnverifiedTTL, 7*day)
	def(&c.DeletionGrace, 14*day)
	def(&c.PendingTTL, 5*time.Minute)
	def(&c.JobInterval, time.Hour)
	if c.AltchaCost <= 0 {
		c.AltchaCost = 5000
	}
	if c.AltchaMaxCounter < 2 {
		c.AltchaMaxCounter = 10000
	}
	if c.AltchaFailures <= 0 {
		c.AltchaFailures = 3
	}
	if c.PasswordMinLength <= 0 {
		c.PasswordMinLength = 10
	}
	if c.MaxConcurrentHashes <= 0 {
		c.MaxConcurrentHashes = 4
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 64 << 10
	}
	if c.DefaultLanguage == "" {
		c.DefaultLanguage = "en"
	}
	if len(c.Languages) == 0 {
		c.Languages = mail.SupportedLanguages()
	}
}

func (c *Config) validate() error {
	errs := c.validateURLs()
	if c.MailFrom == "" {
		errs = append(errs, errors.New("SMTP_FROM is required"))
	}
	if c.ProductName == "" {
		errs = append(errs, errors.New("ProductName is required"))
	}
	for name, k := range map[string]Key{"SESSION_KEY": c.SessionKey, "CSRF_KEY": c.CSRFKey, "TOTP_ENCRYPTION_KEY": c.TOTPEncryptionKey, "ALTCHA_HMAC_KEY": c.AltchaHMACKey} {
		if len(k) != 32 {
			errs = append(errs, fmt.Errorf("%s must be 32 bytes", name))
		}
	}
	if c.DevDisableRateLimits && !c.DevInsecureCookies {
		errs = append(errs, errors.New("DEV_DISABLE_RATE_LIMITS requires DEV_INSECURE_COOKIES (local development only)"))
	}
	if !slices.Contains(c.Languages, c.DefaultLanguage) {
		errs = append(errs, fmt.Errorf("DefaultLanguage %q is not in Languages", c.DefaultLanguage))
	}
	return errors.Join(append(errs, c.validateProviders()...)...)
}

func (c *Config) validateURLs() []error {
	var errs []error
	origin, err := url.Parse(c.FrontendOrigin)
	if err != nil || origin.Host == "" || origin.Path != "" || (origin.Scheme != "https" && !c.DevInsecureCookies) {
		errs = append(errs, fmt.Errorf("FRONTEND_ORIGIN %q must be an https origin without a path", c.FrontendOrigin))
	}
	api, err := url.Parse(c.PublicAPIURL)
	if err != nil || api.Host == "" || (api.Scheme != "https" && !c.DevInsecureCookies) {
		errs = append(errs, fmt.Errorf("PUBLIC_API_URL %q must be an https URL", c.PublicAPIURL))
	}
	if c.WebAuthnRPID == "" && origin != nil {
		c.WebAuthnRPID = origin.Hostname()
	}
	return errs
}

func (c *Config) validateProviders() []error {
	var errs []error
	seen := map[string]bool{}
	for _, p := range c.OAuthProviders {
		if err := p.validate(); err != nil {
			errs = append(errs, err)
		}
		if seen[p.Name] {
			errs = append(errs, fmt.Errorf("oauth provider %q configured twice", p.Name))
		}
		seen[p.Name] = true
	}
	return errs
}

// link returns the frontend URL of kind in lang.
func (c *Config) link(kind LinkKind, lang string) string {
	if c.Link != nil {
		return c.Link(kind, lang)
	}
	p, ok := c.Paths[kind]
	if !ok {
		p = defaultPaths[kind]
	}
	return c.FrontendOrigin + strings.ReplaceAll(p, "{lang}", lang)
}

// tokenLink appends a token as URL fragment so it never reaches server logs or Referer headers.
func (c *Config) tokenLink(kind LinkKind, lang, tok string) string {
	return c.link(kind, lang) + "#token=" + tok
}

// LoadEnv reads the environment-backed fields of Config and the SMTP settings in one call, through lookuper
// (envconfig.OsLookuper() for the process environment). Set the code-only fields afterwards.
func LoadEnv(ctx context.Context, lookuper envconfig.Lookuper) (Config, mail.SMTPConfig, error) {
	var env struct {
		Auth Config
		SMTP mail.SMTPConfig
	}
	if err := envconfig.ProcessWith(ctx, &envconfig.Config{Target: &env, Lookuper: lookuper}); err != nil {
		return Config{}, mail.SMTPConfig{}, fmt.Errorf("authkit: env: %w", err)
	}
	return env.Auth, env.SMTP, nil
}
