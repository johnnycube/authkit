package authkit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/internal/secretbox"
	"github.com/johnnycube/authkit/internal/token"
	"github.com/johnnycube/authkit/mail"
	"github.com/johnnycube/authkit/ratelimit"
)

// User is the public view of an authkit account.
type User struct {
	// ID is stable for the account's lifetime; host tables reference it.
	ID uuid.UUID `json:"id"`
	// Email is the current, normalised address.
	Email string `json:"email"`
	// EmailVerified reports whether the address was confirmed by mail or a trusted provider.
	EmailVerified bool `json:"email_verified"`
	// Language is the user's language for mails, one of Config.Languages.
	Language string `json:"language"`
	// CreatedAt is when the account was registered.
	CreatedAt time.Time `json:"created_at"`
	// DeletionRequestedAt is set while the account is in its deletion grace period.
	DeletionRequestedAt *time.Time `json:"deletion_requested_at,omitempty"`
}

// Hooks let the host react to account lifecycle events. Hooks that receive a pgx.Tx run inside the
// authkit transaction: returning an error rolls it back and the client gets 500 internal. Panics are not recovered.
type Hooks struct {
	// OnUserCreated runs in the transaction that inserts the user; registration runs it after the response was sent.
	OnUserCreated func(ctx context.Context, tx pgx.Tx, u User) error
	// OnDeletionRequested runs in the transaction that locks the account for deletion; hide public data here.
	OnDeletionRequested func(ctx context.Context, tx pgx.Tx, u User) error
	// OnDeletionCancelled runs in the transaction that restores the account.
	OnDeletionCancelled func(ctx context.Context, tx pgx.Tx, u User) error
	// OnUserDeleted runs in the purge transaction right before the user row is deleted. An error skips that user
	// only; the purge is retried on the next job run while every other user and cleanup step goes on. It also runs
	// inside POST /auth/email/revert when an unverified account holds the address; an error there fails the revert,
	// and the link can be used again.
	OnUserDeleted func(ctx context.Context, tx pgx.Tx, u User) error
	// Export returns the host's data of the user for the GDPR export; it must be JSON-encodable.
	Export func(ctx context.Context, u User) (any, error)
}

// Observer receives operational signals, e.g. for metrics; every field is optional and must not block.
type Observer struct {
	// Event receives every audit event name (login, login_failed, rate_limited, user_purged, ...).
	Event func(ctx context.Context, event string)
	// Mail reports each delivery attempt; mail is at most once, a failed send is not retried.
	Mail func(ctx context.Context, kind mail.Kind, err error)
	// Jobs reports each RunJobsOnce result that was not skipped.
	Jobs func(ctx context.Context, rep JobReport, err error)
}

// Deps are the collaborators authkit needs.
type Deps struct {
	// Pool is required; its database must have been migrated with Migrate.
	Pool *pgxpool.Pool
	// Mailer is required and delivers every transactional mail, e.g. mail.NewSMTP.
	Mailer mail.Mailer
	// Logger receives JSON audit and error logs; default slog.Default().
	Logger *slog.Logger
	// Limiter defaults to an in-process limiter (single replica).
	Limiter ratelimit.Limiter
	// Failures counts failed logins for the ALTCHA threshold and the per-IP backoff; default in-process, 15 minute window.
	Failures ratelimit.FailureCounter
	// Hooks are optional; the zero value does nothing.
	Hooks Hooks
	// Observer is optional; the zero value does nothing.
	Observer Observer
	// Now is the clock; default time.Now.
	Now func() time.Time
	// HTTPClient is used for OAuth provider calls; default a client with a 10 s timeout.
	HTTPClient *http.Client
}

// Auth is a configured authkit instance.
type Auth struct {
	cfg      Config
	pool     *pgxpool.Pool
	q        *db.Queries
	mailer   mail.Mailer
	render   *mail.Renderer
	log      *slog.Logger
	limiter  ratelimit.Limiter
	failures ratelimit.FailureCounter
	hooks    Hooks
	observe  Observer
	now      func() time.Time
	http     *http.Client
	tokens   token.Hasher
	totpBox  *secretbox.Box
	wa       *webauthn.WebAuthn
	oauth    map[string]*oauthProvider
	dummy    string
	hashSem  chan struct{}
	bg       sync.WaitGroup
	closers  []func()
	handler  http.Handler
}

// New validates cfg and builds an Auth. Run Migrate before serving.
func New(cfg Config, deps Deps) (*Auth, error) {
	cfg.setDefaults()
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("authkit: config: %w", err)
	}
	if deps.Pool == nil || deps.Mailer == nil {
		return nil, errors.New("authkit: Pool and Mailer are required")
	}
	a := &Auth{cfg: cfg, pool: deps.Pool, q: db.New(deps.Pool), mailer: deps.Mailer, log: deps.Logger,
		limiter: deps.Limiter, failures: deps.Failures, hooks: deps.Hooks, observe: deps.Observer, now: deps.Now, http: deps.HTTPClient,
		tokens: token.NewHasher(cfg.SessionKey), hashSem: make(chan struct{}, cfg.MaxConcurrentHashes)}
	if a.log == nil {
		a.log = slog.Default()
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.http == nil {
		a.http = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.DevDisableRateLimits {
		a.log.Warn("authkit: DEV_DISABLE_RATE_LIMITS is set: rate limits, login backoff and the failed-login ALTCHA are OFF; never use this in production")
		a.limiter, a.failures = ratelimit.Unlimited{}, ratelimit.Unlimited{}
	}
	if a.limiter == nil {
		m := ratelimit.NewMemory()
		a.limiter = m
		a.closers = append(a.closers, func() { _ = m.Close(context.Background()) })
	}
	if a.failures == nil {
		f := ratelimit.NewMemoryFailures(15 * time.Minute)
		a.failures = f
		a.closers = append(a.closers, f.Close)
	}
	var err error
	if a.render, err = mail.NewRenderer(mail.Branding{ProductName: cfg.ProductName, BaseURL: cfg.FrontendOrigin, AccentColor: cfg.AccentColor}, cfg.DefaultLanguage, cfg.MailOverlay); err != nil {
		return nil, fmt.Errorf("authkit: %w", err)
	}
	if gaps := a.render.Gaps(); len(gaps) > 0 {
		a.log.Warn("authkit: mail overlay languages fall back to the default language for some texts", slog.Any("texts", gaps))
	}
	if a.totpBox, err = secretbox.New(cfg.TOTPEncryptionKey); err != nil {
		return nil, fmt.Errorf("authkit: %w", err)
	}
	if a.wa, err = webauthn.New(&webauthn.Config{RPID: cfg.WebAuthnRPID, RPDisplayName: cfg.ProductName, RPOrigins: []string{cfg.FrontendOrigin}}); err != nil {
		return nil, fmt.Errorf("authkit: webauthn: %w", err)
	}
	a.oauth = map[string]*oauthProvider{}
	for _, p := range cfg.OAuthProviders {
		a.oauth[p.Name] = &oauthProvider{OAuthProvider: p}
	}
	if a.dummy, err = argon2id.CreateHash("authkit-timing-equaliser", argonParams); err != nil {
		return nil, fmt.Errorf("authkit: %w", err)
	}
	a.handler = a.routes()
	return a, nil
}

// Migrate applies authkit's schema migrations (schema "authkit").
func Migrate(ctx context.Context, pool *pgxpool.Pool) error { return db.Migrate(ctx, pool) }

// MigrateFS applies the host's goose SQL migrations from fsys the way authkit migrates its own: schema is
// created if missing, the version table is <schema>.goose_db_version, and a Postgres session lock serialises
// replicas. Run Migrate first when the host's tables reference authkit.users.
func MigrateFS(ctx context.Context, pool *pgxpool.Pool, schema string, fsys fs.FS) error {
	return db.MigrateSchema(ctx, pool, schema, fsys)
}

// Close waits for queued mails and background registration work (bounded by ctx) and stops background helpers.
func (a *Auth) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() { a.bg.Wait(); close(done) }()
	var err error
	select {
	case <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	for _, c := range a.closers {
		c()
	}
	return err
}

func (a *Auth) inTx(ctx context.Context, fn func(q *db.Queries, tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error { return fn(a.q.WithTx(tx), tx) })
}

var errStaleUser = errors.New("credentials changed since the request read the account")

// inUserTx is inTx with u's row locked, and ends in errStaleUser unless the account still has the security version of
// u and no deletion request that u does not show. A request proves a credential against the row it read; without this
// check it could finish after a password reset and undo it. Every transaction locks the user's row before it touches
// any other row of that user, so that two of them cannot deadlock. Only an email revert locks two users: its own
// first, then an unverified one (see freeAddress).
func (a *Auth) inUserTx(ctx context.Context, u db.AuthkitUser, fn func(q *db.Queries, tx pgx.Tx) error) error {
	return a.inTx(ctx, func(q *db.Queries, tx pgx.Tx) error {
		cur, err := q.LockUser(ctx, u.ID)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (cur.SecurityVersion != u.SecurityVersion || cur.DeletionRequestedAt != nil && u.DeletionRequestedAt == nil) {
			return errStaleUser
		}
		if err != nil {
			return err
		}
		return fn(q, tx)
	})
}

// sessionError answers a failed write of a signed-in user: 401 if the session ended under it, otherwise 500.
func (a *Auth) sessionError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errStaleUser) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	a.internalError(w, r, err)
}

func publicUser(u db.AuthkitUser) User {
	return User{ID: u.ID, Email: u.Email, EmailVerified: u.EmailVerifiedAt != nil, Language: u.Language,
		CreatedAt: u.CreatedAt, DeletionRequestedAt: u.DeletionRequestedAt}
}
