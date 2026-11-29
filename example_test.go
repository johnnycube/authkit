package authkit_test

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sethvargo/go-envconfig/v2"

	"github.com/johnnycube/authkit"
	"github.com/johnnycube/authkit/mail"
)

// migrations would hold the host's own goose migrations, e.g. //go:embed migrations/*.sql.
var migrations embed.FS

// A complete host: configuration from the environment, migrations, the authkit routes, a protected route of the
// host and the background jobs.
func Example() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	cfg, smtp, err := authkit.LoadEnv(ctx, envconfig.OsLookuper())
	if err != nil {
		log.Fatal(err)
	}
	cfg.ProductName = "Example"

	pool, err := pgxpool.New(ctx, "postgres://app@localhost/app")
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if err := authkit.Migrate(ctx, pool); err != nil {
		log.Fatal(err)
	}
	if err := authkit.MigrateFS(ctx, pool, "app", migrations); err != nil {
		log.Fatal(err)
	}

	mailer, err := mail.NewSMTP(smtp)
	if err != nil {
		log.Fatal(err)
	}
	auth, err := authkit.New(cfg, authkit.Deps{Pool: pool, Mailer: mailer})
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = auth.RunJobs(ctx) }()

	mux := http.NewServeMux()
	auth.Mount(mux)
	mux.Handle("GET /notes", auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := authkit.UserFromContext(r.Context())
		fmt.Fprintf(w, "notes of %s", user.ID)
	})))

	srv := &http.Server{Addr: ":8080", Handler: auth.CORS(auth.SecurityHeaders(mux))}
	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil { // finishes in-flight requests first
		log.Print(err)
	}
	if err := auth.Close(shutdownCtx); err != nil { // then drains queued mail and registration work
		log.Print(err)
	}
}

// LoadEnv reads Config and the SMTP settings in one call; any envconfig.Lookuper works, here a map.
func ExampleLoadEnv() {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32)) // real keys: openssl rand -base64 32
	env := envconfig.MapLookuper(map[string]string{
		"FRONTEND_ORIGIN":     "https://example.com",
		"PUBLIC_API_URL":      "https://api.example.com",
		"SMTP_FROM":           "Example <noreply@example.com>",
		"SMTP_HOST":           "smtp.example.com",
		"SESSION_KEY":         key,
		"CSRF_KEY":            key,
		"TOTP_ENCRYPTION_KEY": key,
		"ALTCHA_HMAC_KEY":     key,
	})
	cfg, smtp, err := authkit.LoadEnv(context.Background(), env)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cfg.FrontendOrigin, len(cfg.SessionKey))
	fmt.Println(smtp.Host, smtp.Port, smtp.TLS)
	// Output:
	// https://example.com 32
	// smtp.example.com 587 starttls
}

// Hooks run inside authkit's transactions, so host rows change atomically with the account.
func ExampleHooks() {
	hooks := authkit.Hooks{
		OnUserCreated: func(ctx context.Context, tx pgx.Tx, u authkit.User) error {
			_, err := tx.Exec(ctx, `INSERT INTO app.profiles (user_id) VALUES ($1)`, u.ID)
			return err
		},
		OnDeletionRequested: func(ctx context.Context, tx pgx.Tx, u authkit.User) error {
			_, err := tx.Exec(ctx, `UPDATE app.profiles SET public = false WHERE user_id = $1`, u.ID)
			return err
		},
		Export: func(ctx context.Context, u authkit.User) (any, error) {
			return map[string]any{"notes": []string{}}, nil
		},
	}
	_ = authkit.Deps{Hooks: hooks}
}

// Mail links point at pages of the frontend; {lang} becomes the user's language.
func ExampleDefaultPath() {
	cfg := authkit.Config{Paths: map[authkit.LinkKind]string{authkit.LinkVerify: "/{lang}/verify"}}
	_ = cfg
	for _, kind := range authkit.LinkKinds() {
		fmt.Println(kind, authkit.DefaultPath(kind))
	}
	// Output:
	// verify /verify
	// login /login
	// reset /reset-password
	// email_change /email-change
	// email_revert /email-revert
	// deletion_cancel /cancel-deletion
	// oauth_result /oauth/callback
}

// GitHub is a preset for a plain OAuth2 provider; OIDC providers only need an Issuer.
func ExampleGitHub() {
	providers := []authkit.OAuthProvider{
		authkit.GitHub("client-id", "client-secret"),
		{Name: "google", DisplayName: "Google", ClientID: "id", ClientSecret: "secret", Issuer: "https://accounts.google.com"},
	}
	for _, p := range providers {
		fmt.Println(p.Name, p.Issuer != "")
	}
	// Output:
	// github false
	// google true
}

// Observer turns authkit's audit events, mail deliveries and job runs into metrics without a metrics dependency.
func ExampleObserver() {
	counts := map[string]int{}
	obs := authkit.Observer{
		Event: func(_ context.Context, event string) { counts[event]++ }, // must not block; use a mutex or atomic counters
		Mail: func(_ context.Context, kind mail.Kind, err error) {
			if err != nil {
				log.Printf("mail %s failed: %v", kind, err)
			}
		},
		Jobs: func(_ context.Context, rep authkit.JobReport, err error) {
			b, _ := json.Marshal(rep)
			log.Printf("jobs: %s %v", b, err)
		},
	}
	_ = authkit.Deps{Observer: obs}
}
