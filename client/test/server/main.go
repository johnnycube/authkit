// Command server runs authkit for the client's integration tests.
//
// Postgres comes from AUTHKIT_TEST_DATABASE_URL (a superuser URL) or a testcontainers Postgres. Mail stays in memory.
// The first stdout line is "listening <base URL>"; the server stops when stdin closes.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/johnnycube/authkit"
	"github.com/johnnycube/authkit/mail"
)

// FrontendOrigin is the origin the tests send.
const frontendOrigin = "http://localhost:4321"

const pgImage = "docker.io/library/postgres:19-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"

var tokenRe = regexp.MustCompile(`#token=([A-Za-z0-9_-]{43})`)

type outbox struct {
	mu   sync.Mutex
	msgs []mail.Message
}

func (o *outbox) Send(_ context.Context, m mail.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.msgs = append(o.msgs, m)
	return nil
}

// latest returns the newest message to addr.
func (o *outbox) latest(addr string) (mail.Message, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := len(o.msgs) - 1; i >= 0; i-- {
		if o.msgs[i].To == addr {
			return o.msgs[i], true
		}
	}
	return mail.Message{}, false
}

type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx := context.Background()
	admin, stop, err := postgresURL(ctx)
	if err != nil {
		return err
	}
	defer stop()
	dbURL, drop, err := freshDatabase(ctx, admin)
	if err != nil {
		return err
	}
	defer drop()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := authkit.Migrate(ctx, pool); err != nil {
		return err
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	base := "http://" + ln.Addr().String()
	box, clk := &outbox{}, &clock{}
	auth, err := authkit.New(authkit.Config{
		FrontendOrigin: frontendOrigin, PublicAPIURL: base, MailFrom: "authkit <noreply@example.test>",
		SessionKey: key(), CSRFKey: key(), TOTPEncryptionKey: key(), AltchaHMACKey: key(),
		ProductName: "authkit client test", DevInsecureCookies: true,
		// Each test browser sends its own X-Forwarded-For, so per-IP limits stay per browser.
		TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, AltchaCost: 1, AltchaMaxCounter: 4,
	}, authkit.Deps{Pool: pool, Mailer: box, Now: clk.now, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	auth.Mount(mux)
	testRoutes(mux, box, clk)

	srv := &http.Server{Handler: auth.CORS(mux), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	fmt.Println("listening " + base) //nolint:forbidigo // the test runner reads this line
	_, _ = io.Copy(io.Discard, os.Stdin)
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return auth.Close(sctx)
}

// testRoutes serves the mail outbox, TOTP codes and the clock to the tests.
func testRoutes(mux *http.ServeMux, box *outbox, clk *clock) {
	mux.HandleFunc("GET /_test/mail", func(w http.ResponseWriter, r *http.Request) {
		m, ok := box.latest(r.URL.Query().Get("to"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		tok := ""
		if hit := tokenRe.FindStringSubmatch(m.Text); hit != nil {
			tok = hit[1]
		}
		writeJSON(w, map[string]string{"kind": string(m.Kind), "token": tok})
	})
	mux.HandleFunc("GET /_test/totp", func(w http.ResponseWriter, r *http.Request) {
		code, err := totp.GenerateCode(r.URL.Query().Get("secret"), clk.now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{"code": code})
	})
	mux.HandleFunc("POST /_test/advance", func(w http.ResponseWriter, r *http.Request) {
		s, err := strconv.Atoi(r.URL.Query().Get("seconds"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		clk.advance(time.Duration(s) * time.Second)
		w.WriteHeader(http.StatusNoContent)
	})
}

func postgresURL(ctx context.Context) (string, func(), error) {
	if u := os.Getenv("AUTHKIT_TEST_DATABASE_URL"); u != "" {
		return u, func() {}, nil
	}
	if os.Getenv("DOCKER_HOST") == "" {
		if sock := fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid()); fileExists(sock) {
			_ = os.Setenv("DOCKER_HOST", "unix://"+sock)
			_ = os.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
		}
	}
	c, err := postgres.Run(ctx, pgImage, postgres.WithDatabase("authkit"), postgres.WithUsername("authkit"),
		postgres.WithPassword("authkit"), testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(2*time.Minute)))
	if err != nil {
		return "", nil, err
	}
	stop := func() { _ = c.Terminate(context.Background()) }
	u, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		stop()
		return "", nil, err
	}
	return u, stop, nil
}

// freshDatabase creates a database for this run and returns its URL and a drop function.
func freshDatabase(ctx context.Context, admin string) (string, func(), error) {
	name := "client_" + hex.EncodeToString(key()[:6])
	pool, err := pgxpool.New(ctx, admin)
	if err != nil {
		return "", nil, err
	}
	if _, err := pool.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		pool.Close()
		return "", nil, err
	}
	drop := func() {
		_, _ = pool.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		pool.Close()
	}
	u, err := url.Parse(admin)
	if err != nil {
		drop()
		return "", nil, err
	}
	u.Path = "/" + name
	return u.String(), drop, nil
}

func key() authkit.Key {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
