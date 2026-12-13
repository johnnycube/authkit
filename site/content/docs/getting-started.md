---
title: Getting started with authkit for Go
linkTitle: Getting started
seoTitle: "Getting started: a Go service with sign-in"
description: Build a Go service with registration, sign-in and a protected route, backed by Postgres, with a small TypeScript frontend to try it in the browser.
weight: 10
---

This page builds a service named Notes with authkit: people register, confirm their address, sign in, and keep notes
that only they can read. It takes one Go file, one SQL file and, for the browser, one HTML and one TypeScript file.

You need Go 1.27 or newer, Docker or Podman for Postgres, OpenSSL for the keys, and Node.js 22 or newer for the
frontend.

## Start Postgres

```sh
docker run --rm -d --name notes-db -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=notes -e POSTGRES_PASSWORD=notes -e POSTGRES_DB=notes \
  docker.io/library/postgres:19-alpine
```

With `--rm` the data is gone when you stop the container. authkit needs Postgres 16 or newer and no extensions.

## Write the service

```sh
mkdir -p notes/migrations && cd notes
go mod init example.org/notes
go get github.com/johnnycube/authkit@v{{< version >}}
go get github.com/jackc/pgx/v5 github.com/sethvargo/go-envconfig/v2
```

The table for the notes references authkit's users. `ON DELETE CASCADE` removes the notes of an account with the
account.

```sql {filename="migrations/00001_notes.sql"}
-- +goose Up
CREATE TABLE notes.notes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    body       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notes_user_idx ON notes.notes (user_id, id);

-- +goose Down
DROP TABLE notes.notes;
```

The service creates authkit's schema, then its own, mounts the routes and protects `/notes`:

```go {filename="main.go"}
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sethvargo/go-envconfig/v2"

	"github.com/johnnycube/authkit"
	"github.com/johnnycube/authkit/mail"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	// authkit's schema first: the notes table references authkit.users.
	if err := authkit.Migrate(ctx, pool); err != nil {
		return err
	}
	migrations, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	if err := authkit.MigrateFS(ctx, pool, "notes", migrations); err != nil {
		return err
	}

	var cfg authkit.Config
	if err := envconfig.Process(ctx, &cfg); err != nil {
		return err
	}
	cfg.ProductName = "Example Notes"

	mailer, err := newMailer(ctx)
	if err != nil {
		return err
	}
	auth, err := authkit.New(cfg, authkit.Deps{Pool: pool, Mailer: mailer})
	if err != nil {
		return err
	}
	go func() { _ = auth.RunJobs(ctx) }() // purges and cleanup, every hour

	app := &app{pool: pool}
	mux := http.NewServeMux()
	auth.Mount(mux) // /auth/* and /account/*
	mux.Handle("GET /notes", auth.RequireUser(http.HandlerFunc(app.listNotes)))
	mux.Handle("POST /notes", auth.RequireUser(http.HandlerFunc(app.addNote)))

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           auth.CORS(auth.SecurityHeaders(mux)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()
	log.Print("listening on ", srv.Addr)

	select {
	case err := <-serveErr: // for example: the port is taken
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// First finish the requests, then the mail and registration work they queued.
	return errors.Join(srv.Shutdown(shutdownCtx), auth.Close(shutdownCtx))
}

// newMailer sends over SMTP when SMTP_HOST is set and prints every mail to the log otherwise.
func newMailer(ctx context.Context) (mail.Mailer, error) {
	if os.Getenv("SMTP_HOST") == "" {
		return mail.MailerFunc(func(_ context.Context, m mail.Message) error {
			log.Printf("mail to %s: %s\n%s", m.To, m.Subject, m.Text)
			return nil
		}), nil
	}
	var smtp mail.SMTPConfig
	if err := envconfig.Process(ctx, &smtp); err != nil {
		return nil, err
	}
	return mail.NewSMTP(smtp)
}

type app struct{ pool *pgxpool.Pool }

func (a *app) listNotes(w http.ResponseWriter, r *http.Request) {
	user, _ := authkit.UserFromContext(r.Context()) // RequireUser guarantees it
	rows, err := a.pool.Query(r.Context(), "SELECT body FROM notes.notes WHERE user_id = $1 ORDER BY id", user.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	notes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(notes)
}

func (a *app) addNote(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || in.Body == "" {
		http.Error(w, "a note needs a body", http.StatusBadRequest)
		return
	}
	user, _ := authkit.UserFromContext(r.Context())
	if _, err := a.pool.Exec(r.Context(), "INSERT INTO notes.notes (user_id, body) VALUES ($1, $2)", user.ID, in.Body); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
```

Four lines do the work that is specific to authkit:

- `authkit.Migrate` creates the schema `authkit`. It has to run before your migrations, because your table references
  it.
- `auth.Mount` adds `/auth/*` and `/account/*` to the mux.
- `auth.RequireUser` answers `401` without a session, and asks for the CSRF token on every request that changes
  something.
- `auth.CORS` lets the frontend's origin, and no other, call the API with cookies.

## Configure and run it

The settings come from the environment. This writes them to a file, with four fresh keys:

```sh
cat > dev.env <<'EOF'
DATABASE_URL=postgres://notes:notes@127.0.0.1:5432/notes
FRONTEND_ORIGIN=http://localhost:5173
PUBLIC_API_URL=http://localhost:8080
SMTP_FROM='Example Notes <noreply@example.org>'
DEV_INSECURE_COOKIES=true
EOF
for key in SESSION_KEY CSRF_KEY TOTP_ENCRYPTION_KEY ALTCHA_HMAC_KEY; do
  echo "$key=$(openssl rand -base64 32)" >> dev.env
done
```

`DEV_INSECURE_COOKIES` allows plain HTTP on your machine. Never set it on a server: without it, authkit accepts only
`https` addresses. Keep `dev.env` out of Git.

```sh
go mod tidy
set -a && . ./dev.env && set +a
go run .
```

In a second terminal, check that the API answers and that the notes are closed:

```sh
curl http://localhost:8080/auth/csrf
# {"csrf_token":"…"}
curl http://localhost:8080/notes
# {"error":"unauthorized"}
```

## Add the frontend

authkit has no pages of its own. The [TypeScript client](/docs/typescript-client/) does the requests, the CSRF token and
the proof of work, and you write the forms.

```sh
mkdir -p web/src && cd web
npm init -y
npm install https://github.com/johnnycube/authkit/releases/download/v{{< version >}}/johnnycube-authkit-client-{{< version >}}.tgz
npm install --save-dev vite typescript
```

```html {filename="web/index.html"}
<!doctype html>
<html lang="en">
  <meta charset="utf-8" />
  <title>Example Notes</title>
  <p id="message" role="status"></p>
  <form id="verify" hidden>
    <label>Your password <input name="password" type="password" autocomplete="current-password" required /></label>
    <button>Confirm address</button>
  </form>
  <form id="login" hidden>
    <label>Email <input name="email" type="email" autocomplete="username" required /></label>
    <label>Password <input name="password" type="password" autocomplete="current-password" required minlength="10" /></label>
    <button name="do" value="login">Sign in</button>
    <button name="do" value="register">Create account</button>
  </form>
  <section id="app" hidden>
    <p>Signed in as <b id="email"></b> <button id="logout">Sign out</button></p>
    <form id="add"><label>Note <input name="body" required /></label> <button>Add</button></form>
    <ul id="notes"></ul>
  </section>
  <script type="module" src="/src/main.ts"></script>
</html>
```

```ts {filename="web/src/main.ts"}
import { clearLinkToken, createAuthClient, isAuthkitError, readLinkToken } from "@johnnycube/authkit-client";

const api = "http://localhost:8080";
const auth = createAuthClient({ baseUrl: api });

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const say = (text: string) => {
  $("message").textContent = text;
};

// The verification mail links to /verify#token=…; Vite serves this page for every path.
const token = location.pathname === "/verify" ? readLinkToken() : null;
clearLinkToken();
$("verify").hidden = !token;

$<HTMLFormElement>("verify").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget as HTMLFormElement;
  try {
    await auth.verifyEmail({ token: token ?? "", password: String(new FormData(form).get("password")) });
    say("Address confirmed. You can sign in now.");
  } catch (e) {
    if (!isAuthkitError(e, "invalid_token")) {
      // The link stays valid. A page of your own offers "forgot password" here.
      say(isAuthkitError(e, "password_mismatch") ? "That is not the password of this account." : String(e));
      return;
    }
    say("This link has expired or was used already.");
  }
  form.hidden = true;
  $("login").hidden = auth.session.get().status !== "signed_out";
});

// The first subscription loads GET /account; sign-in and sign-out call it again.
auth.session.subscribe(({ status, account }) => {
  $("login").hidden = status !== "signed_out" || !$("verify").hidden;
  $("app").hidden = status !== "signed_in";
  $("email").textContent = account?.email ?? "";
  if (status === "signed_in") void showNotes();
});

$<HTMLFormElement>("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget as HTMLFormElement;
  const data = new FormData(form);
  const credentials = { email: String(data.get("email")), password: String(data.get("password")) };
  try {
    if ((event.submitter as HTMLButtonElement).value === "register") {
      await auth.register({ ...credentials, altcha: await auth.solveAltcha() });
      say("Check your mail for the link that confirms the address.");
    } else {
      await login(credentials);
    }
  } catch (e) {
    say(String(e));
  }
});

async function login(credentials: { email: string; password: string }) {
  let result = await auth.login(credentials).catch(async (e: unknown) => {
    // After three failures the server wants a proof of work with the password.
    if (!isAuthkitError(e, "altcha_required")) throw e;
    return auth.login({ ...credentials, altcha: await auth.solveAltcha() });
  });
  if (result.status === "mfa_required") {
    const code = prompt("Code from your authenticator app") ?? "";
    result = await auth.loginSecondFactor({ code }).catch(async (e: unknown) => {
      // After five wrong codes the same is true for the code.
      if (!isAuthkitError(e, "altcha_required")) throw e;
      return auth.loginSecondFactor({ code, altcha: await auth.solveAltcha() });
    });
  }
  if (result.status === "restore_required" && confirm("This account is about to be deleted. Keep it?")) {
    await auth.restoreAccount();
  }
  say("");
}

$("logout").addEventListener("click", () => void auth.logout());

$<HTMLFormElement>("add").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget as HTMLFormElement;
  // auth.fetch sends the cookies and the CSRF header, which RequireUser demands on a POST.
  await auth.fetch(`${api}/notes`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ body: new FormData(form).get("body") }),
  });
  form.reset();
  await showNotes();
});

async function showNotes() {
  const notes = (await (await auth.fetch(`${api}/notes`)).json()) as string[];
  $("notes").replaceChildren(...notes.map((text) => Object.assign(document.createElement("li"), { textContent: text })));
}
```

TypeScript checks the file with this configuration. Vite does not need it to run.

```json {filename="web/tsconfig.json"}
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "lib": ["ES2022", "DOM", "DOM.Iterable"],
    "strict": true,
    "noEmit": true,
    "skipLibCheck": true
  },
  "include": ["src"]
}
```

```sh
npx tsc --noEmit -p .
npx vite
```

## Try it

1. Open `http://localhost:5173`, enter an address and a password of at least ten characters, and choose **Create
   account**.
2. The terminal of the service prints the mail. Open its link:

   ```text
   mail to ada@example.org: Confirm your email address for Example Notes
   Hello,

   Thanks for signing up for Example Notes. Please confirm your email address to activate your account.

   Confirm email address:
   http://localhost:5173/verify#token=…
   ```

3. Enter the password again to confirm the address. The mail alone is [not enough](/docs/registration/#why-the-password)
   for that.
4. Sign in and add a note. Reload the page: the session is in a cookie, so you stay signed in.
5. Sign out and enter a wrong password three times. From then on the client solves a proof of work before each attempt,
   and the service makes you wait between attempts. [Rate limits](/docs/rate-limits/) has the numbers.

Look at what a sign-in left in the database:

```sh
docker exec notes-db psql -U notes -c 'SELECT auth_method, created_at, expires_at FROM authkit.sessions'
```

When you are done, stop the service with Ctrl+C and Postgres with `docker stop notes-db`.

## Go on

- [Configuration](/docs/configuration/) lists every setting.
- [Passkeys](/docs/passkeys/) and [TOTP](/docs/totp/) are already on. They need pages in your frontend, and no change in
  the service.
- [OAuth](/docs/oauth/) needs an entry in the configuration for each provider.
- [Running in production](/docs/production/) says what has to be different on a server.
