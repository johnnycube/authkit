package authkit

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alexedwards/argon2id"
	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"

	authmail "github.com/johnnycube/authkit/mail"
)

// argonParams follow the OWASP argon2id recommendation (19 MiB, t=2, p=1).
var argonParams = &argon2id.Params{Memory: 19 * 1024, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32}

const maxPasswordBytes = 256

// sendMail renders now and delivers in the background so response timing does not depend on SMTP.
func (a *Auth) sendMail(kind authmail.Kind, userID uuid.UUID, lang, to string, d authmail.Data) {
	m, err := a.render.Render(kind, lang, to, d)
	if err != nil {
		a.log.Error("authkit: render mail", slog.String("kind", string(kind)), slog.Any("err", err))
		return
	}
	m.From = a.cfg.MailFrom
	a.background(context.Background(), func(ctx context.Context) {
		err := a.mailer.Send(ctx, m)
		if err != nil {
			a.log.Error("authkit: send mail", slog.String("kind", string(kind)), slog.String("user_id", userID.String()), slog.Any("err", err))
		}
		if a.observe.Mail != nil {
			a.observe.Mail(ctx, kind, err)
		}
	})
}

// background runs fn after the response, detached from the request but tracked by Close; it gets a minute.
func (a *Auth) background(parent context.Context, fn func(ctx context.Context)) {
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), time.Minute)
		defer cancel()
		fn(ctx)
	}()
}

var errBusy = errors.New("authkit: password hashing is saturated")

// withHashSlot runs fn while holding one of the MaxConcurrentHashes slots, or fails with errBusy after HashQueueTimeout.
func (a *Auth) withHashSlot(ctx context.Context, fn func()) error {
	t := time.NewTimer(a.cfg.HashQueueTimeout)
	defer t.Stop()
	select {
	case a.hashSem <- struct{}{}:
	case <-t.C:
		return errBusy
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.hashSem }()
	fn()
	return nil
}

// hashPassword derives an argon2id hash under the hashing semaphore.
func (a *Auth) hashPassword(ctx context.Context, pw string) (string, error) {
	var h string
	var herr error
	if err := a.withHashSlot(ctx, func() { h, herr = argon2id.CreateHash(pw, argonParams) }); err != nil {
		return "", err
	}
	return h, herr
}

// normalizeEmail validates a bare address and returns its canonical (NFC, lower-case) form.
func normalizeEmail(s string) (string, bool) {
	s = strings.ToLower(norm.NFC.String(strings.TrimSpace(s)))
	if s == "" || len(s) > 254 {
		return "", false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s || addr.Name != "" {
		return "", false
	}
	at := strings.LastIndexByte(s, '@')
	if at < 1 || !strings.Contains(s[at:], ".") {
		return "", false
	}
	return s, true
}

func (a *Auth) validPassword(pw string) bool {
	return len(pw) <= maxPasswordBytes && utf8.ValidString(pw) && utf8.RuneCountInString(pw) >= a.cfg.PasswordMinLength
}

func (a *Auth) language(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if slices.Contains(a.cfg.Languages, lang) {
		return lang
	}
	return a.cfg.DefaultLanguage
}

// checkPassword compares pw with hash, or with a dummy hash when hash is nil to keep timing uniform; both run
// under the hashing semaphore so a saturated queue does not reveal whether an account exists.
func (a *Auth) checkPassword(ctx context.Context, pw string, hash *string) (bool, error) {
	h := a.dummy
	if hash != nil {
		h = *hash
	}
	var ok bool
	var cerr error
	if err := a.withHashSlot(ctx, func() { ok, cerr = argon2id.ComparePasswordAndHash(pw, h) }); err != nil {
		return false, err
	}
	return cerr == nil && ok && hash != nil, nil
}

// hashError answers 503 server_busy when the hashing queue is full, else 500.
func (a *Auth) hashError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errBusy) {
		a.audit(r.Context(), "hash_busy", uuid.Nil)
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "server_busy")
		return
	}
	a.internalError(w, r, err)
}
