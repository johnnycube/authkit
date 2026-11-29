// Package authkittest helps hosts test code that sits behind authkit: a recording mailer with link
// extraction, a controllable clock, an HTTP client that speaks authkit's Origin, CSRF and ALTCHA protocol, and
// fixtures that create users and sessions without SQL against authkit's tables (whose layout is not public API).
//
// It imports testing and is meant for _test.go files only. It deliberately does not import package authkit, so
// authkit's own tests can use it too; convert keys with authkit.Key(authkittest.Key()).
package authkittest

import (
	"context"
	"crypto/rand"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johnnycube/authkit/mail"
)

// Key returns 32 random bytes, the size of every authkit key.
func Key() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// Clock is a manually advanced clock; pass Now as authkit.Deps.Now.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock that starts at start.
func NewClock(start time.Time) *Clock { return &Clock{now: start} }

// Now returns the current fake time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Set moves the clock to t.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// Mailer is a mail.Mailer that records every message; it is safe for concurrent use.
type Mailer struct {
	mu   sync.Mutex
	msgs []mail.Message
	fail error
}

// NewMailer returns an empty recording mailer.
func NewMailer() *Mailer { return &Mailer{} }

// Send implements mail.Mailer; it fails with the error set by SetFailure.
func (m *Mailer) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.msgs = append(m.msgs, msg)
	return nil
}

// SetFailure makes Send fail with err; nil restores delivery.
func (m *Mailer) SetFailure(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = err
}

// Messages returns a copy of every recorded message.
func (m *Mailer) Messages() []mail.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]mail.Message(nil), m.msgs...)
}

// Find returns the newest message of kind to the address.
func (m *Mailer) Find(kind mail.Kind, to string) (mail.Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.msgs) - 1; i >= 0; i-- {
		if m.msgs[i].Kind == kind && m.msgs[i].To == to {
			return m.msgs[i], true
		}
	}
	return mail.Message{}, false
}

// Count returns how many messages of kind went to the address.
func (m *Mailer) Count(kind mail.Kind, to string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, msg := range m.msgs {
		if msg.Kind == kind && msg.To == to {
			n++
		}
	}
	return n
}

// Reset forgets every recorded message.
func (m *Mailer) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = nil
}

// WaitTimeout bounds Wait; authkit sends mail in the background.
var WaitTimeout = 5 * time.Second

// Wait returns the newest message of kind to the address, waiting up to WaitTimeout for it.
func (m *Mailer) Wait(t testing.TB, kind mail.Kind, to string) mail.Message {
	t.Helper()
	deadline := time.Now().Add(WaitTimeout)
	for {
		if msg, ok := m.Find(kind, to); ok {
			return msg
		}
		if time.Now().After(deadline) {
			t.Fatalf("authkittest: no %s mail to %s", kind, to)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

var linkRe = regexp.MustCompile(`https?://[^\s"<>]+`)

// Link waits for a message of kind to the address and returns the first link in its text part.
func (m *Mailer) Link(t testing.TB, kind mail.Kind, to string) string {
	t.Helper()
	msg := m.Wait(t, kind, to)
	link := linkRe.FindString(msg.Text)
	if link == "" {
		t.Fatalf("authkittest: no link in %s mail: %s", kind, msg.Text)
	}
	return link
}

// Token waits for a message of kind to the address and returns the token in its link's #token= fragment.
func (m *Mailer) Token(t testing.TB, kind mail.Kind, to string) string {
	t.Helper()
	link := m.Link(t, kind, to)
	_, tok, ok := strings.Cut(link, "#token=")
	if !ok || tok == "" {
		t.Fatalf("authkittest: no token in %s link %s", kind, link)
	}
	return tok
}
