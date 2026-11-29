package authkittest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/johnnycube/authkit/mail"
)

func TestMailer(t *testing.T) {
	m := NewMailer()
	ctx := context.Background()
	_ = m.Send(ctx, mail.Message{Kind: mail.KindVerifyEmail, To: "a@x", Text: "Hi\nhttps://app.test/verify#token=abc\nBye"})
	_ = m.Send(ctx, mail.Message{Kind: mail.KindVerifyEmail, To: "a@x", Text: "https://app.test/verify#token=def"})
	if m.Count(mail.KindVerifyEmail, "a@x") != 2 || len(m.Messages()) != 2 {
		t.Fatal("count")
	}
	if got := m.Token(t, mail.KindVerifyEmail, "a@x"); got != "def" {
		t.Fatalf("newest token %q", got)
	}
	if got := m.Link(t, mail.KindVerifyEmail, "a@x"); got != "https://app.test/verify#token=def" {
		t.Fatalf("link %q", got)
	}
	if _, ok := m.Find(mail.KindPasswordReset, "a@x"); ok {
		t.Fatal("found the wrong kind")
	}
	m.SetFailure(errors.New("down"))
	if err := m.Send(ctx, mail.Message{}); err == nil {
		t.Fatal("failure ignored")
	}
	m.SetFailure(nil)
	m.Reset()
	if len(m.Messages()) != 0 {
		t.Fatal("reset")
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = m.Send(ctx, mail.Message{Kind: mail.KindPasswordReset, To: "b@x", Text: "x"})
	}()
	if got := m.Wait(t, mail.KindPasswordReset, "b@x"); got.To != "b@x" {
		t.Fatal("wait")
	}
}

func TestClockAndKey(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewClock(start)
	c.Advance(time.Hour)
	if !c.Now().Equal(start.Add(time.Hour)) {
		t.Fatal("advance")
	}
	c.Set(start)
	if !c.Now().Equal(start) {
		t.Fatal("set")
	}
	if a, b := Key(), Key(); len(a) != 32 || string(a) == string(b) {
		t.Fatal("key")
	}
	if SessionCookieName(false) != "__Host-authkit_session" {
		t.Fatal("cookie name")
	}
}
