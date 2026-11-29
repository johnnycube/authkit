package mail_test

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/johnnycube/authkit/mail"
)

// MailerFunc adapts any delivery, e.g. a transactional mail API, to the Mailer port.
func ExampleMailerFunc() {
	var m mail.Mailer = mail.MailerFunc(func(ctx context.Context, msg mail.Message) error {
		slog.InfoContext(ctx, "mail", slog.String("to", msg.To), slog.String("subject", msg.Subject))
		return nil
	})
	_ = m
}

// NewSMTP validates the configuration; mail.SMTPConfig also loads from SMTP_* environment variables.
func ExampleNewSMTP() {
	_, err := mail.NewSMTP(mail.SMTPConfig{Host: "smtp.example.com", Port: 587, TLS: "starttls"})
	fmt.Println(err)
	// Output: <nil>
}

func ExampleSupportedLanguages() {
	fmt.Println(mail.SupportedLanguages())
	// Output: [en de fr es it pt ja nb zh]
}
