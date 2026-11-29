package mail

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	gomail "github.com/wneessen/go-mail"
)

// SMTPConfig configures the SMTP Mailer; field tags work with sethvargo/go-envconfig.
type SMTPConfig struct {
	// Host is the SMTP server name.
	Host string `env:"SMTP_HOST, required"`
	// Port defaults to 587 (submission).
	Port int `env:"SMTP_PORT, default=587"`
	// Username enables SMTP authentication when set.
	Username string `env:"SMTP_USERNAME"`
	// Password is the SMTP password.
	Password string `env:"SMTP_PASSWORD"`
	// TLS is starttls (mandatory STARTTLS), tls (implicit TLS) or none (local development only).
	TLS string `env:"SMTP_TLS, default=starttls"`
	// Timeout bounds the connection and each SMTP command; default 15 s.
	Timeout time.Duration `env:"SMTP_TIMEOUT, default=15s"`
	// TLSConfig overrides the TLS client configuration, e.g. for a private CA.
	TLSConfig *tls.Config `env:",noinit"`
}

// SMTP delivers messages over SMTP with go-mail, one connection per message.
type SMTP struct {
	opts []gomail.Option
	host string
}

// NewSMTP validates cfg and returns an SMTP Mailer.
func NewSMTP(cfg SMTPConfig) (*SMTP, error) {
	if cfg.Host == "" {
		return nil, fmt.Errorf("mail: SMTP host is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	opts := []gomail.Option{gomail.WithPort(cfg.Port), gomail.WithTimeout(cfg.Timeout)}
	switch cfg.TLS {
	case "", "starttls":
		opts = append(opts, gomail.WithTLSPolicy(gomail.TLSMandatory))
	case "tls":
		opts = append(opts, gomail.WithSSL())
	case "none":
		opts = append(opts, gomail.WithTLSPolicy(gomail.NoTLS))
	default:
		return nil, fmt.Errorf("mail: unknown SMTP TLS mode %q", cfg.TLS)
	}
	if cfg.TLSConfig != nil {
		opts = append(opts, gomail.WithTLSConfig(cfg.TLSConfig))
	}
	if cfg.Username != "" {
		opts = append(opts, gomail.WithSMTPAuth(gomail.SMTPAuthAutoDiscover),
			gomail.WithUsername(cfg.Username), gomail.WithPassword(cfg.Password))
	}
	return &SMTP{opts: opts, host: cfg.Host}, nil
}

// Send implements Mailer.
func (s *SMTP) Send(ctx context.Context, m Message) error {
	msg := gomail.NewMsg()
	if err := msg.From(m.From); err != nil {
		return fmt.Errorf("mail: from: %w", err)
	}
	if err := msg.To(m.To); err != nil {
		return fmt.Errorf("mail: to: %w", err)
	}
	msg.Subject(m.Subject)
	msg.SetDate()
	msg.SetMessageID()
	msg.SetGenHeader(gomail.HeaderXAutoResponseSuppress, "All")
	msg.SetGenHeader("Auto-Submitted", "auto-generated")
	msg.SetBodyString(gomail.TypeTextPlain, m.Text)
	if m.HTML != "" {
		msg.AddAlternativeString(gomail.TypeTextHTML, m.HTML)
	}
	c, err := gomail.NewClient(s.host, s.opts...)
	if err != nil {
		return fmt.Errorf("mail: client: %w", err)
	}
	if err := c.DialAndSendWithContext(ctx, msg); err != nil {
		return fmt.Errorf("mail: send: %w", err)
	}
	return nil
}
