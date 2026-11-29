package mail

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sethvargo/go-envconfig/v2"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const mailpitImage = "docker.io/axllent/mailpit:v1.34@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e"

func TestNewSMTPValidation(t *testing.T) {
	if _, err := NewSMTP(SMTPConfig{}); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, err := NewSMTP(SMTPConfig{Host: "h", TLS: "maybe"}); err == nil {
		t.Fatal("unknown TLS mode accepted")
	}
	for _, mode := range []string{"", "starttls", "tls", "none"} {
		if _, err := NewSMTP(SMTPConfig{Host: "h", Port: 587, TLS: mode, Username: "u", Password: "p", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}); err != nil {
			t.Fatalf("%q: %v", mode, err)
		}
	}
	s, _ := NewSMTP(SMTPConfig{Host: "h"})
	if err := s.Send(context.Background(), Message{From: "not an address", To: "a@b.test"}); err == nil {
		t.Fatal("bad from accepted")
	}
	if err := s.Send(context.Background(), Message{From: "a@b.test", To: "nope"}); err == nil {
		t.Fatal("bad to accepted")
	}
	called := false
	var m Mailer = MailerFunc(func(context.Context, Message) error { called = true; return nil })
	_ = m.Send(context.Background(), Message{})
	if !called {
		t.Fatal("MailerFunc")
	}
}

// TestSMTPAgainstMailpit delivers a rendered mail over STARTTLS with authentication to a real SMTP server.
func TestSMTPAgainstMailpit(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	ctx := context.Background()
	host, smtpPort, apiPort := startMailpit(ctx, t)

	s, err := NewSMTP(SMTPConfig{Host: host, Port: smtpPort, Username: "noreply", Password: "secret", TLS: "starttls",
		TLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewRenderer(Branding{ProductName: "Example"}, "en", nil)
	m, err := r.Render(KindVerifyEmail, "ja", "user@example.test", Data{Link: "https://example.test/verify#token=abc", ValidFor: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	m.From = "Example <noreply@example.test>"
	if err := s.Send(ctx, m); err != nil {
		t.Fatal(err)
	}
	res, err := http.Get(fmt.Sprintf("http://%s:%d/api/v1/messages", host, apiPort))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var list struct {
		Messages []struct {
			Subject string
			To      []struct{ Address string }
		} `json:"messages"`
	}
	if err := json.NewDecoder(res.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Messages) != 1 || list.Messages[0].To[0].Address != "user@example.test" || !strings.Contains(list.Messages[0].Subject, "Example") {
		t.Fatalf("mailpit got %+v", list)
	}
	plain, _ := NewSMTP(SMTPConfig{Host: host, Port: smtpPort, TLS: "none", Timeout: 5 * time.Second})
	if err := plain.Send(ctx, m); err == nil {
		t.Fatal("server requiring STARTTLS accepted plain text")
	}
}

// startMailpit uses AUTHKIT_TEST_MAILPIT_HOST (a CI service on 1025/8025) or starts a container.
func startMailpit(ctx context.Context, t *testing.T) (host string, smtpPort, apiPort int) {
	t.Helper()
	if h := os.Getenv("AUTHKIT_TEST_MAILPIT_HOST"); h != "" {
		// The service outlives a test run (make test, then make cover): start empty.
		req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("http://%s:8025/api/v1/messages", h), nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return h, 1025, 8025
	}
	if os.Getenv("DOCKER_HOST") == "" {
		if sock := fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid()); fileExists(sock) {
			t.Setenv("DOCKER_HOST", "unix://"+sock)
			t.Setenv("TESTCONTAINERS_RYUK_DISABLED", "true")
		}
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        mailpitImage,
			ExposedPorts: []string{"1025/tcp", "8025/tcp"},
			Cmd:          []string{"--smtp-tls-cert", "sans:localhost", "--smtp-tls-key", "sans:localhost", "--smtp-require-starttls", "--smtp-auth-accept-any"},
			WaitingFor:   wait.ForHTTP("/readyz").WithPort("8025/tcp").WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, _ = c.Host(ctx)
	sp, _ := c.MappedPort(ctx, "1025/tcp")
	ap, _ := c.MappedPort(ctx, "8025/tcp")
	return host, int(sp.Num()), int(ap.Num())
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestSMTPConfigFromEnv(t *testing.T) {
	var cfg SMTPConfig
	l := envconfig.MapLookuper(map[string]string{"SMTP_HOST": "mail.example.test", "SMTP_USERNAME": "noreply", "SMTP_PASSWORD": "pw"})
	if err := envconfig.ProcessWith(context.Background(), &envconfig.Config{Target: &cfg, Lookuper: l}); err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "mail.example.test" || cfg.Port != 587 || cfg.TLS != "starttls" || cfg.Timeout != 15*time.Second || cfg.TLSConfig != nil {
		t.Fatalf("cfg %+v", cfg)
	}
	if _, err := NewSMTP(cfg); err != nil {
		t.Fatal(err)
	}
}
