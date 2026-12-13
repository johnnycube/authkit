package mail

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func newTestRenderer(t *testing.T) *Renderer {
	t.Helper()
	r, err := NewRenderer(Branding{ProductName: "Example", BaseURL: "https://example.com"}, "en", nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRenderAllLanguages(t *testing.T) {
	r := newTestRenderer(t)
	for _, lang := range SupportedLanguages() {
		for _, k := range AllKinds() {
			m, err := r.Render(k, lang, "a@example.com", Data{Link: "https://example.com/v#token=abc", ValidFor: 24 * time.Hour, Email: "a@example.com", NewEmail: "b@example.com", Date: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatalf("%s/%s: %v", lang, k, err)
			}
			if m.Language != lang || !strings.Contains(m.Subject, "Example") {
				t.Fatalf("%s/%s: subject %q", lang, k, m.Subject)
			}
			if !strings.Contains(m.HTML, `lang="`+lang+`"`) || strings.Contains(m.Text, "{{") {
				t.Fatalf("%s/%s: unrendered output", lang, k)
			}
		}
	}
}

func TestRenderDetails(t *testing.T) {
	r := newTestRenderer(t)
	m, err := r.Render(KindVerifyEmail, "de", "a@example.com", Data{Link: "https://example.com/v#token=abc", ValidFor: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Text, "24 Stunden") || !strings.Contains(m.Text, "https://example.com/v#token=abc") {
		t.Fatalf("text: %s", m.Text)
	}
	if !strings.Contains(m.HTML, `href="https://example.com/v#token=abc"`) {
		t.Fatalf("html: %s", m.HTML)
	}
	m, _ = r.Render(KindPasswordReset, "xx", "a@example.com", Data{Link: "https://e/x", ValidFor: time.Hour})
	if m.Language != "en" || !strings.Contains(m.Text, "1 hour") {
		t.Fatalf("fallback: %s %s", m.Language, m.Text)
	}
	m, _ = r.Render(KindEmailChangeNotice, "en", "a@example.com", Data{Link: "https://e/x", ValidFor: 7 * 24 * time.Hour, Email: "<b>@x", NewEmail: "n@x"})
	if !strings.Contains(m.Text, "7 days") || strings.Contains(m.HTML, "<b>@x") {
		t.Fatalf("days/escaping: %s", m.HTML)
	}
	m, _ = r.Render(KindPasswordReset, "en", "a@example.com", Data{Link: "javascript:alert(1)", ValidFor: 30 * time.Minute})
	if strings.Contains(m.HTML, `href="javascript:`) || !strings.Contains(m.Text, "30 minutes") {
		t.Fatalf("unsafe link: %s", m.HTML)
	}
	if _, err := r.Render("nope", "en", "a", Data{}); err == nil {
		t.Fatal("unknown kind rendered")
	}
	if !r.Supports("ja") || r.Supports("xx") {
		t.Fatal("Supports")
	}
}

// the link only works in a signed-in browser, so the mail has to say so in every language.
func TestEmailChangeMailAsksToSignIn(t *testing.T) {
	r := newTestRenderer(t)
	for lang, want := range map[string]string{
		"de": "angemeldet", "en": "signed in", "es": "iniciado sesión", "fr": "vous connecter", "it": "effettuato l'accesso",
		"ja": "ログイン", "nb": "logget inn", "pt": "feito login", "zh": "登录",
	} {
		m, err := r.Render(KindEmailChangeVerify, lang, "b@example.com", Data{Link: "https://example.com/c#token=abc", ValidFor: 24 * time.Hour, NewEmail: "b@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		if m.Language != lang || !strings.Contains(m.Text, want) {
			t.Errorf("%s: no word about signing in:\n%s", lang, m.Text)
		}
	}
}

func TestOverlay(t *testing.T) {
	overlay := fstest.MapFS{
		"en.json":          {Data: []byte(`{"greeting":"Hi there,","units":{"hour":"one hour"},"messages":{"verify_email":{"subject":"Welcome to {{.Product}}","intro":["Custom."],"action":"Go","outro":[]}}}`)},
		"layout.text.tmpl": {Data: []byte("{{.Greeting}} {{.Subject}} {{.Link}}")},
	}
	r, err := NewRenderer(Branding{ProductName: "Brand"}, "en", overlay)
	if err != nil {
		t.Fatal(err)
	}
	m, err := r.Render(KindVerifyEmail, "en", "a@x", Data{Link: "https://x/l", ValidFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if m.Text != "Hi there, Welcome to Brand https://x/l" {
		t.Fatalf("text %q", m.Text)
	}
	m, _ = r.Render(KindPasswordReset, "en", "a@x", Data{Link: "https://x/l", ValidFor: time.Hour})
	if !strings.Contains(m.Subject, "Reset your Brand password") {
		t.Fatalf("non-overridden kind changed: %q", m.Subject)
	}
}

func TestNewRendererErrors(t *testing.T) {
	if _, err := NewRenderer(Branding{}, "en", nil); err == nil {
		t.Fatal("missing product accepted")
	}
	if _, err := NewRenderer(Branding{ProductName: "x"}, "xx", nil); err == nil {
		t.Fatal("unknown fallback accepted")
	}
	bad := fstest.MapFS{"en.json": {Data: []byte(`{"messages":{"verify_email":{"subject":"{{.Nope"}}}`)}}
	if _, err := NewRenderer(Branding{ProductName: "x"}, "en", bad); err == nil {
		t.Fatal("broken template accepted")
	}
	partialBad := fstest.MapFS{"xx.json": {Data: []byte(`{"messages":{"verify_email":{"subject":"{{.Nope}}"}}}`)}}
	if _, err := NewRenderer(Branding{ProductName: "x"}, "en", partialBad); err == nil {
		t.Fatal("broken overlay language accepted")
	}
	badLayout := fstest.MapFS{"layout.html.tmpl": {Data: []byte("{{")}}
	if _, err := NewRenderer(Branding{ProductName: "x"}, "en", badLayout); err == nil {
		t.Fatal("broken layout accepted")
	}
	badJSON := fstest.MapFS{"en.json": {Data: []byte(`{`)}}
	if _, err := NewRenderer(Branding{ProductName: "x"}, "en", badJSON); err == nil {
		t.Fatal("broken json accepted")
	}
}

func TestOverlayLanguageFallsBackPerKind(t *testing.T) {
	partial := fstest.MapFS{"pl.json": {Data: []byte(`{"greeting":"Cześć,","messages":{"verify_email":{"subject":"Potwierdź {{.Product}}","intro":["x"],"action":"Go","outro":[]}}}`)}}
	r, err := NewRenderer(Branding{ProductName: "Brand"}, "en", partial)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Supports("pl") || len(r.Gaps()) != len(AllKinds())-1 {
		t.Fatalf("gaps %v", r.Gaps())
	}
	m, err := r.Render(KindPasswordReset, "pl", "a@x", Data{Link: "https://x/l", ValidFor: time.Hour})
	if err != nil || !strings.Contains(m.Subject, "Reset your Brand password") || !strings.Contains(m.Text, "Cześć,") {
		t.Fatalf("fallback text %q %q %v", m.Subject, m.Text, err)
	}
	if len(newTestRenderer(t).Gaps()) != 0 {
		t.Fatal("built-in languages have gaps")
	}
}

func TestExportsAreCopies(t *testing.T) {
	l := SupportedLanguages()
	l[0] = "xx"
	k := AllKinds()
	k[0] = "nope"
	if SupportedLanguages()[0] != "en" || AllKinds()[0] != KindVerifyEmail {
		t.Fatal("exported slices are shared")
	}
}
