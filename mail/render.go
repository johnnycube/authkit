package mail

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"maps"
	"slices"
	"strings"
	texttemplate "text/template"
	"time"
)

//go:embed templates
var defaults embed.FS

var languages = []string{"en", "de", "fr", "es", "it", "pt", "ja", "nb", "zh"}

// SupportedLanguages returns the languages authkit ships mail texts for.
func SupportedLanguages() []string { return slices.Clone(languages) }

// Branding customises every mail of a project.
type Branding struct {
	// ProductName names the product in subjects, greetings and the footer.
	ProductName string
	// BaseURL is the frontend origin shown in the footer.
	BaseURL string
	// AccentColor is the button colour (CSS hex), default #2563eb.
	AccentColor string
}

// Data fills the placeholders of a mail text.
type Data struct {
	// Link is the action URL ({{.Link}}).
	Link string
	// Email is the account's current or previous address ({{.Email}}).
	Email string
	// NewEmail is the requested or changed-to address ({{.NewEmail}}).
	NewEmail string
	// ValidFor is how long the link works, rendered with the catalog's units ({{.ValidFor}}).
	ValidFor time.Duration
	// Date is a point in time such as the final deletion date ({{.Date}}).
	Date time.Time
}

// Catalog holds every text of one language.
type Catalog struct {
	// Units are duration words keyed minute, minutes, hour, ...; {n} is replaced by the number.
	Units map[string]string `json:"units"`
	// Greeting opens every mail.
	Greeting string `json:"greeting"`
	// Footer closes every mail.
	Footer string `json:"footer"`
	// Messages holds the text of each mail kind.
	Messages map[Kind]MessageText `json:"messages"`
}

// MessageText is the text of one mail kind; every string is a text/template.
type MessageText struct {
	// Subject is the subject line.
	Subject string `json:"subject"`
	// Intro paragraphs come before the button.
	Intro []string `json:"intro"`
	// Action is the button label.
	Action string `json:"action"`
	// Outro paragraphs come after the button.
	Outro []string `json:"outro"`
}

// Renderer turns a kind, language and data into a Message.
type Renderer struct {
	branding Branding
	fallback string
	catalogs map[string]*Catalog
	gaps     []string
	html     *htmltemplate.Template
	text     *texttemplate.Template
}

// NewRenderer loads the built-in texts and layouts, then applies overlay; overlay may be nil.
// An overlay may hold <lang>.json files (merged per message kind over the built-in catalog, or new languages)
// and layout.html.tmpl / layout.text.tmpl replacing the layouts.
func NewRenderer(b Branding, fallback string, overlay fs.FS) (*Renderer, error) {
	if b.ProductName == "" {
		return nil, errors.New("mail: product name is required")
	}
	if b.AccentColor == "" {
		b.AccentColor = "#2563eb"
	}
	base, err := fs.Sub(defaults, "templates")
	if err != nil {
		return nil, err
	}
	r := &Renderer{branding: b, fallback: fallback, catalogs: map[string]*Catalog{}}
	for _, lang := range languages {
		c := &Catalog{}
		if err := mergeJSON(base, lang+".json", c); err != nil {
			return nil, err
		}
		r.catalogs[lang] = c
	}
	if err := r.applyOverlay(overlay); err != nil {
		return nil, err
	}
	if _, ok := r.catalogs[fallback]; !ok {
		return nil, fmt.Errorf("mail: no texts for fallback language %q", fallback)
	}
	r.fillGaps()
	htmlSrc, textSrc, err := layouts(base, overlay)
	if err != nil {
		return nil, err
	}
	if r.html, err = htmltemplate.New("html").Parse(htmlSrc); err != nil {
		return nil, fmt.Errorf("mail: html layout: %w", err)
	}
	if r.text, err = texttemplate.New("text").Parse(textSrc); err != nil {
		return nil, fmt.Errorf("mail: text layout: %w", err)
	}
	return r, r.Validate()
}

func (r *Renderer) applyOverlay(overlay fs.FS) error {
	if overlay == nil {
		return nil
	}
	files, err := fs.Glob(overlay, "*.json")
	if err != nil {
		return err
	}
	for _, f := range files {
		lang := strings.TrimSuffix(f, ".json")
		c, ok := r.catalogs[lang]
		if !ok {
			c = &Catalog{}
			r.catalogs[lang] = c
		}
		if err := mergeCatalog(overlay, f, c); err != nil {
			return err
		}
	}
	return nil
}

// fillGaps lets overlay-only languages borrow missing texts from the fallback language.
func (r *Renderer) fillGaps() {
	fb := r.catalogs[r.fallback]
	langs := slices.Sorted(maps.Keys(r.catalogs))
	for _, lang := range langs {
		r.fillCatalog(lang, r.catalogs[lang], fb)
	}
}

func (r *Renderer) fillCatalog(lang string, c, fb *Catalog) {
	if c.Greeting == "" {
		c.Greeting = fb.Greeting
	}
	if c.Footer == "" {
		c.Footer = fb.Footer
	}
	if c.Units == nil {
		c.Units = map[string]string{}
	}
	for k, v := range fb.Units {
		if _, ok := c.Units[k]; !ok {
			c.Units[k] = v
		}
	}
	if c.Messages == nil {
		c.Messages = map[Kind]MessageText{}
	}
	for _, k := range kinds {
		if _, ok := c.Messages[k]; !ok {
			c.Messages[k] = fb.Messages[k]
			r.gaps = append(r.gaps, lang+"/"+string(k))
		}
	}
}

// Gaps lists the "lang/kind" texts an overlay language lacks and that fall back to the fallback language.
func (r *Renderer) Gaps() []string { return slices.Clone(r.gaps) }

func layouts(base, overlay fs.FS) (string, string, error) {
	read := func(name string) (string, error) {
		if overlay != nil {
			if b, err := fs.ReadFile(overlay, name); err == nil {
				return string(b), nil
			} else if !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
		}
		b, err := fs.ReadFile(base, name)
		return string(b), err
	}
	h, err := read("layout.html.tmpl")
	if err != nil {
		return "", "", err
	}
	t, err := read("layout.text.tmpl")
	return h, t, err
}

func mergeJSON(fsys fs.FS, name string, c *Catalog) error {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return fmt.Errorf("mail: %s: %w", name, err)
	}
	return nil
}

// mergeCatalog overlays a catalog file: units merge per key, messages replace per kind.
func mergeCatalog(fsys fs.FS, name string, c *Catalog) error {
	var o Catalog
	if err := mergeJSON(fsys, name, &o); err != nil {
		return err
	}
	if o.Greeting != "" {
		c.Greeting = o.Greeting
	}
	if o.Footer != "" {
		c.Footer = o.Footer
	}
	if c.Units == nil {
		c.Units = map[string]string{}
	}
	for k, v := range o.Units {
		c.Units[k] = v
	}
	if c.Messages == nil {
		c.Messages = map[Kind]MessageText{}
	}
	for k, v := range o.Messages {
		c.Messages[k] = v
	}
	return nil
}

// Validate renders every kind in every language with sample data.
func (r *Renderer) Validate() error {
	for lang := range r.catalogs {
		for _, k := range kinds {
			if _, err := r.Render(k, lang, "x@example.com", Data{Link: "https://example.com/x", ValidFor: time.Hour}); err != nil {
				return fmt.Errorf("mail: %s/%s: %w", lang, k, err)
			}
		}
	}
	return nil
}

// Supports reports whether texts exist for lang.
func (r *Renderer) Supports(lang string) bool {
	_, ok := r.catalogs[lang]
	return ok
}

type layoutData struct {
	Lang, Subject, Greeting, Action, Link, Footer, Product, BaseURL, Accent string
	Intro, Outro                                                            []string
}

// Render builds the message of kind for to in lang, falling back to the default language.
func (r *Renderer) Render(kind Kind, lang, to string, d Data) (Message, error) {
	c, ok := r.catalogs[lang]
	if !ok {
		lang, c = r.fallback, r.catalogs[r.fallback]
	}
	mt, ok := c.Messages[kind]
	if !ok {
		return Message{}, fmt.Errorf("mail: unknown kind %q", kind)
	}
	vars := map[string]any{
		"Product": r.branding.ProductName, "BaseURL": r.branding.BaseURL, "Link": d.Link,
		"Email": d.Email, "NewEmail": d.NewEmail, "ValidFor": c.duration(d.ValidFor),
		"Date": d.Date.UTC().Format("2006-01-02"),
	}
	ld := layoutData{Lang: lang, Link: d.Link, Product: r.branding.ProductName, BaseURL: r.branding.BaseURL, Accent: r.branding.AccentColor}
	var err error
	exec := func(s string) string {
		if err != nil {
			return ""
		}
		var out string
		out, err = expand(s, vars)
		return out
	}
	ld.Subject, ld.Greeting, ld.Action, ld.Footer = exec(mt.Subject), exec(c.Greeting), exec(mt.Action), exec(c.Footer)
	for _, p := range mt.Intro {
		ld.Intro = append(ld.Intro, exec(p))
	}
	for _, p := range mt.Outro {
		ld.Outro = append(ld.Outro, exec(p))
	}
	if err != nil {
		return Message{}, err
	}
	var hb, tb bytes.Buffer
	if err := r.html.Execute(&hb, ld); err != nil {
		return Message{}, err
	}
	if err := r.text.Execute(&tb, ld); err != nil {
		return Message{}, err
	}
	return Message{To: to, Subject: ld.Subject, Text: tb.String(), HTML: hb.String(), Kind: kind, Language: lang}, nil
}

func expand(s string, vars map[string]any) (string, error) {
	t, err := texttemplate.New("").Option("missingkey=error").Parse(s)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}

// duration renders d as whole days, hours or minutes in the catalog's words.
func (c *Catalog) duration(d time.Duration) string {
	unit, n := "minute", int(d/time.Minute)
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		unit, n = "day", int(d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		unit, n = "hour", int(d/time.Hour)
	}
	if n != 1 {
		unit += "s"
	}
	return strings.ReplaceAll(c.Units[unit], "{n}", fmt.Sprint(n))
}
