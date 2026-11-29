package token

import (
	"bytes"
	"strings"
	"testing"
)

var testHasher = NewHasher([]byte("0123456789abcdef0123456789abcdef"))

func TestNewParseRoundTrip(t *testing.T) {
	tok, h := testHasher.New()
	got, err := testHasher.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, h) {
		t.Fatal("hash mismatch")
	}
	other, _ := testHasher.New()
	if other == tok {
		t.Fatal("tokens repeat")
	}
	if bytes.Equal(NewHasher([]byte("other")).Hash(tok), h) {
		t.Fatal("hash ignores the key")
	}
}

func TestParseRejects(t *testing.T) {
	valid, _ := testHasher.New()
	cases := map[string]string{
		"empty":     "",
		"short":     valid[:10],
		"long":      valid + "A",
		"bad char":  "!" + valid[1:],
		"padding":   valid[:len(valid)-1] + "=",
		"std alpha": strings.Repeat("+", EncodedLen),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := testHasher.Parse(in); err == nil {
				t.Fatalf("Parse(%q) accepted", in)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	tok, _ := testHasher.New()
	f.Add(tok)
	f.Add("")
	f.Add(strings.Repeat("A", EncodedLen))
	f.Fuzz(func(t *testing.T, s string) {
		h, err := testHasher.Parse(s)
		if err != nil {
			return
		}
		if len(h) != 32 || len(s) != EncodedLen {
			t.Fatalf("accepted %q", s)
		}
	})
}
