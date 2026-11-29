package secretbox

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := b.Seal([]byte("secret"), []byte("user-1"))
	pt, err := b.Open(ct, []byte("user-1"))
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := b.Open(ct, []byte("user-2")); err == nil {
		t.Fatal("wrong aad accepted")
	}
	if _, err := b.Open(ct[:5], nil); err == nil {
		t.Fatal("short ciphertext accepted")
	}
	ct[len(ct)-1] ^= 1
	if _, err := b.Open(ct, []byte("user-1")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestNewKeySize(t *testing.T) {
	if _, err := New(make([]byte, 16)); err == nil {
		t.Fatal("16-byte key accepted")
	}
}
