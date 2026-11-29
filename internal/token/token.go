// Package token generates, parses and hashes opaque random tokens.
package token

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// Size is the number of random bytes in a token.
const Size = 32

// EncodedLen is the length of an encoded token.
var EncodedLen = base64.RawURLEncoding.EncodedLen(Size)

// ErrMalformed reports a token that is not a well-formed encoded token.
var ErrMalformed = errors.New("token: malformed")

// Hasher derives the stored form of tokens: HMAC-SHA256 under a server key.
type Hasher struct{ key []byte }

// NewHasher returns a Hasher for key.
func NewHasher(key []byte) Hasher { return Hasher{key: key} }

// New returns a fresh token and its hash.
func (h Hasher) New() (string, []byte) {
	b := make([]byte, Size)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	t := base64.RawURLEncoding.EncodeToString(b)
	return t, h.Hash(t)
}

// Parse validates an encoded token and returns its hash.
func (h Hasher) Parse(s string) ([]byte, error) {
	if !Valid(s) {
		return nil, ErrMalformed
	}
	return h.Hash(s), nil
}

// Valid reports whether s is a well-formed encoded token.
func Valid(s string) bool {
	if len(s) != EncodedLen {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == Size
}

// Hash returns the keyed hash of an encoded token.
func (h Hasher) Hash(s string) []byte {
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte(s))
	return m.Sum(nil)
}
