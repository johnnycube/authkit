package authkit

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"time"

	altcha "github.com/altcha-org/altcha-lib-go/v2"

	"github.com/johnnycube/authkit/internal/db"
)

const altchaTTL = 10 * time.Minute

var errAltcha = errors.New("altcha: invalid")

func (a *Auth) altchaSecrets() (string, string) {
	m := hmac.New(sha256.New, a.cfg.AltchaHMACKey)
	m.Write([]byte("altcha-key-signature"))
	return base64.StdEncoding.EncodeToString(a.cfg.AltchaHMACKey), base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func (a *Auth) handleAltchaChallenge(w http.ResponseWriter, r *http.Request) {
	if !a.allow(w, r, rulePasskeyIP, a.ipKey(r)) {
		return
	}
	sig, keySig := a.altchaSecrets()
	n, err := rand.Int(rand.Reader, big.NewInt(int64(a.cfg.AltchaMaxCounter/2)))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	counter := int(n.Int64()) + a.cfg.AltchaMaxCounter/2
	exp := a.now().Add(altchaTTL)
	ch, err := altcha.CreateChallenge(altcha.CreateChallengeOptions{
		Algorithm: "PBKDF2/SHA-256", DeriveKey: altcha.DeriveKeyPBKDF2(), Cost: a.cfg.AltchaCost, KeyLength: 32,
		Counter: &counter, ExpiresAt: &exp, HMACSignatureSecret: sig, HMACKeySignatureSecret: keySig,
	})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

// verifyAltcha checks a base64 widget payload and rejects replays.
func (a *Auth) verifyAltcha(ctx context.Context, payload string) error {
	if payload == "" || len(payload) > 8192 {
		return errAltcha
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return errAltcha
	}
	var p altcha.Payload
	if err := json.Unmarshal(raw, &p); err != nil || p.Challenge.Parameters.ExpiresAt == 0 {
		return errAltcha
	}
	sig, keySig := a.altchaSecrets()
	res, err := altcha.VerifySolution(altcha.VerifySolutionOptions{Challenge: p.Challenge, Solution: p.Solution,
		DeriveKey: altcha.DeriveKeyPBKDF2(), HMACSignatureSecret: sig, HMACKeySignatureSecret: keySig})
	if err != nil || !res.Verified {
		return errAltcha
	}
	n, err := a.q.InsertAltchaUsed(ctx, db.InsertAltchaUsedParams{Signature: p.Challenge.Signature,
		ExpiresAt: time.Unix(p.Challenge.Parameters.ExpiresAt, 0)})
	if err != nil {
		return err
	}
	if n == 0 {
		return errAltcha
	}
	return nil
}

// requireAltcha verifies payload or answers 403.
func (a *Auth) requireAltcha(w http.ResponseWriter, r *http.Request, payload string) bool {
	err := a.verifyAltcha(r.Context(), payload)
	switch {
	case err == nil:
		return true
	case errors.Is(err, errAltcha):
		code := "altcha_invalid"
		if payload == "" {
			code = "altcha_required"
		}
		writeError(w, http.StatusForbidden, code)
	default:
		a.internalError(w, r, err)
	}
	return false
}
