package authkit

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
)

var testRP = virtualwebauthn.RelyingParty{Name: "Example", ID: "app.example.test", Origin: testOrigin}

type authenticator struct {
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

// registerPasskey adds a passkey to the logged-in client's account.
func registerPasskey(t *testing.T, c *client, name string) *authenticator {
	t.Helper()
	var begin struct {
		CeremonyID string          `json:"ceremony_id"`
		Options    json.RawMessage `json:"options"`
	}
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusOK, &begin)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(begin.Options))
	if err != nil {
		t.Fatal(err)
	}
	a := &authenticator{auth: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: []byte(opts.UserID)})}
	a.cred = virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	att := virtualwebauthn.CreateAttestationResponse(testRP, a.auth, a.cred, *opts)
	var pk passkey
	c.expect("POST", "/account/passkeys/finish", map[string]any{"ceremony_id": begin.CeremonyID, "name": name, "credential": json.RawMessage(att)}, http.StatusCreated, &pk)
	if pk.Name != passkeyName(name) {
		t.Fatalf("name %q", pk.Name)
	}
	a.auth.AddCredential(a.cred)
	return a
}

func (a *authenticator) assert(t *testing.T, options json.RawMessage) json.RawMessage {
	t.Helper()
	opts, err := virtualwebauthn.ParseAssertionOptions(string(options))
	if err != nil {
		t.Fatal(err)
	}
	a.cred.Counter++
	a.auth.Credentials[0].Counter = a.cred.Counter
	return json.RawMessage(virtualwebauthn.CreateAssertionResponse(testRP, a.auth, a.cred, *opts))
}

func passkeyLogin(t *testing.T, c *client, a *authenticator, status int) resp {
	t.Helper()
	var begin ceremonyResponse
	var raw struct {
		CeremonyID string          `json:"ceremony_id"`
		Options    json.RawMessage `json:"options"`
	}
	r := c.expect("POST", "/auth/passkey/begin", nil, http.StatusOK, &raw)
	r.json(t, &begin)
	return c.expect("POST", "/auth/passkey/finish", map[string]any{"ceremony_id": raw.CeremonyID, "credential": a.assert(t, raw.Options)}, status, nil)
}

func TestPasskeyPasswordlessLogin(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	a := registerPasskey(t, c, "  Laptop  ")
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)

	c2 := e.client()
	var lr loginResponse
	passkeyLogin(t, c2, a, http.StatusOK).json(t, &lr)
	if lr.Status != "ok" || lr.User.Email != email {
		t.Fatalf("passkey login %+v", lr)
	}
	var acct accountResponse
	c2.expect("GET", "/account", nil, http.StatusOK, &acct)
	if acct.SessionMethod != "passkey" || acct.Passkeys != 1 {
		t.Fatalf("account %+v", acct)
	}

	// Ceremonies are single use.
	var raw struct {
		CeremonyID string          `json:"ceremony_id"`
		Options    json.RawMessage `json:"options"`
	}
	c2.expect("POST", "/auth/passkey/begin", nil, http.StatusOK, &raw)
	cred := a.assert(t, raw.Options)
	c2.expect("POST", "/auth/passkey/finish", map[string]any{"ceremony_id": raw.CeremonyID, "credential": cred}, http.StatusOK, nil)
	c2.expect("POST", "/auth/passkey/finish", map[string]any{"ceremony_id": raw.CeremonyID, "credential": cred}, http.StatusBadRequest, nil)
	c2.expect("POST", "/auth/passkey/finish", map[string]any{"ceremony_id": "nope", "credential": cred}, http.StatusBadRequest, nil)

	// An unknown authenticator is rejected.
	stranger := &authenticator{auth: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: []byte("0123456789abcdef")}), cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)}
	stranger.auth.AddCredential(stranger.cred)
	if r := passkeyLogin(t, c2, stranger, http.StatusUnauthorized); r.errCode() != "passkey_invalid" {
		t.Fatalf("stranger: %s", r.body)
	}
	c2.expect("POST", "/auth/passkey/begin", nil, http.StatusOK, &raw)
	c2.expect("POST", "/auth/passkey/finish", map[string]any{"ceremony_id": raw.CeremonyID, "credential": json.RawMessage(`{}`)}, http.StatusUnauthorized, nil)
}

func TestPasskeyAsSecondFactor(t *testing.T) {
	e := newEnv(t)
	c, email := e.loggedIn()
	a := registerPasskey(t, c, "Key")
	c.expect("POST", "/auth/logout", nil, http.StatusNoContent, nil)
	var lr loginResponse
	c.expect("POST", "/auth/login", map[string]string{"email": email, "password": testPassword}, http.StatusOK, &lr)
	if lr.Status != "mfa_required" || strings.Join(lr.Methods, ",") != "passkey" {
		t.Fatalf("login %+v", lr)
	}
	c.expect("POST", "/auth/login/passkey/finish", map[string]any{"credential": json.RawMessage(`{}`)}, http.StatusBadRequest, nil)
	var begin struct {
		Options json.RawMessage `json:"options"`
	}
	c.expect("POST", "/auth/login/passkey/begin", nil, http.StatusOK, &begin)
	c.expect("POST", "/auth/login/passkey/finish", map[string]any{"credential": json.RawMessage(`{}`)}, http.StatusUnauthorized, nil)
	c.expect("POST", "/auth/login/passkey/finish", map[string]any{"credential": a.assert(t, begin.Options)}, http.StatusOK, &lr)
	if lr.Status != "ok" {
		t.Fatalf("mfa %+v", lr)
	}
}

func TestPasskeyManagementAndLastMethod(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	a := registerPasskey(t, c, strings.Repeat("ü", 80))
	b := registerPasskey(t, c, "")
	var list struct {
		Passkeys []passkey `json:"passkeys"`
	}
	c.expect("GET", "/account/passkeys", nil, http.StatusOK, &list)
	if len(list.Passkeys) != 2 || list.Passkeys[1].Name != "Passkey" || len([]rune(list.Passkeys[0].Name)) != 64 {
		t.Fatalf("list %+v", list)
	}
	id := list.Passkeys[0].ID.String()
	c.expect("PATCH", "/account/passkeys/"+id, map[string]string{"name": "Phone"}, http.StatusNoContent, nil)
	c.expect("PATCH", "/account/passkeys/00000000-0000-0000-0000-000000000000", map[string]string{"name": "x"}, http.StatusNotFound, nil)
	c.expect("PATCH", "/account/passkeys/bad", map[string]string{"name": "x"}, http.StatusNotFound, nil)

	// Passkey re-authentication refreshes sudo mode.
	e.clock.Advance(10 * time.Minute)
	c.expect("DELETE", "/account/passkeys/"+id, nil, http.StatusForbidden, nil)
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusForbidden, nil)
	var begin struct {
		CeremonyID string          `json:"ceremony_id"`
		Options    json.RawMessage `json:"options"`
	}
	c.expect("POST", "/account/reauth/passkey/begin", nil, http.StatusOK, &begin)
	c.expect("POST", "/account/reauth/passkey/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": a.assert(t, begin.Options)}, http.StatusOK, nil)
	c.expect("DELETE", "/account/passkeys/"+id, nil, http.StatusNoContent, nil)
	c.expect("DELETE", "/account/passkeys/"+id, nil, http.StatusNotFound, nil)
	c.expect("DELETE", "/account/passkeys/bad", nil, http.StatusNotFound, nil)
	// The second passkey stays; the password remains a login method too.
	c.expect("GET", "/account/passkeys", nil, http.StatusOK, &list)
	if len(list.Passkeys) != 1 {
		t.Fatalf("left %d", len(list.Passkeys))
	}
	_ = b
}

func TestPasskeyRegistrationErrors(t *testing.T) {
	e := newEnv(t)
	c, _ := e.loggedIn()
	other, _ := e.loggedIn()
	var begin struct {
		CeremonyID string          `json:"ceremony_id"`
		Options    json.RawMessage `json:"options"`
	}
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusOK, &begin)
	other.expect("POST", "/account/passkeys/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": json.RawMessage(`{}`)}, http.StatusBadRequest, nil)
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusOK, &begin)
	c.expect("POST", "/account/passkeys/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": json.RawMessage(`{}`)}, http.StatusBadRequest, nil)
	c.expect("POST", "/account/reauth/passkey/begin", nil, http.StatusBadRequest, nil)
	c.expect("POST", "/account/reauth/passkey/finish", map[string]any{"ceremony_id": begin.CeremonyID}, http.StatusBadRequest, nil)

	// A ceremony of one user cannot finish another user's re-authentication.
	a := registerPasskey(t, c, "a")
	registerPasskey(t, other, "b")
	c.expect("POST", "/account/reauth/passkey/begin", nil, http.StatusOK, &begin)
	other.expect("POST", "/account/reauth/passkey/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": a.assert(t, begin.Options)}, http.StatusBadRequest, nil)
	// Registering the same authenticator credential twice is refused by the exclusion list or the unique key.
	c.expect("POST", "/account/passkeys/begin", nil, http.StatusOK, &begin)
	opts, _ := virtualwebauthn.ParseAttestationOptions(string(begin.Options))
	att := virtualwebauthn.CreateAttestationResponse(testRP, a.auth, a.cred, *opts)
	r := c.do("POST", "/account/passkeys/finish", map[string]any{"ceremony_id": begin.CeremonyID, "credential": json.RawMessage(att)})
	if r.StatusCode != http.StatusConflict && r.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate: %d %s", r.StatusCode, r.body)
	}
}
