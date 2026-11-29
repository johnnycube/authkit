package authkit

import (
	"net/http"
	"time"
)

// exportDocument is the GDPR Art. 20 export: authkit's data plus the project's under "project".
type exportDocument struct {
	ExportedAt  time.Time      `json:"exported_at"`
	Account     User           `json:"account"`
	LastLoginAt *time.Time     `json:"last_login_at,omitempty"`
	TOTPEnabled bool           `json:"totp_enabled"`
	Sessions    []sessionView  `json:"sessions"`
	Passkeys    []passkey      `json:"passkeys"`
	Identities  []identityView `json:"identities"`
	Project     any            `json:"project,omitempty"`
}

func (a *Auth) handleExport(w http.ResponseWriter, r *http.Request, p *principal) {
	if !a.requireSudo(w, p) {
		return
	}
	ctx := r.Context()
	doc := exportDocument{ExportedAt: a.now().UTC(), Account: publicUser(p.user), LastLoginAt: p.user.LastLoginAt, TOTPEnabled: p.user.TotpEnabledAt != nil}
	var err error
	if doc.Sessions, err = a.listSessions(ctx, p.user.ID, p.session.ID); err == nil {
		if doc.Passkeys, err = a.listPasskeys(ctx, p.user.ID); err == nil {
			doc.Identities, err = a.listIdentities(ctx, p.user.ID)
		}
	}
	if err == nil && a.hooks.Export != nil {
		doc.Project, err = a.hooks.Export(ctx, doc.Account)
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit(ctx, "data_exported", p.user.ID)
	w.Header().Set("Content-Disposition", `attachment; filename="account-export.json"`)
	writeJSON(w, http.StatusOK, doc)
}
