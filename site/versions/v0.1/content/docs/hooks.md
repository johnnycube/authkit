---
title: Hooks, events and the audit log
linkTitle: Hooks and events
description: Run your own Go code in the transactions of authkit when an account is created or deleted, count events for metrics, and read the audit log.
weight: 110
---

authkit tells your service about accounts in three ways: hooks that take part in the transaction, an observer for
metrics, and log lines for the audit. All are fields of `authkit.Deps`.

## Hooks

```go
auth, err := authkit.New(cfg, authkit.Deps{
	Pool:   pool,
	Mailer: mailer,
	Hooks: authkit.Hooks{
		OnUserCreated: func(ctx context.Context, tx pgx.Tx, u authkit.User) error {
			_, err := tx.Exec(ctx, "INSERT INTO app.profiles (user_id) VALUES ($1)", u.ID)
			return err
		},
	},
})
```

| Hook | When | If it returns an error |
| --- | --- | --- |
| `OnUserCreated` | An account was inserted, through registration or an OAuth provider. With registration, the address is not confirmed yet. | The account is not created. After a registration only the log says so, because the [answer was sent before](/docs/registration/#answer). |
| `OnDeletionRequested` | The user asked for the deletion | The account stays as it was, and the request answers `500`. |
| `OnDeletionCancelled` | The user kept the account | The deletion stays scheduled, and the request answers `500`. |
| `OnUserDeleted` | Right before the row is deleted: after the grace period, because the address was never confirmed, or because an unconfirmed account holds the address that an [email revert](/docs/email-change/#revert) restores | In the jobs, this account is skipped and tried again at the next run. A revert answers `500`, changes nothing, and its link still works. |
| `Export` | The user [exports the data](/docs/account-deletion/#export) | The request answers `500`. |

The first four get the transaction. Write your rows with `tx`, not with the pool: then they appear and disappear
together with the account, and the foreign key to `authkit.users` finds the new row. Keep hooks short, since the row of
the user is locked while they run. A panic in a hook is not caught.

There is no hook for a confirmed address, a sign-in or a changed address. The observer reports these by name, but
without the user.

## Observer

The observer gets counts, without a dependency on a metrics library. Its functions must be safe to call from many
goroutines and must not block.

```go
var events sync.Map // name → *atomic.Int64

observer := authkit.Observer{
	Event: func(_ context.Context, name string) {
		n, _ := events.LoadOrStore(name, new(atomic.Int64))
		n.(*atomic.Int64).Add(1)
	},
	Mail: func(_ context.Context, kind mail.Kind, err error) {
		if err != nil {
			slog.Warn("mail not sent", "kind", kind, "err", err)
		}
	},
	Jobs: func(_ context.Context, report authkit.JobReport, err error) {
		slog.Info("jobs", "deleted", report.DeletedPurged, "failed", report.PurgeFailed, "err", err)
	},
}
```

| Function | Called |
| --- | --- |
| `Event` | For every event in the list below |
| `Mail` | After each attempt to send a mail. There is no second attempt. |
| `Jobs` | After each run of the [jobs](/docs/database/#jobs), except when another replica had the lock |

## Audit log {#audit}

authkit logs through `Deps.Logger`, a `*slog.Logger`, and uses `slog.Default()` if there is none. Your handler decides
about the format. Every security event is a line with the message `authkit.audit` at level `INFO`:

```text
level=INFO msg=authkit.audit event=login user_id=5f0c6f5e-… method=password
level=INFO msg=authkit.audit event=rate_limited rule=login-ip
```

| Event | Written when |
| --- | --- |
| `user_registered` | An account was created. `method` names the provider for OAuth. |
| `email_verified` | An address was confirmed with the link and the password. |
| `email_verification_failed` | The password sent with a verification link was not the one of the account. |
| `verification_resend_requested` | Somebody asked for a new link. |
| `login` | A session started. `method` is `password`, `passkey` or `oauth:<provider>`. |
| `login_failed` | Wrong address or password, or the password was changed during the sign-in. `user_id` is there if the account exists. |
| `mfa_failed` | Wrong TOTP or recovery code. |
| `rate_limited` | A request was refused with `429`. `rule` names the [limit](/docs/rate-limits/). |
| `hash_busy` | A request was refused with `503`, because all hashing slots were taken. |
| `password_reset_requested`, `password_reset` | A reset link was made, a password was reset. |
| `password_changed`, `password_change_failed` | A password was changed, or the current one was wrong or had been replaced meanwhile. |
| `email_change_requested`, `email_changed`, `email_reverted` | The steps of an [email change](/docs/email-change/). |
| `logout_all`, `session_revoked` | All sessions ended, one session ended. |
| `totp_enabled`, `totp_disabled` | TOTP was turned on or off. |
| `recovery_code_used`, `recovery_codes_regenerated` | A recovery code was used, ten new ones were made. |
| `passkey_added`, `passkey_removed`, `passkey_failed` | Passkeys. `passkey_failed` is a rejected sign-in. |
| `identity_linked`, `identity_unlinked` | OAuth providers of an account. |
| `reauthenticated`, `reauth_failed` | Sudo mode was opened, or the password was wrong. With `provider`, the provider confirmed no [new login](/docs/oauth/#sudo). |
| `deletion_requested`, `deletion_cancelled` | The steps of a [deletion](/docs/account-deletion/). |
| `user_purged` | An account was deleted, by the jobs or by an email revert. `requested` is false if its address was never confirmed. |
| `data_exported` | A user exported the data. |

A sign-out of one session is not an event. These lines have no addresses, IP addresses, tokens or passwords. If you need
the IP address, log requests in your own middleware with `auth.ClientIP(r)`.

Errors are logged at level `ERROR` with messages that start with `authkit:`. A failed OAuth exchange is a `WARN`. These
lines carry the text of the error. When a mail server refuses a recipient, `authkit: send mail` contains the address:

```text
level=ERROR msg="authkit: send mail" kind=verify_email user_id=5f0c6f5e-… err="mail: send: send failed: sending SMTP RCPT TO command: 550 \"5.1.1 no such user\", affected recipient(s): <ada@example.org>, …"
```
