---
title: Account deletion and data export
linkTitle: Deletion and export
description: Let users delete their authkit account with 14 days to change their mind, remove your own data with it, and export everything as JSON.
weight: 100
---

A user of an authkit service can delete the account without asking you. It is locked at once, can be restored for 14
days, and is then removed from the database together with your rows that reference it.

## Request

```ts
import { auth } from "./auth";

const date = await auth.withReauth(
  () => auth.requestDeletion(),
  () => auth.reauth({ password: prompt("Your password") ?? "" }),
);
alert(`Your account will be deleted on ${new Date(date).toLocaleDateString()}.`);
```

`POST /account/deletion` needs [sudo mode](/docs/sessions/#sudo). It marks the account, ends every session, runs your
hook `OnDeletionRequested`, and sends a mail with the date and a link to cancel.

A user who signs in only through a provider may have [no way into sudo mode](/docs/oauth/#sudo). Offer a password by
mail there, or the account cannot be deleted from your settings page.

## Change of mind

Until the date there are two ways back:

- The link in the mail leads to `/cancel-deletion#token=…`. The page sends the token with `POST /auth/deletion/cancel`.
  Then the user can sign in again.
- Signing in answers `restore_required` with the date. `auth.restoreAccount()` keeps the account and signs in. If the
  user does nothing, the deletion goes on.

Both run `OnDeletionCancelled`.

## Purge

The [hourly job](/docs/database/#jobs) deletes accounts whose 14 days (`DeletionGrace`) are over. For each one it opens
a transaction, runs `OnUserDeleted`, and deletes the row in `authkit.users`. Sessions, passkeys, identities and your
rows go with it through `ON DELETE CASCADE`. Afterwards it sends a last mail.

Without `auth.RunJobs` nothing is ever purged.

Data that is not in this database needs the hook. This one asks for files to be removed and keeps the account for the
next run if that fails:

```go
hooks := authkit.Hooks{
	// Hide what others can see while the account waits.
	OnDeletionRequested: func(ctx context.Context, tx pgx.Tx, u authkit.User) error {
		_, err := tx.Exec(ctx, "UPDATE app.profiles SET public = false WHERE user_id = $1", u.ID)
		return err
	},
	OnDeletionCancelled: func(ctx context.Context, tx pgx.Tx, u authkit.User) error {
		_, err := tx.Exec(ctx, "UPDATE app.profiles SET public = true WHERE user_id = $1", u.ID)
		return err
	},
	OnUserDeleted: func(ctx context.Context, tx pgx.Tx, u authkit.User) error {
		return files.RemoveAll(ctx, "avatars/"+u.ID.String())
	},
}
```

`OnUserDeleted` can run more than once for an account, because a later error rolls the transaction back. Write it so
that a second run does no harm.

It also runs inside a request, `POST /auth/email/revert`, when an [unconfirmed account](/docs/email-change/#revert)
holds the address that is restored. So keep it short.

Your logs, your backups and the mail server still have traces of the account. authkit does not know about them. If you
restore a backup, accounts that were purged after it are back, and the next run of the jobs removes those whose date has
passed.

## Export

`GET /account/export` returns what is stored about the user as a JSON file. It needs sudo mode too:

```ts
import { auth } from "./auth";

const data = await auth.withReauth(
  () => auth.exportData(),
  () => auth.reauth({ password: prompt("Your password") ?? "" }),
);
const link = document.createElement("a");
link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
link.download = "account-export.json";
link.click();
```

It has the account, the last sign-in, whether TOTP is on, the sessions with their user agents, the passkeys by name, and
the linked identities. Passwords, secrets and tokens are not in it.

Your own data goes in through the hook `Export`. What it returns is encoded as JSON under `project`:

```go
hooks := authkit.Hooks{
	Export: func(ctx context.Context, u authkit.User) (any, error) {
		rows, err := pool.Query(ctx, "SELECT body, created_at FROM notes.notes WHERE user_id = $1 ORDER BY id", u.ID)
		if err != nil {
			return nil, err
		}
		type note struct {
			Body      string    `json:"body"`
			CreatedAt time.Time `json:"created_at"`
		}
		notes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[note])
		return map[string]any{"notes": notes}, err
	},
}
```

The document is built in memory and sent as one answer. For large amounts of data, put a link to an export of your own
in it.

The grace period is explained in [ADR
4](https://github.com/johnnycube/authkit/blob/main/docs/adr/0004-grace-period-deletion.md).
