---
title: Database schema, migrations and jobs
linkTitle: Database
description: How authkit for Go migrates its Postgres schema, how your tables reference its users, what each table holds, and which jobs clean up.
weight: 170
---

authkit keeps everything in the schema `authkit` of your database. It creates and changes that schema itself, and you
own all others. It needs Postgres 16 or newer and no extensions.

## Migrate

```go
if err := authkit.Migrate(ctx, pool); err != nil {
	return err
}
```

Call this at every start, before your own migrations. It applies what is missing, in order, and notes it in
`authkit.goose_db_version`. A lock in Postgres makes sure that of several replicas only one migrates while the others
wait.

The database user needs the right to create a schema. If your service runs with fewer rights, call `Migrate` from a
separate program or deployment step with another user, and give the service `USAGE` on the schema and read and write
access to its tables.

`authkit.MigrateFS` does the same for your migrations, if you write them for [goose](https://github.com/pressly/goose):

```go
//go:embed migrations/*.sql
var migrationFiles embed.FS

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if err := authkit.Migrate(ctx, pool); err != nil {
		return err
	}
	files, err := fs.Sub(migrationFiles, "migrations") // the .sql files have to be at the top
	if err != nil {
		return err
	}
	return authkit.MigrateFS(ctx, pool, "notes", files)
}
```

It creates the schema `notes` and keeps its versions in `notes.goose_db_version`. You can use any other migration tool
for your part, as long as it runs after `authkit.Migrate`.

## Reference users

```sql
CREATE TABLE notes.notes (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES authkit.users (id) ON DELETE CASCADE,
    body    text NOT NULL
);
CREATE INDEX notes_user_idx ON notes.notes (user_id);
```

`authkit.users(id)` is the one column you may rely on. It is a UUID that never changes. Without `ON DELETE CASCADE`,
your rows block the [deletion of the account](/docs/account-deletion/), and the job reports a failure every hour.

Everything else in the schema is internal and may change with any release. Do not read or write it from your code. The
API, `authkit.UserFromContext` and [`authkittest`](/docs/testing/) are there for that.

## What is in the tables {#tables}

This is for your privacy notice, for backups and for looking around by hand.

| Table | Content | Removed |
| --- | --- | --- |
| `users` | Address, argon2id hash of the password, language, encrypted TOTP secret, time of the last sign-in, count of wrong codes | With the account |
| `sessions` | Hash of the token, method of the sign-in, user agent (up to 256 bytes), times | When the session ends |
| `email_tokens` | Hash of each link in a mail, its purpose, the address | After it expired, or a day after use |
| `flows` | Pending second factors, passkey challenges and OAuth sign-ins | On completion, or after 5 or 10 minutes |
| `recovery_codes` | Hashes of the recovery codes | With TOTP |
| `webauthn_credentials` | Passkeys: name, public key, signature counter | When the user removes them |
| `oauth_identities` | Provider, the user's ID there, the address reported there | When the user unlinks them |
| `altcha_used` | Signatures of used ALTCHA challenges | After 10 minutes |

"After" means at the next run of the jobs. Everything that has a user goes with the user.

## Jobs {#jobs}

`auth.RunJobs(ctx)` cleans up once at the start and then every hour, until `ctx` ends. Start it in a goroutine in each
replica. A lock lets only one of them work at a time.

```go
go func() { _ = auth.RunJobs(ctx) }()
```

A run deletes

- accounts that were not confirmed within seven days,
- accounts whose 14 days before a deletion are over,
- expired sessions, links, pending sign-ins and used challenges.

If you would rather use a cron job of your platform, call `auth.RunJobsOnce(ctx)` from a program of yours. It returns a
`JobReport` with the counts and an error that joins all failures. One account that cannot be deleted does not stop the
others.

Expired sessions and links are refused whether or not the job has run. Accounts, however, stay in the database until it
does.
