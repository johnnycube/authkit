# 5. authkit owns the Postgres schema `authkit`

Date: 2026-11-28 · Status: accepted

## Context

Every project has its own database. authkit's tables evolve with the library; project tables evolve with the
project. Mixing both in one migration history couples their release cycles.

## Decision

- authkit's tables live in schema `authkit`, created and migrated by `authkit.Migrate` with goose and embedded SQL;
  its version table is `authkit.goose_db_version`, separate from the project's.
- Migrations take a Postgres session lock, so concurrent replicas migrate once.
- Queries are generated with sqlc; the generated code is internal, the schema is not a public API.
- Projects reference `authkit.users(id)` with `ON DELETE CASCADE` and run `authkit.Migrate` before their own
  migrations. They never write to authkit tables directly.
- Only features of a stock Postgres are used (no extensions).

## Migration policy

- Migrations are expand/contract: a minor release only adds (nullable or defaulted columns, tables, indexes, built
  `CONCURRENTLY` when large). Drops and renames come in a later release, after the code stopped using them, so a
  rolling update and a rollback to the previous image keep working (an older binary starts against a newer schema).
- v0.1.0 ships one migration, `00001_init`. Each later schema change is a new numbered file (`00002_…`, never an
  edit of a released one), and the release that ships it names it in CHANGELOG ("Migrations: 00002_…").
- `+goose Down` sections exist for tests; production never migrates down (host foreign keys would block it).
- Host projects migrate their own schema with `authkit.MigrateFS` (same goose setup, `<schema>.goose_db_version`).

## Consequences

Upgrading authkit can add migrations that run on the next start. A migration that would break host foreign keys
(changing `users.id`) needs a major version.
