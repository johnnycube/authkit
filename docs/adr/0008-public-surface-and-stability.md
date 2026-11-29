# 8. Public surface and stability

Date: 2026-11-29 · Status: accepted

## Context

Backends and their frontends depend on authkit. Some of its contracts are Go symbols that gorelease checks;
others are not visible to the compiler: environment variable names, the HTTP API and the TypeScript client.

## Decision

The public surface, versioned together under one semver tag, is:

- the exported Go API of `authkit`, `authkit/mail`, `authkit/ratelimit` and `authkit/authkittest`
  (`internal/` is not);
- the environment variable names in `Config` and `mail.SMTPConfig` tags; adding a required variable or renaming one
  is breaking;
- the HTTP contract in `api/openapi.yaml` (paths, bodies, error codes); `make api-compat` runs gorelease and
  `oasdiff breaking` against the previous tag;
- `@johnnycube/authkit-client`, released from the same tag with the same version (`make version`, checked by
  `client/scripts/release-check.mjs`);
- the mail kinds: adding one is a minor change, because overlay languages fall back per kind.

Types of pgx v5 (`pgx.Tx`, `*pgxpool.Pool`) and go-envconfig v2 (`Key.EnvDecode`, `LoadEnv`) appear in the API, so
adopting a new major of either is an authkit major. The database schema is not public (ADR 0005); tests use
`authkittest` instead of writing to authkit's tables. Before v1, minor versions may break the Go API with a
CHANGELOG entry; exported package variables are avoided so that nothing is mutable process-wide.

## Consequences

A release that touches only the spec still bumps the client, and frontends pair client and server by version.
