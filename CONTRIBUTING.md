# Contributing to authkit

Contributions are welcome: bug reports, fixes, mail translations, OAuth provider presets and documentation.
For larger changes, open an issue first: authkit is security-sensitive and its public surface is versioned
([ADR 0008](docs/adr/0008-public-surface-and-stability.md)). Report vulnerabilities privately, see
[SECURITY.md](SECURITY.md).

## License of contributions

authkit is MIT licensed. By submitting a contribution you agree it is licensed under the same terms. There is no CLA.

Sign off every commit (`git commit -s`). The `Signed-off-by` trailer asserts the
[Developer Certificate of Origin](https://developercertificate.org/): you have the right to submit the change under
the project license.

## Setup

You need Go (the version in `go.mod`), Node.js (the version in `client/.nvmrc`) for the TypeScript client, and for
the integration tests either a container engine (Docker or podman, used through testcontainers-go) or
`AUTHKIT_TEST_DATABASE_URL` pointing at a throwaway Postgres superuser URL. [prek](https://prek.j178.dev/) runs the
git hooks.

```sh
make tools     # installs the pinned linters, scanners, sqlc and fleetlint
prek install   # pre-commit, commit-msg and pre-push hooks from .pre-commit-config.yaml
make           # check-fast: format check, lint on changed code, unit tests
make check     # the definition of green, the same target CI runs
```

With rootless podman the Makefile points `DOCKER_HOST` at the user socket when neither `DOCKER_HOST` nor
`AUTHKIT_TEST_DATABASE_URL` is set. The SMTP test starts Mailpit the same way, or uses `AUTHKIT_TEST_MAILPIT_HOST`.

`make check` runs sqlc drift detection, golangci-lint and `go vet`, the tests with the race detector, a coverage
floor of 85 % over unit and integration suites, govulncheck, the license allowlist, a tidy module graph, gitleaks,
the build, API compatibility against the previous tag (gorelease and oasdiff), the TypeScript client checks
(spec drift, biome, tsc, Vitest with coverage, knip, npm audit, the integration suite against the Go handlers) and
fleetlint.

## Working rules

- New behavior has tests: a table-driven unit test where logic is pure, an integration test through the HTTP
  handlers for every flow. Integration tests use `authkittest` rather than raw SQL against authkit's tables.
- Changes to migrations or queries come with `make sqlc` output. Migrations follow the expand/contract policy in
  [ADR 0005](docs/adr/0005-schema-ownership.md) and are named in the CHANGELOG entry.
- Endpoint changes update `api/openapi.yaml`; `make client-gen` regenerates the client types and `make check` fails
  when they drift.
- Anything on the public surface (exported Go API, environment variable names, `api/openapi.yaml`, the TS client)
  is listed precisely in CHANGELOG.md when it changes.
- Security-relevant changes explain the threat they address in the pull request.
- Prefer an established library over hand-rolled parsing, crypto or protocol code. No vendoring; `go.sum` pins
  dependencies.
- Code comments are one line and say why, not what.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`,
  ...). The hook checks it.
- User-facing changes get a line in CHANGELOG.md under the next version.

## Releases

The maintainer releases with `make version V=vX.Y.Z` (client and OpenAPI versions in lockstep), a CHANGELOG
section and `make release V=vX.Y.Z`, which runs `make check` and creates a signed tag. Pushing the tag runs
`.github/workflows/ci.yml`: its check jobs run first, then the release job signs and attaches the client tarball
packed by check and creates the GitHub release. Releases are immutable.
