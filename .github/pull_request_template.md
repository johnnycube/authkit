## What and why

<!-- The change and the reason for it. Link the issue if there is one. Security-relevant changes name the threat. -->

## Checklist

- [ ] `make check` passes (sqlc drift, lint, race tests, coverage >= 85 %, audit, build, API compatibility, TS client, fleetlint)
- [ ] New behavior is covered by tests (an integration test through the handlers for flow changes)
- [ ] `api/openapi.yaml` is updated for endpoint changes (`make client-gen` regenerates the TS client types)
- [ ] Migrations follow the expand/contract policy of ADR 0005
- [ ] CHANGELOG.md has an entry under the next version
- [ ] Commits follow Conventional Commits and are signed off (`git commit -s`)
