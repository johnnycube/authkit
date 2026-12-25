# Task-runner contract (https://fleetlint.org/baseline/#task-runner-contract). `make check` is the definition of green.
#
# Fresh checkout:
#   make tools   # pinned Go tools into $(go env GOPATH)/bin
#   make check   # lint, tests with the coverage gate, audit, build, fleetlint
#
# The integration suites need Postgres: either AUTHKIT_TEST_DATABASE_URL (a superuser URL, as in CI) or a container
# engine for testcontainers-go. With podman the Makefile points DOCKER_HOST at the user socket when it is unset.
SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.ONESHELL:
.DEFAULT_GOAL := check-fast
MAIN_BRANCH ?= main

GO   ?= go
PKGS  = $(shell $(GO) list ./...)
# Statement coverage over every package (-coverpkg), unit + integration suites.
COVER_MIN ?= 85
LICENSES  ?= MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MPL-2.0
FUZZTIME  ?= 10s
PODMAN_SOCK := /run/user/$(shell id -u)/podman/podman.sock
ifeq ($(DOCKER_HOST)$(AUTHKIT_TEST_DATABASE_URL),)
ifneq ($(wildcard $(PODMAN_SOCK)),)
export DOCKER_HOST := unix://$(PODMAN_SOCK)
export TESTCONTAINERS_RYUK_DISABLED := true
endif
endif
# Each pin carries a `# renovate:` comment so Renovate bumps it (customManagers in renovate.json).
# renovate: datasource=go depName=github.com/golangci/golangci-lint/v2
GOLANGCI_VERSION    ?= v2.16.0
# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION ?= v1.11.0
# renovate: datasource=go depName=github.com/google/go-licenses/v2
GO_LICENSES_VERSION ?= v2.0.1
# renovate: datasource=go depName=github.com/sqlc-dev/sqlc
SQLC_VERSION        ?= v1.31.1
# renovate: datasource=go depName=golang.org/x/exp
GORELEASE_VERSION   ?= v0.0.0-20261221221335-b60be12c2001
# renovate: datasource=go depName=github.com/go-gremlins/gremlins
GREMLINS_VERSION    ?= v0.10.1
# Mutation efficacy floor for the pure packages (token 100 %, secretbox 78 %, ratelimit 80 % today).
MUTATION_MIN ?= 75
MUTATE_PKGS  ?= ./internal/token ./internal/secretbox ./ratelimit
# renovate: datasource=go depName=github.com/oasdiff/oasdiff
OASDIFF_VERSION     ?= v1.46.0
# renovate: datasource=go depName=github.com/zricethezav/gitleaks/v8
GITLEAKS_VERSION    ?= v8.30.1
# renovate: datasource=go depName=github.com/fleetlint/fleetlint
FLEETLINT_VERSION   ?= v0.11.1
# Tools are built with this module's toolchain: golangci-lint refuses code that targets a newer Go than it was built with.
TOOLCHAIN := $(shell $(GO) env GOVERSION)

.PHONY: help tools fmt lint vet test cover fuzz mutate audit build check-fast check release version tidy clean sqlc sqlc-check api-compat \
	client-install client-check client-integration client-gen

help: ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*##' '{printf "  %-12s %s\n", $$1, $$2}'

tools: ## install the pinned Go tools the gates use
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install github.com/google/go-licenses/v2@$(GO_LICENSES_VERSION)
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION)
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install golang.org/x/exp/cmd/gorelease@$(GORELEASE_VERSION)
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install github.com/go-gremlins/gremlins/cmd/gremlins@$(GREMLINS_VERSION)
	GOTOOLCHAIN=$(TOOLCHAIN) $(GO) install github.com/oasdiff/oasdiff@$(OASDIFF_VERSION)
	$(GO) install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)
	$(GO) install github.com/fleetlint/fleetlint/cmd/fleetlint@$(FLEETLINT_VERSION)

fmt: ## format in place
	golangci-lint fmt
	(cd client && GOWORK=off golangci-lint fmt ./test/server)
	(cd client && node_modules/.bin/biome check --write .)

lint: sqlc-check ## format check + linters + vet, warnings as errors
	golangci-lint fmt --diff
	golangci-lint run
	$(GO) vet $(PKGS)
	# The TS client's Go test harness is a module of its own.
	(cd client && GOWORK=off golangci-lint fmt --diff ./test/server && GOWORK=off golangci-lint run ./test/server)

vet: ## go vet only
	$(GO) vet $(PKGS)

test: ## all tests with the race detector, shuffled (integration suites included)
	$(GO) test -race -shuffle=on -count=1 $(PKGS)

cover: ## coverage gate: total statement coverage >= COVER_MIN
	# Build covdata once up front: parallel first builds race ("text file busy") on a cold cache.
	$(GO) tool covdata help >/dev/null 2>&1 || true
	coverpkg=$$($(GO) list ./... | paste -sd, -)
	# -coverpkg makes each line list every package; keep the summary short.
	$(GO) test -count=1 -coverpkg="$$coverpkg" -coverprofile=cover.out $(PKGS) | sed 's/ of statements in .*//'
	total=$$($(GO) tool cover -func=cover.out | awk '/^total:/ {sub("%", "", $$3); print $$3}')
	echo "coverage $$total% (minimum $(COVER_MIN)%)"
	if [ "$${total%.*}" -lt "$(COVER_MIN)" ]; then echo "coverage below $(COVER_MIN)%"; exit 1; fi

fuzz: ## run each fuzz target for FUZZTIME
	$(GO) test -run='^$$' -fuzz='^FuzzParse$$' -fuzztime=$(FUZZTIME) ./internal/token
	$(GO) test -run='^$$' -fuzz='^FuzzCookieToken$$' -fuzztime=$(FUZZTIME) .
	$(GO) test -run='^$$' -fuzz='^FuzzClientIP$$' -fuzztime=$(FUZZTIME) .

mutate: ## mutation testing of the pure packages (weekly in CI, not part of check)
	for p in $(MUTATE_PKGS); do gremlins unleash --threshold-efficacy $(MUTATION_MIN) "$$p"; done

# go-licenses spots stdlib packages by GOROOT; pass the active toolchain's, not the one it was built with.
# altcha-lib-go/v2 is MIT, but its LICENSE sits at the repository root, outside the v2 module zip.
audit: ## vulnerabilities, licenses, tidy module graph, secrets
	govulncheck $(PKGS)
	GOROOT=$$($(GO) env GOROOT) go-licenses check $(PKGS) --ignore github.com/johnnycube/authkit \
		--ignore github.com/altcha-org/altcha-lib-go/v2 --allowed_licenses=$(LICENSES)
	$(GO) mod tidy -diff
	(cd client && GOWORK=off $(GO) mod tidy -diff)
	gitleaks git --no-banner --redact .

build: ## compile every package (authkit is a library)
	CGO_ENABLED=0 $(GO) build -trimpath ./...

sqlc: ## regenerate internal/db from the migrations and queries
	sqlc generate

sqlc-check: ## fail if the committed sqlc output drifted
	sqlc diff

# The exported Go API and the HTTP contract (api/openapi.yaml, which the TS client and the frontends depend on) are
# compared with the previous release tag: gorelease for Go, oasdiff for breaking HTTP changes. An intended HTTP break
# that CHANGELOG.md lists gets a line in api/accepted-breaks.txt; empty the file after the release.
api-compat: ## Go API and OpenAPI compatibility against the previous release tag (skipped before the first tag)
	base=$$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || true)
	if [ -z "$$base" ]; then echo "no release tag yet: api-compat skipped"; exit 0; fi
	gorelease -base="$$base"
	oasdiff breaking --fail-on ERR --err-ignore api/accepted-breaks.txt <(git show "$$base:api/openapi.yaml") api/openapi.yaml

check-fast: ## before every commit (< 30 s, unit tests only)
	golangci-lint fmt --diff
	golangci-lint run --new-from-rev=origin/$(MAIN_BRANCH) 2>/dev/null || golangci-lint run
	$(GO) test -short $(PKGS)

# TypeScript client (client/): npm with the lockfile enforced and install scripts off (client/.npmrc).
client-install: ## install the TS client's locked dependencies
	(cd client && npm ci)

client-gen: ## regenerate the TS client's types and routes from api/openapi.yaml
	(cd client && npm run gen)

client-check: client-install ## TS client: spec drift, biome, tsc, Vitest with coverage >= 85 %, build, knip, audit
	(cd client && npm run check)

client-integration: client-install ## TS client against the real Go server (Postgres as for the Go integration tests)
	(cd client && npm run test:integration)

check: lint test cover audit build api-compat client-check client-integration ## definition of green (< 10 min)
	fleetlint check --fail-on error

# One version for both parts: the Go tag vX.Y.Z is the source, @johnnycube/authkit-client is released as X.Y.Z.
#   1. add the `## [X.Y.Z] - date` section to CHANGELOG.md
#   2. make version V=vX.Y.Z      # writes X.Y.Z into client/package.json, its lockfile and api/openapi.yaml
#   3. commit, then make release V=vX.Y.Z; pushing the tag runs .github/workflows/ci.yml (signed tarball on the
#      GitHub release)
# client/scripts/release-check.mjs (part of client-check) fails when the client version, the OpenAPI info.version,
# the newest CHANGELOG release and, on a tagged commit, the tag disagree.
version: ## set the TS client and OpenAPI version to V (vX.Y.Z) for the next release
	@echo "$(V)" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$' || { echo "usage: make version V=vX.Y.Z"; exit 1; }
	npm --prefix client version --no-git-tag-version --allow-same-version "$(V:v%=%)"
	sed -i.bak 's/^  version: .*/  version: $(V:v%=%)/' api/openapi.yaml && rm api/openapi.yaml.bak

release: ## refuse dirty/non-main/version drift -> check -> signed tag V (its CHANGELOG.md section must exist)
	@test -n "$(V)" || { echo "usage: make release V=vX.Y.Z"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "dirty tree"; exit 1; }
	@test "$$(git branch --show-current)" = "$(MAIN_BRANCH)" || { echo "not on $(MAIN_BRANCH)"; exit 1; }
	@grep -q "^## \[$(V:v%=%)\]" CHANGELOG.md || { echo "CHANGELOG.md has no '## [$(V:v%=%)]' section"; exit 1; }
	@test "$$(node -p 'require("./client/package.json").version')" = "$(V:v%=%)" || { echo "client/package.json is not $(V:v%=%): run make version V=$(V) and commit"; exit 1; }
	$(MAKE) check
	git tag -s "$(V)" -m "authkit $(V)"
	@echo "tagged $(V), push with: git push origin $(V)"

tidy: ## go mod tidy
	$(GO) mod tidy

clean: ## remove coverage output
	rm -f cover.out
	rm -rf client/coverage client/dist
