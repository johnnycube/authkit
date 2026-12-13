#!/usr/bin/env bash
# Checks of this site alone, run by shared/check.sh: the pages that repeat something from the source still match it.
set -euo pipefail
cd "$(dirname "$0")"
failed=0
fail() {
  echo "$1" >&2
  failed=1
}

cmp -s ../api/openapi.yaml content/docs/http-api/openapi.yaml ||
  fail "content/docs/http-api/openapi.yaml differs from api/openapi.yaml: copy it again"

# Every environment variable and every field of Config is on the configuration page.
page=content/docs/configuration.md
while read -r name; do
  grep -q "\`$name\`" "$page" || fail "$page does not name $name"
done < <(
  sed -nE 's/.*env:"([A-Z_]+).*/\1/p' ../config.go ../mail/smtp.go
  sed -nE '/^type Config struct/,/^}/s/^\t([A-Z][A-Za-z]+) +[^ ].*/\1/p' ../config.go
)

# Every event of the audit log is on the hooks page.
page=content/docs/hooks.md
while read -r event; do
  grep -q "\`$event\`" "$page" || fail "$page does not name the event $event"
done < <(grep -hoE '(a\.audit\([A-Za-z.()]+, |removeLoginMethod\([a-z, ]+)"[a-z_]+"' ../*.go | sed -E 's/.*"([a-z_]+)"/\1/' | sort -u)

exit "$failed"
