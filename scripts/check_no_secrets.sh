#!/usr/bin/env bash
# Scan tracked source/configuration files for likely hardcoded credentials.
# Uses git grep so untracked build output and .git internals are not scanned.
set -Eeuo pipefail

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || {
  echo "FAIL: credential scan requires a Git working tree." >&2
  exit 2
}

PATTERN="api[_-]?key[[:space:]]*[:=][[:space:]]*[\"'][[:alnum:]]|sk-[[:alnum:]]{20,}|secret[[:space:]]*[:=][[:space:]]*[\"'][^\"']{8,}|password[[:space:]]*[:=][[:space:]]*[\"'][^\"']+"

if git grep -I -n -E "${PATTERN}" -- '*.js' '*.cjs' '*.mjs' '*.py' '*.json' '*.yaml' '*.yml'; then
  echo "FAIL: possible hardcoded credential found above." >&2
  exit 1
else
  grep_status=$?
  if ((grep_status != 1)); then
    printf 'FAIL: credential scan could not complete (git grep exit %s).\n' "${grep_status}" >&2
    exit "${grep_status}"
  fi
fi

echo "OK: no hardcoded credential patterns found in tracked source/configuration files."
