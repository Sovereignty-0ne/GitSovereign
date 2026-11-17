#!/usr/bin/env bash
# Fail closed when a configured policy/evidence scan cannot be completed.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TARGETS=()

for relative_path in backend/policy backend/evidence; do
  absolute_path="${ROOT}/${relative_path}"
  if [[ -d "${absolute_path}" ]]; then
    TARGETS+=("${absolute_path}")
  else
    printf 'RNG_SCAN_SCOPE_ABSENT=%s\n' "${relative_path}"
  fi
done

if (("${#TARGETS[@]}" == 0)); then
  echo "FAIL: no configured policy/evidence directories exist; scan not performed." >&2
  exit 2
fi

PATTERN='Math\.random|(^|[[:space:]])import[[:space:]]+random([[:space:]]|$)|from[[:space:]]+random[[:space:]]+import'

if grep -rEn -- "${PATTERN}" "${TARGETS[@]}"; then
  echo "FAIL: non-cryptographic randomness found in a policy/evidence path." >&2
  exit 1
else
  grep_status=$?
  if ((grep_status != 1)); then
    printf 'FAIL: RNG scan could not complete (grep exit %s).\n' "${grep_status}" >&2
    exit "${grep_status}"
  fi
fi

echo "OK: no prohibited RNG patterns found in existing policy/evidence paths."
