#!/usr/bin/env bash

set -euo pipefail

run_all=false
if [[ ${1:-} == --all ]]; then
  run_all=true
  shift
fi
if [[ $# -lt 2 || $# -gt 3 || ! $1 =~ ^Test[A-Za-z0-9_]+(,Test[A-Za-z0-9_]+)*$ ]]; then
  echo "usage: run-go-test-selection.sh [--all] TestOne[,TestTwo...] package [timeout]" >&2
  exit 2
fi

expected_csv="$1"
package="$2"
deadline="${3:-10m}"
[[ $package =~ ^(app|test)/[a-zA-Z0-9/_-]+$ ]]
binary="${MATRIX_TEST_BINARIES:?}/$package/${package##*/}_test"
cd "$package"
log_file="$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/matrix-go-test-selection-XXXXXX.json")"
trap 'rm -f "$log_file"' EXIT

# Run from the original package directory, just as go test does. Require
# fresh, non-skipped passes even when the compiled binary was reused.
pattern="^(${expected_csv//,/|})$"
if [[ $run_all == true ]]; then
  # Keep the entire package, including tests outside the required live set.
  pattern='.'
fi
go tool test2json -p "$package" "$binary" -test.v=test2json -test.count=1 \
  "-test.timeout=$deadline" "-test.run=$pattern" | tee "$log_file"

IFS=',' read -r -a expected_tests <<< "$expected_csv"
for test_name in "${expected_tests[@]}"; do
  if ! grep -F '"Action":"run"' "$log_file" | grep -F "\"Test\":\"${test_name}\"" >/dev/null; then
    echo "expected top-level test did not run: $test_name" >&2
    exit 1
  fi
  if grep -F '"Action":"skip"' "$log_file" | grep -F "\"Test\":\"${test_name}\"" >/dev/null; then
    echo "expected top-level test skipped: $test_name" >&2
    if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
      printf -- '- SKIPPED (required) `%s.%s`\n' "$package" "$test_name" >> "$GITHUB_STEP_SUMMARY"
    fi
    exit 1
  fi
  if ! grep -F '"Action":"pass"' "$log_file" | grep -F "\"Test\":\"${test_name}\"" >/dev/null; then
    echo "expected top-level test did not pass: $test_name" >&2
    exit 1
  fi
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    printf -- '- PASS (live) `%s.%s`\n' "$package" "$test_name" >> "$GITHUB_STEP_SUMMARY"
  fi
done
