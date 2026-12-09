#!/usr/bin/env bash
# Gate: run the existing fuzz targets for a bounded time. A crash writes a
# reproducer under testdata/fuzz and fails the gate; otherwise the tree stays
# unchanged. Fuzzing is sampling, not a proof over all inputs.
set -euo pipefail

if [ -d /usr/local/go/bin ]; then
  export PATH=/usr/local/go/bin:$PATH
fi
export CGO_ENABLED=${CGO_ENABLED:-1}
export GOMODCACHE=${GOMODCACHE:-$(go env GOMODCACHE)}

REPO=$(git rev-parse --show-toplevel)
cd "$REPO"

parse_seconds=${TRUSTLAB_FUZZ_PARSE_SECONDS:-300}
stream_seconds=${TRUSTLAB_FUZZ_STREAM_SECONDS:-180}
validate_seconds=${TRUSTLAB_FUZZ_VALIDATE_SECONDS:-120}

run_fuzz() {
  local target=$1 seconds=$2
  local log start rc
  log=$(mktemp "/tmp/trustlab-fuzz-${target}.XXXXXX")
  start=$(date +%s)
  echo "fuzz target=$target seconds=$seconds"
  set +e
  go test -run '^$' -fuzz "^${target}$" -fuzztime="${seconds}s" . >"$log" 2>&1
  rc=$?
  set -e
  cat "$log"
  echo "fuzz result target=$target exit=$rc elapsed=$(( $(date +%s) - start ))s"
  if [ "$rc" -ne 0 ]; then
    echo "fuzz-gate: $target exited $rc" >&2
    return "$rc"
  fi
  # go test -fuzz exits zero and prints PASS when the -fuzz filter matches no
  # target, so both the warning and the absence of progress must fail the gate.
  if grep -q 'no fuzz tests to fuzz' "$log"; then
    echo "fuzz-gate: $target matched no fuzz target" >&2
    return 1
  fi
  if ! grep -q 'fuzz: elapsed:' "$log"; then
    echo "fuzz-gate: $target never reported fuzz progress" >&2
    return 1
  fi
  if ! grep -q '^PASS$' "$log"; then
    echo "fuzz-gate: $target produced no PASS line" >&2
    return 1
  fi
  rm -f "$log"
}

run_fuzz FuzzParseFrame "$parse_seconds"
run_fuzz FuzzDecodeEndStream "$stream_seconds"
run_fuzz FuzzProtocolValidation "$validate_seconds"
echo "fuzz-gate=ok"
