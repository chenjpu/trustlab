#!/usr/bin/env bash
# Gate: repeat the interleaving-sensitive termination tests across scheduler
# counts and shuffled orders. A single green run can be luck; this asserts the
# exact number of executions, so a silently skipped test cannot pass.
set -euo pipefail

if [ -d /usr/local/go/bin ]; then
  export PATH=/usr/local/go/bin:$PATH
fi
export CGO_ENABLED=${CGO_ENABLED:-1}
export GOMODCACHE=${GOMODCACHE:-$(go env GOMODCACHE)}

REPO=$(git rev-parse --show-toplevel)
cd "$REPO"

count=${TRUSTLAB_REPEAT_COUNT:-10}
cpus=${TRUSTLAB_REPEAT_CPUS:-1,2}
tests=(
  TestTerminationMatrix
  TestShutdownKeepsPeerCanceledOutcome
  TestShutdownKeepsEstablishedStreamReason
  TestShutdownKeepsFirstUnaryStatus
)
pattern='^(TestTerminationMatrix|TestShutdownKeepsPeerCanceledOutcome|TestShutdownKeepsEstablishedStreamReason|TestShutdownKeepsFirstUnaryStatus)$'

RUNLOG=$(mktemp /tmp/trustlab-repeat.XXXXXX)
trap 'rm -f "$RUNLOG"' EXIT

echo "repeat count=$count cpus=$cpus"
set +e
go test -race -count="$count" -cpu="$cpus" -shuffle=on -timeout=60m -v -run "$pattern" . >"$RUNLOG" 2>&1
rc=$?
set -e
cat "$RUNLOG"

passes=$(grep -c '^--- PASS: ' "$RUNLOG" || true)
cpu_count=$(awk -F, '{ print NF }' <<<"$cpus")
want=$(( count * cpu_count * ${#tests[@]} ))
seed=$(grep -o '\-test.shuffle [0-9]*' "$RUNLOG" | head -1 || true)

if [ "$rc" -ne 0 ]; then
  echo "repeat-gate: go test exited $rc" >&2
  exit "$rc"
fi
if [ "$passes" -ne "$want" ]; then
  echo "repeat-gate: saw $passes passing test(s), want $want" >&2
  exit 1
fi
echo "repeat-gate=ok passes=$passes seed=${seed:-unrecorded}"
