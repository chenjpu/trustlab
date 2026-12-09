#!/usr/bin/env bash
# Gate: three real nats-server processes on one host, routes converged, the same
# max_subscriptions=64 cap the nightly asserts, and the cluster tests forced to
# run (CONNECTNATS_REQUIRE_CLUSTER=1) instead of skipping.
#
# The server binary is the version this module already depends on, built once
# into a cache path. Nothing is left behind: every pid is killed on exit.
set -euo pipefail

if [ -d /usr/local/go/bin ]; then
  export PATH=/usr/local/go/bin:$PATH
fi
export CGO_ENABLED=${CGO_ENABLED:-1}
export GOMODCACHE=${GOMODCACHE:-$(go env GOMODCACHE)}

REPO=$(git rev-parse --show-toplevel)
cd "$REPO"

NATS=${TRUSTLAB_NATS_SERVER:-/tmp/trustlab-bin/nats-server}
expected=$(go list -m -f '{{.Version}}' github.com/nats-io/nats-server/v2)
installed=""
if [ -x "$NATS" ]; then
  installed=$("$NATS" --version 2>/dev/null || true)
fi
if [ "$installed" != "nats-server: $expected" ]; then
  mkdir -p "$(dirname "$NATS")"
  echo "installing nats-server $expected into $(dirname "$NATS") (found: ${installed:-none})"
  GOBIN="$(dirname "$NATS")" go install "github.com/nats-io/nats-server/v2@${expected}"
fi

RUNDIR=$(mktemp -d /tmp/trustlab-cluster.XXXXXX)
pids=()
cleanup() {
  for pid in "${pids[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  wait >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT INT TERM

write_config() {
  local name=$1 port=$2 monitor=$3 cluster=$4 peers=$5
  cat >"$RUNDIR/$name.conf" <<EOF
port: $port
http_port: $monitor
max_subscriptions: 64
cluster {
  name: trustlab
  listen: 127.0.0.1:$cluster
  routes: [$peers]
}
EOF
}
write_config a 14225 18225 16225 "nats://127.0.0.1:16226,nats://127.0.0.1:16227"
write_config b 14226 18226 16226 "nats://127.0.0.1:16225,nats://127.0.0.1:16227"
write_config c 14227 18227 16227 "nats://127.0.0.1:16225,nats://127.0.0.1:16226"

"$NATS" --version
for node in a b c; do
  "$NATS" -c "$RUNDIR/$node.conf" >"$RUNDIR/$node.log" 2>&1 &
  pids+=("$!")
done

routes_of() {
  sed -n 's/.*"routes": *\([0-9][0-9]*\).*/\1/p' "$1" | head -1
}

ready=0
for _ in $(seq 1 30); do
  ready=1
  for node in a b c; do
    case "$node" in
    a) monitor=18225 ;;
    b) monitor=18226 ;;
    c) monitor=18227 ;;
    esac
    if ! curl -fsS "http://127.0.0.1:$monitor/varz" -o "$RUNDIR/$node.varz" 2>/dev/null; then
      ready=0
      continue
    fi
    if [ "$(routes_of "$RUNDIR/$node.varz")" -lt 2 ]; then
      ready=0
    fi
  done
  [ "$ready" -eq 1 ] && break
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "cluster did not converge" >&2
  for node in a b c; do
    echo "--- $node ---" >&2
    tail -20 "$RUNDIR/$node.log" >&2 || true
  done
  exit 1
fi

for node in a b c; do
  case "$node" in
  a) monitor=18225 ;;
  b) monitor=18226 ;;
  c) monitor=18227 ;;
  esac
  max_subs=$(sed -n 's/.*"max_subscriptions": *\([0-9][0-9]*\).*/\1/p' "$RUNDIR/$node.varz" | head -1)
  echo "node=$node routes=$(routes_of "$RUNDIR/$node.varz") max_subscriptions=${max_subs:-0}"
  if [ "${max_subs:-0}" -ne 64 ]; then
    echo "node $node enforces max_subscriptions=${max_subs:-0}, want 64" >&2
    exit 1
  fi
done

export CONNECTNATS_CLUSTER_URL='nats://127.0.0.1:14225,nats://127.0.0.1:14226,nats://127.0.0.1:14227'
export CONNECTNATS_REQUIRE_CLUSTER=1

# go test exits zero when -run matches nothing, so the pass count is the proof
# that the cluster tests actually ran. A skip fails the gate too: a skipped
# cluster test proves nothing about the cluster.
expected_tests=5
TESTLOG="$RUNDIR/cluster-test.log"
set +e
go test -race -count=1 -timeout=30m -v -run '^TestCluster' . >"$TESTLOG" 2>&1
rc=$?
set -e
cat "$TESTLOG"
if [ "$rc" -ne 0 ]; then
  echo "cluster-gate: go test exited $rc" >&2
  exit "$rc"
fi
passes=$(grep -c '^--- PASS: ' "$TESTLOG" || true)
skips=$(grep -c '^--- SKIP: ' "$TESTLOG" || true)
if [ "$passes" -ne "$expected_tests" ] || [ "$skips" -ne 0 ]; then
  echo "cluster-gate: saw $passes passing and $skips skipped test(s), want $expected_tests passing and none skipped" >&2
  exit 1
fi
echo "cluster-gate=ok passes=$passes"
