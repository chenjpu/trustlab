#!/usr/bin/env bash
# Runs inside the network namespace created by netem-gate.sh.
set -euo pipefail

if [ -d /usr/local/go/bin ]; then
  export PATH=/usr/local/go/bin:$PATH
fi
export CGO_ENABLED=${CGO_ENABLED:-1}
export GOMODCACHE=${GOMODCACHE:-$(go env GOMODCACHE)}

REPO=$(git rev-parse --show-toplevel)
cd "$REPO"
NATS=${TRUSTLAB_NATS_SERVER:-/tmp/trustlab-bin/nats-server}

RUNDIR=$(mktemp -d /tmp/trustlab-netem.XXXXXX)
pids=()
cleanup() {
  for pid in "${pids[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  wait >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT INT TERM

ip link set lo up
tc qdisc add dev lo root netem delay 100ms 20ms loss 1%
tc qdisc show dev lo

ping -c 5 -i 0.2 -W 5 127.0.0.1 | tee "$RUNDIR/ping.txt"
avg=$(sed -n 's/.*rtt min\/avg\/max\/mdev = [0-9.]*\/\([0-9.]*\).*/\1/p' "$RUNDIR/ping.txt")
awk -v avg="$avg" 'BEGIN { if (avg == "" || avg + 0 < 150) { print "netem-rtt-too-low=" avg; exit 1 } }'
echo "netem=active rtt_avg_ms=$avg delay=100ms loss=1pct"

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
for _ in $(seq 1 60); do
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
  echo "cluster did not converge under netem" >&2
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

# The 5000-call cross-node case is excluded on purpose: at 100ms RTT it would
# take tens of minutes and add no new property over the same-node 5000 calls.
export CONNECTNATS_CLUSTER_URL='nats://127.0.0.1:14225,nats://127.0.0.1:14226,nats://127.0.0.1:14227'
export CONNECTNATS_REQUIRE_CLUSTER=1
export GOPROXY=off

# Hard gate: cluster health plus both pooled bursts. The tests first wait for
# the service to be reachable (bounded retry of one call while the fresh
# subject's interest crosses the route), then fire the burst without retrying
# it. So a green run pins the property that matters — once a call has reached
# the service, 200/512 concurrent calls must all complete — and a 503 during the
# burst is a real failure rather than the propagation window. The first publish
# itself is still not asserted; that boundary stays in the spec's limitations.
repeat=${NETEM_REPEAT:-1}
expected_per_run=3
total=0
for i in $(seq 1 "$repeat"); do
  echo "netem-run $i/$repeat"
  # Same guard as the cluster gate: the pass count proves the -run selection
  # was not empty, and a skip is a failure because it exercises no shaped path.
  TESTLOG="$RUNDIR/netem-test-$i.log"
  set +e
  go test -race -count=1 -timeout=15m -v \
    -run '^(TestClusterEndpoints|TestClusterPoolLowSubscriptionLimit|TestClusterPoolFootprintAcrossNodes)$' . >"$TESTLOG" 2>&1
  rc=$?
  set -e
  cat "$TESTLOG"
  if [ "$rc" -ne 0 ]; then
    echo "netem-gate: go test exited $rc on run $i" >&2
    exit "$rc"
  fi
  passes=$(grep -c '^--- PASS: ' "$TESTLOG" || true)
  skips=$(grep -c '^--- SKIP: ' "$TESTLOG" || true)
  if [ "$passes" -ne "$expected_per_run" ] || [ "$skips" -ne 0 ]; then
    echo "netem-gate: run $i saw $passes passing and $skips skipped test(s), want $expected_per_run passing and none skipped" >&2
    exit 1
  fi
  total=$((total + passes))
done

echo "netem-gate=ok passes=$total"
