#!/usr/bin/env bash
# Gate: run the cluster tests inside a private network namespace whose loopback
# is shaped with tc netem (100ms delay, 1% loss). This is an emulation of RTT
# and loss on one host, not a WAN or an asymmetric partition.
#
# unshare -r needs unprivileged user namespaces, which this Ubuntu WSL provides.
# If it is unavailable the gate fails instead of skipping: a green run must mean
# the shaped path actually ran.
set -euo pipefail

if [ -d /usr/local/go/bin ]; then
  export PATH=/usr/local/go/bin:$PATH
fi
export CGO_ENABLED=${CGO_ENABLED:-1}
export GOMODCACHE=${GOMODCACHE:-$(go env GOMODCACHE)}

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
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

if ! unshare -rn true 2>/dev/null; then
  echo "netem-gate: unshare -rn is unavailable; cannot build a private network namespace" >&2
  exit 1
fi
exec unshare -rn bash "$SCRIPT_DIR/netem-inner.sh"
