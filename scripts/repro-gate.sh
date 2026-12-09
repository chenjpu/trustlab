#!/usr/bin/env bash
# Gate: rebuild the same tracked working tree twice at two different paths and
# compare the binaries. -trimpath removes the build path and -buildvcs=false
# removes VCS stamping, so a mismatch means the build is not deterministic under
# these flags on this toolchain.
#
# The copies are made from the tracked working-tree bytes, not from git archive
# HEAD: that is exactly what the source anchor covers, and it keeps the gate
# honest when the tree has uncommitted changes.
set -euo pipefail

if [ -d /usr/local/go/bin ]; then
  export PATH=/usr/local/go/bin:$PATH
fi
export CGO_ENABLED=${CGO_ENABLED:-1}
export GOMODCACHE=${GOMODCACHE:-$(go env GOMODCACHE)}

REPO=$(git rev-parse --show-toplevel)
cd "$REPO"

ROOT=$(mktemp -d /tmp/trustlab-repro.XXXXXX)
cleanup() { rm -rf "$ROOT"; }
trap cleanup EXIT INT TERM

echo "commit=$(git rev-parse HEAD)"
go version

mkdir -p "$ROOT/a" "$ROOT/b"
copy_tree() {
  local dest=$1
  git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$dest"
}
copy_tree "$ROOT/a"
copy_tree "$ROOT/b"

build() {
  local dir=$1
  ( cd "$dir" && go test -c -trimpath -buildvcs=false -o connectnats.test . )
  # example/ is its own module with `replace github.com/chenjpu/connectnats => ../`,
  # so it must be built from inside the copy: `./example/server` is not a package of
  # the root module and the replace has to resolve to this copy, not the original.
  ( cd "$dir/example" && go build -trimpath -buildvcs=false -o ../example-server ./server )
}

build "$ROOT/a"
build "$ROOT/b"

for artifact in connectnats.test example-server; do
  a=$(sha256sum "$ROOT/a/$artifact" | cut -d' ' -f1)
  b=$(sha256sum "$ROOT/b/$artifact" | cut -d' ' -f1)
  echo "$artifact a=$a b=$b"
  if [ "$a" != "$b" ]; then
    echo "repro-gate: $artifact differs between two independent builds" >&2
    exit 1
  fi
done
echo "repro-gate=ok"
