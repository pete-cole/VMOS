#!/usr/bin/env bash
# Build tools/wgpeer against the reference WireGuard implementation, for tests/test_wg_interop.py.
#   tools/wgpeer/build.sh OUTDIR [CHECKOUT]
# CHECKOUT is an existing clone of github.com/WireGuard/wireguard-go (a copy is made, the clone is not changed); without it the pinned commit below is fetched from GitHub.
# Where the Go module proxy cannot be reached, the modules wireguard-go needs are taken straight from their GitHub mirrors (golang/crypto, net, sys), and the ones
# only needed for Windows, the userspace network stack and the rate limiter are replaced by empty stubs: this program uses none of their code.
set -euo pipefail
OUT=$(realpath -m "${1:?output directory}")
SRC=${2:-}
PIN=b3bc704ef0ee21a36298601a9e1e5ff90377ac52
HERE=$(cd "$(dirname "$0")" && pwd)
command -v go >/dev/null || { echo "no go" >&2; exit 3; }
mkdir -p "$OUT"
W=$OUT/src
rm -rf "$W"
if [ -n "$SRC" ]; then
    cp -r "$SRC" "$W"
else
    git init -q "$W"
    git -C "$W" fetch -q --depth 1 https://github.com/WireGuard/wireguard-go "$PIN"
    git -C "$W" checkout -q FETCH_HEAD
fi
mkdir -p "$W/cmd/wgpeer"
cp "$HERE/main.go" "$W/cmd/wgpeer/main.go"
cp "$HERE/hook.go" "$W/device/zz_wgpeer_hook.go"
cd "$W"
export GOFLAGS=-mod=mod GOSUMDB=off
if ! GOPROXY=https://proxy.golang.org go list -m all >/dev/null 2>&1; then
    export GOPROXY=direct
    for m in wintun gvisor btree xtime; do mkdir -p "$OUT/stubs/$m"; done
    stub() { printf 'module %s\n\ngo 1.20\n' "$2" > "$OUT/stubs/$1/go.mod"; }
    stub wintun golang.zx2c4.com/wintun; stub gvisor gvisor.dev/gvisor; stub btree github.com/google/btree; stub xtime golang.org/x/time
    go mod edit \
        -replace golang.org/x/crypto=github.com/golang/crypto@v0.37.0 -replace golang.org/x/net=github.com/golang/net@v0.39.0 -replace golang.org/x/sys=github.com/golang/sys@v0.32.0 \
        -replace golang.zx2c4.com/wintun="$OUT/stubs/wintun" -replace gvisor.dev/gvisor="$OUT/stubs/gvisor" -replace github.com/google/btree="$OUT/stubs/btree" -replace golang.org/x/time="$OUT/stubs/xtime"
fi
go build -o "$OUT/wgpeer" ./cmd/wgpeer
echo "$OUT/wgpeer"
