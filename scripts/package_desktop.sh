#!/usr/bin/env bash
# package_desktop.sh — Stage 3 line 49: package desktop targets (Linux side).
#
# Builds the static Linux x64 (musl) ReleaseSafe binary and produces:
#   <DIST_DIR>/carl-<ver>-linux-x64-musl.tar.gz   (+ .sha256)
#   <DIST_DIR>/carl-<ver>-linux-x64               (raw ELF, input for the
#                                                   Windows x64 zip packager)
#   <DIST_DIR>/build-info.json                     (provenance: git rev, zig
#                                                   version, target, sha256, size)
#
# Run inside WSL/Linux from the repo root (or anywhere; it cd's to its parent).
# Env: ZIG (zig binary), DIST_DIR (output dir), GIT_REV (optional).
set -euo pipefail
cd "$(dirname "$0")/.."

ZIG="${ZIG:-}"
if [ -z "$ZIG" ]; then
  for c in /root/tools/zig-x86_64-linux-0.16.0/zig "$(command -v zig || true)"; do
    [ -n "$c" ] && [ -x "$c" ] && ZIG="$c" && break
  done
fi
[ -n "$ZIG" ] || { echo "error: zig not found (set ZIG=...)" >&2; exit 1; }

REPO="/mnt/c/Users/User/carl-fleet"
DIST_DIR="${DIST_DIR:-$REPO/dist}"
mkdir -p "$DIST_DIR"

echo "== package_desktop: building x86_64-linux-musl ReleaseSafe =="
"$ZIG" build -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl
BIN="zig-out/bin/carl"
file "$BIN"
VER="$("$BIN" --version | awk '{print $2}')"
[ -n "$VER" ] || { echo "error: could not read carl version" >&2; exit 1; }

# sanity: --help must work from the fresh artifact
"$BIN" --help >/dev/null

SHA="$(sha256sum "$BIN" | awk '{print $1}')"
SIZE="$(stat -c %s "$BIN")"
TAR="$DIST_DIR/carl-$VER-linux-x64-musl.tar.gz"
tar -czf "$TAR" -C zig-out/bin carl
sha256sum "$TAR" | awk '{print $1}' > "$TAR.sha256"
cp -f "$BIN" "$DIST_DIR/carl-$VER-linux-x64"
sha256sum "$DIST_DIR/carl-$VER-linux-x64" | awk '{print $1}' > "$DIST_DIR/carl-$VER-linux-x64.sha256"

GIT_REV="${GIT_REV:-unknown}"
ZIGV="$("$ZIG" version)"
cat > "$DIST_DIR/build-info.json" <<EOF
{
  "version": "$VER",
  "git_rev": "$GIT_REV",
  "zig_version": "$ZIGV",
  "target": "x86_64-linux-musl",
  "optimize": "ReleaseSafe",
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "binary_sha256": "$SHA",
  "binary_size": $SIZE,
  "tarball": "$(basename "$TAR")",
  "tarball_sha256": "$(cat "$TAR.sha256")"
}
EOF

echo "== package_desktop: artifacts =="
ls -la "$DIST_DIR"
cat "$DIST_DIR/build-info.json"
echo "PACKAGE_DESKTOP_OK"
