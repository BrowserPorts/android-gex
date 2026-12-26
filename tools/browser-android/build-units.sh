#!/usr/bin/env bash
# Build browser-matching AArch64 memory64 (16 GiB, GEX_NULL_GUARD=1, unguarded
# cgen flavor matching mode=1|4) native function-tier AOT units for fixed-base
# Android 17 binaries via `gexc cgen-image --elf --mem64`.
#
# Usage:
#   tools/browser-android/build-units.sh [--sysroot DIR] [--out DIR] [--jobs N] [binary ...]
#
# Default binaries (fixed deterministic bases with zero ASLR):
#   linker64 (INTERP_BASE=0x4a00000), toybox, sh, dalvikvm64, init (PIE_BASE=0x1000000)
#
# Then serve them in Chrome 159:
#   node tools/browser-android/serve.mjs --cgen-dir <OUT> --elf-units linker64,toybox,sh,dalvikvm64,init
set -euo pipefail

SYSROOT="${GEX_ANDROID_SYSROOT:-/Volumes/GexBuild/android-oracle/root}"
OUT="${GEX_CGEN_DIR:-/Volumes/GexBuild/android17-cgen-units}"
GEXC="${GEXC:-/Volumes/GexBuild/gex-test-target/release/gexc}"
JOBS="${GEX_ELF_UNITS_JOBS:-6}"
BINARIES=()

while [ $# -gt 0 ]; do
  case "$1" in
    --sysroot) SYSROOT="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --gexc) GEXC="$2"; shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) BINARIES+=("$1"); shift ;;
  esac
done

if [ ${#BINARIES[@]} -eq 0 ]; then
  BINARIES=(
    "/system/bin/linker64:0x4a00000"
    "/system/bin/toybox:0x1000000"
    "/system/bin/sh:0x1000000"
    "/apex/com.android.art/bin/dalvikvm64:0x1000000"
    "/system/bin/init:0x1000000"
  )
fi

if [ ! -x "$GEXC" ]; then
  echo "build-units: missing gexc at $GEXC (build with: cargo build -p gexc --release)" >&2
  exit 1
fi

if [ -z "${GEX_CLANG:-}" ] && [ -x /opt/homebrew/opt/llvm/bin/clang ]; then
  export GEX_CLANG=/opt/homebrew/opt/llvm/bin/clang
fi
if [ -z "${GEX_WASM_LD:-}" ] && [ -x /opt/homebrew/bin/wasm-ld ]; then
  export GEX_WASM_LD=/opt/homebrew/bin/wasm-ld
fi

mkdir -p "$OUT"
export GEX_CGEN_CACHE="$OUT"
export GEX_NULL_GUARD=1
export GEX_BIG64=0
unset GEX_CGEN_GUARD

resolve_guest() {
  python3 - "$SYSROOT" "$1" <<'PY'
import os, sys
root, gp = sys.argv[1], sys.argv[2]
p = root + gp
while os.path.islink(p):
    t = os.readlink(p)
    p = root + t if t.startswith("/") else os.path.join(os.path.dirname(p), t)
print(p)
PY
}

for spec in "${BINARIES[@]}"; do
  guest_path="${spec%%:*}"
  base="${spec#*:}"
  if [ "$base" = "$guest_path" ]; then
    base="0x1000000"
  fi
  host_path="$(resolve_guest "$guest_path")"
  if [ ! -f "$host_path" ]; then
    echo "build-units: skipping missing $guest_path ($host_path)" >&2
    continue
  fi
  echo "=== Building AOT unit: $guest_path @ $base ==="
  "$GEXC" cgen-image --elf "$host_path" --base "$base" --mem64 --jobs "$JOBS"
done

echo "=== Built units in $OUT ==="
ls -lh "$OUT"/*/c.wasm 2>/dev/null || true
