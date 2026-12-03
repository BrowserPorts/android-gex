#!/bin/sh
# Run an AArch64 guest under the Node + JSPI + host GPU harness.
#
#   macOS:  patched metalgldrv + gles_shim (OpenGL ES 3.0 -> GL 4.6 -> Metal)
#   Linux:  host Mesa (libEGL.so.1 / libGLESv2.so.2, surfaceless EGL)
#
# Environment:
#   GEX_NODE             Path to patched Node binary (64 GiB memory64 + cache)
#   GEX_GL_ADDON         Path to built `gex_node_gl.node`
#   GEX_METALGLDRV_SHIM  (macOS) Directory containing libEGL.1.dylib / libGLESv2.2.dylib
#   GEX_MESA_LIB         (Linux, optional) Extra library directory for Mesa
#   GEX_WASM_CACHE_DIR   Persistent V8 TurboFan wasm compile cache directory
#   GEX_BIG64            1 (default) for 64 GiB memory64; 0 for 16 GiB
#   GEX_MEM64            1 (default) for memory64; 0 for 32-bit guest memory
#   GEX_GL_NATIVE        1 (default) to serve /dev/gex-gl via gex_node_gl.node
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
OS=$(uname -s)

BUILD=${GEX_HARNESS_BUILD:-${CARGO_TARGET_DIR:-$ROOT/target}/node-harness}
NODE_BIN=${GEX_NODE:-$BUILD/node/out/Release/node}
if [ ! -x "$NODE_BIN" ]; then
    NODE_BIN=$(command -v node)
fi

export GEX_SHARED=${GEX_SHARED:-1}
export GEX_MEM64=${GEX_MEM64:-1}
export GEX_BIG64=${GEX_BIG64:-1}
export GEX_GL_NATIVE=${GEX_GL_NATIVE:-1}
export GEX_ACCESS_CHECKS=${GEX_ACCESS_CHECKS:-1}

if [ -z "${GEX_GL_ADDON:-}" ]; then
    for cand in \
        "$BUILD/gex_node_gl.node" \
        "${CARGO_TARGET_DIR:-$ROOT/target}/release/gex_node_gl.node" \
        "${CARGO_TARGET_DIR:-$ROOT/target}/debug/gex_node_gl.node"; do
        if [ -f "$cand" ]; then
            export GEX_GL_ADDON="$cand"
            break
        fi
    done
fi

if [ "$OS" = "Darwin" ]; then
    SHIM=${GEX_METALGLDRV_SHIM:-$BUILD/shim}
    if [ -d "$SHIM" ]; then
        export DYLD_LIBRARY_PATH="$SHIM${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
    fi
else
    # Linux: use the host's native Mesa (surfaceless EGL by default).
    export EGL_PLATFORM=${EGL_PLATFORM:-surfaceless}
    if [ -n "${GEX_MESA_LIB:-}" ]; then
        export LD_LIBRARY_PATH="$GEX_MESA_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
fi

NODE_FLAGS=""
if [ -n "${NODE_COMPILE_CACHE:-${GEX_WASM_CACHE_DIR:-}}" ]; then
    export NODE_COMPILE_CACHE="${NODE_COMPILE_CACHE:-$GEX_WASM_CACHE_DIR}"
    mkdir -p "$NODE_COMPILE_CACHE"
    NODE_FLAGS="--import $HERE/wasm-cache-preload.mjs --no-liftoff --no-wasm-lazy-compilation"
fi

SEED_WASM="$ROOT/runtime/files/out/gex/seed"
[ "$GEX_MEM64" = "1" ] && SEED_WASM="${SEED_WASM}.m64"
[ "$GEX_SHARED" = "1" ] && SEED_WASM="${SEED_WASM}.shared"
SEED_WASM="${SEED_WASM}.wasm"

# If the caller passed a guest ELF directly (without a leading seed .wasm),
# insert the matching seed module right before the first positional argument
# so run-node.mjs flags (`--file`, `--argv0`, `--env`, etc.) stay ahead of it.
PRE_COUNT=0
INSERT_SEED=0
SKIP_NEXT=0
for arg in "$@"; do
    if [ "$SKIP_NEXT" = "1" ]; then
        PRE_COUNT=$((PRE_COUNT + 1))
        SKIP_NEXT=0
        continue
    fi
    case "$arg" in
        --file|--dir|--root|--sysroot|--bootconfig|--bind-dir|--busybox|--argv0|--cwd|--env)
            PRE_COUNT=$((PRE_COUNT + 1))
            SKIP_NEXT=1
            ;;
        -*)
            PRE_COUNT=$((PRE_COUNT + 1))
            ;;
        *.wasm)
            break
            ;;
        *)
            INSERT_SEED=1
            break
            ;;
    esac
done

if [ "$INSERT_SEED" = "1" ]; then
    i=0
    n=$#
    while [ "$i" -lt "$n" ]; do
        if [ "$i" -eq "$PRE_COUNT" ]; then
            set -- "$@" "$SEED_WASM"
        fi
        set -- "$@" "$1"
        shift
        i=$((i + 1))
    done
fi

# shellcheck disable=SC2086
exec "$NODE_BIN" $NODE_FLAGS "$ROOT/hosts/browser/js/run-node.mjs" "$@"
