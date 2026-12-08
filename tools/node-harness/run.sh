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
#   GEX_WASM_MAX_CODE_MB V8 committed wasm code cap in MiB (default 16384 on patched Node)
#   GEX_BIG64            1 (default) for 64 GiB memory64; 0 for 16 GiB
#   GEX_MEM64            1 (default) for memory64; 0 for 32-bit guest memory
#   GEX_GL_NATIVE        1 (default) to serve /dev/gex-gl via gex_node_gl.node
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
OS=$(uname -s)

BUILD=${GEX_HARNESS_BUILD:-${CARGO_TARGET_DIR:-$ROOT/target}/node-harness}
PATCHED_NODE=1
if [ -n "${GEX_NODE:-}" ]; then
    if [ ! -x "$GEX_NODE" ]; then
        echo "run.sh: GEX_NODE is not executable: '$GEX_NODE'" >&2
        exit 2
    fi
    NODE_BIN="$GEX_NODE"
elif [ -x "$BUILD/node/out/Release/node" ]; then
    NODE_BIN="$BUILD/node/out/Release/node"
else
    NODE_BIN=$(command -v node || true)
    if [ -z "$NODE_BIN" ]; then
        echo "run.sh: no node binary found (set GEX_NODE or build via build-deps.sh)" >&2
        exit 2
    fi
    PATCHED_NODE=0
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
    # Prevent macOS's allocator from keeping and zeroing freed large blocks
    # (such as dispatch tables across worker threads).
    export MallocLargeCache=${MallocLargeCache:-0}
    SHIM=${GEX_METALGLDRV_SHIM:-$BUILD/shim}
    if [ -d "$SHIM" ]; then
        export DYLD_LIBRARY_PATH="$SHIM${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
    fi
else
    # Linux: use the host's native Mesa (surfaceless EGL by default) and bound
    # glibc malloc arenas + mmap/trim thresholds so large fork-image buffers
    # return to the OS instead of staying retained in per-arena heaps across
    # hundreds of Node Worker threads.
    export EGL_PLATFORM="${EGL_PLATFORM:-surfaceless}"
    export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-4}"
    export GLIBC_TUNABLES="${GLIBC_TUNABLES:-glibc.malloc.arena_max=${MALLOC_ARENA_MAX}:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=1048576}"
    export GEX_WORKER_YOUNG_MB="${GEX_WORKER_YOUNG_MB:-1}"
    if [ -n "${GEX_MESA_LIB:-}" ]; then
        export LD_LIBRARY_PATH="$GEX_MESA_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
fi

WASM_MAX_CODE_FLAG=""
if [ "$PATCHED_NODE" = "1" ]; then
    WASM_MAX_CODE_MB=${GEX_WASM_MAX_CODE_MB:-16384}
    # Patched Node widens `wasm_max_committed_code_mb * MB` to `size_t`
    # (`0001-node-gex.patch`), unlocking > 4 GiB wasm code space for multi-process
    # Android boots. Reject empty, non-digits, leading zeros, and 7+ digits first.
    case "$WASM_MAX_CODE_MB" in
        ''|*[!0-9]*|0*|???????*)
            echo "run.sh: GEX_WASM_MAX_CODE_MB must be 1..131072: '$WASM_MAX_CODE_MB'" >&2
            exit 2
            ;;
    esac
    if [ "$WASM_MAX_CODE_MB" -gt 131072 ]; then
        echo "run.sh: GEX_WASM_MAX_CODE_MB must be 1..131072: '$WASM_MAX_CODE_MB'" >&2
        exit 2
    fi
    WASM_MAX_CODE_FLAG="--wasm-max-committed-code-mb=$WASM_MAX_CODE_MB"
elif [ -n "${GEX_WASM_MAX_CODE_MB:-}" ]; then
    # Unpatched V8 multiplies `wasm_max_committed_code_mb * MB` in 32-bit uint.
    case "$GEX_WASM_MAX_CODE_MB" in
        ''|*[!0-9]*|0*|?????*)
            echo "run.sh: GEX_WASM_MAX_CODE_MB must be 1..4095 on unpatched node: '$GEX_WASM_MAX_CODE_MB'" >&2
            exit 2
            ;;
    esac
    if [ "$GEX_WASM_MAX_CODE_MB" -gt 4095 ]; then
        echo "run.sh: GEX_WASM_MAX_CODE_MB must be 1..4095 on unpatched node: '$GEX_WASM_MAX_CODE_MB'" >&2
        exit 2
    fi
    WASM_MAX_CODE_FLAG="--wasm-max-committed-code-mb=$GEX_WASM_MAX_CODE_MB"
fi

WASM_INLINING_FLAG="--no-wasm-inlining"
if [ "${GEX_WASM_INLINING:-0}" = "1" ]; then
    WASM_INLINING_FLAG=""
fi

WASM_TIERING_FLAG=""
if [ -n "${GEX_WASM_TIERING_BUDGET:-}" ]; then
    case "$GEX_WASM_TIERING_BUDGET" in
        ''|*[!0-9]*|0*)
            echo "run.sh: GEX_WASM_TIERING_BUDGET must be a positive integer: '$GEX_WASM_TIERING_BUDGET'" >&2
            exit 2
            ;;
    esac
    WASM_TIERING_FLAG="--wasm-tiering-budget=$GEX_WASM_TIERING_BUDGET"
fi

WASM_TASKS_FLAG=""
if [ -n "${GEX_WASM_COMPILATION_TASKS:-}" ]; then
    case "$GEX_WASM_COMPILATION_TASKS" in
        ''|*[!0-9]*|0*)
            echo "run.sh: GEX_WASM_COMPILATION_TASKS must be a positive integer: '$GEX_WASM_COMPILATION_TASKS'" >&2
            exit 2
            ;;
    esac
    WASM_TASKS_FLAG="--wasm-num-compilation-tasks=$GEX_WASM_COMPILATION_TASKS"
fi

USE_WASM_CACHE=0
if [ -n "${NODE_COMPILE_CACHE:-${GEX_WASM_CACHE_DIR:-}}" ]; then
    export NODE_COMPILE_CACHE="${NODE_COMPILE_CACHE:-$GEX_WASM_CACHE_DIR}"
    mkdir -p "$NODE_COMPILE_CACHE"
    USE_WASM_CACHE=1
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

if [ "$USE_WASM_CACHE" = "1" ]; then
    exec "$NODE_BIN" --expose-gc ${WASM_MAX_CODE_FLAG:+"$WASM_MAX_CODE_FLAG"} \
        ${WASM_INLINING_FLAG:+"$WASM_INLINING_FLAG"} \
        ${WASM_TIERING_FLAG:+"$WASM_TIERING_FLAG"} \
        ${WASM_TASKS_FLAG:+"$WASM_TASKS_FLAG"} \
        --import "$HERE/wasm-cache-preload.mjs" --no-liftoff --no-wasm-lazy-compilation \
        "$ROOT/hosts/browser/js/run-node.mjs" "$@"
fi
exec "$NODE_BIN" --expose-gc ${WASM_MAX_CODE_FLAG:+"$WASM_MAX_CODE_FLAG"} \
    ${WASM_INLINING_FLAG:+"$WASM_INLINING_FLAG"} \
    ${WASM_TIERING_FLAG:+"$WASM_TIERING_FLAG"} \
    ${WASM_TASKS_FLAG:+"$WASM_TASKS_FLAG"} \
    "$ROOT/hosts/browser/js/run-node.mjs" "$@"
