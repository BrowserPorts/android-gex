#!/bin/sh
# Build the Node + JSPI + host GPU harness components into GEX_HARNESS_BUILD.
#
# Targets:
#   addon    Build `gex_node_gl.node` (gex-gl + gex-gfxstream N-API addon).
#   shim     (macOS) Build patched metalgldrv + libgles_shim / libEGL / libGLESv2.
#   node     Build patched Node (V8 64 GiB memory64 + compileWasmCached).
#   wasm     Build AArch64 gex_browser.m64.shared.wasm, gex_kernel.m64.wasm,
#            and seed.m64.shared.wasm (GEX_BIG64=1 by default).
#   all      Build everything appropriate for this host OS (default).
#
# On macOS, GPU acceleration uses bomberfish/metalgldrv (GL 4.6 on Metal) with
# gles_shim.c. On Linux, `gex_node_gl.node` links directly against the host's
# Mesa (libEGL.so.1 / libGLESv2.so.2, surfaceless EGL).
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
OS=$(uname -s)

BUILD=${GEX_HARNESS_BUILD:-${CARGO_TARGET_DIR:-$ROOT/target}/node-harness}
JOBS=${GEX_HARNESS_JOBS:-4}
TARGET=${1:-all}

mkdir -p "$BUILD"

build_addon() {
    echo "=== building gex-node-gl ($OS) ==="
    TDIR=${CARGO_TARGET_DIR:-$BUILD/cargo-target}
    PROFILE=${GEX_HARNESS_PROFILE:-release}
    PFLAG=""
    [ "$PROFILE" = "release" ] && PFLAG="--release"
    EXTRA_RF=""
    if [ "$OS" = "Darwin" ]; then
        MESA_LIB=${GEX_MESA_PREFIX:-/opt/homebrew}/lib
        EXTRA_RF="-L $MESA_LIB"
    fi
    (cd "$ROOT" && CARGO_TARGET_DIR="$TDIR" RUSTFLAGS="${RUSTFLAGS:-} $EXTRA_RF" \
        cargo build -j "$JOBS" $PFLAG -p gex-node-gl)
    case "$OS" in
        Darwin) LIB="$TDIR/$PROFILE/libgex_node_gl.dylib" ;;
        *)      LIB="$TDIR/$PROFILE/libgex_node_gl.so" ;;
    esac
    cp "$LIB" "$BUILD/gex_node_gl.node"
    echo "installed: $BUILD/gex_node_gl.node"
}

build_shim() {
    if [ "$OS" != "Darwin" ]; then
        echo "=== skipping metalgldrv shim on $OS (uses native Mesa) ==="
        return 0
    fi
    echo "=== building patched metalgldrv + gles_shim (macOS Metal) ==="
    SRC="$BUILD/metalgldrv"
    MGL="$BUILD/build-mgl"
    SHIM="$BUILD/shim"
    if [ ! -d "$SRC/.git" ]; then
        git clone https://github.com/bomberfish/metalgldrv.git "$SRC"
        (cd "$SRC" && git checkout d012bd0 && git apply "$HERE/patches/metalgldrv-gex-eglimage.patch")
    fi
    cmake -G Ninja -S "$SRC" -B "$MGL" -DCMAKE_BUILD_TYPE=Release
    ninja -C "$MGL" -j "$JOBS"
    mkdir -p "$SHIM"
    clang -O2 -fvisibility=hidden -dynamiclib -o "$SHIM/libgles_shim.dylib" \
        "$HERE/gles_shim.c" -I"$SRC/include" \
        -install_name @rpath/libgles_shim.dylib \
        -Wl,-reexport_library,"$MGL/libmetalgldrv.dylib" -Wl,-rpath,"$MGL"
    printf '\n' > "$SHIM/empty.c"
    for n in libEGL.1 libGLESv2.2; do
        clang -dynamiclib -o "$SHIM/$n.dylib" "$SHIM/empty.c" \
            -install_name "@rpath/$n.dylib" \
            -Wl,-reexport_library,"$SHIM/libgles_shim.dylib" \
            -Wl,-rpath,"$SHIM" -Wl,-rpath,"$MGL"
    done
    rm -f "$SHIM/empty.c"
    echo "installed: $SHIM"
}

build_node() {
    echo "=== building patched Node (V8 64 GiB memory64 + compileWasmCached) ==="
    NSRC="$BUILD/node"
    if [ ! -d "$NSRC/.git" ]; then
        git clone --depth 50 https://github.com/nodejs/node.git "$NSRC"
    fi
    if ! (cd "$NSRC" && git apply --reverse --check "$HERE/patches/0001-node-gex.patch" 2>/dev/null); then
        (cd "$NSRC" && git checkout -- deps/v8/src/wasm/wasm-limits.h deps/v8/src/wasm/wasm-code-manager.cc deps/v8/include/v8-internal.h deps/v8/src/codegen/x64/macro-assembler-x64.cc lib/module.js 2>/dev/null || true)
        (cd "$NSRC" && git apply "$HERE/patches/0001-node-gex.patch")
    fi
    (cd "$NSRC" && python3 configure.py --ninja && ninja -C out/Release -j "$JOBS" node)
    echo "installed: $NSRC/out/Release/node"
}

build_wasm() {
    echo "=== building AArch64 memory64 browser shim + global kernel ==="
    TDIR=${CARGO_TARGET_DIR:-$BUILD/cargo-target}
    (cd "$ROOT" && GEX_MEM64=1 GEX_MEM64_ONLY="${GEX_MEM64_ONLY:-1}" GEX_BIG64="${GEX_BIG64:-1}" \
        CARGO_TARGET_DIR="$TDIR" sh hosts/browser/build.sh)
}

case "$TARGET" in
    addon) build_addon ;;
    shim)  build_shim ;;
    node)  build_node ;;
    wasm)  build_wasm ;;
    all)
        build_addon
        build_shim
        build_node
        build_wasm
        ;;
    *)
        echo "usage: $0 [addon|shim|node|wasm|all]" >&2
        exit 2
        ;;
esac
