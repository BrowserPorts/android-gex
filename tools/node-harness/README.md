# Node + JSPI + Host GPU Harness

Runs gex's browser/wasm host (`hosts/browser` + `hosts/kernel`) directly under
Node.js with JSPI, 64 GiB `memory64`, a persistent V8 TurboFan wasm compile
cache, and native host OpenGL ES:

- **macOS:** patched [metalgldrv](https://github.com/bomberfish/metalgldrv) +
  `gles_shim.c` (OpenGL ES 3.0 over GL 4.6 on Metal).
- **Linux:** the host's native Mesa (`libEGL.so.1` / `libGLESv2.so.2`,
  surfaceless EGL).

## Components

- `patches/0001-node-gex.patch` — lifts V8's `memory64` ceiling from 16 GiB to
  64 GiB (`V8_GEX_MAX_MEM64_PAGES`), widens `wasm_max_committed_code_mb` above
  4 GiB, raises `kWasmCodePointerTableReservationSize` from 128 MiB to 512 MiB
  (33.5M process-wide entries), discards freed Wasm code pages via
  `DiscardSystemPages` on Linux so `WasmCodeManager::Decommit` does not split
  code VMAs up to `vm.max_map_count`, and adds `module.compileWasmCached(bytes)`
  on top of Node's wasm compile cache (PR #66191).
- `patches/metalgldrv-gex-eglimage.patch` — adds cross-share-group `EGLImage`
  and `eglWaitSyncKHR` / `eglGetSyncAttribKHR` to `metalgldrv`.
- `gles_shim.c` — OpenGL ES 3.0 face over `metalgldrv`'s desktop GL 4.6
  compatibility contexts (`libEGL.1.dylib` / `libGLESv2.2.dylib`).
- `wasm-cache-preload.mjs` — `--import` hook routing `WebAssembly.Module` /
  `compile` / `instantiate` through `module.compileWasmCached`.
- `crates/gex-node-gl` — zero-dependency Rust Node-API addon serving both
  `/dev/gex-gl` (`serveGl` in `hosts/browser/js/gl-bridge.mjs`) and
  `gex-gfxstream` pipes directly on the host GPU.

## Usage

```sh
# Build what this host needs into an offloaded build directory:
GEX_HARNESS_BUILD=/path/to/harness-build sh tools/node-harness/build-deps.sh all

# Run an AArch64 guest with 64 GiB memory64, wasm cache, and host GPU:
GEX_HARNESS_BUILD=/path/to/harness-build \
  GEX_WASM_CACHE_DIR=/path/to/wasm-cache \
  sh tools/node-harness/run.sh path/to/guest-binary [args...]
```

On macOS, point `GEX_METALGLDRV_SHIM` at the directory containing
`libEGL.1.dylib` and `libGLESv2.2.dylib` if built elsewhere. On Linux, leave
`GEX_METALGLDRV_SHIM` unset; `run.sh` selects `EGL_PLATFORM=surfaceless` and
uses the system Mesa libraries (or `GEX_MESA_LIB` if set).
