// node --import ./wasm-cache-preload.mjs ...: route byte-compiled wasm
// (`new WebAssembly.Module(bytes)`, `WebAssembly.compile(bytes)` and
// `WebAssembly.instantiate(bytes)`) at or above GEX_WASM_CACHE_MIN bytes
// (default 64 KiB) through the gex fork's module.compileWasmCached, so an
// unmodified program (gex's browser runtime under run-node.mjs) gets the
// persistent compile cache. Cache directory: NODE_COMPILE_CACHE, else
// GEX_WASM_CACHE_DIR, else ../cache/wasm-compile-cache beside this file.
// Workers inherit --import through execArgv, so each one installs it too.
// GEX_WASM_CACHE_LOG=1 prints one line per routed module to stderr.
import module from 'node:module';
import { join } from 'node:path';

if (typeof module.compileWasmCached === 'function' && !globalThis.__gexWasmCache) {
  globalThis.__gexWasmCache = { hit: 0, miss: 0, ms: 0 };
  const stats = globalThis.__gexWasmCache;
  const dir = process.env.NODE_COMPILE_CACHE || process.env.GEX_WASM_CACHE_DIR ||
    join(import.meta.dirname, '..', 'cache', 'wasm-compile-cache');
  module.enableCompileCache(dir);
  const min = Number(process.env.GEX_WASM_CACHE_MIN ?? 65536);
  const log = process.env.GEX_WASM_CACHE_LOG === '1';
  const Orig = WebAssembly.Module;
  const isBytes = (b) => b instanceof ArrayBuffer || (typeof SharedArrayBuffer !== 'undefined' && b instanceof SharedArrayBuffer) ||
    ArrayBuffer.isView(b);
  const size = (b) => b.byteLength;
  const cached = (bytes, options) => {
    const t0 = performance.now();
    // compileWasmCached compiles a miss with the global WebAssembly.Module: hand it the real one.
    WebAssembly.Module = Orig;
    let m;
    try { m = module.compileWasmCached(bytes, options ?? {}); } finally { WebAssembly.Module = Module; }
    const ms = performance.now() - t0;
    const r = module.compileWasmCached.lastResult;
    stats[r === 'hit' ? 'hit' : 'miss']++;
    stats.ms += ms;
    if (log) process.stderr.write(`[wasm-cache] ${r} ${(size(bytes) / 2 ** 20).toFixed(1)} MiB ${ms.toFixed(1)} ms\n`);
    module.flushCompileCache();
    return m;
  };
  function Module(bytes, options) {
    if (!new.target) return new Orig(bytes, options); // let Orig throw the TypeError
    if (isBytes(bytes) && size(bytes) >= min) return cached(bytes, options);
    return new Orig(bytes, options);
  }
  Module.prototype = Orig.prototype;
  Object.setPrototypeOf(Module, Orig);
  for (const k of ['exports', 'imports', 'customSections']) Module[k] = Orig[k];
  WebAssembly.Module = Module;
  const origCompile = WebAssembly.compile;
  WebAssembly.compile = async (bytes, options) =>
    (isBytes(bytes) && size(bytes) >= min) ? cached(bytes, options) : origCompile(bytes, options);
  const origInstantiate = WebAssembly.instantiate;
  WebAssembly.instantiate = async (src, imports, options) => {
    if (isBytes(src) && size(src) >= min) {
      const m = cached(src, options);
      return { module: m, instance: await origInstantiate(m, imports) };
    }
    return origInstantiate(src, imports, options);
  };
  process.on('exit', () => {
    if (log || process.env.GEX_WASM_CACHE_SUMMARY === '1') {
      process.stderr.write(`[wasm-cache] ${process.threadId ? `worker ${process.threadId}` : 'main'}: ${stats.hit} hit, ${stats.miss} miss, ${stats.ms.toFixed(0)} ms in compile/load\n`);
    }
  });
}
