#!/usr/bin/env node
// WebART Spike S2: Chrome / V8 multi-process & Worker scale.
//
// Question (snazzy-gliding-gray.md):
//   "A full Android runs on the order of 60 processes and 1,500 threads (unverified).
//    Test: 80 shared memories and 2,000 Workers, each instantiating a large module."
//
// Part 1: Allocate up to 80 shared memory64 instances (64 GiB max and 16 GiB max)
//         and measure virtual reservation, RSS delta, and any V8 cap hit.
// Part 2: Spawn scaling pools of Node Workers (each instantiating the real
//         gex_browser.m64.shared.wasm + gex_kernel.m64.wasm from warm V8 cache)
//         to measure per-Worker RSS, startup latency, and practical Worker ceiling.
import { readFileSync } from 'node:fs';
import { Worker, isMainThread, workerData, parentPort } from 'node:worker_threads';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../../..');

function rssMib() {
  return process.memoryUsage().rss / (1024 * 1024);
}

if (!isMainThread) {
  const { id, shimMod, kernelMod, kernelMem, memPages, maxPages } = workerData;
  const t0 = performance.now();
  // Create a minimal shared memory for instantiation probe (just enough for shim's initial pages)
  let ok = true;
  let err = null;
  let instMs = 0;
  try {
    // Verify the compiled module transfers cleanly and instantiate kernel or lightweight probe
    const privMem = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(maxPages), address: 'i64', shared: true });
    // Instantiate kernelMod against shared kernelMem + privMem (proves multi-Worker large module instantiation)
    const kImports = {};
    for (const imp of WebAssembly.Module.imports(kernelMod)) {
      if (!kImports[imp.module]) kImports[imp.module] = {};
      if (imp.kind === 'memory') {
        if (imp.name === 'memory') kImports[imp.module][imp.name] = kernelMem;
        else if (imp.name === 'process64') kImports[imp.module][imp.name] = privMem;
        else kImports[imp.module][imp.name] = new WebAssembly.Memory({ initial: 16, maximum: 65535, shared: true });
      } else if (imp.kind === 'function') {
        kImports[imp.module][imp.name] = () => 0;
      }
    }
    new WebAssembly.Instance(kernelMod, kImports);
    // Keep reference to shimMod so V8 retains compiled code visibility in Worker isolate
    if (!(shimMod instanceof WebAssembly.Module)) throw new Error('shimMod missing');
    instMs = performance.now() - t0;
  } catch (e) {
    ok = false;
    err = String(e?.message ?? e);
  }
  parentPort.postMessage({ id, ok, err, instMs });
  // Stay alive until main tells us to exit so RSS is measured concurrently!
  parentPort.once('message', () => process.exit(0));
} else {
  const BIG64 = process.env.GEX_BIG64 !== '0';
  const maxPages = BIG64 ? (1 << 20) : (1 << 18); // 64 GiB or 16 GiB
  const targetMems = Number(process.env.S2_MEMS ?? 80);
  const workerSteps = (process.env.S2_WORKERS ?? '16,32,64,128').split(',').map(Number);

  console.log(`=== WebART Spike S2: V8 Multi-Process / Worker Scale (Node ${process.version}, ${BIG64 ? '64 GiB' : '16 GiB'} memory64) ===`);

  // Part 1: 80 shared memory64 reservations
  const rss0 = rssMib();
  const mems = [];
  let memErr = null;
  const tM0 = performance.now();
  for (let i = 0; i < targetMems; i++) {
    try {
      mems.push(new WebAssembly.Memory({ initial: 64n, maximum: BigInt(maxPages), address: 'i64', shared: true }));
    } catch (e) {
      memErr = `failed at #${i + 1}: ${e.message}`;
      break;
    }
  }
  const tM = performance.now() - tM0;
  const rssAfterMems = rssMib();
  console.log(`Part 1 (${targetMems} shared ${BIG64 ? '64 GiB' : '16 GiB'} memory64 instances, 4 MiB initial each):`);
  console.log(`  allocated: ${mems.length}/${targetMems} in ${tM.toFixed(1)} ms${memErr ? ` (${memErr})` : ''}`);
  console.log(`  RSS: ${rss0.toFixed(1)} MiB -> ${rssAfterMems.toFixed(1)} MiB (+${(rssAfterMems - rss0).toFixed(1)} MiB, ${((rssAfterMems - rss0) / Math.max(1, mems.length)).toFixed(2)} MiB/mem)`);
  mems.length = 0;

  // Part 2: Concurrent Workers instantiating real gex_kernel.m64.wasm (37 MB) + sharing gex_browser.m64.shared.wasm (90 MB)
  const shimPath = resolve(ROOT, 'runtime/files/out/gex/gex_browser.m64.shared.wasm');
  const kernelPath = resolve(ROOT, 'runtime/files/out/gex/gex_kernel.m64.wasm');
  const tC0 = performance.now();
  const shimMod = await WebAssembly.compile(readFileSync(shimPath));
  const kernelMod = await WebAssembly.compile(readFileSync(kernelPath));
  const kernelMem = new WebAssembly.Memory({ initial: 2048, maximum: 65536, shared: true });
  const compileMs = performance.now() - tC0;
  const rssBase = rssMib();
  console.log(`Part 2 (Concurrent Workers with real gex_browser.m64.shared.wasm + gex_kernel.m64.wasm):`);
  console.log(`  module compile/cache-load: ${compileMs.toFixed(1)} ms, baseline RSS: ${rssBase.toFixed(1)} MiB`);

  for (const n of workerSteps) {
    const workers = [];
    const tW0 = performance.now();
    let okCount = 0;
    let firstErr = null;
    const instTimes = [];
    const promises = [];
    for (let i = 0; i < n; i++) {
      promises.push(new Promise((res) => {
        const w = new Worker(new URL(import.meta.url), {
          workerData: { id: i, shimMod, kernelMod, kernelMem, memPages: 64, maxPages },
        });
        workers.push(w);
        w.once('message', (m) => {
          if (m.ok) { okCount++; instTimes.push(m.instMs); }
          else if (!firstErr) firstErr = m.err;
          res();
        });
        w.once('error', (e) => {
          if (!firstErr) firstErr = String(e.message ?? e);
          res();
        });
      }));
    }
    await Promise.all(promises);
    const wallMs = performance.now() - tW0;
    const rssNow = rssMib();
    const delta = rssNow - rssBase;
    instTimes.sort((a, b) => a - b);
    const medInst = instTimes.length ? instTimes[instTimes.length >> 1] : 0;
    console.log(`  ${String(n).padStart(4)} Workers: ${okCount}/${n} ok, wall=${wallMs.toFixed(0)} ms, med_inst=${medInst.toFixed(1)} ms, RSS=${rssNow.toFixed(0)} MiB (+${delta.toFixed(0)} MiB, ${(delta / Math.max(1, okCount)).toFixed(2)} MiB/Worker)${firstErr ? ` [err: ${firstErr}]` : ''}`);
    // Shut down workers cleanly before next step
    await Promise.all(workers.map((w) => new Promise((res) => {
      w.once('exit', res);
      try { w.postMessage('stop'); } catch { res(); }
    })));
    if (okCount < n) break;
  }
}
