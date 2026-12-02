#!/usr/bin/env node
// WebART Spike S3: Fork with an entry point (200 MiB zygote copy + fresh stack).
//
// Question (snazzy-gliding-gray.md):
//   "Fork with an entry point, including a copy of a 200 MB zygote within a
//    launch-time budget."
//
// Benchmarks:
//   1. Dense 200 MiB memory64 copy into a fresh child memory64 + fresh Worker entry.
//   2. Sparse dirty-page copy (10%, 25%, 50% dirty of 200 MiB, 64 KiB wasm pages).
//   3. End-to-end child Worker launch at a named wasm entry function on a clean stack
//      (verifying heap bytes + zero asyncify overhead).
import { Worker, isMainThread, workerData, parentPort } from 'node:worker_threads';

function uleb(n) {
  let v = BigInt(n);
  const out = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
  } while (v !== 0n);
  return out;
}
function str(s) {
  const b = [...Buffer.from(s, 'utf8')];
  return [...uleb(b.length), ...b];
}
function sec(id, body) {
  return [id, ...uleb(body.length), ...body];
}
function vec(items) {
  return [...uleb(items.length), ...items.flat()];
}

// Tiny wasm64 module importing a shared 64 GiB memory64 and exporting
// `zygote_child_entry(pages: i32) -> i64` which checksums the first u64 of each
// 64 KiB page on a completely fresh wasm stack (entry-point fork, no Asyncify).
function buildEntryModule(initialPages, maxPages) {
  const I32 = 0x7f, I64 = 0x7e;
  const types = vec([[0x60, 1, I32, 1, I64]]);
  const imports = vec([
    [...str('env'), ...str('memory'), 0x02, 0x07, ...uleb(initialPages), ...uleb(maxPages)],
  ]);
  const funcs = vec([[0]]);
  const exportsSec = vec([[...str('zygote_child_entry'), 0x00, 0]]);
  // params: 0:pages(i32); locals: 1:i(i32), 2:sum(i64)
  const body = [
    ...vec([[1, I32], [1, I64]]),
    0x02, 0x40,
    0x03, 0x40,
      0x20, 1, 0x20, 0, 0x4f, // i >= pages
      0x0d, 1,
      // sum ^= mem0.load_i64((i64)i << 16)
      0x20, 2,
      0x20, 1, 0xad, 0x42, 16, 0x86, // (i64)i << 16
      0x29, 3, 0, // i64.load align=8 offset=0
      0x85, // i64.xor
      0x21, 2,
      0x20, 1, 0x41, 1, 0x6a, 0x21, 1,
      0x0c, 0,
    0x0b,
    0x0b,
    0x20, 2,
    0x0b,
  ];
  const codeSec = vec([[...uleb(body.length), ...body]]);
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(2, imports),
    ...sec(3, funcs),
    ...sec(7, exportsSec),
    ...sec(10, codeSec),
  ]);
}

if (!isMainThread) {
  const { mod, childMem, pages, tStart } = workerData;
  const inst = new WebAssembly.Instance(mod, { env: { memory: childMem } });
  const sum = inst.exports.zygote_child_entry(pages);
  parentPort.postMessage({ sum: sum.toString(), workerElapsedMs: performance.now() - tStart });
} else {
  const BIG64 = process.env.GEX_BIG64 !== '0';
  const maxPages = BIG64 ? (1 << 20) : (1 << 18);
  const ZYGOTE_MIB = 200;
  const PAGES = (ZYGOTE_MIB * 1024 * 1024) / 65536; // 3200 wasm pages (200 MiB)

  console.log(`=== WebART Spike S3: Entry-Point Zygote Fork (${ZYGOTE_MIB} MiB heap, Node ${process.version}, ${BIG64 ? '64 GiB' : '16 GiB'} memory64) ===`);

  const mod = new WebAssembly.Module(buildEntryModule(PAGES, maxPages));
  const parentMem = new WebAssembly.Memory({ initial: BigInt(PAGES), maximum: BigInt(maxPages), address: 'i64', shared: true });
  const parentBytes = new Uint8Array(parentMem.buffer);
  const parentU64 = new BigUint64Array(parentMem.buffer);

  // Run scenarios: 10%, 25%, 50%, 100% dirty pages of the 200 MiB zygote
  for (const dirtyPct of [10, 25, 50, 100]) {
    parentBytes.fill(0);
    const dirtyPages = [];
    const stride = Math.max(1, Math.round(100 / dirtyPct));
    let expectedSum = 0n;
    for (let p = 0; p < PAGES; p++) {
      if (dirtyPct === 100 || (p % stride) === 0) {
        dirtyPages.push(p);
        const val = BigInt(p + 1) * 0x9e3779b97f4a7c15n & 0xffff_ffff_ffff_ffffn;
        parentU64[p * 8192] = val;
        // Touch a few cache lines per dirty page to ensure real physical backing
        parentBytes[p * 65536 + 4096] = p & 0xff;
        parentBytes[p * 65536 + 65535] = (p >> 4) & 0xff;
        expectedSum ^= val;
      }
    }

    // 1. Allocate child memory + copy (sparse if <100%, dense Uint8Array.set if 100%)
    const t0 = performance.now();
    const childMem = new WebAssembly.Memory({ initial: BigInt(PAGES), maximum: BigInt(maxPages), address: 'i64', shared: true });
    const tAlloc = performance.now() - t0;

    const tCopy0 = performance.now();
    const childBytes = new Uint8Array(childMem.buffer);
    if (dirtyPct === 100) {
      childBytes.set(parentBytes);
    } else {
      for (const p of dirtyPages) {
        const off = p * 65536;
        childBytes.set(parentBytes.subarray(off, off + 65536), off);
      }
    }
    const tCopy = performance.now() - tCopy0;

    // 2. Spawn fresh Worker and execute zygote_child_entry directly (zero parent stack frames)
    const tSpawn0 = performance.now();
    const res = await new Promise((resolve, reject) => {
      const w = new Worker(new URL(import.meta.url), {
        workerData: { mod, childMem, pages: PAGES, tStart: tSpawn0 },
      });
      w.once('message', (m) => {
        w.terminate();
        resolve(m);
      });
      w.once('error', reject);
    });
    const tSpawn = performance.now() - tSpawn0;
    const tTotal = performance.now() - t0;
    const match = res.sum === BigInt.asIntN(64, expectedSum).toString();
    const copiedMib = (dirtyPages.length * 64) / 1024;
    console.log(
      `  ${String(dirtyPct).padStart(3)}% dirty (${copiedMib.toFixed(0).padStart(3)} MiB): ` +
      `alloc=${tAlloc.toFixed(1).padStart(5)} ms, copy=${tCopy.toFixed(1).padStart(6)} ms ` +
      `(${(copiedMib / (tCopy / 1000) / 1024).toFixed(1)} GiB/s), ` +
      `worker+entry=${tSpawn.toFixed(1).padStart(5)} ms, total=${tTotal.toFixed(1).padStart(6)} ms [${match ? 'PASS' : 'FAIL'}]`,
    );
    if (!match) process.exit(1);
  }
}
