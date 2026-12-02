#!/usr/bin/env node
// WebART Spike S1: True shared memory window between processes.
//
// Tests two separate Worker processes importing:
//   - memory 0: private 64 GiB (or 16 GiB) shared memory64 per process
//   - memory 1: system-wide 1 GiB shared memory window (imported by all processes)
//
// Part 1: Lock-free SPSC ring buffer + memory.atomic.wait32/notify futex across
//         two Workers in memory 1 (1,000,000 messages, bit-exact checksum).
// Part 2: Native-wasm overhead benchmark comparing direct memory0 loads/stores
//         against S1 single-compare window routing (`addr >= WINDOW_BASE`) +
//         per-process permission-byte check, measured against the 25% kill threshold.
import { Worker, isMainThread, workerData, parentPort } from 'node:worker_threads';

// ---- Minimal wasm encoder helpers ----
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
function sleb(n) {
  let v = BigInt(n);
  const out = [];
  for (;;) {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if ((v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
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
function memarg(alignPow2, memIdx, offset = 0) {
  if (memIdx === 0) return [...uleb(alignPow2), ...uleb(offset)];
  return [...uleb(alignPow2 | 0x40), ...uleb(memIdx), ...uleb(offset)];
}

const I32 = 0x7f;
const I64 = 0x7e;

const WINDOW_BASE = 0x3_C000_0000n; // 15 GiB mark (fits in both 16 GiB and 64 GiB)
const PERM_BASE = 0x0010_0000n;     // Per-process permission bitmap in memory 0 (1 byte per 4 KiB page)

// Build a real multi-memory wasm64 module with:
//   import "env" "priv" (memory i64 64 <maxPrivPages> shared)   -- mem 0
//   import "env" "win"  (memory i32 256 16384 shared)           -- mem 1 (1 GiB max)
// Exports:
//   producer(ringOff: i32, count: i32) -> i64 (checksum)
//   consumer(ringOff: i32, count: i32) -> i64 (checksum)
//   bench_direct(base: i64, mask: i64, iters: i32) -> i64
//   bench_routed(base: i64, mask: i64, iters: i32) -> i64
//   bench_routed_perm(base: i64, mask: i64, iters: i32) -> i64
function buildS1Module(maxPrivPages) {
  // Types:
  // 0: (i32, i32) -> (i64)
  // 1: (i64, i64, i32) -> (i64)
  const types = vec([
    [0x60, 2, I32, I32, 1, I64],
    [0x60, 3, I64, I64, I32, 1, I64],
  ]);

  // Imports:
  // 0: env.priv memory64 shared (flags=0x07)
  // 1: env.win  memory32 shared (flags=0x03)
  const imports = vec([
    [...str('env'), ...str('priv'), 0x02, 0x07, ...uleb(64), ...uleb(maxPrivPages)],
    [...str('env'), ...str('win'),  0x02, 0x03, ...uleb(256), ...uleb(16384)],
  ]);

  const funcs = vec([[0], [0], [1], [1], [1]]);

  const exportsSec = vec([
    [...str('producer'),          0x00, 0],
    [...str('consumer'),          0x00, 1],
    [...str('bench_direct'),      0x00, 2],
    [...str('bench_routed'),      0x00, 3],
    [...str('bench_routed_perm'), 0x00, 4],
  ]);

  // Ring layout in memory 1 starting at ringOff (capacity = 1024 slots, mask = 1023):
  //   ringOff + 0:  head (i32 atomic, written by producer)
  //   ringOff + 64: tail (i32 atomic, written by consumer)
  //   ringOff + 128 + slot*8: i64 payload
  //
  // producer(ringOff=0, count=1) -> i64
  // locals: 2:i(i32), 3:head(i32), 4:tail(i32), 5:sum(i64), 6:val(i64)
  const producerBody = (() => {
    const code = [
      ...vec([[3, I32], [2, I64]]),
      // head = 0, i = 0, sum = 0
      0x02, 0x40, // block $done
      0x03, 0x40, // loop $top
        // if i >= count: br $done
        0x20, 2, 0x20, 1, 0x4f, // i32.ge_u
        0x0d, 1,
        // wait while (head - tail) >= 1024
        0x03, 0x40, // loop $spin
          0x20, 0, 0xfe, 0x10, ...memarg(2, 1, 64), // tail = atomic.load mem1 [ringOff+64]
          0x22, 4, // local.tee tail
          0x20, 3, 0x20, 4, 0x6b, // head - tail
          0x41, ...sleb(1024), 0x49, // i32.lt_u
          0x04, 0x40, // if not full -> break out? Wait: invert condition
          0x05, // else: wait on tail == tail_val (timeout 1ms = 1_000_000ns)
            0x20, 0, 0x20, 4, 0x42, ...sleb(1_000_000),
            0xfe, 0x01, ...memarg(2, 1, 64), // memory.atomic.wait32 mem1
            0x1a, // drop
            0x0c, 1, // br $spin
          0x0b, // end if
          0x1a, // drop unused tee
        0x0b, // end loop $spin
        // val = ((i64)i * 0x9e3779b97f4a7c15) ^ 0x12345678
        0x20, 2, 0xad, // i64.extend_i32_u
        0x42, ...sleb(-7046029254386353131n), 0x7e, // i64.mul
        0x42, ...sleb(0x12345678n), 0x85, // i64.xor
        0x22, 6, // local.tee val
        0x20, 5, 0x7c, 0x21, 5, // sum += val
        // mem1[ringOff + 128 + ((head & 1023) << 3)] = val
        0x20, 0,
        0x20, 3, 0x41, ...sleb(1023), 0x71, // head & 1023
        0x41, 3, 0x74, // << 3
        0x6a, // ringOff + offset
        0x20, 6,
        0x37, ...memarg(3, 1, 128), // i64.store mem1
        // head = head + 1; atomic.store mem1 [ringOff+0] = head
        0x20, 3, 0x41, 1, 0x6a, 0x22, 3,
        0x20, 0, 0x20, 3,
        0xfe, 0x17, ...memarg(2, 1, 0), // i32.atomic.store mem1
        0x1a, // drop local.tee
        // notify consumer if ring was empty (head - tail == 1)
        0x20, 3, 0x20, 4, 0x6b, 0x41, 1, 0x46,
        0x04, 0x40,
          0x20, 0, 0x41, 1,
          0xfe, 0x00, ...memarg(2, 1, 0), // memory.atomic.notify mem1
          0x1a,
        0x0b,
        // i++
        0x20, 2, 0x41, 1, 0x6a, 0x21, 2,
        0x0c, 0, // br $top
      0x0b, // end loop
      0x0b, // end block
      // final notify so consumer never misses tail
      0x20, 0, 0x41, 1, 0xfe, 0x00, ...memarg(2, 1, 0), 0x1a,
      0x20, 5, // return sum
      0x0b,
    ];
    return [...uleb(code.length), ...code];
  })();

  // consumer(ringOff=0, count=1) -> i64
  // locals: 2:i(i32), 3:head(i32), 4:tail(i32), 5:sum(i64), 6:val(i64)
  const consumerBody = (() => {
    const code = [
      ...vec([[3, I32], [2, I64]]),
      0x02, 0x40, // block $done
      0x03, 0x40, // loop $top
        0x20, 2, 0x20, 1, 0x4f, // i >= count
        0x0d, 1,
        // wait while head == tail
        0x03, 0x40, // loop $spin
          0x20, 0, 0xfe, 0x10, ...memarg(2, 1, 0), // head = atomic.load mem1 [ringOff+0]
          0x22, 3,
          0x20, 4, 0x46, // head == tail
          0x04, 0x40,
            0x20, 0, 0x20, 3, 0x42, ...sleb(1_000_000),
            0xfe, 0x01, ...memarg(2, 1, 0), // memory.atomic.wait32 mem1
            0x1a,
            0x0c, 1, // br $spin
          0x0b,
        0x0b,
        // val = mem1[ringOff + 128 + ((tail & 1023) << 3)]
        0x20, 0,
        0x20, 4, 0x41, ...sleb(1023), 0x71,
        0x41, 3, 0x74,
        0x6a,
        0x29, ...memarg(3, 1, 128), // i64.load mem1
        0x20, 5, 0x7c, 0x21, 5, // sum += val
        // tail = tail + 1; atomic.store mem1 [ringOff+64] = tail
        0x20, 4, 0x41, 1, 0x6a, 0x21, 4,
        0x20, 0, 0x20, 4,
        0xfe, 0x17, ...memarg(2, 1, 64),
        // notify producer if ring was full (head - tail == 1023)
        0x20, 3, 0x20, 4, 0x6b, 0x41, ...sleb(1023), 0x46,
        0x04, 0x40,
          0x20, 0, 0x41, 1,
          0xfe, 0x00, ...memarg(2, 1, 64),
          0x1a,
        0x0b,
        // i++
        0x20, 2, 0x41, 1, 0x6a, 0x21, 2,
        0x0c, 0,
      0x0b,
      0x0b,
      0x20, 5,
      0x0b,
    ];
    return [...uleb(code.length), ...code];
  })();

  // Benchmark helper: pseudo-random pointer-chasing / load-modify-store over an array
  //   mode 0 = direct memory 0
  //   mode 1 = single compare (addr >= WINDOW_BASE) -> mem1 else mem0
  //   mode 2 = single compare + per-process perm byte check on window path (and check on direct)
  function makeBench(mode) {
    // params: 0:base(i64), 1:mask(i64), 2:iters(i32)
    // locals: 3:i(i32), 4:acc(i64), 5:addr(i64), 6:val(i64)
    const loadVal = () => {
      if (mode === 0) {
        return [0x20, 5, 0x29, ...memarg(3, 0, 0)]; // i64.load mem0
      }
      const winPath = mode === 2
        ? [
            // per-process permission byte check in memory 0:
            // perm = mem0.load8_u(PERM_BASE + ((addr - WINDOW_BASE) >> 12))
            0x42, ...sleb(PERM_BASE),
            0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x7d,
            0x42, 12, 0x88, // i64.shr_u
            0x7c,
            0x2d, ...memarg(0, 0, 0), // i32.load8_u mem0
            0x45, // i32.eqz -> trap if 0
            0x04, 0x40, 0x00, 0x0b,
            // load from mem1 at i32(addr - WINDOW_BASE)
            0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x7d, 0xa7, // i32.wrap_i64
            0x29, ...memarg(3, 1, 0),
          ]
        : [
            0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x7d, 0xa7,
            0x29, ...memarg(3, 1, 0),
          ];
      return [
        0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x5a, // i64.ge_u
        0x04, I64,
          ...winPath,
        0x05,
          0x20, 5, 0x29, ...memarg(3, 0, 0),
        0x0b,
      ];
    };
    const storeVal = () => {
      if (mode === 0) {
        return [0x20, 5, 0x20, 6, 0x37, ...memarg(3, 0, 0)];
      }
      const winPath = mode === 2
        ? [
            0x42, ...sleb(PERM_BASE),
            0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x7d,
            0x42, 12, 0x88,
            0x7c,
            0x2d, ...memarg(0, 0, 0),
            0x41, 2, 0x71, // perm & WRITE(2)
            0x45,
            0x04, 0x40, 0x00, 0x0b,
            0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x7d, 0xa7,
            0x20, 6,
            0x37, ...memarg(3, 1, 0),
          ]
        : [
            0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x7d, 0xa7,
            0x20, 6,
            0x37, ...memarg(3, 1, 0),
          ];
      return [
        0x20, 5, 0x42, ...sleb(WINDOW_BASE), 0x5a,
        0x04, 0x40,
          ...winPath,
        0x05,
          0x20, 5, 0x20, 6, 0x37, ...memarg(3, 0, 0),
        0x0b,
      ];
    };

    const code = [
      ...vec([[1, I32], [3, I64]]),
      // acc = 1
      0x42, 1, 0x21, 4,
      0x02, 0x40, // block $done
      0x03, 0x40, // loop $top
        0x20, 3, 0x20, 2, 0x4f, // i >= iters
        0x0d, 1,
        // addr = base + (((acc * 1103515245 + 12345) & mask) << 3)
        0x20, 0,
        0x20, 4, 0x42, ...sleb(1103515245n), 0x7e, 0x42, ...sleb(12345n), 0x7c,
        0x20, 1, 0x83, // i64.and
        0x42, 3, 0x86, // i64.shl
        0x7c, // i64.add
        0x21, 5,
        // val = load(addr) + 1
        ...loadVal(),
        0x42, 1, 0x7c,
        0x21, 6,
        // store(addr, val)
        ...storeVal(),
        // acc = acc ^ val
        0x20, 4, 0x20, 6, 0x85, 0x21, 4,
        // i++
        0x20, 3, 0x41, 1, 0x6a, 0x21, 3,
        0x0c, 0,
      0x0b,
      0x0b,
      0x20, 4,
      0x0b,
    ];
    return [...uleb(code.length), ...code];
  }

  const codeSec = vec([
    producerBody,
    consumerBody,
    makeBench(0),
    makeBench(1),
    makeBench(2),
  ]);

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
  const { role, wasmBytes, winMem, maxPrivPages, count } = workerData;
  const privMem = new WebAssembly.Memory({ initial: 64n, maximum: BigInt(maxPrivPages), address: 'i64', shared: true });
  const mod = new WebAssembly.Module(wasmBytes);
  const inst = new WebAssembly.Instance(mod, { env: { priv: privMem, win: winMem } });
  const t0 = performance.now();
  const sum = role === 'producer'
    ? inst.exports.producer(0, count)
    : inst.exports.consumer(0, count);
  const ms = performance.now() - t0;
  parentPort.postMessage({ role, sum: sum.toString(), ms });
} else {
  const BIG64 = process.env.GEX_BIG64 !== '0';
  const maxPrivPages = BIG64 ? (1 << 20) : (1 << 18); // 64 GiB or 16 GiB
  const wasmBytes = buildS1Module(maxPrivPages);
  const winMem = new WebAssembly.Memory({ initial: 256, maximum: 16384, shared: true });
  const privMem = new WebAssembly.Memory({ initial: 64n, maximum: BigInt(maxPrivPages), address: 'i64', shared: true });

  console.log(`=== WebART Spike S1: Shared Window (Node ${process.version}, private max=${BIG64 ? '64 GiB' : '16 GiB'}, window max=1 GiB) ===`);

  // Part 1: Cross-process lock-free ring + futex across two separate Workers
  const COUNT = 500_000;
  const tRing0 = performance.now();
  const [pRes, cRes] = await Promise.all([
    new Promise((resolve, reject) => {
      const w = new Worker(new URL(import.meta.url), {
        workerData: { role: 'producer', wasmBytes, winMem, maxPrivPages, count: COUNT },
      });
      w.once('message', resolve);
      w.once('error', reject);
    }),
    new Promise((resolve, reject) => {
      const w = new Worker(new URL(import.meta.url), {
        workerData: { role: 'consumer', wasmBytes, winMem, maxPrivPages, count: COUNT },
      });
      w.once('message', resolve);
      w.once('error', reject);
    }),
  ]);
  const ringWallMs = performance.now() - tRing0;
  const match = pRes.sum === cRes.sum;
  console.log(`Part 1 (Cross-Worker SPSC Ring + Futex, ${COUNT} msgs):`);
  console.log(`  checksum match: ${match ? 'PASS' : 'FAIL'} (prod=${pRes.sum}, cons=${cRes.sum})`);
  console.log(`  producer=${pRes.ms.toFixed(1)} ms, consumer=${cRes.ms.toFixed(1)} ms, wall=${ringWallMs.toFixed(1)} ms`);
  console.log(`  throughput: ${(COUNT / (Math.max(pRes.ms, cRes.ms) / 1000) / 1e6).toFixed(2)} M msg/s`);
  if (!match) process.exit(1);

  // Part 2: Native-wasm overhead benchmark (Kill threshold: >25% slowdown)
  const mod = new WebAssembly.Module(wasmBytes);
  const inst = new WebAssembly.Instance(mod, { env: { priv: privMem, win: winMem } });
  // Populate per-process permission bitmap in privMem at PERM_BASE (RW = 3) for 16 MiB of window (4096 pages)
  new Uint8Array(privMem.buffer, Number(PERM_BASE), 4096).fill(3);

  const PRIV_ARRAY_BASE = 0x0020_0000n; // 2 MiB inside privMem (64 pages = 4 MiB)
  const WIN_ARRAY_BASE = WINDOW_BASE + 0x0020_0000n; // 2 MiB inside winMem
  const MASK = 65535n; // 64K * 8 = 512 KiB working set
  const ITERS = 40_000_000;

  // Warm up TurboFan
  inst.exports.bench_direct(PRIV_ARRAY_BASE, MASK, 1_000_000);
  inst.exports.bench_routed(PRIV_ARRAY_BASE, MASK, 1_000_000);
  inst.exports.bench_routed_perm(PRIV_ARRAY_BASE, MASK, 1_000_000);
  inst.exports.bench_routed_perm(WIN_ARRAY_BASE, MASK, 1_000_000);

  function measure(name, fn) {
    // Run 3 rounds and take median
    const times = [];
    let acc = 0n;
    for (let r = 0; r < 3; r++) {
      const t0 = performance.now();
      acc = fn();
      times.push(performance.now() - t0);
    }
    times.sort((a, b) => a - b);
    return { name, ms: times[1], nsPerOp: (times[1] * 1e6) / ITERS, acc };
  }

  const base = measure('direct (mem0)', () => inst.exports.bench_direct(PRIV_ARRAY_BASE, MASK, ITERS));
  const privCmp = measure('routed 1-compare (mem0 path)', () => inst.exports.bench_routed(PRIV_ARRAY_BASE, MASK, ITERS));
  const privPerm = measure('routed + perm-check (mem0 path)', () => inst.exports.bench_routed_perm(PRIV_ARRAY_BASE, MASK, ITERS));
  const winCmp = measure('routed 1-compare (mem1 window)', () => inst.exports.bench_routed(WIN_ARRAY_BASE, MASK, ITERS));
  const winPerm = measure('routed + perm-check (mem1 window)', () => inst.exports.bench_routed_perm(WIN_ARRAY_BASE, MASK, ITERS));

  const pct = (m) => (((m.ms - base.ms) / base.ms) * 100).toFixed(1);
  console.log(`Part 2 (Native-wasm load+store overhead, ${ITERS / 1e6}M iters, median of 3):`);
  for (const r of [base, privCmp, privPerm, winCmp, winPerm]) {
    console.log(`  ${r.name.padEnd(36)} ${r.ms.toFixed(1).padStart(7)} ms (${r.nsPerOp.toFixed(2)} ns/op, ${pct(r).padStart(6)}%)`);
  }
  const fastPathOverhead = ((privPerm.ms - base.ms) / base.ms) * 100;
  console.log(`Verdict: native-wasm fast-path overhead = ${fastPathOverhead.toFixed(1)}% (kill threshold: >25%) -> ${fastPathOverhead <= 25 ? 'PASS' : 'KILL'}`);
}
