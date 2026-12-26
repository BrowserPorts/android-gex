// Unit & integration tests for xcache v2: validated GEXXCE02/GEXXCE01 envelopes,
// atomic chunked writes & pruning, non-blocking k_store_checkpoint, epoch-chained
// cross-process locking, fail-closed freshness reads, OPFS Web Locks safety,
// repeatable loader-only entropy + places() persistence, and hardened restore.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import {
  xcCacheName,
  xcCaptureOrder,
  xcCaptureOrdered,
  xcPrune,
  xcRead,
  xcSaveCheckpoint,
  xcWrite,
  xcWriteChunks,
} from '../../hosts/browser/js/xcache.mjs';
import { processMemories, spareMemories } from '../../hosts/browser/js/lazy-fetch.mjs';

const ROOT = join(import.meta.dirname, '..', '..');
const PUB = join(ROOT, 'runtime', 'files', 'out', 'gex');
const KERNEL64 = join(PUB, 'gex_kernel.m64.wasm');
const HAVE_K64 = existsSync(KERNEL64);

function withTempXcacheDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'gex-xcache-v2-test-'));
  const prev = process.env.GEX_XCACHE_DIR;
  process.env.GEX_XCACHE_DIR = dir;
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => {
      if (prev === undefined) delete process.env.GEX_XCACHE_DIR;
      else process.env.GEX_XCACHE_DIR = prev;
      rmSync(dir, { recursive: true, force: true });
    });
}

async function instantiateKernel64() {
  const bytes = readFileSync(KERNEL64);
  const kMem = new WebAssembly.Memory({ initial: 256, maximum: 8192, shared: true });
  const procMem = new WebAssembly.Memory({ initial: 16n, maximum: 256n, shared: true, address: 'i64' });
  const spare = spareMemories();
  const mod = await WebAssembly.compile(bytes);
  const env = {
    memory: kMem,
    ...processMemories(procMem, true, spare),
  };
  for (const imp of WebAssembly.Module.imports(mod)) {
    if (imp.module === 'env' && imp.kind === 'function' && !(imp.name in env)) {
      env[imp.name] = () => 0;
    }
  }
  const inst = await WebAssembly.instantiate(mod, { env });
  const exp = inst.exports;
  const area = exp.k_stack_area() >>> 0;
  const sz = exp.k_stack_size() >>> 0;
  if (exp.__stack_pointer) exp.__stack_pointer.value = area + sz;
  return { exp, kMem, procMem };
}

test('xcache envelope roundtrip, chunk-boundary invariance, and corruption rejection', async () => {
  await withTempXcacheDir(async (dir) => {
    const c1 = new Uint8Array([1, 2, 3, 4, 5]);
    const c2 = new Uint8Array([6, 7, 8, 9, 10, 11, 12]);
    const c3 = new Uint8Array(1024);
    for (let i = 0; i < c3.length; i++) c3[i] = (i * 73 + 19) & 0xff;
    const combined = new Uint8Array(c1.length + c2.length + c3.length);
    combined.set(c1, 0);
    combined.set(c2, c1.length);
    combined.set(c3, c1.length + c2.length);

    // Chunked write must produce byte-exact envelope readable by xcRead.
    assert.equal(await xcWriteChunks('multi', [c1, c2, c3], { order: 1n }), true);
    const readBack = await xcRead('multi');
    assert.ok(readBack, 'valid chunked envelope must read back');
    assert.deepEqual(readBack, combined);

    // No orphan .tmp or .lock files left after atomic rename.
    assert.deepEqual(readdirSync(dir).filter((f) => !f.startsWith('.')), ['multi']);
    assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith('.tmp') || f.endsWith('.lock') || f.endsWith('.reap')), []);

    // Single-buffer write with same order produces identical on-disk GEXXCE02 bytes.
    assert.equal(await xcWrite('single', combined, { order: 1n }), true);
    assert.deepEqual(readFileSync(join(dir, 'multi')), readFileSync(join(dir, 'single')));

    const validRaw = readFileSync(join(dir, 'multi'));

    // 1. Truncated payload -> null.
    writeFileSync(join(dir, 'trunc-body'), validRaw.subarray(0, validRaw.length - 1));
    assert.equal(await xcRead('trunc-body'), null);

    // 2. Truncated header -> null.
    writeFileSync(join(dir, 'trunc-hdr'), validRaw.subarray(0, 12));
    assert.equal(await xcRead('trunc-hdr'), null);

    // 3. Single bit-flip in payload -> null.
    const flipped = new Uint8Array(validRaw);
    flipped[flipped.length - 7] ^= 0x01;
    writeFileSync(join(dir, 'bitflip'), flipped);
    assert.equal(await xcRead('bitflip'), null);

    // 4. Trailing extra byte -> null.
    const extra = new Uint8Array(validRaw.length + 1);
    extra.set(validRaw);
    writeFileSync(join(dir, 'trailing'), extra);
    assert.equal(await xcRead('trailing'), null);

    // 5. Legacy un-enveloped file (bad envelope magic) -> null.
    writeFileSync(join(dir, 'legacy'), Buffer.from('GEXXC\x00\x00\x01payload'));
    assert.equal(await xcRead('legacy'), null);

    // 5b. GEXXCE01 v1 read compatibility + clean upgrade to GEXXCE02.
    const v1Hdr = new Uint8Array(20);
    v1Hdr.set(new TextEncoder().encode('GEXXCE01'), 0);
    // Copy len, hashA, hashB directly from validRaw (identical payload hash).
    v1Hdr.set(validRaw.subarray(8, 20), 8);
    const v1File = new Uint8Array(20 + combined.length);
    v1File.set(v1Hdr, 0);
    v1File.set(combined, 20);
    writeFileSync(join(dir, 'v1-compat'), v1File);
    assert.deepEqual(await xcRead('v1-compat'), combined, 'GEXXCE01 v1 envelope must remain readable');
    const upgraded = new Uint8Array([9, 8, 7, 6]);
    assert.equal(await xcWrite('v1-compat', upgraded), true, 'GEXXCE01 cache must upgrade cleanly to GEXXCE02');
    assert.deepEqual(await xcRead('v1-compat'), upgraded);
    assert.equal(new TextDecoder().decode(readFileSync(join(dir, 'v1-compat')).subarray(0, 8)), 'GEXXCE02');

    // 6. Concurrent Node writes targeting the same cache name serialize cleanly
    // with unique exclusive temp files, leaving no orphan .tmp files and the
    // final payload intact.
    const payloads = Array.from({ length: 12 }, (_, idx) => {
      const b = new Uint8Array(4096 + idx * 17);
      b.fill(idx + 1);
      return b;
    });
    const results = await Promise.all(payloads.map((p) => xcWriteChunks('concurrent', [p.subarray(0, 1000), p.subarray(1000)])));
    assert.ok(results.every((r) => r === true));
    const finalPayload = await xcRead('concurrent');
    assert.deepEqual(finalPayload, payloads[payloads.length - 1], 'serialized concurrent writes must land newest payload intact');
    const leftoverTmps = readdirSync(dir).filter((f) => f.endsWith('.tmp') || f.endsWith('.lock'));
    assert.deepEqual(leftoverTmps, [], 'no orphan .tmp or .lock files after concurrent writes');

    // 7. Deterministic multi-Worker reversed-completion freshness test using
    // PRODUCTION `xcCaptureOrdered` (synchronized via SharedArrayBuffer barrier,
    // zero setTimeout races!):
    //   - Worker A captures snapshot & order 1 atomically, then blocks on barrier.
    //   - Worker B captures snapshot & order 2 atomically, publishes, wakes A.
    //   - Worker A resumes and attempts to publish its older order 1 payload.
    // Worker B's newer payload MUST survive and Worker A MUST return false.
    const xcacheUrl = new URL('../../hosts/browser/js/xcache.mjs', import.meta.url).href;
    const barrierSab = new SharedArrayBuffer(16);
    const barrier = new Int32Array(barrierSab);
    const spawnOrderedWorker = (role, byteVal, size) => new Promise((resolve, reject) => {
      const code = `
        const { workerData, parentPort } = await import('node:worker_threads');
        const { xcCaptureOrdered, xcWriteChunks } = await import(${JSON.stringify(xcacheUrl)});
        const { role, byteVal, size, sab } = workerData;
        const gate = new Int32Array(sab);
        const buf = new Uint8Array(size);
        buf.fill(byteVal);
        if (role === 'A') {
          const { order } = await xcCaptureOrdered('cross-worker', () => ({ ok: true }));
          // Tell Worker B that A captured its older order.
          Atomics.store(gate, 0, 1);
          Atomics.notify(gate, 0, 1);
          // Wait until Worker B finishes publishing its newer order.
          while (Atomics.load(gate, 1) === 0) {
            Atomics.wait(gate, 1, 0, 50);
          }
          const ok = await xcWriteChunks('cross-worker', [buf.subarray(0, 2048), buf.subarray(2048)], { order });
          parentPort.postMessage({ ok, order: order.toString() });
        } else {
          // Wait for Worker A to capture order 1 first.
          while (Atomics.load(gate, 0) === 0) {
            Atomics.wait(gate, 0, 0, 50);
          }
          const { order } = await xcCaptureOrdered('cross-worker', () => ({ ok: true }));
          const ok = await xcWriteChunks('cross-worker', [buf.subarray(0, 2048), buf.subarray(2048)], { order });
          // Wake Worker A so it attempts its late stale publish.
          Atomics.store(gate, 1, 1);
          Atomics.notify(gate, 1, 1);
          parentPort.postMessage({ ok, order: order.toString() });
        }
      `;
      const w = new Worker(`(async () => { ${code} })()`, {
        eval: true,
        workerData: { role, byteVal, size, sab: barrierSab },
        env: { ...process.env, GEX_XCACHE_DIR: dir },
      });
      w.once('message', resolve);
      w.once('error', reject);
      w.once('exit', (c) => { if (c !== 0) reject(new Error(`worker exited ${c}`)); });
    });
    const [resA, resB] = await Promise.all([
      spawnOrderedWorker('A', 0x11, 8192),
      spawnOrderedWorker('B', 0x22, 12288),
    ]);
    assert.equal(resA.order, '1', 'Worker A must receive production order 1');
    assert.equal(resB.order, '2', 'Worker B must receive production order 2');
    assert.equal(resB.ok, true, 'newer snapshot (order 2) must publish');
    assert.equal(resA.ok, false, 'older delayed snapshot (order 1) must be rejected as superseded');
    const cwRead = await xcRead('cross-worker');
    assert.equal(cwRead?.length, 12288, 'newer snapshot length must survive on disk');
    assert.ok(cwRead.every((b) => b === 0x22), 'newer snapshot bytes must survive on disk');
    const leftoverAfterWorkers = readdirSync(dir).filter((f) => f.endsWith('.tmp'));
    assert.deepEqual(leftoverAfterWorkers, [], 'no orphan .tmp files after cross-worker writes');

    // 8. Ownership-safe epoch-chained lock recovery across 3 real Workers:
    // 8a. Dead OS process PID (real reaped child PID — exact on both Linux and macOS).
    const deadChild = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' });
    assert.ok(deadChild.pid > 0, 'spawned child must report a valid PID');
    const deadLockDir = join(dir, '.dead-recover.lock.d');
    mkdirSync(deadLockDir, { recursive: true });
    writeFileSync(join(deadLockDir, '1.lock'), `${deadChild.pid}:0:deadbeef`);
    const spawnDeadRecoverWorker = (cacheName, byteVal) => new Promise((resolve, reject) => {
      const code = `
        const { workerData, parentPort } = await import('node:worker_threads');
        const { xcWrite } = await import(${JSON.stringify(xcacheUrl)});
        const ok = await xcWrite(workerData.cacheName, new Uint8Array(4096).fill(workerData.byteVal));
        parentPort.postMessage({ ok });
      `;
      const w = new Worker(`(async () => { ${code} })()`, {
        eval: true,
        workerData: { cacheName, byteVal },
        env: { ...process.env, GEX_XCACHE_DIR: dir },
      });
      w.once('message', resolve);
      w.once('error', reject);
      w.once('exit', (c) => { if (c !== 0) reject(new Error(`worker exited ${c}`)); });
    });
    const deadResults = await Promise.all([
      spawnDeadRecoverWorker('dead-recover', 0x5a),
      spawnDeadRecoverWorker('dead-recover', 0x6b),
      spawnDeadRecoverWorker('dead-recover', 0x7c),
    ]);
    assert.ok(deadResults.some((r) => r.ok), 'at least one contender must publish cleanly after dead-PID recovery');
    const recPayload = await xcRead('dead-recover');
    assert.ok(recPayload && recPayload.length === 4096 && [0x5a, 0x6b, 0x7c].includes(recPayload[0]));
    assert.ok(recPayload.every((b) => b === recPayload[0]), 'recovered cache must be intact single-writer payload');
    assert.deepEqual(readdirSync(deadLockDir).filter((f) => f.endsWith('.tmp')), [], 'no orphan lock temp files');

    // 8b. Empty/corrupt lockfile recovery (simulates interrupted/corrupted lock file).
    const emptyLockDir = join(dir, '.empty-recover.lock.d');
    mkdirSync(emptyLockDir, { recursive: true });
    writeFileSync(join(emptyLockDir, '1.lock'), '');
    assert.equal(await xcWrite('empty-recover', new Uint8Array([1, 2, 3, 4])), true);
    assert.deepEqual(await xcRead('empty-recover'), new Uint8Array([1, 2, 3, 4]));

    // 8c. Stale-mtime recovery with LIVE process.pid (simulates terminated
    // same-PID Worker or PID reuse after reboot).
    const staleLockDir = join(dir, '.stale-recover.lock.d');
    mkdirSync(staleLockDir, { recursive: true });
    const staleLockFile = join(staleLockDir, '1.lock');
    writeFileSync(staleLockFile, `${process.pid}:99999:terminatedworker`);
    const staleTs = new Date(Date.now() - 30_000);
    utimesSync(staleLockFile, staleTs, staleTs);
    assert.equal(await xcWrite('stale-recover', new Uint8Array([4, 3, 2, 1])), true);
    assert.deepEqual(await xcRead('stale-recover'), new Uint8Array([4, 3, 2, 1]));

    // 9. Production `xcCaptureOrder` strictly increases across independent calls,
    // and concurrent multi-Worker `xcCaptureOrdered` calls serialize capture +
    // order allocation under the SAME cross-isolate lock so capture sequence
    // ALWAYS strictly equals allocated order (zero capture/order inversion).
    const o1 = await xcCaptureOrder('ord-check');
    const o2 = await xcCaptureOrder('ord-check');
    assert.equal(o1, 1n);
    assert.equal(o2, 2n);

    const capSab = new SharedArrayBuffer(16);
    const capWorkers = Array.from({ length: 4 }, (_, idx) => new Promise((resolve, reject) => {
      const code = `
        const { workerData, parentPort } = await import('node:worker_threads');
        const { xcCaptureOrdered } = await import(${JSON.stringify(xcacheUrl)});
        const arr = new Int32Array(workerData.sab);
        const pairs = [];
        for (let iter = 0; iter < 3; iter++) {
          const res = await xcCaptureOrdered('capture-order-proof', () => {
            // Verify mutual exclusion inside captureFn and record global capture sequence.
            const prevIn = Atomics.exchange(arr, 1, 1);
            const seq = Atomics.add(arr, 0, 1) + 1;
            // Small busy spin inside captureFn to amplify any overlap bug.
            const end = performance.now() + 2;
            while (performance.now() < end) {}
            Atomics.store(arr, 1, 0);
            return { ok: true, value: { seq, overlap: prevIn !== 0 } };
          });
          pairs.push({ seq: res.value.seq, overlap: res.value.overlap, order: res.order.toString() });
        }
        parentPort.postMessage(pairs);
      `;
      const w = new Worker(`(async () => { ${code} })()`, {
        eval: true,
        workerData: { idx, sab: capSab },
        env: { ...process.env, GEX_XCACHE_DIR: dir },
      });
      w.once('message', resolve);
      w.once('error', reject);
      w.once('exit', (c) => { if (c !== 0) reject(new Error(`worker exited ${c}`)); });
    }));
    const allPairs = (await Promise.all(capWorkers)).flat();
    assert.equal(allPairs.length, 12);
    for (const p of allPairs) {
      assert.equal(p.overlap, false, 'captureFn must execute under strict cross-isolate mutual exclusion');
      assert.equal(p.order, String(p.seq), 'allocated order must strictly equal actual snapshot capture sequence');
    }

    // 10. Fail-closed freshness reads: non-ENOENT storage errors (EISDIR),
    // indeterminate headers (short/truncated/unrecognized/zero-order), and
    // out-of-range u64 orders must reject rather than fail open to 0n.
    mkdirSync(join(dir, 'dir-conflict'), { recursive: true });
    await assert.rejects(
      () => xcWrite('dir-conflict', new Uint8Array([1, 2, 3])),
      (err) => err?.code === 'EISDIR',
      'EISDIR committed-order read failure must reject publication',
    );
    await assert.rejects(
      () => xcCaptureOrder('dir-conflict'),
      (err) => err?.code === 'EISDIR',
      'EISDIR committed-order read failure must reject order allocation',
    );
    writeFileSync(join(dir, '.corrupt-ord.ord'), 'not-a-number');
    await assert.rejects(
      () => xcCaptureOrder('corrupt-ord'),
      /corrupt xcache order file/,
      'corrupt .ord file must fail closed rather than resetting counter to 0',
    );
    writeFileSync(join(dir, '.overflow-ord.ord'), '18446744073709551616');
    await assert.rejects(
      () => xcCaptureOrder('overflow-ord'),
      RangeError,
      '2^64 legacy .ord counter must reject with RangeError instead of wrapping u64',
    );
    await assert.rejects(
      () => xcWrite('bad-range', new Uint8Array([1, 2]), { order: 0n }),
      RangeError,
      'order 0 must be rejected',
    );
    await assert.rejects(
      () => xcWrite('bad-range', new Uint8Array([1, 2]), { order: 1n << 64n }),
      RangeError,
      'order >= 2^64 must be rejected instead of masking to 64 bits',
    );
    // Indeterminate existing headers on disk must fail closed on write/capture:
    writeFileSync(join(dir, 'indet-short'), new Uint8Array(12).fill(0x41));
    await assert.rejects(
      () => xcWrite('indet-short', new Uint8Array([1, 2, 3]), { order: 1n }),
      /indeterminate xcache header/,
      'short existing file must fail closed instead of being treated as order 0',
    );
    writeFileSync(join(dir, 'indet-trunc-v2'), validRaw.subarray(0, 24));
    await assert.rejects(
      () => xcWrite('indet-trunc-v2', new Uint8Array([1, 2, 3]), { order: 1n }),
      /indeterminate xcache header/,
      'truncated GEXXCE02 header (<28B) must fail closed',
    );
    writeFileSync(join(dir, 'indet-magic'), new Uint8Array(32).fill(0x55));
    await assert.rejects(
      () => xcCaptureOrder('indet-magic'),
      /indeterminate xcache header/,
      'unrecognized header magic must fail closed',
    );
    const zeroOrdRaw = new Uint8Array(validRaw);
    new DataView(zeroOrdRaw.buffer, zeroOrdRaw.byteOffset, zeroOrdRaw.byteLength).setBigUint64(20, 0n, true);
    writeFileSync(join(dir, 'indet-zero-ord'), zeroOrdRaw);
    await assert.rejects(
      () => xcWrite('indet-zero-ord', new Uint8Array([1, 2, 3]), { order: 1n }),
      /indeterminate xcache header/,
      'GEXXCE02 header with order=0 must fail closed',
    );
    // Persisted zero legacy .ord must be rejected (allocated counters start at 1).
    writeFileSync(join(dir, '.zero-ord.ord'), '0');
    await assert.rejects(
      () => xcCaptureOrder('zero-ord'),
      RangeError,
      'persisted zero legacy .ord counter must be rejected',
    );
    // Malformed legacy GEXXCE01 (valid magic + header length, bad checksum) must fail closed.
    const badV1 = new Uint8Array(v1File);
    badV1[badV1.length - 1] ^= 0xff;
    writeFileSync(join(dir, 'bad-v1'), badV1);
    await assert.rejects(
      () => xcWrite('bad-v1', new Uint8Array([1, 2, 3]), { order: 1n }),
      /malformed GEXXCE01 envelope/,
      'malformed GEXXCE01 envelope must fail closed instead of qualifying as order 0',
    );

    // 11. Suspended-owner resilience & no-downgrade reads:
    // (a) Delayed rename by suspended writer A (order 10) clobbering `${dir}/suspend-test`
    //     after writer B published order 11: immutable `.suspend-test.gen/11` survives
    //     and `xcRead` serves order 11.
    // (b) If a higher observed generation in `.gen/` fails validation, `xcRead` returns
    //     null and NEVER falls back to an older compatibility link (order 10).
    const pay10 = new Uint8Array(256).fill(0xaa);
    const pay11 = new Uint8Array(384).fill(0xbb);
    assert.equal(await xcWrite('suspend-test', pay10, { order: 10n }), true);
    const raw10 = readFileSync(join(dir, 'suspend-test'));
    assert.equal(await xcWrite('suspend-test', pay11, { order: 11n }), true);
    const delayedTmp = join(dir, 'suspend-test.delayed10.tmp');
    writeFileSync(delayedTmp, raw10);
    renameSync(delayedTmp, join(dir, 'suspend-test'));
    assert.deepEqual(await xcRead('suspend-test'), pay11, 'xcRead must serve immutable higher generation 11 despite clobbered link');
    assert.equal(await xcWrite('suspend-test', pay10, { order: 10n }), false, 'order 10 must still be rejected as superseded');
    const nextAfterSuspend = await xcCaptureOrder('suspend-test');
    assert.ok(nextAfterSuspend > 11n, `next order (${nextAfterSuspend}) must exceed 11`);
    // Corrupt `.suspend-test.gen/11` while compatibility link still holds valid order 10:
    // `xcRead` must return null, never downgrading to order 10.
    writeFileSync(join(dir, '.suspend-test.gen', '11'), new Uint8Array(64).fill(0x99));
    assert.equal(await xcRead('suspend-test'), null, 'xcRead must never fall back to superseded order 10 when higher generation is unreadable/invalid');

    // 11b. Deterministic disappearance across ENOENT retry (zero test seams):
    // (1) Generation 10 and 11 both exist; when `.disappear.gen/11` is unlinked
    //     right after `xcRead` observes it in `readdir` (before `readFile`),
    //     the ENOENT retry sees generation 10 (< minAcceptable=11) and MUST
    //     return null rather than downgrading to generation 10 or main link.
    // (2) When generation 11 disappears because generation 12 replaces it, the
    //     ENOENT retry discovers generation 12 (>= minAcceptable=11) and returns 12.
    assert.equal(await xcWrite('disappear-down', pay10, { order: 10n }), true);
    const rawDis10 = readFileSync(join(dir, 'disappear-down'));
    assert.equal(await xcWrite('disappear-down', pay11, { order: 11n }), true);
    // Restore `.disappear-down.gen/10` beside `11` so `10` is discoverable on retry.
    writeFileSync(join(dir, '.disappear-down.gen', '10'), rawDis10);

    const pay12 = new Uint8Array(512).fill(0xcc);
    assert.equal(await xcWrite('disappear-up-src', pay12, { order: 12n }), true);
    const rawDis12 = readFileSync(join(dir, 'disappear-up-src'));
    assert.equal(await xcWrite('disappear-up', pay10, { order: 10n }), true);
    assert.equal(await xcWrite('disappear-up', pay11, { order: 11n }), true);

    const runDisappearWorker = (cacheName, replaceWithRaw12) => new Promise((resolve, reject) => {
      const code = `
        const { workerData, parentPort } = await import('node:worker_threads');
        const fsMod = await import('node:fs');
        const { syncBuiltinESMExports } = await import('node:module');
        const { xcRead } = await import(${JSON.stringify(xcacheUrl)});
        const origReadFile = fsMod.promises.readFile;
        let intercepted = false;
        fsMod.promises.readFile = async function(path, ...args) {
          if (!intercepted && typeof path === 'string' && path.endsWith('/.' + workerData.cacheName + '.gen/11')) {
            intercepted = true;
            // Remove generation 11 right before the real readFile so it throws ENOENT.
            fsMod.unlinkSync(path);
            if (workerData.raw12) {
              fsMod.writeFileSync(path.replace(/\\/11$/, '/12'), Buffer.from(workerData.raw12));
            }
          }
          return origReadFile.call(this, path, ...args);
        };
        syncBuiltinESMExports();
        const result = await xcRead(workerData.cacheName);
        parentPort.postMessage({ intercepted, len: result ? result.byteLength : null, first: result ? result[0] : null });
      `;
      const w = new Worker(`(async () => { ${code} })()`, {
        eval: true,
        workerData: { cacheName, raw12: replaceWithRaw12 ? Array.from(replaceWithRaw12) : null },
        env: { ...process.env, GEX_XCACHE_DIR: dir },
      });
      w.once('message', resolve);
      w.once('error', reject);
      w.once('exit', (c) => { if (c !== 0) reject(new Error(`worker exited ${c}`)); });
    });
    const downRes = await runDisappearWorker('disappear-down', null);
    assert.equal(downRes.intercepted, true, 'must deterministically hit ENOENT on observed generation 11');
    assert.equal(downRes.len, null, 'xcRead must return null instead of downgrading to generation 10 after generation 11 disappears');
    const upRes = await runDisappearWorker('disappear-up', rawDis12);
    assert.equal(upRes.intercepted, true, 'must deterministically hit ENOENT on superseded generation 11');
    assert.equal(upRes.len, 512, 'xcRead retry must discover and return replacement generation 12');
    assert.equal(upRes.first, 0xcc);

    // 12. Concurrent prune safety & suspended-pruner resilience (Node):
    //   (a) writer B capturing X after prune gets order > prune floor (not 1),
    //   (b) writer A resuming with its pre-prune order is rejected as superseded,
    //   (c) without writer B, writer A still cannot resurrect pruned X,
    //   (d) even if a suspended pruner resumes and unlinks `${dir}/prn-old` AFTER
    //       writer B published post-prune order B, `xcRead('prn-old')` STILL serves
    //       writer B's checkpoint from immutable `.prn-old.gen/<B>`.
    assert.equal(await xcWrite('prn-keep', new Uint8Array([0x01])), true);
    assert.equal(await xcWrite('prn-old', new Uint8Array([0x02])), true);
    const staleOrdA = await xcCaptureOrder('prn-old');
    assert.equal(await xcPrune('prn-', 'prn-keep'), 1);
    assert.equal(await xcRead('prn-old'), null, 'pruned payload must be gone');
    assert.equal(await xcWrite('prn-old', new Uint8Array([0x0a]), { order: staleOrdA }), false);
    assert.equal(await xcRead('prn-old'), null, 'pre-prune capture must not resurrect pruned cache');
    const freshOrdB = await xcCaptureOrder('prn-old');
    assert.ok(freshOrdB > staleOrdA, `post-prune order (${freshOrdB}) must exceed pre-prune order (${staleOrdA})`);
    assert.equal(await xcWrite('prn-old', new Uint8Array([0x0b, 0x0b]), { order: freshOrdB }), true);
    assert.equal(await xcWrite('prn-old', new Uint8Array([0x0a]), { order: staleOrdA }), false);
    assert.deepEqual(await xcRead('prn-old'), new Uint8Array([0x0b, 0x0b]));
    // Simulate suspended pruner unlinking the newly published compatibility link:
    rmSync(join(dir, 'prn-old'), { force: true });
    assert.deepEqual(
      await xcRead('prn-old'),
      new Uint8Array([0x0b, 0x0b]),
      'xcRead must retain post-prune checkpoint even if a suspended pruner unlinks compatibility file',
    );

    // 13. Live heartbeat mtime renewal and live-holder mutual exclusion:
    // Holding the lock across >1 heartbeat interval (1.25s) refreshes `<k>.lock`
    // mtime while held, and a second concurrent contender waits cleanly without
    // stealing the live lock.
    let initialMtimeMs = 0;
    let refreshedMtimeMs = 0;
    let holderExitedAt = 0;
    let waiterEnteredAt = 0;
    const holderP = xcCaptureOrdered('hb-live', async () => {
      const lockFile = join(dir, '.hb-live.lock.d', '1.lock');
      initialMtimeMs = statSync(lockFile).mtimeMs;
      await new Promise((r) => setTimeout(r, 1250));
      refreshedMtimeMs = statSync(lockFile).mtimeMs;
      holderExitedAt = performance.now();
      return { ok: true };
    });
    await new Promise((r) => setTimeout(r, 50));
    const waiterP = xcCaptureOrdered('hb-live', () => {
      waiterEnteredAt = performance.now();
      return { ok: true };
    });
    const [hb1, hb2] = await Promise.all([holderP, waiterP]);
    assert.equal(hb1.order, 1n);
    assert.equal(hb2.order, 2n);
    assert.ok(refreshedMtimeMs > initialMtimeMs, `heartbeat must advance lock mtime (${initialMtimeMs} -> ${refreshedMtimeMs})`);
    assert.ok(waiterEnteredAt >= holderExitedAt - 1, 'contender must wait for live holder instead of stealing lock');
  });
});

test('OPFS branch enforces navigator.locks, freshness supersession, fail-closed reads, and sidecar pruning', async () => {
  const prevDir = process.env.GEX_XCACHE_DIR;
  delete process.env.GEX_XCACHE_DIR;
  const navDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const files = new Map();
  const lockChains = new Map();
  const lockNamesSeen = [];
  let injectReadErrorOn = null;

  const makeMockDir = () => ({
    async getFileHandle(name, opts = {}) {
      if (injectReadErrorOn && name === injectReadErrorOn) {
        const err = new Error(`simulated OPFS I/O failure on ${name}`);
        err.name = 'InvalidStateError';
        throw err;
      }
      if (!files.has(name)) {
        if (!opts.create) {
          const err = new Error(`not found: ${name}`);
          err.name = 'NotFoundError';
          throw err;
        }
        files.set(name, new Uint8Array(0));
      }
      return {
        async getFile() {
          const bytes = files.get(name) ?? new Uint8Array(0);
          return {
            size: bytes.byteLength,
            slice: (start, end) => ({
              arrayBuffer: async () => bytes.slice(start, end).buffer,
            }),
            arrayBuffer: async () => bytes.slice().buffer,
            text: async () => new TextDecoder().decode(bytes),
          };
        },
        async createWritable() {
          const parts = [];
          let aborted = false;
          return {
            async write(chunk) {
              if (typeof chunk === 'string') parts.push(new TextEncoder().encode(chunk));
              else parts.push(new Uint8Array(chunk).slice());
            },
            async close() {
              if (aborted) return;
              const len = parts.reduce((acc, p) => acc + p.byteLength, 0);
              const out = new Uint8Array(len);
              let off = 0;
              for (const p of parts) { out.set(p, off); off += p.byteLength; }
              files.set(name, out);
            },
            async abort() { aborted = true; },
          };
        },
      };
    },
    async removeEntry(name) {
      if (!files.delete(name)) {
        const err = new Error(`not found: ${name}`);
        err.name = 'NotFoundError';
        throw err;
      }
    },
    async *keys() {
      for (const k of [...files.keys()]) yield k;
    },
  });

  const setNavigator = (val) => {
    Object.defineProperty(globalThis, 'navigator', {
      value: val,
      configurable: true,
      writable: true,
    });
  };

  try {
    // 1. Missing navigator.locks in OPFS environment must fail explicitly.
    setNavigator({ storage: { getDirectory: async () => makeMockDir() } });
    await assert.rejects(
      () => xcWrite('opfs-nolock', new Uint8Array([1, 2, 3])),
      /requires navigator\.locks/,
      'OPFS without Web Locks must fail explicitly rather than using isolate-local queue',
    );

    // 2. With per-lock-name navigator.locks: write, read, supersession, fail-closed IO, prune.
    setNavigator({
      storage: { getDirectory: async () => makeMockDir() },
      locks: {
        request(lockName, _opts, cb) {
          lockNamesSeen.push(lockName);
          const prev = lockChains.get(lockName) ?? Promise.resolve();
          const run = prev.catch(() => {}).then(() => cb());
          lockChains.set(lockName, run.catch(() => {}));
          return run;
        },
      },
    });

    const ord1 = await xcCaptureOrder('opfs-key');
    const ord2 = await xcCaptureOrder('opfs-key');
    assert.equal(ord1, 1n);
    assert.equal(ord2, 2n);
    assert.ok(lockNamesSeen.includes('gex-xcache-opfs-key'), 'OPFS order allocation must acquire per-key Web Lock');

    // Newer order 2 publishes first; delayed older order 1 is rejected as superseded.
    assert.equal(await xcWrite('opfs-key', new Uint8Array([0x22, 0x22]), { order: ord2 }), true);
    assert.equal(await xcWrite('opfs-key', new Uint8Array([0x11, 0x11]), { order: ord1 }), false);
    assert.deepEqual(await xcRead('opfs-key'), new Uint8Array([0x22, 0x22]));

    // Non-NotFoundError on OPFS committed-order read must reject publication (fail-closed).
    injectReadErrorOn = 'opfs-key';
    await assert.rejects(
      () => xcWrite('opfs-key', new Uint8Array([0x33, 0x33]), { order: 3n }),
      /simulated OPFS I\/O failure/,
    );
    injectReadErrorOn = null;
    assert.deepEqual(await xcRead('opfs-key'), new Uint8Array([0x22, 0x22]), 'existing OPFS cache untouched after IO error');

    // Indeterminate OPFS header, malformed GEXXCE01, zero allocated counter,
    // and oversized u64 order counter must all fail closed.
    files.set('opfs-indet', new Uint8Array(10).fill(0x77));
    await assert.rejects(
      () => xcWrite('opfs-indet', new Uint8Array([1, 2]), { order: 1n }),
      /indeterminate xcache header/,
      'short OPFS file must fail closed',
    );
    const badOpfsV1 = new Uint8Array(24);
    badOpfsV1.set(new TextEncoder().encode('GEXXCE01'), 0);
    new DataView(badOpfsV1.buffer).setUint32(8, 4, true);
    files.set('opfs-bad-v1', badOpfsV1);
    await assert.rejects(
      () => xcWrite('opfs-bad-v1', new Uint8Array([1, 2]), { order: 1n }),
      /malformed GEXXCE01 envelope/,
      'malformed OPFS GEXXCE01 must fail closed',
    );
    files.set('.opfs-zero.ord', new TextEncoder().encode('0:0'));
    await assert.rejects(
      () => xcCaptureOrder('opfs-zero'),
      RangeError,
      'persisted zero OPFS allocated counter must reject',
    );
    files.set('.opfs-ovf.ord', new TextEncoder().encode('18446744073709551616:0'));
    await assert.rejects(
      () => xcCaptureOrder('opfs-ovf'),
      RangeError,
      'oversized OPFS .ord counter must throw RangeError',
    );

    // OPFS xcPrune coordinates via the exact per-key Web Lock (`gex-xcache-pref-old`),
    // removes stale payloads and legacy .seq files, advances+retains `.ord`, and
    // aborts fail-closed on storage error without resetting `.ord` or removing payload.
    assert.equal(await xcWrite('pref-keep', new Uint8Array([1])), true);
    assert.equal(await xcWrite('pref-old', new Uint8Array([2])), true);
    assert.equal(await xcWrite('pref-err', new Uint8Array([3])), true);
    files.set('.pref-err.ord', new TextEncoder().encode('10:0'));
    files.set('.pref-old.seq', new TextEncoder().encode('1'));
    files.set('.pref-keep.seq', new TextEncoder().encode('1'));
    const opfsStaleOrdA = await xcCaptureOrder('pref-old');
    lockNamesSeen.length = 0;
    injectReadErrorOn = '.pref-err.ord';
    const pruned = await xcPrune('pref-', 'pref-keep');
    injectReadErrorOn = null;
    assert.equal(pruned, 1, 'valid stale key pruned while unreadable key skipped fail-closed');
    assert.ok(lockNamesSeen.includes('gex-xcache-pref-old'), 'OPFS prune must acquire exact per-key writer lock');
    assert.ok(!lockNamesSeen.includes('gex-xcache-prune-pref-'), 'OPFS prune must not rely on an unrelated prefix lock');
    // Unreadable `.pref-err.ord` caused fail-closed skip: payload & `.ord` preserved!
    assert.equal(files.has('pref-err'), true, 'fail-closed OPFS prune must preserve payload on .ord error');
    assert.equal(new TextDecoder().decode(files.get('.pref-err.ord')), '10:0', 'fail-closed OPFS prune must not reset .ord');
    assert.equal(files.has('pref-keep'), true);
    assert.equal(files.has('.pref-keep.ord'), true);
    assert.equal(files.has('pref-old'), false, 'stale OPFS payload must be removed');
    assert.equal(files.has('.pref-old.ord'), true, 'monotonic floor sidecar must be preserved');
    assert.equal(files.has('.pref-old.seq'), false, 'legacy .seq must be removed');
    assert.equal(files.has('.pref-keep.seq'), false, 'legacy .seq must be removed');
    // Pre-prune capture A cannot resurrect `pref-old`, and post-prune B gets strictly higher order.
    assert.equal(await xcWrite('pref-old', new Uint8Array([0xaa]), { order: opfsStaleOrdA }), false);
    assert.equal(await xcRead('pref-old'), null);
    const opfsFreshOrdB = await xcCaptureOrder('pref-old');
    assert.ok(opfsFreshOrdB > opfsStaleOrdA, 'OPFS post-prune order must stay strictly above pre-prune capture');
    assert.equal(await xcWrite('pref-old', new Uint8Array([0xbb, 0xbb]), { order: opfsFreshOrdB }), true);
    assert.equal(await xcWrite('pref-old', new Uint8Array([0xaa]), { order: opfsStaleOrdA }), false);
    assert.deepEqual(await xcRead('pref-old'), new Uint8Array([0xbb, 0xbb]));
  } finally {
    if (navDesc) Object.defineProperty(globalThis, 'navigator', navDesc);
    else delete globalThis.navigator;
    if (prevDir !== undefined) process.env.GEX_XCACHE_DIR = prevDir;
  }
});

test('xcPrune removes stale siblings and orphan .tmp files; xcCacheName invalidates on input changes', async () => {
  await withTempXcacheDir(async (dir) => {
    const keep = 'android17-keep0001';
    assert.equal(await xcWrite(keep, new Uint8Array([1, 2, 3, 4])), true);
    assert.equal(await xcWrite('android17-old00001', new Uint8Array([5, 6, 7, 8])), true);
    writeFileSync(join(dir, `.${keep}.seq`), '2');
    writeFileSync(join(dir, '.android17-old00001.seq'), '1');
    // Indeterminate corrupt compatibility sibling must fail closed and be preserved.
    writeFileSync(join(dir, 'android17-corrupt01'), 'stale');
    // Indeterminate immutable generation with ABSENT compatibility link must fail closed.
    mkdirSync(join(dir, '.android17-badgen-nolink.gen'), { recursive: true });
    writeFileSync(join(dir, '.android17-badgen-nolink.gen', '1'), new Uint8Array(12).fill(0x55));
    // Indeterminate immutable generation with VALID compatibility link must fail closed.
    assert.equal(await xcWrite('android17-badgen-validlink', new Uint8Array([9, 8, 7, 6])), true);
    writeFileSync(join(dir, '.android17-badgen-validlink.gen', '2'), new Uint8Array(12).fill(0x66));
    const oldTmp = join(dir, 'android17-keep0001.1234.9999.tmp');
    const liveTmp = join(dir, 'android17-keep0001.5678.live.tmp');
    writeFileSync(oldTmp, 'orphan');
    writeFileSync(liveTmp, 'in-flight');
    writeFileSync(join(dir, 'other-prefix-file'), 'keepme');
    const staleDate = new Date(Date.now() - 300_000);
    utimesSync(oldTmp, staleDate, staleDate);

    const removed = await xcPrune('android17-', keep);
    assert.equal(removed, 2, 'valid stale sibling + aged .tmp removed; live .tmp & indeterminate siblings preserved');
    assert.equal(existsSync(join(dir, 'android17-old00001')), false);
    assert.equal(existsSync(join(dir, 'android17-corrupt01')), true, 'indeterminate sibling must fail closed on prune');
    assert.equal(existsSync(join(dir, '.android17-badgen-nolink.gen', '1')), true, 'indeterminate generation without link must be preserved');
    assert.equal(
      existsSync(join(dir, '.android17-badgen-nolink.lock.d'))
        && readdirSync(join(dir, '.android17-badgen-nolink.lock.d')).some((f) => f.endsWith('.floor')),
      false,
      'failed prune must not publish a .floor marker for badgen-nolink',
    );
    assert.equal(existsSync(join(dir, 'android17-badgen-validlink')), true, 'valid link with indeterminate generation must be preserved');
    assert.equal(existsSync(join(dir, '.android17-badgen-validlink.gen', '2')), true, 'indeterminate generation with valid link must be preserved');
    assert.equal(
      readdirSync(join(dir, '.android17-badgen-validlink.lock.d')).some((f) => f.endsWith('.floor')),
      false,
      'failed prune must not publish a .floor marker for badgen-validlink',
    );
    assert.equal(existsSync(join(dir, '.android17-old00001.seq')), false);
    assert.equal(existsSync(join(dir, `.${keep}.seq`)), false);
    assert.equal(existsSync(join(dir, keep)), true);
    assert.equal(existsSync(join(dir, 'android17-keep0001.5678.live.tmp')), true);
    assert.equal(existsSync(join(dir, 'other-prefix-file')), true);
    assert.ok(
      readdirSync(join(dir, '.android17-old00001.lock.d')).some((f) => f.endsWith('.floor')),
      'pruned sibling must record an immutable .floor marker',
    );
  });

  const base = {
    prefix: 'android17-',
    manifestEtag: 'etag-1',
    kernelBytes: new Uint8Array([1, 2, 3, 4]),
    shimBytes: new Uint8Array([5, 6, 7, 8]),
    seedBytes: new Uint8Array([9, 10, 11, 12]),
    switches: 'm64-fjit0',
  };
  const n0 = xcCacheName(base);
  assert.ok(n0.startsWith('android17-'));
  assert.equal(xcCacheName(base), n0);
  assert.notEqual(xcCacheName({ ...base, manifestEtag: 'etag-2' }), n0);
  assert.notEqual(xcCacheName({ ...base, kernelBytes: new Uint8Array([1, 2, 3, 9]) }), n0);
  assert.notEqual(xcCacheName({ ...base, shimBytes: new Uint8Array([5, 6, 7, 9]) }), n0);
  assert.notEqual(xcCacheName({ ...base, seedBytes: new Uint8Array([9, 10, 11, 9]) }), n0);
  assert.notEqual(xcCacheName({ ...base, switches: 'm64-fjit3' }), n0);
});

test('kernel k_store_checkpoint, entropy/places persistence, and restore bounds hardening', { skip: !HAVE_K64 }, async () => {
  await withTempXcacheDir(async () => {
    const k1 = await instantiateKernel64();
    const { exp, kMem, procMem } = k1;
    exp.k_xcache_enable();

    // 1. Repeatable cross-process entropy streams + loader-only scoping (B1).
    const seed = 0x123456789abcdef1n;
    exp.k_entropy_fix_loader(seed);
    assert.equal(exp.k_entropy_seed(), seed);
    assert.equal(exp.k_entropy_is_loader_only(), 1, 'k_entropy_fix_loader must set loader-only mode');
    exp.k_entropy_fix(seed);
    assert.equal(exp.k_entropy_is_loader_only(), 0, 'explicit k_entropy_fix must clear loader-only mode');

    const writeProcStr = (off, s) => {
      const b = new TextEncoder().encode(s);
      new Uint8Array(procMem.buffer, off, b.length).set(b);
      return [BigInt(off), b.length];
    };
    const [pSh, lSh] = writeProcStr(0x1000, '/system/bin/sh');
    const [pLib, lLib] = writeProcStr(0x1100, '/system/lib64/libc.so');

    const kSh1 = exp.k_entropy_exec(1, pSh, lSh);
    const kSh2 = exp.k_entropy_exec(2, pSh, lSh);
    const kFork = exp.k_entropy_fork(1, 3);
    assert.notEqual(kSh1, 0n);
    assert.notEqual(kSh1, kSh2, '1st and 2nd exec of same binary must get distinct keys');
    assert.equal(exp.k_entropy_proc_key(3), kFork);

    // Re-fixing the same seed resets exec counters so boot 2 reproduces exact keys.
    exp.k_entropy_fix(seed);
    assert.equal(exp.k_entropy_exec(1, pSh, lSh), kSh1);
    assert.equal(exp.k_entropy_exec(2, pSh, lSh), kSh2);
    assert.equal(exp.k_entropy_fork(1, 3), kFork);

    // 2. Empty checkpoint returns unchanged.
    const emptyRes = await xcSaveCheckpoint(exp, kMem, 'ktest', 1);
    assert.equal(emptyRes.saved, false);
    assert.equal(emptyRes.reason, 'unchanged');

    // 3. Populate places, slots, key_path, and a module in k1, then checkpoint.
    const objKey = 0xdeadbeefcafe0001n;
    const pageKey = 0xdeadbeefcafe0002n;
    const pageNum = 0x3fcc95n;
    const placedBase = exp.k_place(objKey, 0x20000n);
    assert.ok(placedBase > 0n);

    const wasmPayload = new Uint8Array(256);
    for (let i = 0; i < wasmPayload.length; i++) wasmPayload[i] = (i * 13 + 7) & 0xff;
    new Uint8Array(procMem.buffer, 0x2000, wasmPayload.length).set(wasmPayload);
    // dirs: one 12-byte (page u64, packed dispatch entry u32) entry.
    // Encode flat slotBase as packed (table << 24) | offset matching entry_to_flat_slot
    // where slots_per_table = floor(DISPATCH_TABLE_MAX_SLOTS=10_000_000 / 1024) * 1024 = 9_999_360.
    const SLOTS_PER_TABLE = Math.floor(10_000_000 / 1024) * 1024;
    const dirsDv = new DataView(procMem.buffer, 0x3000, 12);
    const slotBase = Number(exp.k_slot_alloc(1024n));
    assert.ok(slotBase > 0);
    const slotEntry = (((Math.floor(slotBase / SLOTS_PER_TABLE)) << 24) | (slotBase % SLOTS_PER_TABLE)) >>> 0;
    exp.k_slot_put(pageNum, pageKey, slotEntry);
    dirsDv.setBigUint64(0, pageNum, true);
    dirsDv.setUint32(8, slotEntry, true);

    const modId = exp.k_mod_store(0x2000n, wasmPayload.length, BigInt(slotBase + 1024), 0x3000n, 12);
    assert.ok(modId >= 2);
    exp.k_key_path(pageKey, pLib, lLib, 1313352n, 1700000000n);
    exp.k_key_path(objKey, pLib, lLib, 1313352n, 1700000000n);
    exp.k_mod_claim(pageNum, pageKey, modId);
    exp.k_mod_claim_object(objKey, modId);

    assert.ok(exp.k_store_unsaved_bytes() >= wasmPayload.length);
    const cp1 = await xcSaveCheckpoint(exp, kMem, 'ktest', 1, undefined, 'unit');
    assert.equal(cp1.saved, true);
    assert.ok(cp1.bytes > wasmPayload.length);

    // After commit, unsaved bytes drop to 0 and a repeat checkpoint is unchanged.
    assert.equal(exp.k_store_unsaved_bytes(), 0);
    const cp2 = await xcSaveCheckpoint(exp, kMem, 'ktest', 1);
    assert.equal(cp2.saved, false);
    assert.equal(cp2.reason, 'unchanged');

    // 3b. Unrestorable anonymous module (no VFS k_key_path) must not report unsaved bytes.
    const anonMod = exp.k_mod_store(0x2000n, wasmPayload.length, BigInt(slotBase + 2048), 0x3000n, 12);
    assert.ok(anonMod > modId);
    assert.equal(exp.k_store_unsaved_bytes(), 0, 'unrestorable module must not trigger re-save');
    const cpAnon = await xcSaveCheckpoint(exp, kMem, 'ktest', 1);
    assert.equal(cpAnon.saved, false);
    assert.equal(cpAnon.reason, 'unchanged');

    // 4. Restore into a brand-new kernel instance with a pre-existing pin (N4)
    // and verify full state recovery + pin precedence.
    const rawRestored = await xcRead('ktest');
    assert.ok(rawRestored);
    const k2 = await instantiateKernel64();
    const pinKey = 0xfeedface00000001n;
    const pinBase = 0x7000000n;
    k2.exp.k_place_set(pinKey, pinBase, 0x20000n);
    // Also pin objKey to a different address to prove existing pin beats restored place.
    const overrideBase = 0x7060000n;
    k2.exp.k_place_set(objKey, overrideBase, 0x20000n);
    const at = k2.exp.k_store_restore_buf(rawRestored.length) >>> 0;
    assert.ok(at > 0);
    try { k2.kMem.grow(0); } catch {}
    new Uint8Array(k2.kMem.buffer).set(rawRestored, at);
    const count = k2.exp.k_store_restore();
    assert.equal(count, 1, 'restored module count must be 1');
    assert.equal(k2.exp.k_entropy_seed(), seed, 'entropy seed must be restored');
    assert.equal(k2.exp.k_entropy_is_loader_only(), 1, 'ordinary xcache restore must scope seed to loader-only mode (B1)');

    // Explicit GEX_FIXED_RANDOM before restore keeps full deterministic mode
    // AND preserves the user's explicit seed instead of overwriting with cache seed.
    const kExplicit = await instantiateKernel64();
    kExplicit.exp.k_entropy_fix(0x9999n);
    assert.equal(kExplicit.exp.k_entropy_is_loader_only(), 0);
    const atExp = kExplicit.exp.k_store_restore_buf(rawRestored.length) >>> 0;
    try { kExplicit.kMem.grow(0); } catch {}
    new Uint8Array(kExplicit.kMem.buffer).set(rawRestored, atExp);
    assert.equal(kExplicit.exp.k_store_restore(), 1);
    assert.equal(kExplicit.exp.k_entropy_is_loader_only(), 0, 'explicit fixedRandom must stay full deterministic after restore');
    assert.equal(kExplicit.exp.k_entropy_seed(), 0x9999n, 'explicit fixedRandom seed must not be overwritten by cache seed');

    // R1: Every restored slot entry must strictly lie below the restored mark,
    // and a crafted cache whose slot entry has base >= mark must be rejected (-4)
    // with the slot map cleared.
    const nextSlot = Number(k2.exp.k_slot_alloc(1024n));
    assert.ok(nextSlot > slotBase, `fresh allocation (${nextSlot}) must be strictly above restored slotBase (${slotBase})`);
    // Locate the serialized slot entry (pageNum u64 LE, pageKey u64 LE, slotEntry u32 LE)
    // followed immediately by mark (u64 LE) in rawRestored and corrupt mark down to slotBase!
    const badMarkPayload = new Uint8Array(rawRestored);
    const bmdv = new DataView(badMarkPayload.buffer, badMarkPayload.byteOffset, badMarkPayload.byteLength);
    let foundMarkOff = -1;
    for (let o = 0; o + 28 <= badMarkPayload.length; o++) {
      if (bmdv.getBigUint64(o, true) === pageNum
        && bmdv.getBigUint64(o + 8, true) === pageKey
        && bmdv.getUint32(o + 16, true) === slotEntry) {
        foundMarkOff = o + 20;
        break;
      }
    }
    assert.ok(foundMarkOff > 0, 'must locate serialized slot entry + mark in v2 payload');
    assert.ok(bmdv.getBigUint64(foundMarkOff, true) > BigInt(slotBase), 'saved mark must strictly exceed every serialized slot base');
    bmdv.setBigUint64(foundMarkOff, BigInt(slotBase), true);
    const kBadMark = await instantiateKernel64();
    const atBm = kBadMark.exp.k_store_restore_buf(badMarkPayload.length) >>> 0;
    try { kBadMark.kMem.grow(0); } catch {}
    new Uint8Array(kBadMark.kMem.buffer).set(badMarkPayload, atBm);
    assert.equal(kBadMark.exp.k_store_restore(), -4, 'slot entry with base >= mark must be rejected with -4');
    assert.equal(kBadMark.exp.k_slot_get(pageNum, pageKey), 0, 'rejected restore must clear slot map');

    // Legacy k_store_save failure retry (B2): k_store_save must NOT advance
    // saved_mods until k_store_save_commit() is called.
    const kLeg = await instantiateKernel64();
    kLeg.exp.k_xcache_enable();
    const [pLibL, lLibL] = (() => {
      const b = new TextEncoder().encode('/system/lib64/libc.so');
      new Uint8Array(kLeg.procMem.buffer, 0x1100, b.length).set(b);
      return [0x1100n, b.length];
    })();
    new Uint8Array(kLeg.procMem.buffer, 0x2000, wasmPayload.length).set(wasmPayload);
    const legSlot = Number(kLeg.exp.k_slot_alloc(1024n));
    kLeg.exp.k_slot_put(pageNum, pageKey, legSlot);
    const legDv = new DataView(kLeg.procMem.buffer, 0x3000, 12);
    legDv.setBigUint64(0, pageNum, true);
    legDv.setUint32(8, legSlot, true);
    const legMod = kLeg.exp.k_mod_store(0x2000n, wasmPayload.length, BigInt(legSlot + 1024), 0x3000n, 12);
    kLeg.exp.k_key_path(pageKey, pLibL, lLibL, 1313352n, 1700000000n);
    kLeg.exp.k_mod_claim(pageNum, pageKey, legMod);
    const firstSaveLen = kLeg.exp.k_store_save(1) >>> 0;
    assert.ok(firstSaveLen > wasmPayload.length);
    // Simulate competing save while in-flight: must return 0.
    assert.equal(kLeg.exp.k_store_save(1) >>> 0, 0, 'concurrent k_store_save must be blocked while in-flight');
    // Simulate failed write: release without commit -> retry MUST still produce full save!
    kLeg.exp.k_store_save_done();
    assert.ok(kLeg.exp.k_store_unsaved_bytes() >= wasmPayload.length, 'failed save must keep unsaved bytes');
    const retrySaveLen = kLeg.exp.k_store_save(1) >>> 0;
    assert.equal(retrySaveLen, firstSaveLen, 'retry after failed write must re-serialize same modules');
    kLeg.exp.k_store_save_commit();
    kLeg.exp.k_store_save_done();
    assert.equal(kLeg.exp.k_store_unsaved_bytes(), 0, 'commit must clear unsaved bytes');
    assert.equal(kLeg.exp.k_store_save(1) >>> 0, 0, 'no redundant save after commit');
    assert.equal(k2.exp.k_place(pinKey, 0x20000n), pinBase, 'pre-existing pin must survive restore');
    assert.equal(k2.exp.k_place(objKey, 0x20000n), overrideBase, 'pre-existing pin must take precedence over restored place');
    assert.equal(k2.exp.k_slot_get(pageNum, pageKey), slotEntry, 'slot map must be restored');
    assert.equal(k2.exp.k_mod_for(pageNum, pageKey, 0), modId, 'by_page claim must be restored');
    assert.equal(k2.exp.k_mod_len(modId), wasmPayload.length, 'module payload length must match');

    // Verify restored payload bytes match bit-for-bit.
    const readLen = k2.exp.k_mod_read(modId, 0x4000n, wasmPayload.length);
    assert.equal(readLen, wasmPayload.length);
    assert.deepEqual(new Uint8Array(k2.procMem.buffer, 0x4000, wasmPayload.length), wasmPayload);

    // 4b. Over-mark-limit checkpoint (BL1) must return over_mark_limit (-3) and
    // preserve the existing valid cache file on disk.
    const beforeMarkRaw = await xcRead('ktest');
    const hugeSlot = exp.k_slot_alloc(0x80000000n);
    assert.ok(hugeSlot > 0n);
    const page2 = 0x3fcc96n;
    const pageKey2 = 0xdeadbeefcafe0003n;
    exp.k_key_path(pageKey2, pLib, lLib, 1313352n, 1700000000n);
    const modId2 = exp.k_mod_store(0x2000n, wasmPayload.length, hugeSlot + 1024n, 0x3000n, 12);
    exp.k_mod_claim(page2, pageKey2, modId2);
    const cpOver = await xcSaveCheckpoint(exp, kMem, 'ktest', 1);
    assert.equal(cpOver.saved, false);
    assert.equal(cpOver.reason, 'over_mark_limit');
    assert.deepEqual(await xcRead('ktest'), beforeMarkRaw, 'existing valid cache must remain untouched on over_mark_limit');

    // 5. Crafted corrupt / huge-count payloads must be rejected cleanly without trapping,
    // and pre-existing pins must survive a failed restore.
    const k3 = await instantiateKernel64();
    k3.exp.k_place_set(pinKey, pinBase, 0x20000n);
    const bad = new Uint8Array(64);
    bad.set(new TextEncoder().encode('GEXXC\x00\x00\x02'), 0);
    const bdv = new DataView(bad.buffer);
    bdv.setBigUint64(8, seed, true);
    bdv.setBigUint64(16, 0x7000000n, true);
    // Claim 0x7fffffff places in a 64-byte buffer -> must reject with -1, not OOM/trap.
    bdv.setUint32(24, 0x7fffffff, true);
    const at3 = k3.exp.k_store_restore_buf(bad.length) >>> 0;
    try { k3.kMem.grow(0); } catch {}
    new Uint8Array(k3.kMem.buffer).set(bad, at3);
    assert.equal(k3.exp.k_store_restore(), -1);
    assert.equal(k3.exp.k_place(pinKey, 0x20000n), pinBase, 'pre-existing pin must survive failed restore');

    // 6. Independent-kernel `xcSaveCheckpoint` capture+order atomicity &
    // `'superseded'` return path (zero test seams in production xcache.mjs):
    // kOld captures 1 module first (order 1) via `xcCaptureOrdered`. Right after
    // its capture+order lock releases (when `k_store_save_ptr` is called),
    // kNew captures 2 modules (order 2) and commits first. When kOld resumes
    // and attempts to publish, `xcSaveCheckpoint` MUST return `superseded`,
    // MUST NOT commit `saved_mods`, MUST release `k_store_save_done`, and
    // kNew's 2-module cache MUST survive on disk.
    const populateKernel = async (numMods) => {
      const inst = await instantiateKernel64();
      inst.exp.k_xcache_enable();
      const libPath = new TextEncoder().encode('/system/lib64/libc.so');
      new Uint8Array(inst.procMem.buffer, 0x1100, libPath.length).set(libPath);
      const dv = new DataView(inst.procMem.buffer, 0x3000, 12);
      for (let i = 0; i < numMods; i++) {
        const pNum = 0x400000n + BigInt(i);
        const pKey = 0xaa00000000000001n + BigInt(i);
        const modBytes = new Uint8Array(128).fill(0x40 + numMods * 16 + i);
        new Uint8Array(inst.procMem.buffer, 0x2000, modBytes.length).set(modBytes);
        const sb = Number(inst.exp.k_slot_alloc(1024n));
        const se = (((Math.floor(sb / SLOTS_PER_TABLE)) << 24) | (sb % SLOTS_PER_TABLE)) >>> 0;
        inst.exp.k_slot_put(pNum, pKey, se);
        dv.setBigUint64(0, pNum, true);
        dv.setUint32(8, se, true);
        const mid = inst.exp.k_mod_store(0x2000n, modBytes.length, BigInt(sb + 1024), 0x3000n, 12);
        inst.exp.k_key_path(pKey, 0x1100n, libPath.length, 1313352n, 1700000000n);
        inst.exp.k_mod_claim(pNum, pKey, mid);
      }
      return inst;
    };
    const kOld = await populateKernel(1);
    let oldCommitCalled = false;
    let oldDoneCalled = false;
    const oldRes = await (async () => {
      // (a) kOld captures 1 module + order 1 atomically via production `xcCaptureOrdered`.
      // Then kNew captures 2 modules + order 2 and commits via production `xcSaveCheckpoint`.
      // Finally kOld resumes and attempts to publish order 1 -> rejected as superseded!
      let metaLenOld = 0;
      const capOld = await xcCaptureOrdered('indep-kernels-rev', () => {
        metaLenOld = kOld.exp.k_store_checkpoint(1) | 0;
        return { ok: metaLenOld > 0, value: metaLenOld };
      });
      assert.equal(capOld.order, 1n, 'first independent kernel capture must receive order 1');
      // Now kNew captures (order 2) and commits via production `xcSaveCheckpoint`!
      const kNew2 = await populateKernel(2);
      const resNew2 = await xcSaveCheckpoint(kNew2.exp, kNew2.kMem, 'indep-kernels-rev', 1, undefined, 'new2');
      assert.equal(resNew2.saved, true);
      assert.equal(resNew2.reason, 'ok');
      // Now kOld finishes copying its older order-1 snapshot and attempts to publish!
      try { kOld.kMem.grow(0); } catch {}
      const mPtr = kOld.exp.k_store_save_ptr() >>> 0;
      const pPtr = kOld.exp.k_store_plan_ptr() >>> 0;
      const pLen = kOld.exp.k_store_plan_len() >>> 0;
      const chunksOld = [new Uint8Array(kOld.kMem.buffer, mPtr, metaLenOld).slice()];
      const planOld = pLen > 0 ? new Uint32Array(kOld.kMem.buffer, pPtr, pLen).slice() : new Uint32Array(0);
      for (let i = 0; i + 1 < planOld.length; i += 2) {
        chunksOld.push(new Uint8Array(kOld.kMem.buffer, planOld[i] >>> 0, planOld[i + 1] >>> 0).slice());
      }
      const oldPublished = await xcWriteChunks('indep-kernels-rev', chunksOld, { order: capOld.order });
      kOld.exp.k_store_save_done();
      assert.equal(oldPublished, false, 'delayed older kernel snapshot must be rejected as superseded');
      assert.ok(kOld.exp.k_store_unsaved_bytes() > 0, 'superseded kernel must keep unsaved bytes');
      // Restore on-disk cache into a fresh kernel and prove kNew2's 2 modules survived!
      const survived = await xcRead('indep-kernels-rev');
      assert.ok(survived);
      const kCheck = await instantiateKernel64();
      const atChk = kCheck.exp.k_store_restore_buf(survived.length) >>> 0;
      try { kCheck.kMem.grow(0); } catch {}
      new Uint8Array(kCheck.kMem.buffer).set(survived, atChk);
      assert.equal(kCheck.exp.k_store_restore(), 2, 'newer 2-module kernel snapshot must survive on disk');

      // (b) Direct `xcSaveCheckpoint` returning `{ saved: false, reason: 'superseded' }`
      // when a competing write with higher order lands between capture and publish:
      const kSup = await populateKernel(1);
      // Pre-seed order 10 on disk; force `xcSaveCheckpoint` to receive order 10?
      // No — `.ord` always allocates > committedOrder! Instead trigger a
      // higher-order write from inside a Worker while `xcSaveCheckpoint` is
      // between `xcCaptureOrdered` and `xcWriteChunksStatus` by blocking inside
      // `k_store_save_ptr` using a synchronous `Atomics.wait` until the Worker
      // commits order 2!
      const supSab = new SharedArrayBuffer(8);
      const supGate = new Int32Array(supSab);
      const xcacheUrl2 = new URL('../../hosts/browser/js/xcache.mjs', import.meta.url).href;
      const supProxy = {
        ...kSup.exp,
        k_store_save_ptr() {
          // kSup already captured snapshot + order 1 and released the lock.
          // Spawn a real Worker that captures order 2 & publishes, and wait
          // synchronously on SharedArrayBuffer until it finishes!
          const w = new Worker(`(async () => {
            const { workerData } = await import('node:worker_threads');
            const { xcWrite } = await import(${JSON.stringify(xcacheUrl2)});
            const g = new Int32Array(workerData.sab);
            await xcWrite('sup-cp', new Uint8Array([0xee, 0xdd, 0xcc, 0xbb]));
            Atomics.store(g, 0, 1);
            Atomics.notify(g, 0, 1);
          })()`, { eval: true, workerData: { sab: supSab }, env: { ...process.env } });
          w.unref?.();
          const deadline = Date.now() + 10_000;
          while (Atomics.load(supGate, 0) === 0 && Date.now() < deadline) {
            Atomics.wait(supGate, 0, 0, 25);
          }
          assert.equal(Atomics.load(supGate, 0), 1, 'competing Worker must finish order-2 commit');
          return kSup.exp.k_store_save_ptr();
        },
        k_store_save_commit() {
          oldCommitCalled = true;
          return kSup.exp.k_store_save_commit();
        },
        k_store_save_done() {
          oldDoneCalled = true;
          return kSup.exp.k_store_save_done();
        },
      };
      return xcSaveCheckpoint(supProxy, kSup.kMem, 'sup-cp', 1, undefined, 'sup');
    })();
    assert.equal(oldRes.saved, false);
    assert.equal(oldRes.reason, 'superseded', 'xcSaveCheckpoint must surface superseded when newer commit wins');
    assert.equal(oldCommitCalled, false, 'superseded xcSaveCheckpoint must not call k_store_save_commit');
    assert.equal(oldDoneCalled, true, 'superseded xcSaveCheckpoint must release k_store_save_done');
    assert.deepEqual(await xcRead('sup-cp'), new Uint8Array([0xee, 0xdd, 0xcc, 0xbb]), 'newer Worker commit must survive');
  });
});
