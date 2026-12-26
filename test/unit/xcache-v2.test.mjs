// Unit & integration tests for Round 3 (P2): validated GEXXCE01 xcache envelope,
// atomic chunked writes & pruning, non-blocking k_store_checkpoint, cross-process
// repeatable entropy + places() persistence, and hardened k_store_restore bounds.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import {
  xcCacheName,
  xcCaptureOrder,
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
    // PRODUCTION `xcCaptureOrder` (synchronized via SharedArrayBuffer barrier,
    // zero setTimeout races!):
    //   - Worker A captures production order 1 first, then blocks on barrier.
    //   - Worker B captures production order 2, publishes its payload, wakes A.
    //   - Worker A resumes and attempts to publish its older order 1 payload.
    // Worker B's newer payload MUST survive and Worker A MUST return false.
    const xcacheUrl = new URL('../../hosts/browser/js/xcache.mjs', import.meta.url).href;
    const barrierSab = new SharedArrayBuffer(16);
    const barrier = new Int32Array(barrierSab);
    const spawnOrderedWorker = (role, byteVal, size) => new Promise((resolve, reject) => {
      const code = `
        const { workerData, parentPort } = await import('node:worker_threads');
        const { xcCaptureOrder, xcWriteChunks } = await import(${JSON.stringify(xcacheUrl)});
        const { role, byteVal, size, sab } = workerData;
        const gate = new Int32Array(sab);
        const buf = new Uint8Array(size);
        buf.fill(byteVal);
        if (role === 'A') {
          const order = await xcCaptureOrder('cross-worker');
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
          const order = await xcCaptureOrder('cross-worker');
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
    const leftoverAfterWorkers = readdirSync(dir).filter((f) => f.endsWith('.tmp') || f.endsWith('.lock') || f.endsWith('.reap'));
    assert.deepEqual(leftoverAfterWorkers, [], 'no orphan .tmp, .lock, or .reap files after cross-worker writes');

    // 8. Concurrent dead-PID lock recovery across 2 real Workers:
    // Pre-seed a lockfile owned by a guaranteed-dead PID (999999). Two
    // concurrent Workers race to recover it via the serialized .reap lock;
    // neither steals the other's live lock, both publish cleanly in order,
    // and no .lock/.reap/.tmp files remain.
    const deadLock = join(dir, '.dead-recover.lock');
    writeFileSync(deadLock, '999999:deadbeef');
    const spawnDeadRecoverWorker = (byteVal) => new Promise((resolve, reject) => {
      const code = `
        const { workerData, parentPort } = await import('node:worker_threads');
        const { xcWrite } = await import(${JSON.stringify(xcacheUrl)});
        const ok = await xcWrite('dead-recover', new Uint8Array(4096).fill(workerData.byteVal));
        parentPort.postMessage({ ok });
      `;
      const w = new Worker(`(async () => { ${code} })()`, {
        eval: true,
        workerData: { byteVal },
        env: { ...process.env, GEX_XCACHE_DIR: dir },
      });
      w.once('message', resolve);
      w.once('error', reject);
      w.once('exit', (c) => { if (c !== 0) reject(new Error(`worker exited ${c}`)); });
    });
    const [r1, r2] = await Promise.all([
      spawnDeadRecoverWorker(0x5a),
      spawnDeadRecoverWorker(0x6b),
    ]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    const recPayload = await xcRead('dead-recover');
    assert.ok(recPayload && recPayload.length === 4096 && (recPayload[0] === 0x5a || recPayload[0] === 0x6b));
    assert.ok(recPayload.every((b) => b === recPayload[0]), 'recovered cache must be intact single-writer payload');
    assert.equal(existsSync(deadLock), false, 'recovered lockfile must be released cleanly');
    assert.equal(existsSync(`${deadLock}.reap`), false, 'reap lockfile must be cleaned up');

    // 9. Production `xcCaptureOrder` strictly increases across independent calls.
    const o1 = await xcCaptureOrder('ord-check');
    const o2 = await xcCaptureOrder('ord-check');
    assert.equal(o1, 1n);
    assert.equal(o2, 2n);
  });
});

test('xcPrune removes stale siblings and orphan .tmp files; xcCacheName invalidates on input changes', async () => {
  await withTempXcacheDir(async (dir) => {
    const keep = 'android17-keep0001';
    writeFileSync(join(dir, keep), 'ok');
    writeFileSync(join(dir, 'android17-old00001'), 'stale');
    const oldTmp = join(dir, 'android17-keep0001.1234.9999.tmp');
    const liveTmp = join(dir, 'android17-keep0001.5678.live.tmp');
    writeFileSync(oldTmp, 'orphan');
    writeFileSync(liveTmp, 'in-flight');
    writeFileSync(join(dir, 'other-prefix-file'), 'keepme');
    const staleDate = new Date(Date.now() - 300_000);
    utimesSync(oldTmp, staleDate, staleDate);

    const removed = await xcPrune('android17-', keep);
    assert.equal(removed, 2, 'stale sibling + aged .tmp removed; live .tmp preserved');
    assert.deepEqual(readdirSync(dir).sort(), [keep, 'android17-keep0001.5678.live.tmp', 'other-prefix-file'].sort());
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
  });
});
