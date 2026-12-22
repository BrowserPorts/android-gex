import assert from 'node:assert/strict';
import test from 'node:test';
import { Worker } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  COLD_STORE_HEADER_BYTES,
  coldStoreDenseSection,
  coldStoreGet,
  coldStorePut,
  coldStoreStats,
  coldStoreSupported,
  coldStoreUsedBytes,
  locateDense,
  makeColdStore,
  restoreColdStore,
  validateColdStore,
} from '../../hosts/browser/js/cold-store.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const COLD_STORE_PATH = join(HERE, '../../hosts/browser/js/cold-store.mjs');

function encodeUleb(n) {
  const out = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return out;
}

function encodePaddedI32Leb5(val) {
  const out = new Uint8Array(5);
  let v = val | 0;
  for (let i = 0; i < 5; i++) {
    const byte = v & 0x7f;
    v >>= 7;
    out[i] = i < 4 ? (byte | 0x80) : (byte & 0x7f);
  }
  return out;
}

function section(id, body) {
  return [id, ...encodeUleb(body.length), ...body];
}

/** Build a synthetic valid-structure Wasm binary with a `gex.dense` custom
 *  section, optional active element segment on `TABLE_INDEX = 16` (`useImm`),
 *  and repeatable custom payload `salt` to control identity and size. */
function makeSyntheticDenseWasm({ base = 1, count = 300, useImm = true, salt = 0, padBytes = 2048 } = {}) {
  const densePayload = new Uint8Array(8 + 16);
  const ddv = new DataView(densePayload.buffer);
  ddv.setUint32(0, base >>> 0, true);
  ddv.setUint32(4, count >>> 0, true);
  for (let i = 0; i < 16; i++) densePayload[8 + i] = (salt + i) & 0xff;

  const denseName = [...Buffer.from('gex.dense')];
  const denseBody = [...encodeUleb(denseName.length), ...denseName, ...densePayload];

  // Element section (id = 9): 1 active segment on table 16 (flags = 2)
  const elemOffset = useImm
    ? [0x41, ...encodePaddedI32Leb5(base), 0x0b]
    : [0x23, 0x00, 0x0b];
  const elemBody = [
    1, // count = 1
    2, // flags = 2 (active with explicit table index)
    ...encodeUleb(16), // TABLE_INDEX = 16
    ...elemOffset,
    0x00, // elemkind = funcref
    2, // 2 func indices
    0, 1,
  ];

  // Extra custom section for size/uniqueness
  const padName = [...Buffer.from('pad')];
  const pad = new Uint8Array(padBytes);
  for (let i = 0; i < padBytes; i++) pad[i] = ((i * 17 + salt * 31) ^ (i >>> 3)) & 0xff;
  const padBody = [...encodeUleb(padName.length), ...padName, ...pad];

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(9, elemBody),
    ...section(0, denseBody),
    ...section(0, padBody),
  ]);
}

test('coldStoreSupported is true under Node', () => {
  assert.equal(coldStoreSupported(), true);
});

test('locateDense + put/get dedupe across different denseBase (with and without offsetImm) + denseSection extraction', () => {
  const sab = makeColdStore({ maxBytes: 8 * 1024 * 1024, initialBytes: 1024 * 1024, tableSlots: 1024 });
  assert.ok(sab instanceof SharedArrayBuffer);

  for (const useImm of [true, false]) {
    const w1 = makeSyntheticDenseWasm({ base: 17, count: 300, useImm, salt: useImm ? 1 : 2 });
    const w2 = makeSyntheticDenseWasm({ base: 9042, count: 300, useImm, salt: useImm ? 1 : 2 });
    const w1Orig = w1.slice();
    const w2Orig = w2.slice();

    const loc1 = locateDense(w1);
    assert.ok(loc1 && loc1.baseAt >= 0 && loc1.denseLen === 24);
    assert.equal(loc1.offsetImm >= 0, useImm);

    const p1 = coldStorePut(sab, w1, loc1);
    assert.ok(p1);
    assert.equal(p1.hit, false);
    // Caller's buffer must be restored byte-for-byte after put.
    assert.deepEqual(w1, w1Orig);

    // Same module at a different denseBase must deduplicate to the exact same offset!
    const p2 = coldStorePut(sab, w2);
    assert.ok(p2);
    assert.equal(p2.hit, true);
    assert.equal(p2.off, p1.off);
    assert.deepEqual(w2, w2Orig);

    // Restore both bases byte-for-byte.
    assert.deepEqual(coldStoreGet(sab, p1.off, 17), w1Orig);
    assert.deepEqual(coldStoreGet(sab, p2.off, 9042), w2Orig);

    // Extract uncompressed gex.dense section patched to arbitrary base without inflating.
    const ds = coldStoreDenseSection(sab, p1.off, 123456);
    assert.ok(ds && ds.byteLength === 24);
    const dv = new DataView(ds.buffer, ds.byteOffset, ds.byteLength);
    assert.equal(dv.getUint32(0, true), 123456);
    assert.equal(dv.getUint32(4, true), 300);
  }

  const st = coldStoreStats(sab, { scanSingleUse: true });
  assert.equal(st.misses, 2);
  assert.equal(st.hits, 2);
  assert.equal(st.singleUseEntries, 0);
  assert.ok(st.savedBytes > 0);
});

test('same length with different digest never collides, and non-dense modules roundtrip', () => {
  const sab = makeColdStore({ maxBytes: 4 * 1024 * 1024, initialBytes: 1024 * 1024, tableSlots: 1024 });
  const a = makeSyntheticDenseWasm({ base: 5, salt: 10, padBytes: 1024 });
  const b = makeSyntheticDenseWasm({ base: 5, salt: 11, padBytes: 1024 });
  assert.equal(a.byteLength, b.byteLength);

  const pa = coldStorePut(sab, a);
  const pb = coldStorePut(sab, b);
  assert.ok(pa && pb);
  assert.equal(pa.hit, false);
  assert.equal(pb.hit, false);
  assert.notEqual(pa.off, pb.off);
  assert.deepEqual(coldStoreGet(sab, pa.off, 5), a);
  assert.deepEqual(coldStoreGet(sab, pb.off, 5), b);

  // Non-dense minimal Wasm binary (no gex.dense section)
  const plain = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...section(0, [1, 0x78, 1, 2, 3, 4])]);
  const pp = coldStorePut(sab, plain);
  assert.ok(pp && pp.baseAt === -1 && pp.denseLen === 0);
  assert.deepEqual(coldStoreGet(sab, pp.off, 0), plain);
  assert.equal(coldStoreDenseSection(sab, pp.off, 1), null);
});

test('second-sighting bloom admission skips single-use modules and admits on 2nd sighting', () => {
  const sab = makeColdStore({ maxBytes: 4 * 1024 * 1024, initialBytes: 1024 * 1024, tableSlots: 1024 });
  const w1 = makeSyntheticDenseWasm({ base: 10, salt: 99, padBytes: 1024 });
  const w2 = makeSyntheticDenseWasm({ base: 20, salt: 99, padBytes: 1024 });
  const w3 = makeSyntheticDenseWasm({ base: 30, salt: 99, padBytes: 1024 });
  // 1st sighting with forceAdmit:false is skipped (0 bytes consumed in SAB).
  const r1 = coldStorePut(sab, w1, undefined, { forceAdmit: false });
  assert.equal(r1, null);
  // 2nd sighting (even at a different denseBase) is admitted!
  const r2 = coldStorePut(sab, w2, undefined, { forceAdmit: false });
  assert.ok(r2 && r2.hit === false);
  // 3rd sighting hits the published record directly!
  const r3 = coldStorePut(sab, w3, undefined, { forceAdmit: false });
  assert.ok(r3 && r3.hit === true && r3.off === r2.off);
  assert.deepEqual(coldStoreGet(sab, r3.off, 30), w3);
  const st = coldStoreStats(sab);
  assert.equal(st.seenOnce, 1);
  assert.equal(st.misses, 1);
  assert.equal(st.hits, 1);
});

test('cap exhaustion, probe limit, and snapshot save/restore clamp cleanly', () => {
  // Small cap (512 KiB) & small table (64 slots) to exercise full + clamp + restore
  const sab = makeColdStore({ maxBytes: 512 * 1024, initialBytes: 128 * 1024, tableSlots: 64 });
  assert.ok(sab);
  const inserted = [];
  let sawNull = false;
  for (let i = 0; i < 200; i++) {
    // Incompressible pseudo-random payload so we fill cap/table quickly
    const w = makeSyntheticDenseWasm({ base: i + 1, salt: i, padBytes: 4096 });
    for (let j = w.length - 4096; j < w.length; j++) {
      w[j] = ((j * 1103515245 + i * 12345) >>> 16) & 0xff;
    }
    const r = coldStorePut(sab, w);
    if (!r) {
      sawNull = true;
      break;
    }
    inserted.push({ off: r.off, base: i + 1, bytes: w });
  }
  assert.equal(sawNull, true, 'expected store to refuse cleanly at cap/probe limit');
  assert.ok(inserted.length >= 10);

  const used = coldStoreUsedBytes(sab);
  assert.ok(used > COLD_STORE_HEADER_BYTES && used <= sab.byteLength, `used=${used} byteLength=${sab.byteLength}`);
  const st = coldStoreStats(sab, { scanSingleUse: true });
  assert.ok(st.full >= 1);
  assert.equal(st.singleUseEntries, inserted.length);

  // Snapshot copy & restore into a larger cap; all prior records must read back
  // byte-exact and new puts must succeed after restore.
  const snapBytes = new Uint8Array(sab, 0, used).slice();
  const restored = restoreColdStore(snapBytes, { maxBytes: 8 * 1024 * 1024 });
  validateColdStore(restored);
  for (const item of inserted) {
    assert.deepEqual(coldStoreGet(restored, item.off, item.base), item.bytes);
  }
  // Verify dedup hit works on restored store too!
  const dup = makeSyntheticDenseWasm({ base: 7777, salt: 0, padBytes: 4096 });
  dup.set(inserted[0].bytes.subarray(inserted[0].bytes.length - 4096), dup.length - 4096);
  const dupRes = coldStorePut(restored, dup);
  assert.ok(dupRes && dupRes.hit === true && dupRes.off === inserted[0].off);
});

test('multi-Worker concurrent puts, grow races, and violent terminate() mid-put never deadlock or corrupt', async () => {
  // Small initial size (128 KiB) to force multiple concurrent sab.grow() races
  const sab = makeColdStore({ maxBytes: 16 * 1024 * 1024, initialBytes: 128 * 1024, tableSlots: 4096 });
  assert.ok(sab);

  const workerSrc = `
    import { parentPort, workerData } from 'node:worker_threads';
    import { coldStorePut, coldStoreGet } from ${JSON.stringify(COLD_STORE_PATH)};
    const { sab, wid, sharedCount, uniqueCount, endless } = workerData;

    function encodeUleb(n) {
      const out = []; let v = n >>> 0;
      do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; out.push(b); } while (v);
      return out;
    }
    function encodePaddedI32Leb5(val) {
      const out = new Uint8Array(5); let v = val | 0;
      for (let i = 0; i < 5; i++) { const b = v & 0x7f; v >>= 7; out[i] = i < 4 ? (b | 0x80) : (b & 0x7f); }
      return out;
    }
    function sec(id, body) { return [id, ...encodeUleb(body.length), ...body]; }
    function mk(base, salt) {
      const dp = new Uint8Array(24);
      const dv = new DataView(dp.buffer);
      dv.setUint32(0, base >>> 0, true); dv.setUint32(4, 257, true);
      for (let i = 0; i < 16; i++) dp[8 + i] = (salt + i) & 0xff;
      const dn = [...Buffer.from('gex.dense')];
      const eb = [1, 2, ...encodeUleb(16), 0x41, ...encodePaddedI32Leb5(base), 0x0b, 0, 1, 0];
      const pad = new Uint8Array(3072);
      for (let i = 0; i < pad.length; i++) pad[i] = ((i * 13 + salt * 73) ^ (i >>> 2)) & 0xff;
      return new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, ...sec(9, eb), ...sec(0, [...encodeUleb(dn.length), ...dn, ...dp]), ...sec(0, [1, 0x70, ...pad])]);
    }

    if (endless) {
      parentPort.postMessage({ started: true });
      for (let i = 0; ; i++) {
        const w = mk(1000 + i, 50000 + wid * 10000 + (i % 500));
        coldStorePut(sab, w);
      }
    }

    const refs = [];
    for (let i = 0; i < sharedCount; i++) {
      const base = (wid + 1) * 100 + i;
      const w = mk(base, i);
      const r = coldStorePut(sab, w);
      if (!r) throw new Error('shared put failed');
      refs.push({ off: r.off, base, w });
    }
    for (let i = 0; i < uniqueCount; i++) {
      const base = (wid + 1) * 1000 + i;
      const w = mk(base, 1000 + wid * 200 + i);
      const r = coldStorePut(sab, w);
      if (!r) throw new Error('unique put failed');
      refs.push({ off: r.off, base, w });
    }
    for (const item of refs) {
      const got = coldStoreGet(sab, item.off, item.base);
      if (got.byteLength !== item.w.byteLength) throw new Error('len mismatch');
      for (let j = 0; j < got.byteLength; j++) {
        if (got[j] !== item.w[j]) throw new Error('byte mismatch at ' + j);
      }
    }
    parentPort.postMessage({ ok: true, count: refs.length });
  `;

  // Start two sacrificial Workers that hammer puts continuously, then kill them mid-put!
  const victims = [0, 1].map((wid) => new Worker(workerSrc, {
    eval: true,
    workerData: { sab, wid: 100 + wid, sharedCount: 0, uniqueCount: 0, endless: true },
  }));
  await Promise.all(victims.map((v) => new Promise((res) => v.once('message', res))));

  // Launch 6 concurrent normal Workers racing on shared + unique keys + sab.grow
  const runners = Array.from({ length: 6 }, (_, wid) => new Promise((resolve, reject) => {
    const w = new Worker(workerSrc, {
      eval: true,
      workerData: { sab, wid, sharedCount: 40, uniqueCount: 25, endless: false },
    });
    w.once('message', resolve);
    w.once('error', reject);
    w.once('exit', (code) => { if (code !== 0) reject(new Error(`worker ${wid} exited ${code}`)); });
  }));

  // Violently terminate sacrificial Workers mid-flight while runners are active!
  await new Promise((r) => setTimeout(r, 15));
  await Promise.all(victims.map((v) => v.terminate()));

  const results = await Promise.all(runners);
  assert.equal(results.length, 6);
  for (const r of results) {
    assert.equal(r.ok, true);
    assert.equal(r.count, 65);
  }
  const st = coldStoreStats(sab, { scanSingleUse: true });
  assert.ok(st.hits >= 40 * 5, `expected >= 200 shared dedup hits across 6 workers, got ${st.hits}`);
  assert.equal(st.full, 0);
});
