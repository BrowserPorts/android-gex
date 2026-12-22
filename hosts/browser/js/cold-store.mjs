/**
 * Lock-free cross-process deduplicated compressed Wasm byte store backed by a
 * single growable SharedArrayBuffer (`sharedColdStore`).
 *
 * Design invariants (see Round 7B review):
 * - 100% lock-free: NEVER holds a mutex across Workers (Workers may be killed
 *   with `terminate()` at any point). Space is reserved via `Atomics.add` with
 *   `sab.grow` retry; records are self-describing and published atomically via
 *   a single `Atomics.compareExchange(table, slot, 0, off)` AFTER all bytes
 *   (and any grow) are written. A terminated Worker leaks at most unreferenced
 *   bytes and never deadlocks any sibling.
 * - SHA-256 content-addressed on canonical zero-base bytes (both `gex.dense`
 *   base word and optional 5-byte LEB128 active element offset immediate zeroed,
 *   matching `gex_emit::dense::set_base`). Full 32-byte digest, `rawLen`,
 *   `baseAt`, `offsetImm`, and `denseLen` are compared on lookup so hash
 *   collisions cannot alias unrelated modules.
 * - Keeps the raw `gex.dense` custom section uncompressed inside each record so
 *   fork children (Item 1R) can call `gex_dense_adopt` without inflating.
 * - Bounded by an explicit cap (default 384 MiB); returns `null` when full or
 *   when the open-addressed probe limit is hit, so callers fall back cleanly to
 *   per-Worker local `zbytes` or per-process `ZGX1`.
 * - Snapshot-safe: `coldStoreUsedBytes(sab)` clamps `cursor` to `sab.byteLength`
 *   so failed appends past cap never overrun the backing buffer.
 */

export const COLD_STORE_MAGIC = 0x53435847; // "GXCS" LE
export const COLD_STORE_VERSION = 2;
export const COLD_STORE_HEADER_BYTES = 64;
export const COLD_STORE_BLOOM_BYTES = 65536; // 64 KiB = 524,288 bits (2nd-sighting filter)
export const COLD_STORE_BLOOM_MASK = (COLD_STORE_BLOOM_BYTES * 8) - 1;
export const COLD_STORE_DEFAULT_SLOTS = 262144; // 256K slots * 4B = 1 MiB
export const COLD_STORE_DEFAULT_MAX_MB = 512;
export const COLD_STORE_MAX_PROBE = 64;

// Header field byte offsets (64 bytes total, 8-byte aligned):
//  0..3  : Uint32  magic (COLD_STORE_MAGIC)
//  4..7  : Uint32  version (COLD_STORE_VERSION)
//  8..15 : BigInt64 bump cursor (byte offset of next record, 8-byte aligned)
// 16..19 : Uint32  tableSlots (power of 2)
// 20..23 : Uint32  hits (atomic dedup hits)
// 24..27 : Uint32  misses (atomic unique published records)
// 28..31 : Uint32  fullCount (atomic cap/grow/probe refusals)
// 32..39 : BigInt64 savedBytes (atomic compressed payload bytes avoided on hits)
// 40..43 : Uint32  capBytes (effective max byte cap, <= 0xfffffff8)
// 44..47 : Uint32  seenOnce (atomic first-sighting filter skips)
// 48..51 : Uint32  bloomBytes (size of bloom filter region at offset 64)
// 52..63 : reserved (zero)
const HDR_MAGIC = 0;
const HDR_VERSION = 4;
const HDR_CURSOR = 8;
const HDR_SLOTS = 16;
const HDR_HITS = 20;
const HDR_MISSES = 24;
const HDR_FULL = 28;
const HDR_SAVED = 32;
const HDR_CAP = 40;
const HDR_SEEN_ONCE = 44;
const HDR_BLOOM_BYTES = 48;

// Record layout at 8-byte aligned `off` (64-byte header + denseSec + payload):
//  0..31 : Uint8[32] SHA-256 digest of canonical zero-base Wasm bytes
// 32..35 : Uint32    rawLen
// 36..39 : Int32     baseAt (-1 if no `gex.dense` section)
// 40..43 : Int32     offsetImm (-1 if dense elem segment uses global.get or absent)
// 44..47 : Uint32    denseLen (uncompressed `gex.dense` section length, 0 if none)
// 48..51 : Uint32    clen (payload byte length)
// 52..55 : Uint32    refHits (atomic; 0 = seen once, >0 = shared across >=2 puts)
// 56..59 : Uint32    flags (bit 0: 1 = deflateRaw compressed, 0 = raw)
// 60..63 : Uint32    reserved (0)
// 64 .. 64+denseLen-1                  : raw zero-base `gex.dense` section bytes
// 64+denseLen .. 64+denseLen+clen-1    : deflateRaw (or raw) zero-base Wasm payload
const REC_HEADER_BYTES = 64;
const REC_RAW_LEN = 32;
const REC_BASE_AT = 36;
const REC_OFFSET_IMM = 40;
const REC_DENSE_LEN = 44;
const REC_CLEN = 48;
const REC_REF_HITS = 52;
const REC_FLAGS = 56;
const REC_FLAG_DEFLATE = 1;

// `gex_emit::dense::TABLE_INDEX` (`gex_abi::DISPATCH_TABLES`, crates/gex-emit/src/dense.rs:73).
const DENSE_TABLE_INDEX = 16;
// Maximum offset representable in a 32-bit unsigned hash-table slot (8-byte aligned).
const MAX_U32_CAP = 0xfffffff8;

let _zlib;
function getZlib() {
  if (_zlib === undefined) _zlib = globalThis.process?.getBuiltinModule?.('zlib') ?? null;
  return _zlib;
}

let _crypto;
function getCrypto() {
  if (_crypto === undefined) _crypto = globalThis.process?.getBuiltinModule?.('crypto') ?? null;
  return _crypto;
}

/** Whether the current runtime supports the shared lock-free cold store (Node
 *  with growable `SharedArrayBuffer`, `zlib`, and `crypto`). Browsers return false. */
export function coldStoreSupported() {
  return (
    typeof SharedArrayBuffer === 'function' &&
    typeof SharedArrayBuffer.prototype.grow === 'function' &&
    !!getZlib() &&
    !!getCrypto()
  );
}

/**
 * Locate the `gex.dense` custom section payload `[secStart, secEnd)` and the
 * optional 5-byte padded LEB128 immediate `offsetImm` of the active element
 * segment on `blocks` (`TABLE_INDEX = 16`), matching `crates/gex-emit/src/dense.rs:locate_parts`.
 *
 * Returns `{ baseAt, denseLen, offsetImm }` where `baseAt = -1, denseLen = 0`
 * if no `gex.dense` section is present, and `offsetImm = -1` if absent or using
 * `global.get`. Returns `null` if the Wasm binary is malformed.
 */
export function locateDense(wasm) {
  if (!(wasm instanceof Uint8Array) || wasm.byteLength < 8) return null;
  if (wasm[0] !== 0x00 || wasm[1] !== 0x61 || wasm[2] !== 0x73 || wasm[3] !== 0x6d) return null;
  const len = wasm.byteLength;
  let p = 8;
  const leb = () => {
    let n = 0;
    let shift = 0;
    while (p < len) {
      const b = wasm[p++];
      n |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return n >>> 0;
      shift += 7;
      if (shift > 35) return -1;
    }
    return -1;
  };
  let baseAt = -1;
  let denseLen = 0;
  let offsetImm = -1;
  while (p < len) {
    const id = wasm[p++];
    const secSize = leb();
    if (secSize < 0) return null;
    const end = p + secSize;
    if (end > len) return null;
    if (id === 0) {
      const nameStart = p;
      const nameLen = leb();
      if (nameLen < 0 || p + nameLen > end) return null;
      if (
        nameLen === 9 &&
        wasm[p] === 0x67 && // g
        wasm[p + 1] === 0x65 && // e
        wasm[p + 2] === 0x78 && // x
        wasm[p + 3] === 0x2e && // .
        wasm[p + 4] === 0x64 && // d
        wasm[p + 5] === 0x65 && // e
        wasm[p + 6] === 0x6e && // n
        wasm[p + 7] === 0x73 && // s
        wasm[p + 8] === 0x65 // e
      ) {
        const payStart = p + nameLen;
        if (end - payStart >= 4) {
          baseAt = payStart;
          denseLen = end - payStart;
        }
      }
      void nameStart;
    } else if (id === 9) {
      const count = leb();
      if (count < 0) return null;
      for (let c = 0; c < count; c++) {
        const flags = leb();
        if (flags < 0) return null;
        let table = 0;
        if (flags === 2 || flags === 6) {
          table = leb();
          if (table < 0) return null;
        }
        let imm = -1;
        if ((flags & 1) === 0) {
          if (p >= end) return null;
          const op = wasm[p++];
          if (op !== 0x41 && op !== 0x23) return null;
          const immStart = p;
          if (leb() < 0) return null;
          const immLen = p - immStart;
          if (op === 0x41) {
            // `gex_emit::dense::set_base` writes a fixed 5-byte padded LEB128.
            if (immLen !== 5) return null;
            imm = immStart;
          }
          if (p >= end || wasm[p++] !== 0x0b) return null;
        }
        if ((flags & 3) !== 0) {
          if (p >= end) return null;
          p++; // elemkind
        }
        const n = leb();
        if (n < 0) return null;
        if ((flags & 4) !== 0) return null;
        for (let k = 0; k < n; k++) {
          if (leb() < 0) return null;
        }
        if (flags === 2 && table === DENSE_TABLE_INDEX) {
          offsetImm = imm;
        }
      }
    }
    p = end;
  }
  return { baseAt, denseLen, offsetImm };
}

/** Write a 5-byte padded signed LEB128 i32 value into `buf[at..at+5]` (matching `dense::set_base`). */
function writePaddedI32Leb5(buf, at, val) {
  let v = val | 0;
  for (let i = 0; i < 5; i++) {
    const byte = v & 0x7f;
    v >>= 7;
    buf[at + i] = i < 4 ? (byte | 0x80) : (byte & 0x7f);
  }
}

/** Read a 4-byte LE Uint32 from `buf[at..at+4]`. */
function readU32LE(buf, at) {
  return (buf[at] | (buf[at + 1] << 8) | (buf[at + 2] << 16) | (buf[at + 3] << 24)) >>> 0;
}

/** Write a 4-byte LE Uint32 into `buf[at..at+4]`. */
function writeU32LE(buf, at, val) {
  const v = val >>> 0;
  buf[at] = v & 0xff;
  buf[at + 1] = (v >>> 8) & 0xff;
  buf[at + 2] = (v >>> 16) & 0xff;
  buf[at + 3] = (v >>> 24) & 0xff;
}

/** Minimum valid data start offset for a cold store with `tableSlots` slots and `bloomBytes` filter. */
export function coldStoreDataStart(tableSlots, bloomBytes = COLD_STORE_BLOOM_BYTES) {
  return COLD_STORE_HEADER_BYTES + bloomBytes + tableSlots * 4;
}

/** Fast lock-free check for whether `sab` has reached its byte cap. */
export function coldStoreIsFull(sab) {
  if (!sab) return true;
  const cap = Math.min(new DataView(sab, 0, COLD_STORE_HEADER_BYTES).getUint32(HDR_CAP, true), sab.maxByteLength, MAX_U32_CAP);
  const cur = Number(Atomics.load(new BigInt64Array(sab, HDR_CURSOR, 1), 0));
  return cur + REC_HEADER_BYTES >= cap;
}

/**
 * Allocate and initialize a new shared lock-free cold store `SharedArrayBuffer`.
 * Returns `null` if the runtime lacks growable `SharedArrayBuffer`, `zlib`, or `crypto`.
 */
export function makeColdStore({
  maxBytes = COLD_STORE_DEFAULT_MAX_MB * 1024 * 1024,
  initialBytes = 4 * 1024 * 1024,
  tableSlots = COLD_STORE_DEFAULT_SLOTS,
  bloomBytes = COLD_STORE_BLOOM_BYTES,
} = {}) {
  if (!coldStoreSupported()) return null;
  if (!Number.isInteger(tableSlots) || tableSlots < 16 || (tableSlots & (tableSlots - 1)) !== 0) {
    throw new Error(`cold-store: tableSlots must be a power of 2 >= 16, got ${tableSlots}`);
  }
  if (!Number.isInteger(bloomBytes) || bloomBytes < 0 || (bloomBytes & 7) !== 0 || (bloomBytes > 0 && (bloomBytes & (bloomBytes - 1)) !== 0)) {
    throw new Error(`cold-store: bloomBytes must be 0 or a power of 2 >= 8, got ${bloomBytes}`);
  }
  const dataStart = coldStoreDataStart(tableSlots, bloomBytes);
  const cap = Math.min(MAX_U32_CAP, Math.max(dataStart + 65536, (Number(maxBytes) | 0) > 0 ? Math.floor(Number(maxBytes)) : COLD_STORE_DEFAULT_MAX_MB * 1024 * 1024)) & ~7;
  const init = Math.min(cap, Math.max(dataStart + 65536, (Number(initialBytes) || 0) & ~7));
  let sab;
  try {
    sab = new SharedArrayBuffer(init, { maxByteLength: cap });
  } catch {
    return null;
  }
  const dv = new DataView(sab);
  dv.setUint32(HDR_MAGIC, COLD_STORE_MAGIC, true);
  dv.setUint32(HDR_VERSION, COLD_STORE_VERSION, true);
  Atomics.store(new BigInt64Array(sab, HDR_CURSOR, 1), 0, BigInt(dataStart));
  dv.setUint32(HDR_SLOTS, tableSlots, true);
  dv.setUint32(HDR_HITS, 0, true);
  dv.setUint32(HDR_MISSES, 0, true);
  dv.setUint32(HDR_FULL, 0, true);
  Atomics.store(new BigInt64Array(sab, HDR_SAVED, 1), 0, 0n);
  dv.setUint32(HDR_CAP, cap, true);
  dv.setUint32(HDR_SEEN_ONCE, 0, true);
  dv.setUint32(HDR_BLOOM_BYTES, bloomBytes, true);
  return sab;
}

/** Validate a restored or received `sharedColdStore` SAB header; throws on corruption. */
export function validateColdStore(sab) {
  if (!(sab instanceof SharedArrayBuffer) || sab.byteLength < COLD_STORE_HEADER_BYTES) {
    throw new Error('cold-store: invalid or truncated SharedArrayBuffer');
  }
  const dv = new DataView(sab);
  const magic = dv.getUint32(HDR_MAGIC, true);
  const ver = dv.getUint32(HDR_VERSION, true);
  if (magic !== COLD_STORE_MAGIC || (ver !== 1 && ver !== COLD_STORE_VERSION)) {
    throw new Error(`cold-store: bad header (magic=0x${magic.toString(16)}, ver=${ver})`);
  }
  const slots = dv.getUint32(HDR_SLOTS, true);
  if (slots < 16 || (slots & (slots - 1)) !== 0) {
    throw new Error(`cold-store: invalid tableSlots ${slots}`);
  }
  const bloomBytes = ver >= 2 ? dv.getUint32(HDR_BLOOM_BYTES, true) : 0;
  if (bloomBytes > 0 && ((bloomBytes & 7) !== 0 || (bloomBytes & (bloomBytes - 1)) !== 0)) {
    throw new Error(`cold-store: invalid bloomBytes ${bloomBytes}`);
  }
  const dataStart = coldStoreDataStart(slots, bloomBytes);
  if (sab.byteLength < dataStart) {
    throw new Error(`cold-store: truncated table (${sab.byteLength} < ${dataStart})`);
  }
  return { slots, bloomBytes, dataStart };
}

/**
 * Allocate a growable `SharedArrayBuffer` for restoring a snapshot's `store-0.bin`
 * (`sb` is either a `Uint8Array` or a lazy loader `{ length, fillInto(sab) }`).
 */
export function restoreColdStore(sb, { maxBytes = COLD_STORE_DEFAULT_MAX_MB * 1024 * 1024 } = {}) {
  const len = sb?.length ?? 0;
  if (len < COLD_STORE_HEADER_BYTES) {
    throw new Error(`cold-store: snapshot store-0.bin too small (${len} bytes)`);
  }
  const init = Math.max(4 * 1024 * 1024, (len + 7) & ~7);
  const cap = Math.min(MAX_U32_CAP, Math.max(init, (Number(maxBytes) || 0) & ~7));
  const sab = new SharedArrayBuffer(init, { maxByteLength: cap });
  if (typeof sb.fillInto === 'function') {
    sb.fillInto(sab);
  } else {
    new Uint8Array(sab, 0, len).set(sb);
  }
  const { dataStart } = validateColdStore(sab);
  // Clamp cursor to saved length (in case the snapshot came from a full store
  // whose bump cursor overshot byteLength) and update capBytes to this SAB's cap.
  const curArr = new BigInt64Array(sab, HDR_CURSOR, 1);
  const cur = Number(Atomics.load(curArr, 0));
  if (cur < dataStart || cur > len) {
    Atomics.store(curArr, 0, BigInt(Math.max(dataStart, len)));
  }
  new DataView(sab).setUint32(HDR_CAP, cap, true);
  return sab;
}

/** Exact byte count to serialize on snapshot, clamped to `sab.byteLength`. */
export function coldStoreUsedBytes(sab) {
  if (!sab) return 0;
  const cur = Number(Atomics.load(new BigInt64Array(sab, HDR_CURSOR, 1), 0));
  return Math.max(0, Math.min(cur, sab.byteLength));
}

/** Check whether the record at `off` in `sab` matches `(digest, rawLen, baseAt, offsetImm, denseLen)`. */
function recordMatches(sab, off, digest, rawLen, baseAt, offsetImm, denseLen) {
  if (off + REC_HEADER_BYTES > sab.byteLength) return false;
  const dv = new DataView(sab, off, REC_HEADER_BYTES);
  if (dv.getUint32(REC_RAW_LEN, true) !== rawLen) return false;
  if (dv.getInt32(REC_BASE_AT, true) !== baseAt) return false;
  if (dv.getInt32(REC_OFFSET_IMM, true) !== offsetImm) return false;
  if (dv.getUint32(REC_DENSE_LEN, true) !== denseLen) return false;
  const recBytes = new Uint8Array(sab, off, 32);
  for (let i = 0; i < 32; i++) {
    if (recBytes[i] !== digest[i]) return false;
  }
  return true;
}

/**
 * Lock-free insert/dedup of a Wasm module's bytes into `sab`.
 *
 * Canonicalizes `bytes` by temporarily zeroing the 4-byte `gex.dense` base word
 * and optional 5-byte padded LEB128 active element offset immediate (always
 * restored in `finally`), computes SHA-256, checks for an existing match, and
 * otherwise compresses and publishes a self-describing record via atomic CAS.
 *
 * Returns `{ off, clen, rawLen, baseAt, offsetImm, denseLen, hit }` or `null`
 * if `sab` is unavailable, malformed, full, or the probe limit is reached.
 */
export function coldStorePut(sab, bytes, loc = undefined, { forceAdmit = true } = {}) {
  if (!sab || !(bytes instanceof Uint8Array) || !bytes.byteLength) return null;
  const zlib = getZlib();
  const crypto = getCrypto();
  if (!zlib || !crypto) return null;

  const located = loc !== undefined ? loc : locateDense(bytes);
  if (!located) return null;
  const { baseAt, denseLen, offsetImm } = located;
  const rawLen = bytes.byteLength >>> 0;

  const dvHdr = new DataView(sab, 0, COLD_STORE_HEADER_BYTES);
  const ver = dvHdr.getUint32(HDR_VERSION, true);
  const bloomBytes = ver >= 2 ? dvHdr.getUint32(HDR_BLOOM_BYTES, true) : 0;
  const tableOff = COLD_STORE_HEADER_BYTES + bloomBytes;
  const tableSlots = dvHdr.getUint32(HDR_SLOTS, true);
  const mask = (tableSlots - 1) >>> 0;
  const capBytes = Math.min(dvHdr.getUint32(HDR_CAP, true), sab.maxByteLength, MAX_U32_CAP);
  const table = new Uint32Array(sab, tableOff, tableSlots);
  const hitsArr = new Uint32Array(sab, HDR_HITS, 1);
  const missesArr = new Uint32Array(sab, HDR_MISSES, 1);
  const fullArr = new Uint32Array(sab, HDR_FULL, 1);
  const seenOnceArr = ver >= 2 ? new Uint32Array(sab, HDR_SEEN_ONCE, 1) : null;
  const savedArr = new BigInt64Array(sab, HDR_SAVED, 1);
  const cursorArr = new BigInt64Array(sab, HDR_CURSOR, 1);

  // Temporarily canonicalize to zero-base in-place on caller's private buffer,
  // restoring unconditionally in `finally`.
  const hasBase = baseAt >= 0;
  const hasImm = offsetImm >= 0;
  const savedBase = hasBase ? readU32LE(bytes, baseAt) : 0;
  const savedImm = hasImm ? [bytes[offsetImm], bytes[offsetImm + 1], bytes[offsetImm + 2], bytes[offsetImm + 3], bytes[offsetImm + 4]] : null;

  let digest;
  let denseCopy = null;
  let payload = null;
  let flags = 0;

  try {
    if (hasBase) writeU32LE(bytes, baseAt, 0);
    if (hasImm) writePaddedI32Leb5(bytes, offsetImm, 0);

    digest = crypto.createHash('sha256').update(bytes).digest();
    const h0 = readU32LE(digest, 0);

    // Fast lock-free lookup pass before spending CPU on deflate.
    for (let step = 0; step < COLD_STORE_MAX_PROBE; step++) {
      const slot = (h0 + step) & mask;
      const cur = Atomics.load(table, slot) >>> 0;
      if (cur === 0) break;
      if (recordMatches(sab, cur, digest, rawLen, baseAt, offsetImm, denseLen)) {
        const clen = new DataView(sab, cur, REC_HEADER_BYTES).getUint32(REC_CLEN, true);
        Atomics.add(new Uint32Array(sab, cur + REC_REF_HITS, 1), 0, 1);
        Atomics.add(hitsArr, 0, 1);
        Atomics.add(savedArr, 0, BigInt(clen));
        return { off: cur, clen, rawLen, baseAt, offsetImm, denseLen, hit: true };
      }
    }

    // Fast-fail BEFORE deflating when the store is already at cap!
    const curCursor = Number(Atomics.load(cursorArr, 0));
    if (curCursor + REC_HEADER_BYTES + denseLen >= capBytes) {
      Atomics.add(fullArr, 0, 1);
      return null;
    }

    // Second-sighting bloom admission filter: when `!forceAdmit`, require a
    // prior sighting before spending space and deflate CPU so single-use daemon
    // modules do not crowd out shared libraries or fork-promoted zygote modules.
    if (bloomBytes > 0 && !forceAdmit) {
      const bloom = new Uint32Array(sab, COLD_STORE_HEADER_BYTES, bloomBytes >>> 2);
      const bMask = ((bloomBytes * 8) - 1) >>> 0;
      const b0 = readU32LE(digest, 4) & bMask;
      const b1 = readU32LE(digest, 8) & bMask;
      const m0 = 1 << (b0 & 31);
      const m1 = 1 << (b1 & 31);
      const prev0 = Atomics.or(bloom, b0 >>> 5, m0);
      const prev1 = Atomics.or(bloom, b1 >>> 5, m1);
      if ((prev0 & m0) === 0 || (prev1 & m1) === 0) {
        if (seenOnceArr) Atomics.add(seenOnceArr, 0, 1);
        return null;
      }
    }

    // Miss: copy canonical `gex.dense` section (uncompressed) and deflate payload.
    if (denseLen > 0) {
      denseCopy = bytes.slice(baseAt, baseAt + denseLen);
    }
    const comp = zlib.deflateRawSync(bytes, { level: 1 });
    if (comp.byteLength < rawLen) {
      payload = comp;
      flags = REC_FLAG_DEFLATE;
    } else {
      // Storing raw avoids expansion on tiny/incompressible modules.
      payload = bytes.slice();
      flags = 0;
    }
  } finally {
    if (hasBase) writeU32LE(bytes, baseAt, savedBase);
    if (hasImm) {
      for (let i = 0; i < 5; i++) bytes[offsetImm + i] = savedImm[i];
    }
  }

  const clen = payload.byteLength >>> 0;
  const recBytes = (REC_HEADER_BYTES + denseLen + clen + 7) & ~7;

  // Quick pre-check before bumping cursor when already at cap.
  if (Number(Atomics.load(cursorArr, 0)) + recBytes > capBytes) {
    Atomics.add(fullArr, 0, 1);
    return null;
  }

  // Reserve space atomically (lock-free, identical retry pattern to `storeAppend`).
  const offBig = Atomics.add(cursorArr, 0, BigInt(recBytes));
  const off = Number(offBig);
  const end = off + recBytes;
  if (end > capBytes || off > MAX_U32_CAP) {
    Atomics.add(fullArr, 0, 1);
    return null;
  }

  for (let tries = 0; sab.byteLength < end; tries++) {
    const to = tries === 0
      ? Math.min(capBytes, Math.max(end, sab.byteLength * 2))
      : end;
    try {
      sab.grow(to);
    } catch {
      if (sab.byteLength >= end) break;
      if (tries >= 1) {
        Atomics.add(fullArr, 0, 1);
        return null;
      }
    }
  }

  // Populate self-describing record BEFORE publishing its offset into the table.
  const out = new Uint8Array(sab, off, REC_HEADER_BYTES + denseLen + clen);
  out.set(digest, 0);
  const recDv = new DataView(sab, off, REC_HEADER_BYTES);
  recDv.setUint32(REC_RAW_LEN, rawLen, true);
  recDv.setInt32(REC_BASE_AT, baseAt, true);
  recDv.setInt32(REC_OFFSET_IMM, offsetImm, true);
  recDv.setUint32(REC_DENSE_LEN, denseLen, true);
  recDv.setUint32(REC_CLEN, clen, true);
  recDv.setUint32(REC_REF_HITS, 0, true);
  recDv.setUint32(REC_FLAGS, flags, true);
  recDv.setUint32(60, 0, true);
  if (denseCopy) out.set(denseCopy, REC_HEADER_BYTES);
  out.set(payload, REC_HEADER_BYTES + denseLen);

  // Publish atomically via CAS (release semantics ensure record bytes & grow
  // are visible to any Worker that loads `off` from `table[slot]`).
  const h0 = readU32LE(digest, 0);
  for (let step = 0; step < COLD_STORE_MAX_PROBE; step++) {
    const slot = (h0 + step) & mask;
    const prev = Atomics.compareExchange(table, slot, 0, off >>> 0) >>> 0;
    if (prev === 0) {
      Atomics.add(missesArr, 0, 1);
      return { off: off >>> 0, clen, rawLen, baseAt, offsetImm, denseLen, hit: false };
    }
    if (recordMatches(sab, prev, digest, rawLen, baseAt, offsetImm, denseLen)) {
      // A sibling raced and published the exact same module first; adopt theirs.
      const prevClen = new DataView(sab, prev, REC_HEADER_BYTES).getUint32(REC_CLEN, true);
      Atomics.add(new Uint32Array(sab, prev + REC_REF_HITS, 1), 0, 1);
      Atomics.add(hitsArr, 0, 1);
      Atomics.add(savedArr, 0, BigInt(prevClen));
      return { off: prev, clen: prevClen, rawLen, baseAt, offsetImm, denseLen, hit: true };
    }
  }

  // Hash table saturated within probe window; caller falls back cleanly.
  Atomics.add(fullArr, 0, 1);
  return null;
}

/**
 * Lock-free synchronous read & inflate of a stored module at `off`, with its
 * `gex.dense` base word and optional 5-byte LEB128 active element offset
 * patched to `denseBase`. Returns a fresh owned `Uint8Array(rawLen)`.
 */
export function coldStoreGet(sab, off, denseBase = 0) {
  if (!sab) throw new Error('cold-store: sharedColdStore is unavailable');
  const o = off >>> 0;
  if (o < COLD_STORE_HEADER_BYTES || o + REC_HEADER_BYTES > sab.byteLength) {
    throw new Error(`cold-store: record offset ${o} out of range (${sab.byteLength})`);
  }
  const dv = new DataView(sab, o, REC_HEADER_BYTES);
  const rawLen = dv.getUint32(REC_RAW_LEN, true);
  const baseAt = dv.getInt32(REC_BASE_AT, true);
  const offsetImm = dv.getInt32(REC_OFFSET_IMM, true);
  const denseLen = dv.getUint32(REC_DENSE_LEN, true);
  const clen = dv.getUint32(REC_CLEN, true);
  const flags = dv.getUint32(REC_FLAGS, true);
  const payStart = o + REC_HEADER_BYTES + denseLen;
  if (payStart + clen > sab.byteLength) {
    throw new Error(`cold-store: truncated record at ${o} (${payStart}+${clen} > ${sab.byteLength})`);
  }

  let out;
  if (flags & REC_FLAG_DEFLATE) {
    const zlib = getZlib();
    if (!zlib) throw new Error('cold-store: zlib unavailable for compressed record');
    const inflated = zlib.inflateRawSync(new Uint8Array(sab, payStart, clen), { maxOutputLength: rawLen });
    if (inflated.byteLength !== rawLen) {
      throw new Error(`cold-store: record at ${o} inflated to ${inflated.byteLength} bytes, expected ${rawLen}`);
    }
    out = new Uint8Array(rawLen);
    out.set(inflated);
  } else {
    if (clen !== rawLen) {
      throw new Error(`cold-store: raw record at ${o} length mismatch (${clen} !== ${rawLen})`);
    }
    out = new Uint8Array(rawLen);
    out.set(new Uint8Array(sab, payStart, rawLen));
  }

  if (baseAt >= 0) {
    if (baseAt + 4 > rawLen) {
      throw new Error(`cold-store: baseAt ${baseAt} out of range for ${rawLen}`);
    }
    writeU32LE(out, baseAt, denseBase >>> 0);
  }
  if (offsetImm >= 0) {
    if (offsetImm + 5 > rawLen) {
      throw new Error(`cold-store: offsetImm ${offsetImm} out of range for ${rawLen}`);
    }
    writePaddedI32Leb5(out, offsetImm, denseBase | 0);
  }
  return out;
}

/**
 * Lock-free synchronous extraction of the uncompressed `gex.dense` section at
 * `off` with word 0 rewritten to `denseBase`. Avoids inflating the module when
 * adopting inherited dense references (`gex_dense_adopt`). Returns `null` if
 * the record has no `gex.dense` section.
 */
export function coldStoreDenseSection(sab, off, denseBase) {
  if (!sab) throw new Error('cold-store: sharedColdStore is unavailable');
  const o = off >>> 0;
  if (o < COLD_STORE_HEADER_BYTES || o + REC_HEADER_BYTES > sab.byteLength) {
    throw new Error(`cold-store: record offset ${o} out of range (${sab.byteLength})`);
  }
  const dv = new DataView(sab, o, REC_HEADER_BYTES);
  const denseLen = dv.getUint32(REC_DENSE_LEN, true);
  if (!denseLen) return null;
  if (o + REC_HEADER_BYTES + denseLen > sab.byteLength) {
    throw new Error(`cold-store: truncated dense section at ${o}`);
  }
  const out = new Uint8Array(denseLen);
  out.set(new Uint8Array(sab, o + REC_HEADER_BYTES, denseLen));
  if (denseBase !== undefined && denseLen >= 4) {
    writeU32LE(out, 0, denseBase >>> 0);
  }
  return out;
}

/** Snapshot of counters + single-use byte scan for diagnostics / census. */
export function coldStoreStats(sab, { scanSingleUse = false } = {}) {
  if (!sab) return null;
  const dv = new DataView(sab, 0, COLD_STORE_HEADER_BYTES);
  const ver = dv.getUint32(HDR_VERSION, true);
  const bloomBytes = ver >= 2 ? dv.getUint32(HDR_BLOOM_BYTES, true) : 0;
  const slots = dv.getUint32(HDR_SLOTS, true);
  const usedBytes = coldStoreUsedBytes(sab);
  const hits = Atomics.load(new Uint32Array(sab, HDR_HITS, 1), 0) >>> 0;
  const misses = Atomics.load(new Uint32Array(sab, HDR_MISSES, 1), 0) >>> 0;
  const full = Atomics.load(new Uint32Array(sab, HDR_FULL, 1), 0) >>> 0;
  const seenOnce = ver >= 2 ? (Atomics.load(new Uint32Array(sab, HDR_SEEN_ONCE, 1), 0) >>> 0) : 0;
  const savedBytes = Number(Atomics.load(new BigInt64Array(sab, HDR_SAVED, 1), 0));
  const capBytes = dv.getUint32(HDR_CAP, true);
  let singleUseEntries = 0;
  let singleUseBytes = 0;
  let publishedBytes = 0;
  if (scanSingleUse) {
    const table = new Uint32Array(sab, COLD_STORE_HEADER_BYTES + bloomBytes, slots);
    for (let i = 0; i < slots; i++) {
      const off = Atomics.load(table, i) >>> 0;
      if (!off || off + REC_HEADER_BYTES > sab.byteLength) continue;
      const rdv = new DataView(sab, off, REC_HEADER_BYTES);
      const denseLen = rdv.getUint32(REC_DENSE_LEN, true);
      const clen = rdv.getUint32(REC_CLEN, true);
      const refHits = Atomics.load(new Uint32Array(sab, off + REC_REF_HITS, 1), 0) >>> 0;
      const sz = (REC_HEADER_BYTES + denseLen + clen + 7) & ~7;
      publishedBytes += sz;
      if (refHits === 0) {
        singleUseEntries++;
        singleUseBytes += sz;
      }
    }
  }
  return {
    usedBytes,
    byteLength: sab.byteLength,
    capBytes,
    slots,
    hits,
    misses,
    full,
    seenOnce,
    savedBytes,
    singleUseEntries,
    singleUseBytes,
    publishedBytes,
  };
}
