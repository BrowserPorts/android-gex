// The translation cache across page loads: where the
// global kernel's saved module store is kept. OPFS in a browser (a Worker
// or the page), a directory under Node (GEX_XCACHE_DIR, for run-node).
// One file per fingerprint; the name is the fingerprint.

const hasOpfs = () => !!globalThis.navigator?.storage?.getDirectory;
const nodeDir = () => (typeof process !== 'undefined' ? process.env?.GEX_XCACHE_DIR : undefined);

// Validated envelope wrapped around every saved cache file:
//   v2 ("GEXXCE02", 28-byte header):
//     [0..8)   "GEXXCE02" (envelope magic)
//     [8..12)  payload byte length (u32 LE)
//     [12..16) payload FNV-1a lane A (u32 LE)
//     [16..20) payload FNV-1a lane B (u32 LE)
//     [20..28) monotonic snapshot order (u64 LE) — committed atomically with payload
//     [28..)   raw kernel xcache payload
//   v1 ("GEXXCE01", 20-byte header, read-compatible):
//     [0..8)   "GEXXCE01", [8..20) len + hashA + hashB, [20..) payload (order = 0)
const ENV_MAGIC_V1 = new Uint8Array([0x47, 0x45, 0x58, 0x58, 0x43, 0x45, 0x30, 0x31]);
const ENV_MAGIC_V2 = new Uint8Array([0x47, 0x45, 0x58, 0x58, 0x43, 0x45, 0x30, 0x32]);
const ENV_HEADER_V1_BYTES = 20;
const ENV_HEADER_V2_BYTES = 28;

function eqBytes(buf, magic) {
  if (!buf || buf.byteLength < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (buf[i] !== magic[i]) return false;
  }
  return true;
}

function hashInit() {
  return { a: 0x811c9dc5, b: 0x01000193 ^ 0x5bd1e995 };
}

function hashUpdate(st, u) {
  let { a, b } = st;
  for (let i = 0; i < u.length; i++) {
    const v = u[i];
    a = Math.imul(a ^ v, 0x01000193);
    b = Math.imul(b ^ v ^ (b >>> 15), 0x2c1b3c6d);
  }
  st.a = a;
  st.b = b;
}

function hashChunks(chunks) {
  const st = hashInit();
  let total = 0;
  for (const c of chunks) {
    if (!c || !c.byteLength) continue;
    hashUpdate(st, c);
    total += c.byteLength;
  }
  st.a = Math.imul(st.a ^ total, 0x01000193);
  return { a: st.a >>> 0, b: st.b >>> 0, total };
}

function makeEnvelopeHeader(chunks, order) {
  const { a, b, total } = hashChunks(chunks);
  const hdr = new Uint8Array(ENV_HEADER_V2_BYTES);
  hdr.set(ENV_MAGIC_V2, 0);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(8, total >>> 0, true);
  dv.setUint32(12, a, true);
  dv.setUint32(16, b, true);
  dv.setBigUint64(20, BigInt(order) & 0xffff_ffff_ffff_ffffn, true);
  return { hdr, total };
}

function parseEnvelopeOrder(head) {
  if (!head || head.byteLength < ENV_HEADER_V2_BYTES) return 0n;
  if (!eqBytes(head, ENV_MAGIC_V2)) return 0n;
  const dv = new DataView(head.buffer, head.byteOffset, head.byteLength);
  return dv.getBigUint64(20, true);
}

function unwrapEnvelope(raw) {
  if (!raw || raw.byteLength < ENV_HEADER_V1_BYTES) return null;
  let hdrBytes = 0;
  if (eqBytes(raw, ENV_MAGIC_V2)) {
    if (raw.byteLength < ENV_HEADER_V2_BYTES) return null;
    hdrBytes = ENV_HEADER_V2_BYTES;
  } else if (eqBytes(raw, ENV_MAGIC_V1)) {
    hdrBytes = ENV_HEADER_V1_BYTES;
  } else {
    return null;
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const expectedLen = dv.getUint32(8, true);
  const wantA = dv.getUint32(12, true);
  const wantB = dv.getUint32(16, true);
  if (raw.byteLength !== hdrBytes + expectedLen) return null;
  const payload = raw.subarray(hdrBytes);
  const { a, b } = hashChunks([payload]);
  if (a !== wantA || b !== wantB) return null;
  return payload;
}

const nodeWriteQueues = new Map();

function withNodeWriteQueue(name, fn) {
  const prev = nodeWriteQueues.get(name) ?? Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const cleanup = () => {
    if (nodeWriteQueues.get(name) === next) nodeWriteQueues.delete(name);
  };
  next.then(cleanup, cleanup);
  nodeWriteQueues.set(name, next);
  return next;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM means the process exists under another UID; ESRCH means dead.
    return err?.code === 'EPERM';
  }
}

async function tryRecoverDeadLock(fs, lockPath) {
  const reapPath = `${lockPath}.reap`;
  let reapFh = null;
  try {
    // Serialize dead-lock recovery across contenders so two processes cannot
    // race to reap a dead lock and accidentally remove a fresh live lock.
    reapFh = await fs.open(reapPath, 'wx');
  } catch (err) {
    if (err?.code === 'EEXIST') {
      // Clean an orphaned reap lock only if its holder PID is dead.
      try {
        const reapPid = Number((await fs.readFile(reapPath, 'utf8')).trim().split(':')[0]);
        if (reapPid > 0 && !isPidAlive(reapPid)) {
          await fs.unlink(reapPath).catch(() => {});
        }
      } catch {}
    }
    return false;
  }
  try {
    await reapFh.writeFile(`${process.pid}`, 'utf8');
    await reapFh.close();
    reapFh = null;
    // Re-read the lockfile inside the reap lock: unlink ONLY if its owner PID
    // is proven dead (never steal a lock owned by a live process).
    const raw = (await fs.readFile(lockPath, 'utf8')).trim();
    const ownerPid = Number(raw.split(':')[0]);
    if (ownerPid > 0 && !isPidAlive(ownerPid)) {
      await fs.unlink(lockPath).catch(() => {});
      return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    if (reapFh) { try { await reapFh.close(); } catch {} }
    await fs.unlink(reapPath).catch(() => {});
  }
}

async function withNodeFileLock(dir, name, fn) {
  const timeoutMs = 30_000;
  return withNodeWriteQueue(name, async () => {
    const fs = await import('node:fs/promises');
    const crypto = await import('node:crypto');
    await fs.mkdir(dir, { recursive: true });
    const lockPath = `${dir}/.${name}.lock`;
    const token = `${process.pid}:${crypto.randomBytes(8).toString('hex')}`;
    const deadline = Date.now() + timeoutMs;
    let acquired = false;
    while (!acquired) {
      let fh = null;
      try {
        fh = await fs.open(lockPath, 'wx');
        await fh.writeFile(token, 'utf8');
        await fh.datasync();
        await fh.close();
        fh = null;
        acquired = true;
        break;
      } catch (err) {
        if (fh) { try { await fh.close(); } catch {} }
        if (err?.code !== 'EEXIST') throw err;
        try {
          const raw = (await fs.readFile(lockPath, 'utf8')).trim();
          const ownerPid = Number(raw.split(':')[0]);
          if (ownerPid > 0 && !isPidAlive(ownerPid)) {
            if (await tryRecoverDeadLock(fs, lockPath)) continue;
          }
        } catch {}
        if (Date.now() >= deadline) {
          throw new Error(`xcache lock timeout for ${name}`);
        }
        await xcSleep(5 + Math.floor(Math.random() * 10));
      }
    }
    try {
      return await fn(fs, crypto);
    } finally {
      try {
        if ((await fs.readFile(lockPath, 'utf8')) === token) {
          await fs.unlink(lockPath);
        }
      } catch {}
    }
  });
}

function withWriteLock(name, fn) {
  if (!globalThis.process?.versions?.node && typeof navigator !== 'undefined' && navigator.locks?.request) {
    return navigator.locks.request(`gex-xcache-${name}`, { mode: 'exclusive' }, fn);
  }
  return withNodeWriteQueue(name, fn);
}

async function readNodeCommittedOrder(fs, filePath) {
  let fh = null;
  try {
    fh = await fs.open(filePath, 'r');
    const head = new Uint8Array(ENV_HEADER_V2_BYTES);
    const { bytesRead } = await fh.read(head, 0, ENV_HEADER_V2_BYTES, 0);
    return bytesRead >= ENV_HEADER_V2_BYTES ? parseEnvelopeOrder(head) : 0n;
  } catch {
    return 0n;
  } finally {
    if (fh) { try { await fh.close(); } catch {} }
  }
}

async function readOpfsCommittedOrder(dir, name) {
  try {
    const fh = await dir.getFileHandle(name);
    const file = await fh.getFile();
    if (file.size < ENV_HEADER_V2_BYTES) return 0n;
    const head = new Uint8Array(await file.slice(0, ENV_HEADER_V2_BYTES).arrayBuffer());
    return parseEnvelopeOrder(head);
  } catch {
    return 0n;
  }
}

/** Allocate a strictly monotonic, clock-independent snapshot order shared
 *  across all Workers, OS processes (Node), and tabs (OPFS) targeting `name`.
 *  Call right when a snapshot is captured (before copying/hashing/writing). */
export async function xcCaptureOrder(name) {
  const key = String(name);
  if (hasOpfs()) {
    return withWriteLock(key, async () => {
      const dir = await navigator.storage.getDirectory();
      const ordName = `.${key}.ord`;
      let cur = await readOpfsCommittedOrder(dir, key);
      try {
        const ofh = await dir.getFileHandle(ordName);
        const txt = (await (await ofh.getFile()).text()).trim();
        if (txt) {
          const parsed = BigInt(txt);
          if (parsed > cur) cur = parsed;
        }
      } catch {}
      const next = cur + 1n;
      const ofh = await dir.getFileHandle(ordName, { create: true });
      const w = await ofh.createWritable();
      try {
        await w.write(next.toString());
        await w.close();
      } catch (err) {
        try { await w.abort(); } catch {}
        throw err;
      }
      return next;
    });
  }
  const d = nodeDir();
  if (d) {
    return withNodeFileLock(d, key, async (fs, crypto) => {
      const ordPath = `${d}/.${key}.ord`;
      let cur = await readNodeCommittedOrder(fs, `${d}/${key}`);
      try {
        const txt = (await fs.readFile(ordPath, 'utf8')).trim();
        if (txt) {
          const parsed = BigInt(txt);
          if (parsed > cur) cur = parsed;
        }
      } catch {}
      const next = cur + 1n;
      const tmp = `${ordPath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
      const fh = await fs.open(tmp, 'wx');
      try {
        await fh.writeFile(next.toString(), 'utf8');
        await fh.datasync();
      } finally {
        await fh.close();
      }
      await fs.rename(tmp, ordPath);
      return next;
    });
  }
  return 1n;
}

/** The validated saved payload bytes for `name`, or null if missing or corrupt. */
export async function xcRead(name) {
  try {
    let raw = null;
    if (hasOpfs()) {
      const dir = await navigator.storage.getDirectory();
      const fh = await dir.getFileHandle(name);
      raw = new Uint8Array(await (await fh.getFile()).arrayBuffer());
    } else {
      const d = nodeDir();
      if (d) {
        const fs = await import('node:fs/promises');
        raw = new Uint8Array(await fs.readFile(`${d}/${name}`));
      }
    }
    return unwrapEnvelope(raw);
  } catch {
    // Nothing saved yet.
  }
  return null;
}

/** Atomically write `chunks` (array of Uint8Arrays) wrapped in a validated
 *  GEXXCE02 length+checksum+order envelope to `name`. The order is embedded in
 *  the file header so a single atomic close/rename commits payload and
 *  freshness metadata together. Returns `'ok'`, `'superseded'`, or `'disabled'`. */
async function xcWriteChunksStatus(name, chunks, opts = undefined) {
  const key = String(name);
  const order = opts?.order !== undefined ? BigInt(opts.order) : await xcCaptureOrder(key);
  const { hdr, total } = makeEnvelopeHeader(chunks, order);
  if (hasOpfs()) {
    return withWriteLock(key, async () => {
      const dir = await navigator.storage.getDirectory();
      const committedOrder = await readOpfsCommittedOrder(dir, key);
      if (committedOrder >= order) return 'superseded';
      const fh = await dir.getFileHandle(key, { create: true });
      // `createWritable()` writes into a browser-managed swap file and replaces
      // the target atomically on `close()`, committing payload + embedded order
      // together while preserving any previous valid cache if killed mid-write.
      const w = await fh.createWritable();
      try {
        await w.write(hdr);
        for (const c of chunks) {
          if (c && c.byteLength > 0) await w.write(c);
        }
        await w.close();
        return 'ok';
      } catch (err) {
        try { await w.abort(); } catch {}
        throw err;
      }
    });
  }
  const d = nodeDir();
  if (d) {
    return withNodeFileLock(d, key, async (fs, crypto) => {
      const targetPath = `${d}/${key}`;
      const committedOrder = await readNodeCommittedOrder(fs, targetPath);
      if (committedOrder >= order) return 'superseded';
      let tmp = '';
      let fh = null;
      for (let attempt = 0; attempt < 8; attempt++) {
        const uniq = crypto.randomBytes(8).toString('hex');
        tmp = `${d}/${key}.${process.pid}.${uniq}.tmp`;
        try {
          fh = await fs.open(tmp, 'wx');
          break;
        } catch (err) {
          if (err?.code === 'EEXIST' && attempt < 7) continue;
          throw err;
        }
      }
      const writeAll = async (buf) => {
        let off = 0;
        while (off < buf.byteLength) {
          const { bytesWritten } = await fh.write(buf, off, buf.byteLength - off);
          if (bytesWritten <= 0) throw new Error('short write to xcache temp file');
          off += bytesWritten;
        }
      };
      try {
        await writeAll(hdr);
        for (const c of chunks) {
          if (c && c.byteLength > 0) await writeAll(c);
        }
        await fh.datasync();
        await fh.close();
        fh = null;
        await fs.rename(tmp, targetPath);
        tmp = '';
        return 'ok';
      } catch (err) {
        if (fh) { try { await fh.close(); } catch {} }
        if (tmp) { try { await fs.unlink(tmp); } catch {} }
        throw err;
      }
    });
  }
  void total;
  return 'disabled';
}

/** Atomically write `chunks` wrapped in a validated GEXXCE02 envelope to `name`.
 *  Returns true on confirmed write, or false if disabled or superseded by a newer
 *  committed snapshot. */
export async function xcWriteChunks(name, chunks, opts = undefined) {
  return (await xcWriteChunksStatus(name, chunks, opts)) === 'ok';
}

/** Replace what is saved for `name` atomically. */
export async function xcWrite(name, bytes, opts = undefined) {
  return xcWriteChunks(name, [bytes], opts);
}

/** Prune stale cache files sharing `prefix` (other than `keepName`) and
 *  orphaned `.tmp` files under Node. Only call after a confirmed save. */
export async function xcPrune(prefix, keepName) {
  if (!prefix) return 0;
  let removed = 0;
  try {
    if (hasOpfs()) {
      await withWriteLock(`prune-${prefix}`, async () => {
        const dir = await navigator.storage.getDirectory();
        if (typeof dir.keys !== 'function') return;
        for await (const entryName of dir.keys()) {
          if (entryName.startsWith(prefix) && entryName !== keepName) {
            try {
              await dir.removeEntry(entryName);
              removed++;
            } catch {}
          }
        }
      });
    } else {
      const d = nodeDir();
      if (d) {
        const fs = await import('node:fs/promises');
        const entries = await fs.readdir(d);
        const now = Date.now();
        for (const entryName of entries) {
          if (!entryName.startsWith(prefix)) continue;
          const isTmp = entryName.endsWith('.tmp');
          const isStaleVersion = entryName !== keepName && !isTmp;
          if (isTmp) {
            try {
              const st = await fs.stat(`${d}/${entryName}`);
              if (now - st.mtimeMs < 120_000) continue;
              await fs.unlink(`${d}/${entryName}`);
              removed++;
            } catch {}
          } else if (isStaleVersion) {
            try {
              await fs.unlink(`${d}/${entryName}`);
              await fs.unlink(`${d}/.${entryName}.ord`).catch(() => {});
              removed++;
            } catch {}
          }
        }
      }
    }
  } catch {}
  return removed;
}

/** Build a deterministic, auto-invalidating xcache key covering format version,
 *  sysroot manifest ETag, runtime binaries, and emission switches. */
export function xcCacheName({
  prefix = 'gex-xc-',
  manifestEtag = '',
  kernelBytes = null,
  shimBytes = null,
  seedBytes = null,
  switches = '',
} = {}) {
  const parts = ['xcache-v2', String(manifestEtag), String(switches)];
  if (kernelBytes) parts.push(kernelBytes);
  if (shimBytes) parts.push(shimBytes);
  if (seedBytes) parts.push(seedBytes);
  return `${prefix}${xcHash(...parts)}`;
}

/** A 64-bit change detector over bytes (FNV-1a on 32-bit words, two lanes), as hex. */
export function xcHash(...parts) {
  let a = 0x811c9dc5;
  let b = 0x01000193 ^ 0x5bd1e995;
  for (const d of parts) {
    const u = d instanceof Uint8Array ? d : new TextEncoder().encode(String(d));
    const n = u.byteOffset % 4 ? 0 : u.length >>> 2;
    const w = new Uint32Array(u.buffer, u.byteOffset, n);
    for (let i = 0; i < n; i++) {
      a = Math.imul(a ^ w[i], 0x01000193);
      b = Math.imul(b ^ w[i] ^ (b >>> 15), 0x2c1b3c6d);
    }
    for (let i = n * 4; i < u.length; i++) {
      a = Math.imul(a ^ u[i], 0x01000193);
      b = Math.imul(b ^ u[i], 0x2c1b3c6d);
    }
    a = Math.imul(a ^ u.length, 0x01000193);
  }
  return (a >>> 0).toString(16).padStart(8, '0') + (b >>> 0).toString(16).padStart(8, '0');
}

/** Reduced-lock live checkpoint using `k_store_checkpoint`: serializes only
 *  metadata + immutable slab `(ptr, len)` descriptors under `try_lock()`,
 *  copies slab regions out to non-shared buffers outside the kernel locks,
 *  and commits `saved_mods` only after atomic write succeeds. */
export async function xcSaveCheckpoint(kExp, kernelMemory, name, minBytes, gate = undefined, label = '') {
  if (!name || !kExp?.k_store_checkpoint || !kernelMemory) {
    return { saved: false, reason: 'unsupported', bytes: 0 };
  }
  if (gate && !xcEnter(gate)) {
    return { saved: false, reason: 'stopping', bytes: 0 };
  }
  const t0 = performance.now();
  try {
    if (gate) Atomics.add(gate, 1, 1);
    let metaLen = 0;
    try {
      metaLen = kExp.k_store_checkpoint(minBytes >>> 0) | 0;
      if (metaLen === 0) return { saved: false, reason: 'unchanged', bytes: 0 };
      if (metaLen === -1) return { saved: false, reason: 'busy', bytes: 0 };
      if (metaLen === -3) return { saved: false, reason: 'over_mark_limit', bytes: 0 };
      if (metaLen === -2 || metaLen < 0) return { saved: false, reason: 'oom', bytes: 0 };
      const snapshotOrder = await xcCaptureOrder(String(name));

      // Refresh view in case another Worker grew `kernelMemory`.
      try { kernelMemory.grow(0); } catch {}
      const metaPtr = kExp.k_store_save_ptr() >>> 0;
      const planPtr = kExp.k_store_plan_ptr() >>> 0;
      const planLen = kExp.k_store_plan_len() >>> 0;
      const metaCopy = new Uint8Array(kernelMemory.buffer, metaPtr, metaLen).slice();
      const planCopy = planLen > 0
        ? new Uint32Array(kernelMemory.buffer, planPtr, planLen).slice()
        : new Uint32Array(0);
      // Metadata & plan are copied out; slab slices are immutable at fixed
      // addresses in `kernelMemory`, so we can build chunks outside the lock.
      try { kernelMemory.grow(0); } catch {}
      const chunks = [metaCopy];
      let totalBytes = metaCopy.byteLength;
      for (let i = 0; i + 1 < planCopy.length; i += 2) {
        const ptr = planCopy[i] >>> 0;
        const len = planCopy[i + 1] >>> 0;
        if (len > 0) {
          // Copy each slab chunk so OPFS/Node write sees a non-shared ArrayBuffer.
          chunks.push(new Uint8Array(kernelMemory.buffer, ptr, len).slice());
          totalBytes += len;
        }
      }
      const status = await xcWriteChunksStatus(String(name), chunks, { order: snapshotOrder });
      if (status === 'ok') {
        kExp.k_store_save_commit?.();
        const ms = Math.round(performance.now() - t0);
        console.log(`[gex] xcache ${name}: checkpoint saved ${(totalBytes / 1048576).toFixed(1)} MiB in ${ms} ms${label ? ` (${label})` : ''}`);
        return { saved: true, reason: 'ok', bytes: totalBytes, ms };
      }
      return { saved: false, reason: status, bytes: 0 };
    } catch (err) {
      console.log(`[gex] xcache ${name}: checkpoint failed: ${err?.message ?? err}`);
      return { saved: false, reason: 'error', error: err?.message ?? String(err), bytes: 0 };
    } finally {
      if (metaLen > 0) {
        try { kExp.k_store_save_done?.(); } catch {}
      }
      if (gate) Atomics.sub(gate, 1, 1);
    }
  } finally {
    if (gate) xcLeave(gate);
  }
}

// Saves under way, across a page's processes: a store save is one process's
// copy of the global kernel's store, written out after that process has
// published its exit. Pid 1's exit stops every Worker (host.mjs `stop`), so a
// write still going in another process was cut off, and the kernel refused pid
// 1's own save while that one was being taken. The gate is two words of shared
// memory the host makes and every process Worker is given:
//   [0] processes inside a save (`xcEnter` to `xcLeave`), with XC_STOP set
//       once the host is stopping, after which no save starts;
//   [1] of those, the ones taking or writing the store's bytes.
// The host waits for [0] to empty before it ends the Workers; a process whose
// save found nothing to take while [1] was not empty waits for those writes and
// asks again, so what it added after their copy is saved too.
export const XC_STOP = 1 << 30;

/** The gate, or undefined where memory cannot be shared (one process). */
export function xcGate() {
  try {
    return new Int32Array(new SharedArrayBuffer(8));
  } catch {
    return undefined;
  }
}

/** Into a save; false once the host is stopping. */
export function xcEnter(gate) {
  for (;;) {
    const v = Atomics.load(gate, 0);
    if (v & XC_STOP) return false;
    if (Atomics.compareExchange(gate, 0, v, v + 1) === v) return true;
  }
}

/** Out of a save. */
export function xcLeave(gate) {
  Atomics.sub(gate, 0, 1);
}

/** How many processes are inside a save. */
export function xcBusy(gate) {
  return gate ? Atomics.load(gate, 0) & ~XC_STOP : 0;
}

export const xcSleep = (ms) => new Promise((r) => setTimeout(r, ms));
