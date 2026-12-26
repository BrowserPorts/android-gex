// The translation cache across page loads: where the
// global kernel's saved module store is kept. OPFS in a browser (a Worker
// or the page), a directory under Node (GEX_XCACHE_DIR, for run-node).
// One file per fingerprint; the name is the fingerprint.

const hasOpfs = () => !!globalThis.navigator?.storage?.getDirectory;
const nodeDir = () => (typeof process !== 'undefined' ? process.env?.GEX_XCACHE_DIR : undefined);

// Validated envelope wrapped around every saved cache file:
//   [0..8)   "GEXXCE01" (envelope magic)
//   [8..12)  payload byte length (u32 LE)
//   [12..16) payload FNV-1a lane A (u32 LE)
//   [16..20) payload FNV-1a lane B (u32 LE)
//   [20..)   raw kernel xcache payload
const ENV_MAGIC = new Uint8Array([0x47, 0x45, 0x58, 0x58, 0x43, 0x45, 0x30, 0x31]);
const ENV_HEADER_BYTES = 20;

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

function makeEnvelopeHeader(chunks) {
  const { a, b, total } = hashChunks(chunks);
  const hdr = new Uint8Array(ENV_HEADER_BYTES);
  hdr.set(ENV_MAGIC, 0);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(8, total >>> 0, true);
  dv.setUint32(12, a, true);
  dv.setUint32(16, b, true);
  return { hdr, total };
}

function unwrapEnvelope(raw) {
  if (!raw || raw.byteLength < ENV_HEADER_BYTES) return null;
  for (let i = 0; i < ENV_MAGIC.length; i++) {
    if (raw[i] !== ENV_MAGIC[i]) return null;
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const expectedLen = dv.getUint32(8, true);
  const wantA = dv.getUint32(12, true);
  const wantB = dv.getUint32(16, true);
  if (raw.byteLength !== ENV_HEADER_BYTES + expectedLen) return null;
  const payload = raw.subarray(ENV_HEADER_BYTES);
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

let lastLocalOrder = 0n;
function nextSnapshotOrder() {
  const nowNs = BigInt(Date.now()) * 1_000_000n;
  lastLocalOrder = nowNs > lastLocalOrder ? nowNs : lastLocalOrder + 1n;
  return lastLocalOrder;
}

async function withNodeFileLock(dir, name, opts, fn) {
  const staleMs = opts?.lockStaleMs ?? 15_000;
  const timeoutMs = opts?.lockTimeoutMs ?? 30_000;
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
          const st = await fs.stat(lockPath);
          if (Date.now() - st.mtimeMs >= staleMs) {
            // Atomic rename guarantees only one contender breaks a stale lock
            // without unlinking a live replacement lock created after stat().
            const stolen = `${lockPath}.stale.${crypto.randomBytes(6).toString('hex')}`;
            try {
              await fs.rename(lockPath, stolen);
              await fs.unlink(stolen).catch(() => {});
              continue;
            } catch {}
          }
        } catch {}
        if (Date.now() >= deadline) {
          throw new Error(`xcache lock timeout for ${name}`);
        }
        await xcSleep(5 + Math.floor(Math.random() * 10));
      }
    }
    const ownsLock = async () => {
      try {
        return (await fs.readFile(lockPath, 'utf8')) === token;
      } catch {
        return false;
      }
    };
    try {
      return await fn(fs, crypto, ownsLock);
    } finally {
      // Only unlink the lockfile if our ownership token is still in place so a
      // delayed writer whose lock was recovered never removes a new owner's lock.
      try {
        if (await ownsLock()) {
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
 *  length+checksum envelope to `name`. Returns true on confirmed write, or
 *  false if disabled or superseded by a newer committed snapshot (`order`). */
export async function xcWriteChunks(name, chunks, opts = undefined) {
  const order = opts?.order !== undefined ? BigInt(opts.order) : nextSnapshotOrder();
  const { hdr, total } = makeEnvelopeHeader(chunks);
  if (hasOpfs()) {
    return withWriteLock(name, async () => {
      const dir = await navigator.storage.getDirectory();
      const fh = await dir.getFileHandle(name, { create: true });
      // `createWritable()` writes into a browser-managed swap file and replaces
      // the target atomically on `close()`, preserving any previous valid cache
      // if the tab is killed mid-write.
      const w = await fh.createWritable();
      try {
        await w.write(hdr);
        for (const c of chunks) {
          if (c && c.byteLength > 0) await w.write(c);
        }
        await w.close();
        return true;
      } catch (err) {
        try { await w.abort(); } catch {}
        throw err;
      }
    });
  }
  const d = nodeDir();
  if (d) {
    return withNodeFileLock(d, name, opts, async (fs, crypto, ownsLock) => {
      const seqPath = `${d}/.${name}.seq`;
      // Freshness check across independent Workers/processes: never allow an
      // older snapshot that completed late to overwrite a newer committed cache.
      try {
        const curRaw = (await fs.readFile(seqPath, 'utf8')).trim();
        if (curRaw && BigInt(curRaw) > order) {
          return false;
        }
      } catch {}
      let tmp = '';
      let fh = null;
      for (let attempt = 0; attempt < 8; attempt++) {
        const uniq = crypto.randomBytes(8).toString('hex');
        tmp = `${d}/${name}.${process.pid}.${uniq}.tmp`;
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
        if (opts?.beforeRename) await opts.beforeRename();
        // Verify lock ownership and freshness immediately before publication so
        // a delayed writer whose lock was recovered never clobbers a newer cache.
        if (!(await ownsLock())) {
          await fs.unlink(tmp).catch(() => {});
          return false;
        }
        try {
          const curRaw = (await fs.readFile(seqPath, 'utf8')).trim();
          if (curRaw && BigInt(curRaw) > order) {
            await fs.unlink(tmp).catch(() => {});
            return false;
          }
        } catch {}
        await fs.rename(tmp, `${d}/${name}`);
        tmp = '';
        const seqTmp = `${seqPath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
        try {
          const sfh = await fs.open(seqTmp, 'wx');
          try {
            await sfh.writeFile(order.toString(), 'utf8');
            await sfh.datasync();
          } finally {
            await sfh.close();
          }
          await fs.rename(seqTmp, seqPath);
        } catch {
          await fs.unlink(seqTmp).catch(() => {});
        }
        return true;
      } catch (err) {
        if (fh) { try { await fh.close(); } catch {} }
        if (tmp) { try { await fs.unlink(tmp); } catch {} }
        throw err;
      }
    });
  }
  void total;
  return false;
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
              await fs.unlink(`${d}/.${entryName}.seq`).catch(() => {});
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
      const snapshotOrder = nextSnapshotOrder();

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
      const wrote = await xcWriteChunks(String(name), chunks, { order: snapshotOrder });
      if (wrote) {
        kExp.k_store_save_commit?.();
        const ms = Math.round(performance.now() - t0);
        console.log(`[gex] xcache ${name}: checkpoint saved ${(totalBytes / 1048576).toFixed(1)} MiB in ${ms} ms${label ? ` (${label})` : ''}`);
        return { saved: true, reason: 'ok', bytes: totalBytes, ms };
      }
      return { saved: false, reason: 'disabled', bytes: 0 };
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
