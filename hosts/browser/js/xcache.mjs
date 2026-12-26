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

const MAX_U64 = 0xffff_ffff_ffff_ffffn;

function assertValidOrder(val, label = 'xcache order') {
  const n = typeof val === 'bigint' ? val : BigInt(val);
  if (n < 1n || n > MAX_U64) {
    throw new RangeError(`${label} out of u64 range [1, 2^64-1]: ${n}`);
  }
  return n;
}

function assertValidFloor(val, label = 'xcache floor') {
  const n = typeof val === 'bigint' ? val : BigInt(val);
  if (n < 0n || n > MAX_U64) {
    throw new RangeError(`${label} out of u64 range [0, 2^64-1]: ${n}`);
  }
  return n;
}

function makeEnvelopeHeader(chunks, order) {
  const ord = assertValidOrder(order, 'envelope order');
  const { a, b, total } = hashChunks(chunks);
  const hdr = new Uint8Array(ENV_HEADER_V2_BYTES);
  hdr.set(ENV_MAGIC_V2, 0);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(8, total >>> 0, true);
  dv.setUint32(12, a, true);
  dv.setUint32(16, b, true);
  dv.setBigUint64(20, ord, true);
  return { hdr, total };
}

function parseCommittedOrderHeader(head, bytesRead, label) {
  if (bytesRead >= ENV_HEADER_V2_BYTES && eqBytes(head, ENV_MAGIC_V2)) {
    const dv = new DataView(head.buffer, head.byteOffset, head.byteLength);
    const order = dv.getBigUint64(20, true);
    if (order === 0n) {
      throw new Error(`indeterminate xcache header for ${label}: v2 order is 0`);
    }
    return order;
  }
  if (bytesRead >= ENV_HEADER_V1_BYTES && eqBytes(head, ENV_MAGIC_V1)) {
    // Confirmed legacy GEXXCE01 envelope without an embedded order.
    return 0n;
  }
  throw new Error(`indeterminate xcache header for ${label} (${bytesRead} bytes)`);
}

function unwrapEnvelopeWithOrder(raw) {
  if (!raw || raw.byteLength < ENV_HEADER_V1_BYTES) return null;
  let hdrBytes = 0;
  let order = 0n;
  if (eqBytes(raw, ENV_MAGIC_V2)) {
    if (raw.byteLength < ENV_HEADER_V2_BYTES) return null;
    hdrBytes = ENV_HEADER_V2_BYTES;
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    order = dv.getBigUint64(20, true);
    if (order === 0n) return null;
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
  return { payload, order };
}

function unwrapEnvelope(raw) {
  return unwrapEnvelopeWithOrder(raw)?.payload ?? null;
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

const LOCK_HEARTBEAT_MS = 1_000;
const LOCK_STALE_MS = 15_000;
const LOCK_TIMEOUT_MS = 30_000;

function isNotFoundErr(err) {
  return err?.code === 'ENOENT' || err?.name === 'NotFoundError';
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

async function readExactBytes(fh, len) {
  const buf = new Uint8Array(len);
  let off = 0;
  while (off < len) {
    const { bytesRead } = await fh.read(buf, off, len - off, off);
    if (bytesRead <= 0) break;
    off += bytesRead;
  }
  return { buf, bytesRead: off };
}

async function readNodeFileCommittedOrder(fs, filePath, expectedOrder = null) {
  let fh = null;
  try {
    fh = await fs.open(filePath, 'r');
  } catch (err) {
    if (isNotFoundErr(err)) return 0n;
    throw err;
  }
  try {
    const { buf, bytesRead } = await readExactBytes(fh, ENV_HEADER_V2_BYTES);
    const order = parseCommittedOrderHeader(buf, bytesRead, filePath);
    if (order === 0n) {
      // Confirmed legacy GEXXCE01 magic: validate the complete envelope
      // (declared length + both FNV-1a checksum lanes) before accepting 0n.
      const st = await fh.stat();
      const { buf: fullRaw, bytesRead: fullRead } = await readExactBytes(fh, st.size);
      if (fullRead !== st.size || !unwrapEnvelopeWithOrder(fullRaw)) {
        throw new Error(`indeterminate xcache header for ${filePath}: malformed GEXXCE01 envelope`);
      }
    }
    if (expectedOrder !== null && order !== expectedOrder) {
      throw new Error(`indeterminate xcache generation header for ${filePath}: expected order ${expectedOrder}, got ${order}`);
    }
    return order;
  } finally {
    try { await fh.close(); } catch {}
  }
}

async function readNodeLegacyOrdFloor(fs, ordPath, key) {
  let txt;
  try {
    txt = (await fs.readFile(ordPath, 'utf8')).trim();
  } catch (err) {
    if (isNotFoundErr(err)) return 0n;
    throw err;
  }
  if (!/^\d+$/.test(txt)) {
    throw new Error(`corrupt xcache order file for ${key}`);
  }
  return assertValidOrder(BigInt(txt), `legacy order file for ${key}`);
}

async function scanLockFrontier(fs, lockDir) {
  const entries = await fs.readdir(lockDir);
  let maxK = 0n;
  let maxFloor = 0n;
  const doneSet = new Set();
  for (const entry of entries) {
    let m = /^(\d+)\.lock$/.exec(entry);
    if (m) {
      const k = assertValidOrder(BigInt(m[1]), `${lockDir}/${entry}`);
      if (k > maxK) maxK = k;
      continue;
    }
    m = /^(\d+)\.done$/.exec(entry);
    if (m) {
      doneSet.add(assertValidOrder(BigInt(m[1]), `${lockDir}/${entry}`));
      continue;
    }
    m = /^(\d+)\.floor$/.exec(entry);
    if (m) {
      const f = assertValidOrder(BigInt(m[1]), `${lockDir}/${entry}`);
      if (f > maxFloor) maxFloor = f;
    }
  }
  return { maxK, maxFloor, doneSet, entries };
}

async function scanNodeGenerations(fs, genDir, verifyHeaders = false) {
  let entries;
  try {
    entries = await fs.readdir(genDir);
  } catch (err) {
    if (isNotFoundErr(err)) return { maxGen: 0n, gens: [] };
    throw err;
  }
  let maxGen = 0n;
  const gens = [];
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) continue;
    const ord = assertValidOrder(BigInt(entry), `${genDir}/${entry}`);
    if (verifyHeaders) {
      await readNodeFileCommittedOrder(fs, `${genDir}/${entry}`, ord);
    }
    gens.push({ ord, entry });
    if (ord > maxGen) maxGen = ord;
  }
  return { maxGen, gens };
}

async function readNodeEffectiveCommitted(fs, dir, key) {
  const lockDir = `${dir}/.${key}.lock.d`;
  const genDir = `${dir}/.${key}.gen`;
  const targetPath = `${dir}/${key}`;
  const mainOrder = await readNodeFileCommittedOrder(fs, targetPath);
  const { maxGen, gens } = await scanNodeGenerations(fs, genDir, true);
  let maxFloor = 0n;
  try {
    ({ maxFloor } = await scanLockFrontier(fs, lockDir));
  } catch (err) {
    if (!isNotFoundErr(err)) throw err;
  }
  let committed = mainOrder;
  if (maxGen > committed) committed = maxGen;
  if (maxFloor > committed) committed = maxFloor;
  return { committed, mainOrder, maxGen, maxFloor, gens };
}

async function inspectLockEpoch(fs, lockDir, epoch) {
  const lockPath = `${lockDir}/${epoch}.lock`;
  let raw;
  let st;
  try {
    [raw, st] = await Promise.all([fs.readFile(lockPath, 'utf8'), fs.stat(lockPath)]);
  } catch (err) {
    if (isNotFoundErr(err)) return 'retry';
    throw err;
  }
  // Stale mtime catches PID reuse after reboot, terminated same-PID Workers,
  // and cross-PID-namespace holders whose heartbeat stopped.
  if (Date.now() - st.mtimeMs >= LOCK_STALE_MS) return 'dead';
  const ownerPid = Number(raw.trim().split(':')[0]);
  if (!Number.isInteger(ownerPid) || ownerPid <= 0) return 'dead';
  if (ownerPid !== process.pid && !isPidAlive(ownerPid)) return 'dead';
  return 'live';
}

/** Ownership-safe append-only epoch-chained file lock under Node.
 *  Each lock epoch `<k>.lock` is published atomically via `fs.link()` from a
 *  fully written and synced private temp file (eliminating empty-lock windows)
 *  and is never unlinked by non-owners (eliminating check-then-unlink recovery
 *  races). Active owners refresh `<k>.lock` mtime on a heartbeat; dead PIDs,
 *  terminated same-PID Workers, PID reuse, and corrupt locks recover cleanly
 *  by racing to link `<k+1>.lock`, followed by frontier verification.
 *  Note: relies on same-directory POSIX hard links (`fs.link`). */
async function withNodeFileLock(dir, name, fn) {
  return withNodeWriteQueue(name, async () => {
    const fs = await import('node:fs/promises');
    const crypto = await import('node:crypto');
    let threadId = 0;
    try {
      const wt = await import('node:worker_threads');
      threadId = wt.threadId ?? 0;
    } catch {}
    const lockDir = `${dir}/.${name}.lock.d`;
    const genDir = `${dir}/.${name}.gen`;
    await fs.mkdir(lockDir, { recursive: true });
    const deadline = Date.now() + LOCK_TIMEOUT_MS;
    let myK = 0n;
    while (myK === 0n) {
      const { maxK, maxFloor, doneSet } = await scanLockFrontier(fs, lockDir);
      if (maxK > 0n && !doneSet.has(maxK)) {
        const state = await inspectLockEpoch(fs, lockDir, maxK);
        if (state === 'retry') continue;
        if (state === 'live') {
          if (Date.now() >= deadline) {
            throw new Error(`xcache lock timeout for ${name}`);
          }
          await xcSleep(5 + Math.floor(Math.random() * 10));
          continue;
        }
      }
      // Ensure allocated epoch strictly exceeds all lock epochs, prune floors,
      // published generations (validated fail-closed), legacy main header,
      // and any legacy `.ord` file.
      let seedFloor = maxK > maxFloor ? maxK : maxFloor;
      const { maxGen } = await scanNodeGenerations(fs, genDir, true);
      if (maxGen > seedFloor) seedFloor = maxGen;
      const mainOrder = await readNodeFileCommittedOrder(fs, `${dir}/${name}`);
      if (mainOrder > seedFloor) seedFloor = mainOrder;
      const legacyOrd = await readNodeLegacyOrdFloor(fs, `${dir}/.${name}.ord`, name);
      if (legacyOrd > seedFloor) seedFloor = legacyOrd;

      const nextK = assertValidOrder(seedFloor + 1n, `lock epoch for ${name}`);
      const claimTmp = `${lockDir}/.${process.pid}.${threadId}.${crypto.randomBytes(8).toString('hex')}.tmp`;
      const targetLock = `${lockDir}/${nextK}.lock`;
      const token = `${process.pid}:${threadId}:${crypto.randomBytes(8).toString('hex')}`;
      let fh = null;
      let linked = false;
      try {
        fh = await fs.open(claimTmp, 'wx');
        await fh.writeFile(token, 'utf8');
        await fh.datasync();
        await fh.close();
        fh = null;
        await fs.link(claimTmp, targetLock);
        linked = true;
      } catch (err) {
        if (fh) { try { await fh.close(); } catch {} }
        if (err?.code !== 'EEXIST') throw err;
      } finally {
        await fs.unlink(claimTmp).catch(() => {});
      }
      if (!linked) {
        if (Date.now() >= deadline) {
          throw new Error(`xcache lock timeout for ${name}`);
        }
        continue;
      }
      // Post-link frontier check: reject stale resurrection if another
      // contender already advanced past `nextK`. Mark `.done` on throw so
      // an error here never leaves a live-PID frontier lock behind.
      let after;
      try {
        after = await scanLockFrontier(fs, lockDir);
      } catch (err) {
        await fs.writeFile(`${lockDir}/${nextK}.done`, '', { flag: 'wx' }).catch(() => {});
        throw err;
      }
      if (after.maxK > nextK) continue;
      myK = nextK;
    }

    const myLockPath = `${lockDir}/${myK}.lock`;
    const myDonePath = `${lockDir}/${myK}.done`;
    let heartbeatActive = true;
    const hb = setInterval(() => {
      if (!heartbeatActive) return;
      const now = new Date();
      fs.utimes(myLockPath, now, now).catch(() => {});
    }, LOCK_HEARTBEAT_MS);
    hb.unref?.();

    try {
      return await fn(fs, crypto, myK, lockDir);
    } finally {
      heartbeatActive = false;
      clearInterval(hb);
      await fs.writeFile(myDonePath, '', { flag: 'wx' }).catch(() => {});
      // Safely garbage-collect only epochs strictly older than `myK - 1` so
      // `maxK` never regresses and in-flight contenders always see the frontier.
      try {
        const entries = await fs.readdir(lockDir);
        const now = Date.now();
        for (const entry of entries) {
          const m = /^(\d+)\.(lock|done)$/.exec(entry);
          if (m) {
            if (BigInt(m[1]) + 2n <= myK) {
              await fs.unlink(`${lockDir}/${entry}`).catch(() => {});
            }
          } else if (entry.endsWith('.tmp')) {
            try {
              const st = await fs.stat(`${lockDir}/${entry}`);
              if (now - st.mtimeMs >= 60_000) {
                await fs.unlink(`${lockDir}/${entry}`).catch(() => {});
              }
            } catch {}
          }
        }
      } catch {}
    }
  });
}

function withWriteLock(name, fn) {
  if (hasOpfs()) {
    if (typeof navigator === 'undefined' || typeof navigator.locks?.request !== 'function') {
      throw new Error(`xcache requires navigator.locks for cross-isolate OPFS safety (${name})`);
    }
    return navigator.locks.request(`gex-xcache-${name}`, { mode: 'exclusive' }, fn);
  }
  return withNodeWriteQueue(name, fn);
}

async function readOpfsCommittedOrder(dir, name) {
  let fh;
  try {
    fh = await dir.getFileHandle(name);
  } catch (err) {
    if (isNotFoundErr(err)) return 0n;
    throw err;
  }
  const file = await fh.getFile();
  const want = Math.min(file.size, ENV_HEADER_V2_BYTES);
  const head = new Uint8Array(await file.slice(0, want).arrayBuffer());
  const order = parseCommittedOrderHeader(head, head.byteLength, name);
  if (order === 0n) {
    // Confirmed legacy GEXXCE01 magic: validate the complete envelope
    // (declared length + both FNV-1a checksum lanes) before accepting 0n.
    const fullRaw = new Uint8Array(await file.arrayBuffer());
    if (!unwrapEnvelopeWithOrder(fullRaw)) {
      throw new Error(`indeterminate xcache header for ${name}: malformed GEXXCE01 envelope`);
    }
  }
  return order;
}

async function readOpfsOrdState(dir, ordName, key) {
  let ofh;
  try {
    ofh = await dir.getFileHandle(ordName);
  } catch (err) {
    if (isNotFoundErr(err)) return { allocated: 0n, floor: 0n };
    throw err;
  }
  const txt = (await (await ofh.getFile()).text()).trim();
  const m = /^(\d+)(?::(\d+))?$/.exec(txt);
  if (!m) {
    throw new Error(`corrupt xcache order file for ${key}`);
  }
  const allocated = assertValidOrder(BigInt(m[1]), `OPFS order for ${key}`);
  const floor = m[2] !== undefined ? assertValidFloor(BigInt(m[2]), `OPFS prune floor for ${key}`) : 0n;
  return { allocated, floor };
}

async function writeOpfsOrdState(dir, ordName, allocated, floor) {
  const a = assertValidOrder(allocated, `OPFS order for ${ordName}`);
  const f = assertValidFloor(floor, `OPFS prune floor for ${ordName}`);
  const ofh = await dir.getFileHandle(ordName, { create: true });
  const w = await ofh.createWritable();
  try {
    await w.write(`${a}:${f}`);
    await w.close();
  } catch (err) {
    try { await w.abort(); } catch {}
    throw err;
  }
}

async function allocateOpfsOrderLocked(key) {
  const dir = await navigator.storage.getDirectory();
  const ordName = `.${key}.ord`;
  const committed = await readOpfsCommittedOrder(dir, key);
  const { allocated, floor } = await readOpfsOrdState(dir, ordName, key);
  let cur = committed;
  if (allocated > cur) cur = allocated;
  if (floor > cur) cur = floor;
  const next = assertValidOrder(cur + 1n, `OPFS order for ${key}`);
  await writeOpfsOrdState(dir, ordName, next, floor);
  return next;
}

/** Run `captureFn` and allocate the strictly monotonic snapshot order inside
 *  the SAME cross-isolate lock acquisition for `name`.
 *  `captureFn` returns `{ ok: boolean, value?: T }`: if `!ok`, no order is
 *  allocated; if `ok`, `order` is durably persisted before releasing the lock
 *  so snapshot capture order strictly equals publication order across
 *  independent Workers, OS processes, and browser tabs. */
export async function xcCaptureOrdered(name, captureFn) {
  const key = String(name);
  if (hasOpfs()) {
    return withWriteLock(key, async () => {
      const captured = await captureFn();
      if (!captured?.ok) return { ok: false, value: captured?.value, order: 0n };
      const order = await allocateOpfsOrderLocked(key);
      return { ok: true, value: captured.value, order };
    });
  }
  const d = nodeDir();
  if (d) {
    // Under Node, the immutable `fs.link`-published epoch `myK` in
    // `.${key}.lock.d` IS the durable monotonic order (no mutable `.ord`
    // rename that a suspended owner could later regress).
    return withNodeFileLock(d, key, async (_fs, _crypto, myK) => {
      const captured = await captureFn();
      if (!captured?.ok) return { ok: false, value: captured?.value, order: 0n };
      return { ok: true, value: captured.value, order: myK };
    });
  }
  const captured = await captureFn();
  return { ok: Boolean(captured?.ok), value: captured?.value, order: captured?.ok ? 1n : 0n };
}

/** Allocate a strictly monotonic, clock-independent snapshot order shared
 *  across all Workers, OS processes (Node), and tabs (OPFS) targeting `name`. */
export async function xcCaptureOrder(name) {
  const { order } = await xcCaptureOrdered(name, () => ({ ok: true }));
  return order;
}

/** The validated saved payload bytes for `name`, or null if missing or corrupt. */
export async function xcRead(name) {
  const key = String(name);
  try {
    if (hasOpfs()) {
      const dir = await navigator.storage.getDirectory();
      const fh = await dir.getFileHandle(key);
      const raw = new Uint8Array(await (await fh.getFile()).arrayBuffer());
      return unwrapEnvelope(raw);
    }
    const d = nodeDir();
    if (d) {
      const fs = await import('node:fs/promises');
      // Authoritative read order under Node:
      // 1. Fail closed on non-ENOENT lock-frontier errors so prune floors can
      //    never be silently dropped.
      // 2. Prefer immutable `.${key}.gen/<max>` above `maxFloor` directly
      //    (independent of whether a suspended pruner unlinked `${d}/${key}`).
      // 3. If the highest observed generation vanishes (`ENOENT`) due to a
      //    concurrent newer publication's cleanup, retry discovery rather than
      //    ever falling back to an older generation or stale compatibility link.
      // 4. Only consult `${d}/${key}` when no immutable generation above
      //    `maxFloor` exists (legacy pre-generation files).
      let minAcceptable = 0n;
      for (let attempt = 0; attempt < 4; attempt++) {
        let maxFloor = 0n;
        try {
          ({ maxFloor } = await scanLockFrontier(fs, `${d}/.${key}.lock.d`));
        } catch (err) {
          if (!isNotFoundErr(err)) return null;
        }
        let gens = [];
        try {
          ({ gens } = await scanNodeGenerations(fs, `${d}/.${key}.gen`, false));
        } catch (err) {
          if (!isNotFoundErr(err)) return null;
        }
        const liveGens = gens.filter((g) => g.ord > maxFloor);
        if (liveGens.length > 0) {
          liveGens.sort((a, b) => (a.ord > b.ord ? -1 : a.ord < b.ord ? 1 : 0));
          const top = liveGens[0];
          // Retain highest observed generation across ENOENT retries: never
          // downgrade to a lower generation if the higher one disappeared.
          if (top.ord < minAcceptable) return null;
          if (top.ord > minAcceptable) minAcceptable = top.ord;
          let genRaw;
          try {
            genRaw = new Uint8Array(await fs.readFile(`${d}/.${key}.gen/${top.entry}`));
          } catch (err) {
            if (isNotFoundErr(err)) continue;
            return null;
          }
          const parsed = unwrapEnvelopeWithOrder(genRaw);
          if (parsed && parsed.order === top.ord) return parsed.payload;
          // Higher generation existed but failed validation: never downgrade
          // to an older generation or compatibility link.
          return null;
        }
        // If an earlier retry already observed a higher immutable generation,
        // never fall back to the compatibility link.
        if (minAcceptable > 0n) return null;
        // No immutable generation above `maxFloor`: check legacy `${d}/${key}`.
        let mainRaw;
        try {
          mainRaw = new Uint8Array(await fs.readFile(`${d}/${key}`));
        } catch {
          return null;
        }
        const mainParsed = unwrapEnvelopeWithOrder(mainRaw);
        if (!mainParsed) return null;
        if (mainParsed.order === 0n) {
          return maxFloor === 0n ? mainParsed.payload : null;
        }
        return mainParsed.order > maxFloor ? mainParsed.payload : null;
      }
      return null;
    }
  } catch {
    // Nothing saved yet.
  }
  return null;
}

/** Atomically write `chunks` (array of Uint8Arrays) wrapped in a validated
 *  GEXXCE02 length+checksum+order envelope to `name`. Under OPFS, Web Locks
 *  and `createWritable().close()` commit payload + order atomically. Under
 *  Node, each generation is published immutably via `fs.link()` into
 *  `.${name}.gen/${order}` before updating the compatibility hard-link
 *  `${name}`, so even a suspended owner resuming after lock expiration can
 *  never overwrite or supplant a newer generation. Returns `'ok'`,
 *  `'superseded'`, or `'disabled'`. */
async function xcWriteChunksStatus(name, chunks, opts = undefined) {
  const key = String(name);
  const order = opts?.order !== undefined
    ? assertValidOrder(opts.order, `write order for ${key}`)
    : await xcCaptureOrder(key);
  const { hdr, total } = makeEnvelopeHeader(chunks, order);
  if (hasOpfs()) {
    return withWriteLock(key, async () => {
      const dir = await navigator.storage.getDirectory();
      const committedOrder = await readOpfsCommittedOrder(dir, key);
      const { floor } = await readOpfsOrdState(dir, `.${key}.ord`, key);
      const effectiveCommitted = floor > committedOrder ? floor : committedOrder;
      if (effectiveCommitted >= order) return 'superseded';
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
      const genDir = `${d}/.${key}.gen`;
      const before = await readNodeEffectiveCommitted(fs, d, key);
      if (before.committed >= order) return 'superseded';
      await fs.mkdir(genDir, { recursive: true });

      let tmp = '';
      let aliasTmp = '';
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
      const genPath = `${genDir}/${order}`;
      let linkedGen = false;
      try {
        await writeAll(hdr);
        for (const c of chunks) {
          if (c && c.byteLength > 0) await writeAll(c);
        }
        await fh.datasync();
        await fh.close();
        fh = null;

        // Publish immutably into `.${key}.gen/${order}` via atomic `fs.link`.
        // Even if this process was suspended and another writer already
        // published a higher generation, this link CANNOT overwrite it.
        try {
          await fs.link(tmp, genPath);
          linkedGen = true;
        } catch (err) {
          if (err?.code === 'EEXIST') {
            await fs.unlink(tmp).catch(() => {});
            tmp = '';
            return 'superseded';
          }
          throw err;
        }
        await fs.unlink(tmp).catch(() => {});
        tmp = '';

        // Post-link dominance check: if any higher generation or prune floor
        // exists, remove only our own superseded generation and never touch
        // `${targetPath}`.
        const after = await readNodeEffectiveCommitted(fs, d, key);
        if (after.committed > order) {
          await fs.unlink(genPath).catch(() => {});
          return 'superseded';
        }

        // Atomically update the compatibility hard-link `${targetPath}` (0 extra
        // disk bytes: shares the exact same inode as `${genPath}`). Even if
        // suspended before this rename, `xcRead` and `readNodeEffectiveCommitted`
        // still prefer any newer `.${key}.gen/<higher>` inode.
        const aliasUniq = crypto.randomBytes(8).toString('hex');
        aliasTmp = `${d}/${key}.${process.pid}.${aliasUniq}.link.tmp`;
        await fs.link(genPath, aliasTmp);
        await fs.rename(aliasTmp, targetPath);
        aliasTmp = '';

        // Re-verify after rename; only clean up strictly older generations if
        // our generation is still the highest committed.
        const post = await readNodeEffectiveCommitted(fs, d, key);
        if (post.committed > order) {
          await fs.unlink(genPath).catch(() => {});
          return 'superseded';
        }
        for (const g of post.gens) {
          if (g.ord < order) {
            await fs.unlink(`${genDir}/${g.entry}`).catch(() => {});
          }
        }
        return 'ok';
      } catch (err) {
        if (fh) { try { await fh.close(); } catch {} }
        if (tmp) { try { await fs.unlink(tmp); } catch {} }
        if (aliasTmp) { try { await fs.unlink(aliasTmp); } catch {} }
        if (linkedGen) { try { await fs.unlink(genPath); } catch {} }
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

/** Prune stale cache payloads sharing `prefix` (other than `keepName`) and
 *  orphaned `.tmp` / legacy sidecar files. Coordinated with per-key writers
 *  while preserving each key's tiny monotonic order floor so in-flight
 *  captures cannot resurrect pruned caches or reset snapshot ordering. */
export async function xcPrune(prefix, keepName) {
  if (!prefix) return 0;
  let removed = 0;
  try {
    if (hasOpfs()) {
      const dir = await navigator.storage.getDirectory();
      if (typeof dir.keys !== 'function') return 0;
      const staleKeys = [];
      const legacySeqs = [];
      for await (const entryName of dir.keys()) {
        if (entryName.startsWith(prefix) && entryName !== keepName) {
          staleKeys.push(entryName);
        } else if (entryName.startsWith(`.${prefix}`) && entryName.endsWith('.seq')) {
          legacySeqs.push(entryName);
        }
      }
      for (const seq of legacySeqs) {
        await dir.removeEntry(seq).catch(() => {});
      }
      for (const staleKey of staleKeys) {
        try {
          await withWriteLock(staleKey, async () => {
            const ordName = `.${staleKey}.ord`;
            // Fail closed: if committed header or `.ord` state cannot be read
            // authoritatively, abort pruning for `staleKey` so existing
            // coordination state and payloads remain intact.
            const committed = await readOpfsCommittedOrder(dir, staleKey);
            const { allocated, floor } = await readOpfsOrdState(dir, ordName, staleKey);
            let base = committed;
            if (allocated > base) base = allocated;
            if (floor > base) base = floor;
            const newFloor = assertValidOrder(base + 1n, `OPFS prune floor for ${staleKey}`);
            // Advance & retain the tiny monotonic floor so any in-flight capture
            // for `staleKey` is rejected as superseded rather than resurrecting it.
            await writeOpfsOrdState(dir, ordName, newFloor, newFloor);
            try {
              await dir.removeEntry(staleKey);
              removed++;
            } catch {}
          });
        } catch (err) {
          console.error(`[gex] xcache prune skipped ${staleKey}: ${err?.message ?? err}`);
        }
      }
    } else {
      const d = nodeDir();
      if (d) {
        const fs = await import('node:fs/promises');
        const entries = await fs.readdir(d);
        const now = Date.now();
        const staleKeys = new Set();
        for (const entryName of entries) {
          if (entryName.startsWith(`.${prefix}`)) {
            if (entryName.endsWith('.seq')
              || entryName.endsWith('.lock')
              || entryName.endsWith('.lock.reap')) {
              await fs.unlink(`${d}/${entryName}`).catch(() => {});
            } else if (entryName.endsWith('.tmp')) {
              try {
                const st = await fs.stat(`${d}/${entryName}`);
                if (now - st.mtimeMs >= 120_000) {
                  await fs.unlink(`${d}/${entryName}`).catch(() => {});
                }
              } catch {}
            } else if (entryName.endsWith('.gen')) {
              const k = entryName.slice(1, -'.gen'.length);
              if (k && k !== keepName) staleKeys.add(k);
            }
            continue;
          }
          if (!entryName.startsWith(prefix)) continue;
          if (entryName.endsWith('.tmp')) {
            try {
              const st = await fs.stat(`${d}/${entryName}`);
              if (now - st.mtimeMs < 120_000) continue;
              await fs.unlink(`${d}/${entryName}`);
              removed++;
            } catch {}
          } else if (entryName !== keepName) {
            staleKeys.add(entryName);
          }
        }
        for (const staleKey of staleKeys) {
          try {
            await withNodeFileLock(d, staleKey, async (fsLocked, _crypto, myK, lockDir) => {
              const genDir = `${d}/.${staleKey}.gen`;
              // Fail closed: validate all authoritative immutable generation
              // headers BEFORE persisting a prune floor or removing payloads.
              const { gens } = await scanNodeGenerations(fsLocked, genDir, true);
              // Fail closed: persist the immutable prune floor `${myK}.floor`
              // BEFORE removing any older floor or payload. Any non-EEXIST
              // error aborts pruning for `staleKey`, leaving existing floors
              // and payloads intact.
              try {
                await fsLocked.writeFile(`${lockDir}/${myK}.floor`, '', { flag: 'wx' });
              } catch (err) {
                if (err?.code !== 'EEXIST') throw err;
              }
              try {
                const lockEntries = await fsLocked.readdir(lockDir);
                for (const le of lockEntries) {
                  const fm = /^(\d+)\.floor$/.exec(le);
                  if (fm && BigInt(fm[1]) < myK) {
                    await fsLocked.unlink(`${lockDir}/${le}`).catch(() => {});
                  }
                }
              } catch {}
              // Remove all multi-MiB cache payloads for `staleKey` (`.gen/*`
              // up to `myK` and `${d}/${staleKey}`). Because `xcRead` reads
              // `.gen/<max>` authoritatively above `maxFloor`, even a suspended
              // pruner later unlinking `${d}/${staleKey}` cannot hide a newer
              // post-prune generation `> myK`.
              try {
                for (const g of gens) {
                  if (g.ord <= myK) {
                    await fsLocked.unlink(`${genDir}/${g.entry}`).catch(() => {});
                  }
                }
                await fsLocked.rmdir(genDir).catch(() => {});
              } catch {}
              try {
                await fsLocked.unlink(`${d}/${staleKey}`);
                removed++;
              } catch {}
            });
          } catch (err) {
            console.error(`[gex] xcache prune skipped ${staleKey}: ${err?.message ?? err}`);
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
      const cap = await xcCaptureOrdered(String(name), () => {
        metaLen = kExp.k_store_checkpoint(minBytes >>> 0) | 0;
        return { ok: metaLen > 0, value: metaLen };
      });
      if (metaLen === 0) return { saved: false, reason: 'unchanged', bytes: 0 };
      if (metaLen === -1) return { saved: false, reason: 'busy', bytes: 0 };
      if (metaLen === -3) return { saved: false, reason: 'over_mark_limit', bytes: 0 };
      if (metaLen === -2 || metaLen < 0) return { saved: false, reason: 'oom', bytes: 0 };
      const snapshotOrder = cap.order;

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
