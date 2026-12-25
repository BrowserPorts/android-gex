// The global kernel's `env.page_fs` (hosts/kernel/src/pagefs.rs): a call on a
// directory the page serves (runtime `fs.mount`), handed to the page and
// waited for. The page's filesystem answers asynchronously and the guest's
// call is synchronous, so the Worker making it fills a slot in a
// SharedArrayBuffer, wakes the page and waits; the page (runtime/src/
// mount.js) answers into the slot. Only the calling thread waits.
//
// `ctl`, an Int32Array on a SharedArrayBuffer of HEAD + SLOTS * SLOT bytes.
// ctl[0] counts requests (the page waits on it); ctl[1] counts slots freed
// (a caller with none free waits on it). A slot, at HEAD + i * SLOT:
//   i32 [0] state: FREE, CLAIMED (the caller writes), ASKED (the page's to
//       take), TAKEN (the page answers), DONE (the caller copies, frees)
//   i32 [1] result: a count, a handle or a negated errno
//   i32 [2] the request's length, [3] the answer's
//   bytes DATA..: the request, then the answer in its place

export const SLOTS = 32;
export const HEAD = 64;
export const DATA = 16;
/** pagefs.rs CHUNK, and room for the request's header and two paths. */
export const SLOT = DATA + (128 << 10) + (16 << 10);
/** Per-slot owner IDs stored after the slot array (1 Int32 per slot). */
export const OWNER_BASE = HEAD + SLOTS * SLOT;
export const HOST_GONE = 2; // ctl[2]: 0 = alive, 1 = host stopped/crashed
export const FREE = 0, CLAIMED = 1, ASKED = 2, TAKEN = 3, DONE = 4;
const EIO = 5;

/** The control buffer the page makes and every Worker gets. */
export function makePageFsControl() {
  return new SharedArrayBuffer(OWNER_BASE + SLOTS * 4);
}

/** Signal all waiting PageFs callers that the PageFs host has stopped or crashed. */
export function markPageFsDead(control) {
  const sab = control instanceof SharedArrayBuffer ? control : control?.ctl;
  if (!(sab instanceof SharedArrayBuffer) || sab.byteLength < HEAD) return;
  const i32 = new Int32Array(sab);
  Atomics.store(i32, HOST_GONE, 1);
  Atomics.add(i32, 1, 1);
  Atomics.notify(i32, 1);
  for (let s = 0; s < SLOTS; s++) {
    Atomics.notify(i32, (HEAD + s * SLOT) / 4);
  }
}

let ctl = null;
let raw = null;
let myOwnerId = 0;
/** A Worker's side: `c` is `{ ctl: SharedArrayBuffer, ownerId?: number }`. */
export function setPageFs(c) {
  if (!c?.ctl) return;
  if (!ctl) {
    ctl = new Int32Array(c.ctl);
    raw = new Uint8Array(c.ctl);
  }
  const id = (c.ownerId | 0);
  if (id > 0) myOwnerId = id;
}

/** Reclaim any PageFs slots held by a terminated or crashed Worker (`ownerId`). */
export function recoverPageFsOwner(control, ownerId) {
  const sab = control instanceof SharedArrayBuffer ? control : control?.ctl;
  const id = ownerId | 0;
  if (!(sab instanceof SharedArrayBuffer) || id <= 0 || sab.byteLength < OWNER_BASE + SLOTS * 4) return;
  const i32 = new Int32Array(sab);
  const ownerBaseI32 = OWNER_BASE / 4;
  for (let s = 0; s < SLOTS; s++) {
    if (Atomics.load(i32, ownerBaseI32 + s) !== id) continue;
    const base = (HEAD + s * SLOT) / 4;
    const st = Atomics.load(i32, base);
    if (st === FREE) {
      // Worker died between claiming the owner word and setting CLAIMED, or after freeing state.
      if (Atomics.compareExchange(i32, ownerBaseI32 + s, id, 0) === id) {
        Atomics.add(i32, 1, 1);
        Atomics.notify(i32, 1);
      }
    } else if (st === CLAIMED || st === DONE) {
      if (Atomics.compareExchange(i32, base, st, FREE) === st) {
        Atomics.compareExchange(i32, ownerBaseI32 + s, id, 0);
        Atomics.add(i32, 1, 1);
        Atomics.notify(i32, 1);
      }
    } else if (st === ASKED || st === TAKEN) {
      // Mark slot with negative tombstone so PageFsHost.#answer frees it on completion.
      Atomics.compareExchange(i32, ownerBaseI32 + s, id, -id);
      // Wake the PageFs host in case the Worker died after publishing ASKED before notifying.
      if (st === ASKED) {
        Atomics.add(i32, 0, 1);
        Atomics.notify(i32, 0);
      }
      // Re-check in case #answer already transitioned to DONE concurrently.
      if (Atomics.load(i32, base) === DONE && Atomics.compareExchange(i32, base, DONE, FREE) === DONE) {
        Atomics.compareExchange(i32, ownerBaseI32 + s, -id, 0);
        Atomics.add(i32, 1, 1);
        Atomics.notify(i32, 1);
      }
    }
  }
}

function claim() {
  const ownerBaseI32 = OWNER_BASE / 4;
  const hasOwners = ctl.byteLength >= OWNER_BASE + SLOTS * 4;
  const trackOwner = hasOwners && myOwnerId > 0;
  for (;;) {
    if (Atomics.load(ctl, HOST_GONE) !== 0) return -1;
    const freed = Atomics.load(ctl, 1);
    for (let i = 0; i < SLOTS; i++) {
      if (trackOwner) {
        if (Atomics.compareExchange(ctl, ownerBaseI32 + i, 0, myOwnerId) !== 0) continue;
        if (Atomics.compareExchange(ctl, (HEAD + i * SLOT) / 4, FREE, CLAIMED) === FREE) return i;
        Atomics.compareExchange(ctl, ownerBaseI32 + i, myOwnerId, 0);
      } else {
        if (Atomics.compareExchange(ctl, (HEAD + i * SLOT) / 4, FREE, CLAIMED) === FREE) return i;
      }
    }
    Atomics.wait(ctl, 1, freed, 1000);
  }
}

/** `page_fs(req, reqLen, out, cap)` against the kernel memory `memory`. */
export function pageFs(memory) {
  return (req, reqLen, out, cap) => {
    req >>>= 0; reqLen >>>= 0; out >>>= 0; cap >>>= 0;
    // No page filesystem here (a check's kernel; a page that never
    // mounted), or a thread that cannot wait (the page's own).
    if (!ctl || globalThis.document || reqLen > SLOT - DATA || Atomics.load(ctl, HOST_GONE) !== 0) return -EIO;
    let s;
    try { s = claim(); } catch { return -EIO; }
    if (s < 0) return -EIO;
    const base = (HEAD + s * SLOT) / 4;
    const at = HEAD + s * SLOT + DATA;
    const hasOwners = ctl.byteLength >= OWNER_BASE + SLOTS * 4;
    raw.set(new Uint8Array(memory.buffer, req, reqLen), at);
    ctl[base + 1] = -EIO;
    ctl[base + 2] = reqLen;
    ctl[base + 3] = 0;
    Atomics.store(ctl, base, ASKED);
    Atomics.add(ctl, 0, 1);
    Atomics.notify(ctl, 0);
    let aborted = false;
    for (;;) {
      const st = Atomics.load(ctl, base);
      if (st === DONE) break;
      if (Atomics.load(ctl, HOST_GONE) !== 0) {
        aborted = true;
        break;
      }
      Atomics.wait(ctl, base, st, 1000);
    }
    if (aborted) {
      Atomics.store(ctl, base, FREE);
      if (hasOwners) Atomics.store(ctl, OWNER_BASE / 4 + s, 0);
      Atomics.add(ctl, 1, 1);
      Atomics.notify(ctl, 1);
      return -EIO;
    }
    const r = ctl[base + 1];
    const n = Math.min(ctl[base + 3] >>> 0, cap);
    if (n > 0) new Uint8Array(memory.buffer, out, n).set(raw.subarray(at, at + n));
    Atomics.store(ctl, base, FREE);
    if (hasOwners) Atomics.store(ctl, OWNER_BASE / 4 + s, 0);
    Atomics.add(ctl, 1, 1);
    Atomics.notify(ctl, 1);
    return r;
  };
}

// The single-thread build: no control buffer and no thread to wait in. The
// system Worker hands a request to the page and the calling fiber's stack
// suspends until the page answers (`WebAssembly.Suspending`).
let ask = null;
/** `fn(req, cap)` -> Promise<[result, bytes]>: the page's answer. */
export function setPageFsAsk(fn) {
  ask = fn;
}

/** `page_fs` for the single-thread build, against the kernel memory `memory`. */
export function pageFsSuspending(memory) {
  return new WebAssembly.Suspending(async (req, reqLen, out, cap) => {
    req >>>= 0; reqLen >>>= 0; out >>>= 0; cap >>>= 0;
    if (!ask) return -EIO;
    const [r, bytes] = await ask(new Uint8Array(memory.buffer, req, reqLen).slice(), cap);
    // The memory may have grown while this stack was suspended.
    if (bytes?.length) new Uint8Array(memory.buffer, out, Math.min(bytes.length, cap)).set(bytes.subarray(0, cap));
    return r;
  });
}
