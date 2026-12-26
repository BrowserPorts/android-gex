// The page's half of a guest system: one Worker per guest process.
//
// Each Worker has its own `WebAssembly.Memory`, so nothing collides and
// nothing is snapshotted. Shared state -- the process table, filesystem, pipes
// -- lives in the global kernel, a second wasm module every Worker
// instantiates against one shared memory, so a syscall stays a call rather
// than a message back through here. This file starts pid 1, makes a Worker per
// fork, relays I/O, and holds the run open until pid 1 exits.

// Narration under node goes to stderr: node's console.debug is stdout, the
// guest's own output there. In a page it stays on the debug console.
function narrate(text) {
  // Debug output, off unless GEX_LOG (`?log=1`) asks for it (log.mjs).
  if (!logOn('debug')) return;
  const stderr = typeof process !== 'undefined' ? process.stderr : null;
  if (stderr?.write) stderr.write(`${text}\n`);
  else console.debug(text);
}

/**
 * Announce a crash to an automated watcher. These failures are caught (the
 * spawn promise is rejected and handled), so no `error` event fires and a test
 * that already matched its output has stopped reading. A hook, not prose
 * scraping, which fails open. See task 146.
 */
import { single } from './single.mjs';
import { SP_CODE } from './mode.mjs';
import { forkTransfer } from './fork-transfer.mjs';
import { UsdClock } from './usd-clock.mjs';
import { HELPER_STACK_COUNT, wasmMemory, wasmMemoryGone } from './lazy-fetch.mjs';
import { logNamed, logOn, logQuiet, logRoutine } from './log.mjs';
import { XC_STOP, xcBusy, xcGate, xcSaveCheckpoint, xcSleep } from './xcache.mjs';
import { recoverGfxLock } from './gfxstream-bridge.mjs';
import { recoverVportLock } from './vport-bridge.mjs';
import { recoverPageFsOwner } from './page-fs.mjs';
import { MODULE_STORE_MAX } from './gex.mjs';
import {
  COLD_STORE_DEFAULT_MAX_MB,
  coldStoreStats,
  coldStoreSupported,
  coldStoreUsedBytes,
  makeColdStore,
  restoreColdStore,
} from './cold-store.mjs';
// The host's clock object, looked up once in this realm: `performance` is a
// Blink attribute of the global scope, and reading it costs more than `now()`.
const perf = globalThis.performance;


function sharedColdStoreMaxBytes() {
  const raw = globalThis.GEX_SHARED_COLD_STORE_MB ?? globalThis.process?.env?.GEX_SHARED_COLD_STORE_MB;
  if (raw !== undefined && raw !== '') {
    const mb = Number(raw);
    if (Number.isFinite(mb) && mb >= 16) return Math.floor(mb) * 1024 * 1024;
  }
  return COLD_STORE_DEFAULT_MAX_MB * 1024 * 1024;
}

function sharedColdStoreEnabled() {
  if (SP_CODE && single.on) return false;
  if (globalThis.process?.env?.GEX_SHARED_COLD_STORE === '0') return false;
  return coldStoreSupported();
}

/** A line gex says by default (log.mjs): to stderr under Node, else the
 *  console's info level. */
function inform(text) {
  if (logQuiet()) return;
  const fs = typeof process !== 'undefined' ? process.getBuiltinModule?.('fs') : null;
  if (fs?.writeSync) {
    try { fs.writeSync(2, `${text}\n`); return; } catch {}
  }
  console.info(text);
}

// `?memories=1` (or GEX_MEMORIES), read once at load: a test harness's view
// of each threaded process's memory by pid, `globalThis.__gexMemories`, what
// it reads a guest word from while the process's own Workers are busy in
// wasm (a game's frame counter). Held until the process ends; off, nothing
// is registered and nothing is kept.
const MEMORIES = !!(globalThis.GEX_MEMORIES || globalThis.process?.env?.GEX_MEMORIES || (typeof location !== 'undefined' && new URLSearchParams(location.search).get('memories') === '1'));
function forgetMemory(pid) {
  if (MEMORIES) globalThis.__gexMemories?.delete(Number(String(pid).split(':')[0]));
}

// A library or image loaded for the first time this session, said once
// rather than once per process (each Wine process maps the same dozen DLLs).
// Every Worker says what it installs (fetch-note.mjs `noteStatus`): to its
// host (`relayNote`), or on the 'gex-fetch' channel from a realm without
// one; this side keeps the set.
const libsSeen = new Set();
let libChannel = null;
function seeLibrary(st) {
  if (!st || (st.kind !== 'module' && st.kind !== 'unit') || !st.path) return;
  const path = String(st.path).replace(/^wasm(dll|prog):/, '');
  if (libsSeen.has(path)) return;
  libsSeen.add(path);
  if (logRoutine()) inform(`[gex] loaded ${path}${st.kind === 'unit' ? (st.hit ? ' (with its unit)' : ' (no unit)') : ''}`);
}
function watchLibraries() {
  if (libChannel || typeof BroadcastChannel !== 'function') return;
  libChannel = new BroadcastChannel('gex-fetch');
  // Under Node an open channel keeps the event loop alive.
  libChannel.unref?.();
  libChannel.onmessage = (ev) => seeLibrary(ev.data?.status);
}
/** A Worker's note (fetch-note.mjs): seen here, and said on the channel for
 *  the page, which this side's own channel is not
 *  handed back. */
function relayNote(note, pid) {
  seeLibrary(note?.status);
  watchWait(note, pid);
  watchLibraries();
  try { libChannel?.postMessage(note); } catch {}
}

// A Worker's fetch or wait that has gone on for WAIT_SAY_MS (a noted fetch,
// fetch-note.mjs: a lazy file's read, a unit's file, the fill), said once
// with what it waits on and for which process, and again when it ends: a
// process stuck in one shows up as that line, not as silence.
const WAIT_SAY_MS = 10_000;
const waits = new Map();
const waitSums = new Map();
let waitTimer = null;
function watchWait(note, pid) {
  if (!note?.id || (note.phase !== 'start' && note.phase !== 'end')) return;
  if (note.phase === 'end') {
    const w = waits.get(note.id);
    waits.delete(note.id);
    if (w?.said) inform(`[gex] pid ${w.pid}: done waiting on ${w.what} after ${((performance.now() - w.t0) / 1000).toFixed(1)} s`);
    // Short waits that add up: a process making one blocking fetch after
    // another (each image's unit file) on a slow link.
    else if (w) {
      const a = waitSums.get(w.pid) ?? { n: 0, ms: 0, from: w.t0 };
      a.n++;
      a.ms += performance.now() - w.t0;
      a.last = w.what;
      waitSums.set(w.pid, a);
      if (a.ms >= WAIT_SAY_MS) {
        inform(`[gex] pid ${w.pid}: ${a.n} fetches waited ${(a.ms / 1000).toFixed(1)} s in the last ${((performance.now() - a.from) / 1000).toFixed(0)} s (the last ${a.last})`);
        waitSums.delete(w.pid);
      }
    }
  } else waits.set(note.id, { what: note.what, owner: note.owner, pid: pid ?? '?', t0: performance.now(), said: false });
  if ((waits.size || waitSums.size) && !waitTimer) {
    waitTimer = setInterval(() => {
      const now = performance.now();
      // (a sum as old as a minute starts again)
      for (const [pid, a] of waitSums) if (now - a.from > 60_000) waitSums.delete(pid);
      for (const w of waits.values()) {
        if (w.said || now - w.t0 < WAIT_SAY_MS) continue;
        w.said = true;
        inform(`[gex] pid ${w.pid}${w.owner ? ` (${w.owner})` : ''}: waiting ${((now - w.t0) / 1000).toFixed(0)} s on ${w.what}`);
      }
      if (!waits.size && !waitSums.size) { clearInterval(waitTimer); waitTimer = null; }
    }, 2000);
    waitTimer.unref?.();
  }
}

/** A process or thread Worker's `error` or `messageerror` event, said
 *  always (a critical error): before this a process Worker's was only a
 *  rejected promise nobody may await, and the process looked hung. Where the
 *  event says, the script and line it came from. */
function workerFailed(pid, role, e) {
  const what = e?.message ?? (e?.type === 'messageerror' ? 'a message that could not be read' : String(e));
  const at = e?.filename ? ` (${e.filename}:${e.lineno ?? '?'}:${e.colno ?? '?'})` : '';
  console.error(`[gex] pid ${pid} (${role} Worker): failed: ${what}${at}`);
}

function crashed(what) {
  try {
    globalThis.GEX_ON_CRASH?.(what);
  } catch {
    // A reporter that throws must not add a failure to the one it reports.
  }
}

/// Where a pooled Worker's early messages are kept until somebody owns it.
const EARLY = Symbol('gex.early');
/// The keys of the page's modules a pooled Worker was sent while it waited
/// (`#poolModules`), so its start message carries only the rest.
const POOLED = Symbol('gex.pooled');
/// A pooled Worker's global-kernel stack slice, taken when it was sent
/// `preattach` (keyed `pool:N` until a process or thread takes the Worker).
const STACK_KEY = Symbol('gex.stackKey');
/// A pooled Worker has said `ready` (its handler is on): it can be sent
/// `preattach`.
const READY = Symbol('gex.ready');
/// A process Worker's listeners (`#spawn`), taken off when it is given back.
const LISTENING = Symbol('gex.listening');
const GFX_OWNER = Symbol('gex.gfxOwner');
/// Whether a live Worker holds any `u:` unit-cache entries (`#sharedFor` or
/// `compiledModule`), so `#flushEvict` sends `u:` evictions only to Workers
/// that may pin them (including sibling threads that offered `u:` or
/// `de_thread` exec'd Workers).
const HAS_UNITS = Symbol('gex.hasUnits');

/**
 * Which processes and threads (`pid` or `pid:tid`) a named Worker has run,
 * in order, as `globalThis.__gexWorkers` (Worker name -> keys): a pooled
 * Worker is named before it has a process, and a profiler or trace lists its
 * thread only by that name. A Worker without a name is not recorded.
 */
function workerRan(w, key) {
  const name = w?.gexName;
  if (!name) return;
  const m = (globalThis.__gexWorkers ??= new Map());
  const ran = m.get(name);
  if (ran) ran.push(String(key));
  else m.set(name, [String(key)]);
}
/// How many processes a Worker has run after its first (`#giveBack`).
const REUSES = Symbol('gex.reuses');
/** How many processes one Worker runs before it is ended anyway, so a leak
 *  in a realm that is given back cannot grow without end; and how many
 *  given-back Workers the pool keeps beyond the new ones it is topped up to. */
const REUSE_MAX = 256;
const GIVEN_BACK_MAX = 2;
/** The other flavour's runtime after a failed fetch: when it is tried again
 *  (`#loadOther`), the wait doubling from the first to the last. */
const OTHER_RETRY_MS = 1000, OTHER_RETRY_MAX_MS = 60_000;
/** How long `stop` waits for store saves under way. */
const SAVE_WAIT_MS = 60_000;
/** How many exited processes' memories are kept for fork children, and how
 *  many bytes they may hold together: memory the page held anyway while
 *  those processes ran, not more. */
const RECYCLE_COUNT = 4;
/** How many spare thread Workers (`#startSpare`) the page keeps waiting at
 *  once; past it the oldest is let go. The shim keeps as many of a
 *  process's slots for them (lib.rs `slots::SPARES`): raise both together. */
const SPARE_MAX = 8;
/** How long output waits for a write numbered before it (`#inOrder`). */
const OUTPUT_GAP_MS = 200;
/** How long a spare waits for its thread before it is let go. A process
 *  starts its threads in bursts, which find their spares within seconds;
 *  one that waits longer holds a whole thread's instantiation for a start
 *  that may never come. */
const SPARE_IDLE_MS = 5000;
/** How many Workers whose thread ended one process keeps waiting for its
 *  next threads (`park`), within SPARE_MAX. A program that starts short
 *  threads one after another needs one. */
const PARKED_MAX = 2;
/** How many spares one process keeps ready in a burst of thread starts
 *  (`#topUpSpares`: two within SPARE_RATE_MS), within SPARE_MAX. Firefox starts ~120 threads in 18 s, in bursts; with one spare at a
 *  time nearly every start found it taken and waited ~0.65 s for a fresh
 *  Worker. */
const SPARES_PER_PROC = 4;
const SPARE_RATE_MS = 2000;
/// How many threads a Worker has run (`park`), the last included.
const THREADS_RUN = Symbol('gex.threadsRun');
/** A test-only switch: whether a running fork child's
 *  record, its parent's modules with it, can be collected once the child's
 *  Worker has it. Node only, with `--expose-gc`. */
const TEST_FORK_RECORDS = !!globalThis.process?.env?.GEX_TEST_FORK_RECORDS;
const RECYCLE_BYTES = 768 << 20;
/** How long kept memories wait for a fork child after the last exit: then
 *  they go. A page that forks keeps forking within seconds (a shell, a
 *  build); one that does not (a Wine game: wineboot exits, then nothing
 *  forks) would otherwise hold up to RECYCLE_BYTES of touched pages for good. */
const RECYCLE_KEEP_MS = 15_000;

/** How far a fork record's image reaches: what its child's memory grows to. */
function imageExtent(child) {
  // Said by a record whose image travels apart (worker.mjs `FORK_BULK`).
  if (child?.extent !== undefined) return child.extent;
  let n = 0;
  for (const r of child?.image ?? []) {
    n = Math.max(n, r.end ?? 0, r.at + (r.len ?? r.bytes?.byteLength ?? 0));
  }
  return n;
}
/** How many content-keyed modules (`wasm:`) the page keeps for every
 *  process, and how many bytes of wasm they may add up to (their compiled
 *  code is ~3-4x larger still; V8's committed wasm code cap is 4095 MiB).
 *  256 MiB of wasm stays above desktop apps (~210 MiB for Konsole) while
 *  leaving headroom for 60+ live processes on multi-process boots. */
const PAGE_MODULES = 512;
const PAGE_MODULE_BYTES = 256 << 20;
/** The most late-call modules (`late:`, gex.mjs `lateCalls`) the page keeps
 *  compiled for its Workers (`#lateModules`): each is a few hundred bytes. */
const LATE_PAGE_MODULES = 4096;
/** The most parsed binding-list plans (`plan:`, gex.mjs `bindPlan`) the
 *  page keeps for its Workers (`#planModules`): a few KiB to 100 KiB each,
 *  on shared buffers (KDE's boot makes 492, 22 MB of lines). */
const PLAN_PAGE_MODULES = 4096;
/** The most unit modules the page keeps compiled for its Workers (`#cgenModules`). */
const UNIT_PAGE_MODULES = 4096;
/** The most unit-cache files the page keeps for its Workers (`#unitFiles`). */
const UNIT_FILES = 16384;
/** The most wasm the page-wide unit cache (`#unitModules`) keeps compiled,
 *  and the most entries it holds (read lazily so env/global overrides apply). */
function unitModuleBytes() {
  const raw = globalThis.GEX_UNIT_CACHE_MB ?? globalThis.process?.env?.GEX_UNIT_CACHE_MB;
  if (raw !== undefined && raw !== '') {
    const mb = Number(raw);
    if (Number.isFinite(mb) && mb >= 1) return Math.floor(mb * 1024 * 1024);
  }
  return 64 << 20;
}
function unitCacheModules() {
  const raw = globalThis.GEX_UNIT_CACHE_MAX ?? globalThis.process?.env?.GEX_UNIT_CACHE_MAX;
  if (raw !== undefined && raw !== '') {
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 16) return Math.floor(n);
  }
  return 1024;
}
/** The most wasm one process's relay cache (`#moduleCache`) keeps: a pc
 *  translated again and again (a dispatch that does not
 *  converge) made a fresh key each time, and an
 *  unbounded cache held every one, 10 GiB of renderer within minutes. Past
 *  it the oldest are dropped from the cache (Workers that installed them
 *  keep theirs; a thread started later compiles what it needs). */
const PROCESS_MODULE_BYTES = 64 << 20;
/** And the most modules one process's relay cache keeps: each module the
 *  main thread holds lengthens every collection there, and those hold up
 *  compiles on every Worker of the page. */
const RELAY_MODULES = 256;
/** A registry key's module size: `LENGTH:HASH:HASH` (or `u:LENGTH:...`). */
const regKeyBytes = (k) => Number(String(k).replace(/^u:/, '').split(':')[0]) || 0;
/** A `wasm:` key's module size: the key is `wasm:LENGTH:HASH:HASH`. */
const keyBytes = (k) => Number(String(k).split(':')[1]) || 0;

/** A memory's bytes in a snapshot (`ProcessHost.restore`): a Uint8Array of
 *  all of them, or `{ length, runs }`, its nonzero runs as `[offset, bytes]`
 *  (the rest zero, as a new memory is). */
export function snapLength(m) {
  return Number(m.length);
}
/** A restored session's answer to a snapshot request. */
const SNAP_RESTORED = 'a restored session takes no snapshot: a new one comes from a fresh boot that records';
const SNAP_MAX_RUN = 256 << 20;
const SNAP_SCAN_CHUNK = 64 << 20;
/** Byte-wise zero check fallback for unaligned or sub-word slices. */
function isZeroSlice(buffer, offset, len) {
  const u8 = new Uint8Array(buffer, offset, len);
  for (let i = 0; i < len; i++) if (u8[i] !== 0) return false;
  return true;
}
/** Scan a contiguous `[start, end)` region in `P`-byte pages, appending
 *  nonzero `[at, len]` runs into `spans` using chunked `Int32Array` views so
 *  zero per-page TypedArray allocations happen and offsets > 4 GiB stay exact. */
function scanRange(buffer, start, end, P, skip, spans) {
  for (let chunkStart = start; chunkStart < end; chunkStart += SNAP_SCAN_CHUNK) {
    const chunkEnd = Math.min(end, chunkStart + SNAP_SCAN_CHUNK);
    const alignedLen = ((chunkEnd - chunkStart) >>> 2) << 2;
    const words = alignedLen > 0 ? new Int32Array(buffer, chunkStart, alignedLen >>> 2) : null;
    for (let p = chunkStart; p < chunkEnd; p += P) {
      if (skip?.has(P === 65536 ? p : Math.floor(p / 65536) * 65536)) continue;
      const n = Math.min(P, chunkEnd - p);
      let z = true;
      if (words && (p & 3) === 0 && n >= 4) {
        const a = (p - chunkStart) >>> 2;
        const wcount = n >>> 2;
        const b = a + wcount;
        let i = a;
        for (; i + 3 < b; i += 4) {
          if ((words[i] | words[i + 1] | words[i + 2] | words[i + 3]) !== 0) { z = false; break; }
        }
        if (z) {
          for (; i < b; i++) if (words[i] !== 0) { z = false; break; }
        }
        const rem = n & 3;
        if (z && rem) {
          const u8 = new Uint8Array(buffer, p + (wcount << 2), rem);
          for (let j = 0; j < rem; j++) if (u8[j] !== 0) { z = false; break; }
        }
      } else {
        z = isZeroSlice(buffer, p, n);
      }
      if (z) continue;
      const last = spans.at(-1);
      if (last && last[0] + last[1] === p && last[1] + n <= SNAP_MAX_RUN) last[1] += n;
      else spans.push([p, n]);
    }
  }
}
/** Locate nonzero page spans `[at, len]` of `buffer` without copying bytes,
 *  less any 64 KiB pages in `skip` (by offset). When `dirtyRuns` is given
 *  (e.g. from `gex_image_runs64`), only those ranges are scanned in 4 KiB
 *  pages so untouched `PROT_NONE` high-arena reservations in a 64 GiB
 *  memory64 are never read or faulted. */
export function snapScan(buffer, skip = null, dirtyRuns = null) {
  const length = buffer.byteLength;
  const spans = [];
  if (dirtyRuns) {
    const P = 4096;
    const merged = [];
    for (const r of dirtyRuns) {
      const a = Math.max(0, Math.floor(Number(r[0]) / P) * P);
      const b = Math.min(length, Math.ceil((Number(r[0]) + Number(r[1])) / P) * P);
      if (a < b) merged.push([a, b]);
    }
    merged.sort((x, y) => x[0] - y[0]);
    const ranges = [];
    for (const [a, b] of merged) {
      const last = ranges.at(-1);
      if (last && a <= last[1]) last[1] = Math.max(last[1], b);
      else ranges.push([a, b]);
    }
    for (const [start, end] of ranges) {
      scanRange(buffer, start, end, P, skip, spans);
    }
    return { length, spans };
  }
  scanRange(buffer, 0, length, 65536, skip, spans);
  return { length, spans };
}
export function snapTake(buffer, skip = null, dirtyRuns = null) {
  const { length, spans } = snapScan(buffer, skip, dirtyRuns);
  return { length, runs: spans.map(([at, len]) => [at, new Uint8Array(buffer, at, len).slice()]) };
}
/** Nanoseconds since the epoch, as every Worker's clock reads it (gex.mjs
 *  `hostNowNs`), as a decimal string. */
function snapNow() {
  return String(BigInt(Math.round(performance.timeOrigin * 1000)) * 1000n + BigInt(Math.round(performance.now() * 1e6)));
}
export function snapFill(memory, m, sources = null) {
  if (typeof m.fillInto === 'function') {
    m.fillInto(memory, sources);
    return;
  }
  if (!m.runs) {
    new Uint8Array(memory.buffer, 0, m.length).set(m);
  } else {
    for (const [rawAt, bytes] of m.runs) {
      const at = Number(rawAt);
      if (bytes.length) new Uint8Array(memory.buffer, at, bytes.length).set(bytes);
    }
  }
  for (const [rawAt, rawLen, si, rawOff] of m.refs ?? []) {
    const at = Number(rawAt), len = Number(rawLen), off = Number(rawOff);
    const [kind, name] = m.sources[si];
    const b = sources?.read(kind, name, off, len);
    if (!b || b.length !== len) throw new Error(`restore: ${name} has no ${len} bytes at ${off} (the snapshot's source)`);
    new Uint8Array(memory.buffer, at, len).set(b);
  }
}
/** Whether two byte ranges hold the same bytes. */
const snapSame = globalThis.Buffer
  ? (a, b) => globalThis.Buffer.from(a.buffer, a.byteOffset, a.length).equals(globalThis.Buffer.from(b.buffer, b.byteOffset, b.length))
  : (a, b) => {
    if (a.length !== b.length) return false;
    const n = a.length >>> 2;
    if ((a.byteOffset | b.byteOffset) & 3) { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }
    const x = new Int32Array(a.buffer, a.byteOffset, n), y = new Int32Array(b.buffer, b.byteOffset, n);
    for (let i = 0; i < n; i++) if (x[i] !== y[i]) return false;
    for (let i = n << 2; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  };
/** The kernel's list of where file bytes lie (hosts/kernel
 *  `k_snap_extents`), at its header `h` in `buffer`: `[kind, address,
 *  length, offset, name]`, empty when no thread made one. */
function snapExtents(buffer, h) {
  if (!h) return [];
  const w = new Int32Array(buffer), i = h >>> 2;
  if (Atomics.load(w, i + 1) !== 1) return [];
  const at = w[i + 2] >>> 0, n = w[i + 3] >>> 0;
  const text = new TextDecoder().decode(new Uint8Array(buffer, at, n).slice());
  return text.split('\n').filter(Boolean).map((l) => {
    const [k, a, len, off, ...name] = l.split(' ');
    return [Number(k), Number(a), Number(len), Number(off), name.join(' ')];
  });
}
/** The kernel memory's pages that hold a source's bytes unchanged (a
 *  bundled file's, a lazy file's chunk), by reference: `{ skip, refs,
 *  sources }`, `refs` as runs `[offset, length, source, source offset]`.
 *  `sources.read(kind, name, offset, length)` gives a source's bytes or
 *  null. */
function snapRefs(buffer, extents, sources) {
  const P = 65536, skip = new Set(), table = [], ids = new Map(), pages = [], seen = new Set();
  if (!sources) return { skip, refs: [], sources: table };
  for (const [kind, at, len, off, name] of extents) {
    if (seen.has(at)) continue;
    const first = Math.ceil(at / P) * P, end = Math.floor((at + len) / P) * P;
    if (first >= end) continue;
    let src = null;
    try { src = sources.read(kind, name, off + (first - at), end - first); } catch { src = null; }
    if (!src || src.length !== end - first) continue;
    seen.add(at);
    let si = ids.get(`${kind} ${name}`);
    for (let p = first; p < end; p += P) {
      if (skip.has(p) || !snapSame(new Uint8Array(buffer, p, P), src.subarray(p - first, p - first + P))) continue;
      if (si === undefined) { si = table.length; table.push([kind, name]); ids.set(`${kind} ${name}`, si); }
      skip.add(p);
      pages.push([p, si, off + (p - at)]);
    }
  }
  pages.sort((x, y) => x[0] - y[0]);
  const refs = [];
  for (const [p, si, o] of pages) {
    const r = refs.at(-1);
    if (r && r[0] + r[1] === p && r[2] === si && r[3] + r[1] === o) r[1] += P;
    else refs.push([p, P, si, o]);
  }
  return { skip, refs, sources: table };
}

export class ProcessHost {
  #makeWorker; #shim; #guest; #kernel; #extra;
  /// The other memory flavour's runtime, `{ shim, guest, kernel }` (a
  /// kernel module, on the same kernel memory), for a page whose processes
  /// do not all have one kind of memory: in a 64-bit memory's page
  /// (`?mem64=1`), a program that is a wasm32 module (64-bit Wine's
  /// wineserver) or a 32-bit ELF runs in a 32-bit memory.
  /// What a process gets: the exec record says (`mem64`, vfork.rs
  /// `exec_memory`), a fork child has its parent's, and anything else the
  /// page's. As the X server's (runtime.js), which takes the wasm32 kernel.
  #other; #otherShim = null; #otherLoading = null;
  /// Whether the other flavour's runtime is here, for an exec that asks for
  /// it to wait on before it is past failing (vfork.rs `exec_unrunnable`):
  /// 0 not asked (or asked again), 2 loading, 1 loaded, -2 (`-ENOENT`) the last try failed, which
  /// an exec sets back to 0 to ask again (`#loadOther` retries after a
  /// backoff). Only for one fetched on first use, and only with
  /// SharedArrayBuffer.
  #otherGate = null; #otherError = null; #otherRetryAt = 0; #otherBackoff = 0; #otherSaid = false;
  /// Each process's memory flavour, by pid, where it is not the page's.
  #flavourOf = new Map();
  /// Per Worker, a shared counter of the output messages this host has
  /// delivered. A Worker about to publish its process's exit waits until the
  /// count reaches what it sent (see `drainOutput` in worker.mjs): output from
  /// different Workers crosses different ports, which nothing orders, so a
  /// parent that waited for its child could otherwise print first.
  #outputAcks = new WeakMap();
  #outputAck(w) {
    // Fibers (the single-thread build) deliver in order through one queue,
    // and could not wait for an ack on the thread that delivers it anyway.
    if ((SP_CODE && single.on) || typeof SharedArrayBuffer === 'undefined') return undefined;
    const a = new Int32Array(new SharedArrayBuffer(4));
    this.#outputAcks.set(w, a);
    return a.buffer;
  }
  /// One counter for every Worker's output (`outputSeq` in worker.mjs): a
  /// write takes the next number as it happens, and output is delivered in
  /// that order. Two processes' writes to the page's stdout cross different
  /// ports, which nothing orders: a child that printed and then wrote to a
  /// socket could be overtaken by its parent, which read the socket and then
  /// printed. A number taken whose output never comes (its Worker gone in
  /// between) holds the rest for OUTPUT_GAP_MS at most.
  #outputSeq = null;
  #outputNext = 0;
  #outputHeld = new Map();
  #outputGap = null;
  #outputSeqBuf() {
    if ((SP_CODE && single.on) || typeof SharedArrayBuffer === 'undefined') return undefined;
    this.#outputSeq ??= new Int32Array(new SharedArrayBuffer(4));
    return this.#outputSeq.buffer;
  }
  /** `deliver` for output numbered `seq` (none: at once), once all before it are. */
  #inOrder(seq, deliver) {
    if (typeof seq !== 'number') {
      deliver();
      return;
    }
    this.#outputHeld.set(seq, deliver);
    this.#outputFlush();
  }
  #outputFlush() {
    let moved = false;
    for (let d; (d = this.#outputHeld.get(this.#outputNext));) {
      this.#outputHeld.delete(this.#outputNext);
      this.#outputNext = (this.#outputNext + 1) | 0;
      d();
      moved = true;
    }
    // The wait is for the number now first missing: one that came starts it again.
    if (moved && this.#outputGap) {
      clearTimeout(this.#outputGap);
      this.#outputGap = null;
    }
    if (!this.#outputHeld.size || this.#outputGap) return;
    // Held output is what arrived within OUTPUT_GAP_MS of the gap: a Worker
    // writing fast meanwhile is held no longer than that.
    this.#outputGap = setTimeout(() => {
      this.#outputGap = null;
      if (!this.#outputHeld.size) return;
      // Past the numbers that never came: on from the first held one.
      let first = null;
      for (const s of this.#outputHeld.keys()) if (first === null || ((s - this.#outputNext) | 0) < ((first - this.#outputNext) | 0)) first = s;
      const lost = (first - this.#outputNext) | 0;
      if (logNamed('output')) console.warn(`[output] writes ${this.#outputNext}..${(first - 1) | 0} never came in ${OUTPUT_GAP_MS} ms (${lost} lost); ${this.#outputHeld.size} held go on`);
      if (lost > 0) this.#outputNext = first;
      this.#outputFlush();
    }, OUTPUT_GAP_MS);
    this.#outputGap.unref?.();
  }
  #onOutput; #onFork; #onExit; #readStdin; #onOther; #onNote; #onMemGone;
  #workers = new Map();
  /** Live process `WebAssembly.Memory` host VA spans (`pid -> { lo, hi, memId, label }`). */
  #memRanges = new Map();
  /** Live process `moduleStore` host VA spans (`pid -> { lo, hi }`) for census attribution. */
  #storeRanges = new Map();
  /** Cross-process lock-free deduplicated compressed Wasm byte store SAB (`cold-store.mjs`). */
  #sharedColdStore = null;
  /** Diagnostics for `immediate` hibernation wakes (`GEX_HIB_DIAG`). */
  #hibImm = { count: 0, sumDt: 0, maxDt: 0, sumDelta: 0, byKind: new Map() };
  /** Undelivered fork COW memories (`pid -> { mem, id }`) released if spawn fails before `postMessage`. */
  #cowPending = new Map();
  /** The wineserver's door, once published (`doorPublish`). */
  #door = null;
  /** The pid of the server whose door is current, shared with every Worker
   *  (gex.mjs `#doorWord`): the server writes it as it publishes, before it
   *  says it is ready; cleared here when it ends. Without shared memory
   *  (the single-thread build) there are no doors. */
  #doorWord = typeof SharedArrayBuffer === 'function' ? new Int32Array(new SharedArrayBuffer(4)) : null;
  /** Phase-2 mem64 dirty-run scanner election table shared with Workers:
   *  `[count, pid0, tid0, pid1, tid1, ...]` so any surviving thread of a
   *  process can scan even if its original main thread exited. */
  #snapScanTable = typeof SharedArrayBuffer === 'function' ? new Int32Array(new SharedArrayBuffer(4096)) : null;
  #pending = new Map();
  #first = null;
  #forked = 0;
  #nextGfxOwner = 1;
  #ownerLockPrefix = `gex-owner-${globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`}-`;
  // Per-process compiled-module cache: `procPid -> Map<registry index,
  // WebAssembly.Module>`. A process's threads share one guest memory and so one
  // registry, so a module a sibling compiled is reusable by the rest. Relayed
  // here between the Workers of a process, and handed to a thread when it starts
  // so it need not recompile what its siblings already did. Keyed by the process
  // (the first segment of a `pid:tid` worker key); forks copy the registry into
  // a separate memory, so they do NOT share this -- the fork path carries the
  // parent's compiled modules itself. See `Gex#sharedModules`.
  #moduleCache = new Map();
  // Fork-inherited lazy dense modules per process (`proc -> { gen, list }`),
  // sent once by the process's adopting Worker and forwarded to every thread
  // Worker so threads reuse the parent's (e.g. zygote64's) compiled Modules
  // instead of re-lifting them from scratch.
  #procLazy = new Map();
  // Modules whose compiled code depends on their bytes alone (`wasm:` keys:
  // native wasm32 programs, by content), for every process of the page: an
  // exec'd program another process already ran is not compiled again. Kept
  // to the most recent PAGE_MODULES and PAGE_MODULE_BYTES. A hit is by
  // content (length plus two 32-bit hashes of every byte), never by path, so
  // a file apt replaced in place is compiled afresh.
  #pageModules = new Map();
  // Compiled translation units (content keys `len:a:b`) for every process of
  // the page, with `extra.unitCache`: a process served units another one
  // built instantiates the other's compiled code instead of compiling the
  // same bytes again. Most recent first out, to UNIT_MODULE_BYTES of wasm.
  #unitModules = new Map();
  #unitBytes = 0;
  // Function-tier units (`cgen:KEY`) and their cold clusters (`cold:KEY:C`),
  // compiled, for every process of the page: a unit's key is its content's,
  // so the Module one process compiled is the one every other would. Handed
  // to the pool as it comes in and to each Worker that starts; the oldest
  // go past UNIT_PAGE_MODULES.
  #cgenModules = new Map();
  // A wasm32 module's late-bound calls (`late:` keys, gex.mjs `lateCalls`):
  // their bytes are a function of the key alone, so one compiled is every
  // Worker's, a fork's child's above all (its process has no cache of its
  // own yet). Apart from `#pageModules`, whose count they would take; the
  // oldest go past LATE_PAGE_MODULES.
  #lateModules = new Map();
  // Parsed binding lists (`plan:` keys, gex.mjs `bindPlan`): a module's
  // lines are the same in every process binding it alike, so the plan one
  // Worker made is every Worker's. On shared buffers: handed out by
  // reference. The oldest go past PLAN_PAGE_MODULES.
  #planModules = new Map();
  // Units a Worker published and nobody has compiled yet: fetched and
  // compiled here, off the guest's threads (`prefetchUnit`), by key, with
  // the processes that asked for it meanwhile.
  #cgenFetching = new Map();
  #unitModule = null;
  // The unit cache's small files (a unit's entries, its indirect-call
  // profile, a provider's metadata) and the ones it does not have (null),
  // by path, as some Worker of the page read them: handed to every Worker
  // that starts, which then asks the server for none of them. Bytes in
  // shared memory, so a start message carries references.
  #unitFiles = new Map();
  // `#unitFiles` in one shared buffer and an index (path, offset, length;
  // -1 for a file the cache lacks), made again when a file has come since:
  // what a start message carries, one buffer rather than one per file.
  #unitPack = null;
  #unitFilePack() {
    if (!this.#unitFiles.size || typeof SharedArrayBuffer !== 'function') return undefined;
    if (this.#unitPack?.n === this.#unitFiles.size) return this.#unitPack.pack;
    let total = 0;
    for (const b of this.#unitFiles.values()) total += b?.byteLength ?? 0;
    const buf = new SharedArrayBuffer(Math.max(1, total));
    const u8 = new Uint8Array(buf);
    const index = [];
    let at = 0;
    for (const [rel, b] of this.#unitFiles) {
      if (!b) { index.push([rel, 0, -1]); continue; }
      u8.set(b, at);
      index.push([rel, at, b.byteLength]);
      at += b.byteLength;
    }
    this.#unitPack = { n: this.#unitFiles.size, pack: { buf, index } };
    return this.#unitPack.pack;
  }
  /** `?filltime=1`: at most once a minute, how many modules the relay
   *  holds on this thread, and how many it has been handed. */
  #relayCensus() {
    this.#relayed++;
    const now = perf.now();
    if (now < this.#relayCensusAt) return;
    this.#relayCensusAt = now + 60000;
    let n = 0, bytes = 0;
    for (const c of this.#moduleCache.values()) { n += c.size; bytes += c.bytes ?? 0; }
    console.warn(`[host] relay holds ${n} process modules (${(bytes / 1048576).toFixed(0)} MiB), ${this.#pageModules.size} programs, `
      + `${this.#unitModules.size} units (${(this.#unitBytes / 1048576).toFixed(0)} MiB); ${this.#relayed} handed to it so far`);
  }
  #relayed = 0;
  #relayCensusAt = 0;

  /** What a starting Worker gets: its process's modules and the page's. */
  #sharedFor(pid, withProcess, w = null) {
    const own = withProcess ? [...(this.#moduleCache.get(String(pid).split(':')[0])?.entries() ?? [])] : [];
    // Translation units (`#unitModules`) go only to fresh processes
    // (`!withProcess`), never to sibling thread Workers (which already have
    // `own` and often park in Atomics.wait, pinning rotated unit modules).
    if (w && !withProcess && this.#unitModules.size) w[HAS_UNITS] = true;
    const page = [
      ...this.#pageModules.entries(),
      ...(withProcess ? [] : this.#unitModules.entries()),
      ...this.#cgenModules.entries(),
      ...this.#lateModules.entries(),
      ...this.#planModules.entries(),
    ];
    const had = w?.[POOLED];
    return [...own, ...(had ? page.filter(([k]) => !had.has(k)) : page)];
  }

  /** Give a pooled Worker the page's modules now, while it waits: in the
   *  start message they were most of a fork's hand-off (about 860 on the
   *  demo after a few commands; 2.5 ms to clone in, 1.1 ms more in transit
   *  and 0.7 ms to register, of every child's start). */
  #poolModules(w) {
    const entries = [...this.#pageModules.entries(), ...this.#cgenModules.entries(), ...this.#lateModules.entries(), ...this.#planModules.entries()];
    w[POOLED] = new Set(entries.map(([k]) => k));
    if (entries.length) w.postMessage({ kind: 'pooledModules', entries });
  }

  /**
   * Have a pooled Worker make its runtime's instances (kernel, shim, guest)
   * on a fresh memory while it waits (worker.mjs `preattach`), for an exec'd
   * posix_spawn child to start on. On the kernel stack slice its start
   * message will name, taken now. Only with a global kernel whose stacks are
   * known, and shared memory (the build every Worker of a page is); nothing
   * of a process is in it, so a Worker taken for anything else drops it.
   * About what a fresh process's memory holds before it runs: the shim's
   * data and the Worker's shim stack.
   *
   * One pooled Worker at a time has it (`#preattachOne`), and only an exec'd
   * child is given that one (`#takeWorker`): its memory is grown to 177 MiB
   * at once, and a Worker taken for a thread or a fork dropped it unfreed --
   * the Worker then sits in wasm or a wait, its isolate never collects, and
   * the dropped memory stays in the renderer's VmData (one program: 24 of them
   * alive at its window, 4.15 GiB; a desktop shell: 58, 10 GiB).
   */
  #preattach(w) {
    if (!this.#kernel || !this.#stacks || !this.#extra?.shared || w[STACK_KEY]) return;
    if (this.#mem64Capped() && !!this.#extra?.mem64) return;
    const key = `pool:${++this.#poolSeq}`;
    let stack;
    try {
      stack = this.#nextKernelStack(key);
    } catch {
      return;
    }
    w[STACK_KEY] = key;
    this.#shimModule().then((shim) => w.postMessage({
      kind: 'preattach',
      shim,
      guest: this.#guest,
      kernel: this.#kernel,
      kernelStack: stack,
      shared: true,
      // The process memory's index type: the page's (`?mem64=1`, run-node's
      // GEX_MEM64), which every pooled Worker has (`#other`).
      mem64: !!this.#extra?.mem64,
      pageFlavours: this.#pageFlavours(),
      otherGate: this.#otherGate?.buffer,
      otherLoad: this.#otherLoadFn(),
    }));
  }
  #poolSeq = 0;

  /** A runtime made ahead in one pooled Worker, unless one already has it. */
  #preattachOne() {
    if (this.#warm.some((w) => w[STACK_KEY] !== undefined)) return;
    const w = this.#warm.find((x) => x[READY]);
    if (w) this.#preattach(w);
  }

  /** The kernel stack slice for the Worker `w` starting `key`: the one it
   *  was given in the pool (`#preattach`), now `key`'s, or a new one. */
  #stackFor(w, key) {
    const pooled = w[STACK_KEY];
    if (pooled === undefined) return this.#nextKernelStack(key);
    delete w[STACK_KEY];
    const slice = this.#stackOf.get(pooled);
    this.#stackOf.delete(pooled);
    this.#stackOf.set(key, slice);
    return this.#stacks.area + slice * this.#stacks.size;
  }

  /** Unit module `key`, compiled for process `proc` (by its Worker `from`,
   *  or here): kept for the page, handed to that process's other Workers
   *  and the pool now, and to every Worker that starts. Not to the rest:
   *  a post per module per Worker of the page held up this thread, which
   *  every fork's hand-off waits on, for a second at a time. */
  #cgenShare(key, mod, from, proc) {
    if (this.#cgenModules.has(key)) return;
    this.#cgenModules.set(key, mod);
    this.#cgenToProc(key, mod, proc, from);
    this.#poolModule(key, mod);
    const evicted = [];
    while (this.#cgenModules.size > UNIT_PAGE_MODULES) {
      const oldest = this.#cgenModules.keys().next().value;
      this.#cgenModules.delete(oldest);
      evicted.push(oldest);
    }
    this.#evictPageKeys(evicted);
  }
  #pendingEvict = new Set();
  #evictTimer = null;
  #flushEvict() {
    clearTimeout(this.#evictTimer);
    this.#evictTimer = null;
    if (!this.#pendingEvict.size) return;
    const batch = [];
    const nonUnitBatch = [];
    for (const k of this.#pendingEvict) {
      if (this.#pageModules.has(k) || this.#unitModules.has(k) || this.#cgenModules.has(k)
          || this.#lateModules.has(k) || this.#planModules.has(k)) continue;
      batch.push(k);
      if (!String(k).startsWith('u:')) nonUnitBatch.push(k);
    }
    this.#pendingEvict.clear();
    if (!batch.length) return;
    for (const w of this.#workers.values()) {
      const keys = w[HAS_UNITS] ? batch : nonUnitBatch;
      if (!keys.length) continue;
      if (w[POOLED]) for (const k of keys) w[POOLED].delete(k);
      w.postMessage({ kind: 'droppedModules', keys });
    }
    if (nonUnitBatch.length) {
      for (const p of this.#warm) {
        if (!p[POOLED]) continue;
        let any = false;
        for (const k of nonUnitBatch) if (p[POOLED].delete(k)) any = true;
        if (any) p.postMessage({ kind: 'droppedModules', keys: nonUnitBatch });
      }
    }
  }
  /** Drop evicted page-wide module keys from pooled and live Workers so V8 can
   *  collect unused NativeModules and stay within its wasm code cap. */
  #evictPageKeys(keys) {
    if (!keys.length) return;
    const warmKeys = keys.filter((k) => !String(k).startsWith('u:'));
    if (warmKeys.length) {
      for (const p of this.#warm) {
        if (!p[POOLED]) continue;
        let any = false;
        for (const k of warmKeys) if (p[POOLED].delete(k)) any = true;
        if (any) p.postMessage({ kind: 'droppedModules', keys: warmKeys });
      }
    }
    for (const k of keys) this.#pendingEvict.add(k);
    if (this.#pendingEvict.size >= 256) {
      this.#flushEvict();
    } else if (!this.#evictTimer) {
      this.#evictTimer = setTimeout(() => this.#flushEvict(), 250);
      this.#evictTimer.unref?.();
    }
  }
  /** Unit module `key` to process `proc`'s live Workers but `from`. */
  #cgenToProc(key, mod, proc, from = null) {
    for (const [k, other] of this.#workers) {
      if (other !== from && String(k).split(':')[0] === proc) other.postMessage({ kind: 'sharedModule', key, mod });
    }
  }
  /** A module the page just kept, to the Workers waiting in the pool. */
  #poolModule(key, mod) {
    for (const w of this.#warm) {
      if (!w[POOLED] || w[POOLED].has(key)) continue;
      w[POOLED].add(key);
      w.postMessage({ kind: 'pooledModules', entries: [[key, mod]] });
    }
  }
  /// When each process was asked for. See `#spawn`.
  #asked = new Map();
  /** A process whose first Worker's thread went with the old program when
   *  another thread called `execve` (Linux's de_thread): the process runs on,
   *  and ends, in that thread's Worker. Per pid, whichever of the two exits
   *  arrives first waits here for the other: `{ resolve }` from the first
   *  Worker, `{ status }` from the thread Worker that carried it. */
  #carried = new Map();
  #threads = 0;
  /** Each thread Worker's `ref` (`#threadWorker`): the key its messages
   *  come under, which `#park` renames. */
  #refOf = new WeakMap();
  /** Spare thread Workers waiting for their process's next thread, oldest
   *  first: `{ proc, key, w, ref, gen }` (`#startSpare`). */
  #spares = [];
  #spareSeq = 0;
  /** What a process offered for its spares (worker.mjs `offerSpare`), by pid. */
  #spareRec = new Map();
  /** How many threads each process with a spare record has started. */
  #threadsOf = new Map();
  /** When each process with a spare record started its recent threads
   *  (`#topUpSpares`), oldest first. */
  #startsOf = new Map();
  // The global kernel's per-Worker stacks, as the first Worker reported them.
  // Each Worker's kernel instance has its own `__stack_pointer` global, all
  // pointing into the shared memory, so each needs its own slice or two Workers
  // in the kernel overwrite each other's locals.
  #stacks = null;
  #stacksTaken = 0;
  // Slices handed back by ended Workers, and which slice each live Worker
  // holds: a run of many short-lived threads uses as many slices as run at
  // once, not as many as it ever made.
  #stacksFree = [];
  /// The shim compiling, once, so no Worker waits on a second compile.
  #shimCompiling = null;
  /// Workers made before anybody asks, so a fork's ~170ms of Worker startup is
  /// off the path. One spare suits a shell; a pipeline wants more, and an empty
  /// pool falls back to making a Worker inline.
  #warm = [];
  #warmWanted = 3;
  /// Exited processes' memories, zeroed (`Gex#recycleMemory`), for fork
  /// children to adopt into: their pages are touched, where a new memory's
  /// first touch was most of the cost of copying a fork's image in. Kept
  /// newest last, up to RECYCLE_COUNT and RECYCLE_BYTES, for RECYCLE_KEEP_MS
  /// after the last one came.
  #recycled = [];
  #recycleTimer = null;
  /** TEST_FORK_RECORDS: each fork child's record, weakly, by pid. */
  #forkRecords = new Map();
  #forkReady = new Map();
  /** TEST_FORK_RECORDS: said a moment after the child's Worker has its
   *  record. A scope of its own, so the timer holds nothing of the caller's. */
  #checkForkRecord(pid) {
    const record = this.#forkRecords.get(pid);
    if (!record) return;
    this.#forkRecords.delete(pid);
    setTimeout(() => {
      globalThis.gc?.();
      console.error(`[test] pid ${pid}: fork record ${record.deref() ? 'kept' : 'released'} while it runs`);
    }, 500);
  }
  #warmMade = 0;
  #warmUsed = 0;
  #stackOf = new Map();

  constructor({
    makeWorker,
    shim,
    guest,
    kernel = null,
    // Merged into every Worker's start message: everything a process needs
    // that is not the program -- GPU channel, proxy address, terminal size.
    extra = {},
    onOutput = () => {},
    onFork = () => {},
    // Every process's exit message, whole. `start` resolves with pid 1's
    // status; this hands a host the rest of what a Worker reports on exit.
    // A process that threw comes here too, with `{ threw: true, message }`
    // and none of an exit's numbers.
    onExit = () => {},
    readStdin = null,
    // Anything a Worker posts that this file has no meaning for.
    onMessage = () => {},
    // The other memory flavour's `{ shim, guest, kernel }` (`#other`), or
    // an async function that fetches it.
    other = null,
    // `(url) => Promise<WebAssembly.Module>`: how a unit `prefetchUnit` names
    // is fetched and compiled, when not with fetch and WebAssembly.compile
    // here (a compressed one, decoded elsewhere).
    unitModule = null,
    // `(note, pid)`: each note a process's Worker says (fetch-note.mjs: a
    // fetch, an image installed), besides the page's channel.
    onNote = null,
    // `(lo, len, memId, cowMem)`: host-side snapshot cleanup when a process's
    // last Worker exits or a forked child fails to spawn.
    onMemGone = null,
  }) {
    this.#other = other;
    if (typeof other === 'function' && typeof SharedArrayBuffer === 'function') this.#otherGate = new Int32Array(new SharedArrayBuffer(4));
    this.#unitModule = unitModule;
    this.#makeWorker = makeWorker;
    if (sharedColdStoreEnabled()) {
      this.#sharedColdStore = makeColdStore({ maxBytes: sharedColdStoreMaxBytes() });
    }
    this.#shim = shim;
    this.#guest = guest;
    this.#kernel = kernel;
    // Only a global kernel has a store to save.
    this.#saveGate = kernel ? xcGate() : undefined;
    this.#onOutput = onOutput;
    this.#onFork = onFork;
    this.#onExit = onExit;
    this.#readStdin = readStdin;
    this.#extra = extra;
    this.#onOther = onMessage;
    this.#onNote = onNote;
    this.#onMemGone = onMemGone;
  }

  /**
   * The shim, compiled once and shared to every Worker. `postMessage` clones a
   * `Uint8Array` (8.7 MB each) but clones a `WebAssembly.Module` by reference.
   */
  #shimModule() {
    if (this.#shim instanceof WebAssembly.Module) return Promise.resolve(this.#shim);
    // Async, not a preference: Chromium refuses a synchronous compile over 8 MB
    // on the main thread and the shim is 8.7. Node allows it, so the sync form
    // passed every test here and killed the page at boot.
    this.#shimCompiling ??= WebAssembly.compile(this.#shim).then((m) => (this.#shim = m));
    return this.#shimCompiling;
  }

  /** Whether process `pid` (or a thread's `pid:tid`) has a 64-bit memory. */
  #mem64(pid) {
    const f = this.#flavourOf.get(Number(String(pid).split(':')[0]));
    return f ?? !!this.#extra?.mem64;
  }

  /** The page's memory flavours, for the shim (vfork.rs
   *  `gex_set_page_flavours`): bit 0 its own is a 64-bit memory, bit 1 it
   *  runs the other too (`#other`), so that an exec may ask for that one. */
  #pageFlavours() {
    return (this.#extra?.mem64 ? 1 : 0) | (this.#other && this.#kernel ? 2 : 0);
  }

  /** Whether `pid` runs on the other flavour's runtime (`#other`). */
  #foreign(pid) {
    return this.#mem64(pid) !== !!this.#extra?.mem64;
  }

  /** What a Worker of process `pid` starts on: `{ shim, guest, kernel,
   *  mem64 }`, the shim compiled. */
  async #runtimeFor(pid) {
    const mem64 = this.#mem64(pid);
    if (!this.#foreign(pid)) {
      return { shim: await this.#shimModule(), guest: this.#guest, kernel: this.#kernel ?? undefined, mem64 };
    }
    const o = await this.#loadOther();
    if (!o) throw new Error(`process ${pid} needs a ${mem64 ? '64' : '32'}-bit memory, which this page does not run`);
    return {
      shim: await this.#otherShim,
      guest: o.guest,
      kernel: this.#kernel ? { ...this.#kernel, module: o.kernel } : undefined,
      mem64,
    };
  }

  /** The other flavour's runtime, its shim compiled: fetched on first use
   *  when given as a function (few pages run one). A fetch that fails is
   *  tried again on the next request once a backoff has passed (1 s,
   *  doubling to a minute), and until then a request fails at once: a
   *  dropped connection does not cost the page the flavour for good. The
   *  gate says how the last try went, and the first failure is said on the
   *  console. */
  #loadOther() {
    if (!this.#otherLoading && this.#otherError) {
      if (performance.now() < this.#otherRetryAt) {
        this.#answerOther(-2);
        return Promise.reject(this.#otherError);
      }
      this.#otherError = null;
    }
    if (this.#otherLoading) {
      // Asked again after it settled (a page with no other runtime answers
      // -2 for good): the asker waits on the gate.
      this.#otherLoading.then((o) => this.#answerOther(o ? 1 : -2), () => {});
      return this.#otherLoading;
    }
    const p = (async () => {
      const o = typeof this.#other === 'function' ? await this.#other() : this.#other;
      if (o) this.#otherShim ??= o.shim instanceof WebAssembly.Module ? Promise.resolve(o.shim) : WebAssembly.compile(o.shim);
      if (o) await this.#otherShim;
      return o;
    })();
    this.#otherLoading = p;
    if (this.#otherGate) Atomics.store(this.#otherGate, 0, 2);
    p.then((o) => {
      this.#otherBackoff = 0;
      this.#answerOther(o ? 1 : -2);
    }, (e) => {
      this.#otherLoading = null;
      this.#otherShim = null;
      this.#otherError = e;
      this.#otherBackoff = Math.min(Math.max(this.#otherBackoff * 2, OTHER_RETRY_MS), OTHER_RETRY_MAX_MS);
      this.#otherRetryAt = performance.now() + this.#otherBackoff;
      if (!this.#otherSaid) {
        this.#otherSaid = true;
        console.error(`gex: the other memory flavour's runtime could not be loaded, so no program that needs it runs until a later try gets it: ${e?.message ?? e}`);
      }
      this.#answerOther(-2);
    });
    return p;
  }

  /** The single-thread build's word on the other flavour's runtime, where
   *  no shared gate can be: its fibers share this realm, so an exec that
   *  needs the runtime calls this and waits for its promise (gex.mjs
   *  `other_runtime`): 1 once it is here, -2 when it cannot be had now. */
  #otherLoadFn() {
    if (!(SP_CODE && single.on) || !this.#other || !this.#kernel) return undefined;
    return (this.#otherLoadF ??= () => this.#loadOther().then((o) => (o ? 1 : -2), () => -2));
  }
  #otherLoadF = null;

  /** The gate's answer for the execs waiting on it (gex.mjs `other_runtime`). */
  #answerOther(s) {
    if (!this.#otherGate) return;
    Atomics.store(this.#otherGate, 0, s);
    Atomics.notify(this.#otherGate, 0);
  }

  /** How many children the guest has forked. */
  get forked() { return this.#forked; }

  /** How many threads its processes have started in Workers of their own. */
  get threads() { return this.#threads; }

  /** Every live process, by pid (including quiescent, evicted, and restoring ones). Pid 1 is the one `start` was given. */
  get pids() {
    const out = new Set(this.#workers.keys());
    for (const p of this.#liveProcs.values()) {
      if (p.state === 'quiescent' || p.state === 'evicted' || p.state === 'restoring') out.add(p.pid);
    }
    return [...out];
  }

  /** Persistent guest process liveness table keyed by `String(pid)` so a
   *  process can drop to zero live Workers (or evict its memory64) while
   *  remaining alive. */
  #liveProcs = new Map();
  #stopped = false;
  #mem64Logical = 0;
  #mem64PendingReclaim = 0;
  #mem64Finalizer = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry(() => {
      this.#mem64PendingReclaim = Math.max(0, this.#mem64PendingReclaim - 1);
      this.#notifyAllocSlot();
    })
    : null;
  #evictions = 0;
  #restores = 0;
  #allocWakeQ = [];
  #allocSpawnQ = [];
  #allocRunning = false;
  #allocWaiters = new Set();
  #noMemWaiters = new Map();

  #mem64SoftMax() {
    const raw = this.#extra?.mem64LiveMax ?? globalThis.GEX_MEM64_LIVE_MAX ?? globalThis.process?.env?.GEX_MEM64_LIVE_MAX;
    const n = Number(raw);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  }

  #mem64HardMax() {
    const soft = this.#mem64SoftMax();
    if (soft <= 0) return 0;
    const raw = this.#extra?.mem64HardMax ?? globalThis.GEX_MEM64_HARD_MAX ?? globalThis.process?.env?.GEX_MEM64_HARD_MAX;
    const n = Number(raw);
    if (Number.isFinite(n) && n >= soft) return Math.floor(n);
    return soft >= 8 ? Math.min(56, soft + 4) : soft + 1;
  }

  #mem64Capped() {
    return this.#mem64SoftMax() > 0;
  }

  #mem64CooldownMs() {
    const raw = this.#extra?.mem64CooldownMs ?? globalThis.GEX_MEM64_COOLDOWN_MS ?? globalThis.process?.env?.GEX_MEM64_COOLDOWN_MS;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? n : 2000;
  }

  #mem64SpawnTimeoutMs() {
    const raw = this.#extra?.mem64SpawnTimeoutMs ?? globalThis.GEX_MEM64_SPAWN_TIMEOUT_MS ?? globalThis.process?.env?.GEX_MEM64_SPAWN_TIMEOUT_MS;
    const n = Number(raw);
    return Number.isFinite(n) && n > 0 ? n : 5000;
  }

  #mem64DefaultMaxPages() {
    return (globalThis.GEX_BIG64 || globalThis.process?.env?.GEX_BIG64 === '1') ? 1048576 : 262144;
  }

  #notifyAllocSlot() {
    if (!this.#allocWaiters.size) return;
    const list = [...this.#allocWaiters];
    this.#allocWaiters.clear();
    for (const wake of list) wake();
  }

  #waitAllocSlot(ms) {
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(t);
        this.#allocWaiters.delete(finish);
        resolve();
      };
      const t = setTimeout(finish, Math.max(1, ms));
      t.unref?.();
      this.#allocWaiters.add(finish);
    });
  }

  #releaseHostMem(p) {
    if (!p) return;
    if (p.hostCountsMem) {
      p.hostCountsMem = false;
      wasmMemoryGone(p.mem64 ? 'a process memory64' : 'a process memory', this.#kernel?.spare);
    }
    if (p.mem64Counted) {
      p.mem64Counted = false;
      this.#mem64Logical = Math.max(0, this.#mem64Logical - 1);
      this.#notifyAllocSlot();
    }
  }

  #mergeDirtyRuns(existing, incoming) {
    if (!Array.isArray(incoming)) return null;
    const P = 4096;
    const all = [];
    if (Array.isArray(existing)) {
      for (const r of existing) all.push([Number(r[0]), Number(r[0]) + Number(r[1])]);
    }
    for (const r of incoming) {
      const a = Math.max(0, Math.floor(Number(r[0]) / P) * P);
      const b = Math.ceil((Number(r[0]) + Number(r[1])) / P) * P;
      if (a < b) all.push([a, b]);
    }
    if (!all.length) return [];
    all.sort((x, y) => x[0] - y[0]);
    const out = [];
    for (const [a, b] of all) {
      const last = out.at(-1);
      if (last && a <= last[0] + last[1]) {
        last[1] = Math.max(last[0] + last[1], b) - last[0];
      } else {
        out.push([a, b - a]);
      }
    }
    return out;
  }

  #hasAnyWorkerOrPending(procStr) {
    for (const k of this.#workers.keys()) {
      if (String(k).split(':')[0] === procStr) return true;
    }
    for (const k of this.#pending.keys()) {
      if (String(k).split(':')[0] === procStr) return true;
    }
    return false;
  }

  #isEvictable(p, bypassCooldown = false) {
    if (!p || !p.mem64 || p.state !== 'quiescent' || p.pinned || p.hasWayland || this.#snapping) return false;
    if (p.dirtyRuns === null || p.dirtyTainted) return false;
    if (this.#hasAnyWorkerOrPending(p.proc)) return false;
    if (this.#usdPids.has(p.pid) || this.#door?.pid === p.pid) return false;
    if (!bypassCooldown) {
      const cd = this.#mem64CooldownMs();
      if (cd > 0 && p.lastWokeAt && (performance.now() - p.lastWokeAt) < cd) return false;
    }
    for (const r of this.#hibernated.values()) {
      if (r.proc === p.proc && r.memory instanceof WebAssembly.Memory) return true;
    }
    return false;
  }

  #evictOne(bypassCooldown = false) {
    let victim = null;
    for (const p of this.#liveProcs.values()) {
      if (!this.#isEvictable(p, bypassCooldown)) continue;
      if (!victim || (p.quiescentAt ?? 0) < (victim.quiescentAt ?? 0)) victim = p;
    }
    if (!victim) return false;
    let mem = null;
    for (const r of this.#hibernated.values()) {
      if (r.proc === victim.proc && r.memory instanceof WebAssembly.Memory) {
        mem = r.memory;
        break;
      }
    }
    if (!mem) return false;
    try { mem.grow(0n); } catch {}
    const img = snapTake(mem.buffer, null, victim.dirtyRuns);
    let evictedBytes = 0;
    for (const [, bytes] of img.runs) evictedBytes += bytes.byteLength;
    victim.evictedImage = {
      length: img.length,
      runs: img.runs,
      maxPages: victim.maxPages || this.#mem64DefaultMaxPages(),
    };
    victim.evictedBytes = evictedBytes;
    victim.state = 'evicted';
    victim.dirtyRuns = null;
    victim.dirtyTainted = false;
    victim.evictedAt = performance.now();
    for (const r of this.#hibernated.values()) {
      if (r.proc !== victim.proc) continue;
      r.memory = null;
      r.memoryId = undefined;
      r.ownsMemory = false;
    }
    this.#spareRec.delete(victim.proc);
    const mr = this.#memRanges.get(victim.pid);
    if (mr) {
      this.#memRanges.delete(victim.pid);
      try { this.#onMemGone?.(mr.lo, mr.hi - mr.lo, mr.memId ?? 0n, null); } catch {}
    }
    if (MEMORIES) globalThis.__gexMemories?.delete(victim.pid);
    if (this.#mem64Finalizer) {
      this.#mem64PendingReclaim++;
      this.#mem64Finalizer.register(mem, victim.pid);
    }
    mem = null;
    this.#evictions++;
    this.#releaseHostMem(victim);
    return true;
  }

  #maybeEvictSoft() {
    if (!this.#mem64Capped() || this.#snapping) return;
    const soft = this.#mem64SoftMax();
    while (this.#mem64Logical >= soft) {
      if (this.#evictOne(false)) continue;
      if (this.#mem64Logical > soft && this.#evictOne(true)) continue;
      break;
    }
  }

  #requestMem64({ pid, initPages, maxPages, priority = 'spawn', isCancelled = null }) {
    return new Promise((resolve, reject) => {
      const req = { pid, initPages, maxPages, priority, isCancelled, resolve, reject, enqueuedAt: performance.now(), snapPausedMs: 0 };
      if (priority === 'wake') this.#allocWakeQ.push(req);
      else this.#allocSpawnQ.push(req);
      if (!this.#allocRunning) this.#pumpAllocQueue();
    });
  }

  async #pumpAllocQueue() {
    if (this.#allocRunning) return;
    this.#allocRunning = true;
    try {
      while (this.#allocWakeQ.length || this.#allocSpawnQ.length) {
        const req = this.#allocWakeQ.length ? this.#allocWakeQ.shift() : this.#allocSpawnQ.shift();
        if (this.#stopped) {
          req.reject(new Error('ProcessHost stopped'));
          continue;
        }
        if (req.isCancelled?.()) {
          req.reject(new Error(`pid ${req.pid}: cancelled before memory allocation`));
          continue;
        }
        const capped = this.#mem64Capped();
        const soft = this.#mem64SoftMax();
        const hard = this.#mem64HardMax();
        const limit = !capped ? Infinity : (req.priority === 'wake' ? hard : soft);
        const spawnTimeoutMs = this.#mem64SpawnTimeoutMs();
        const wakeTimeoutMs = this.#extra?.mem64WakeTimeoutMs ?? Math.max(spawnTimeoutMs * 2, 120000);
        let wakeWarned = false;
        let blocked = false;
        let preempted = false;
        while (!this.#stopped && !req.isCancelled?.() && this.#mem64Logical >= limit) {
          if (req.priority === 'spawn' && this.#allocWakeQ.length > 0) {
            // Never stall a wake behind a blocked spawn: requeue spawn at the
            // front preserving its `enqueuedAt` and serve the wake first.
            this.#allocSpawnQ.unshift(req);
            preempted = true;
            break;
          }
          if (this.#evictOne(false)) continue;
          const elapsed = (performance.now() - req.enqueuedAt) - req.snapPausedMs;
          const pastHalf = req.priority === 'spawn' && elapsed >= spawnTimeoutMs * 0.5;
          if ((req.priority === 'wake' || this.#mem64Logical >= hard || pastHalf) && this.#evictOne(true)) continue;
          if (req.priority === 'spawn') {
            if (!this.#snapping && elapsed >= spawnTimeoutMs) {
              blocked = true;
              break;
            }
            const tWait0 = performance.now();
            const rem = this.#snapping ? 100 : Math.max(1, spawnTimeoutMs - elapsed);
            await this.#waitAllocSlot(Math.min(100, rem));
            if (this.#snapping) req.snapPausedMs += performance.now() - tWait0;
          } else {
            if (!this.#snapping && !wakeWarned && elapsed >= 30000) {
              wakeWarned = true;
              this.#onOutput(2, `gex: pid ${req.pid} wake blocked at memory64 cap (${this.#mem64Logical}/${limit} live; no evictable process)\n`, req.pid);
            }
            if (!this.#snapping && elapsed >= wakeTimeoutMs) {
              blocked = true;
              break;
            }
            const tWait0 = performance.now();
            const rem = this.#snapping ? 100 : Math.max(1, wakeTimeoutMs - elapsed);
            await this.#waitAllocSlot(Math.min(100, rem));
            if (this.#snapping) req.snapPausedMs += performance.now() - tWait0;
          }
        }
        if (preempted) continue;
        if (this.#stopped) {
          req.reject(new Error('ProcessHost stopped'));
          continue;
        }
        if (req.isCancelled?.()) {
          req.reject(new Error(`pid ${req.pid}: cancelled before memory allocation`));
          continue;
        }
        if (blocked) {
          req.reject(new RangeError(`memory64 cap reached (${this.#mem64Logical}/${limit} live; no evictable process)`));
          continue;
        }
        // Proactive trim if pending-reclaim memories push occupied near hardMax;
        // never hard-block before calling wasmMemory() because without --expose-gc
        // V8 only runs FinalizationRegistry on heap/reservation pressure.
        if (capped && (this.#mem64Logical + this.#mem64PendingReclaim) >= hard) {
          this.#evictOne(false);
          globalThis.gc?.();
        }
        // Reserve slot synchronously before any async retry or yield.
        this.#mem64Logical++;
        let mem = null;
        let lastErr = null;
        let prevPending = this.#mem64PendingReclaim;
        for (let attempt = 0; attempt < 15; attempt++) {
          if (this.#stopped || req.isCancelled?.()) {
            lastErr = new Error(`pid ${req.pid}: cancelled during memory allocation`);
            break;
          }
          try {
            mem = wasmMemory(
              { address: 'i64', initial: BigInt(req.initPages), maximum: BigInt(req.maxPages), shared: true },
              'a process memory64',
              this.#kernel?.spare,
            );
            break;
          } catch (e) {
            lastErr = e;
            const isOom = e instanceof RangeError || e?.cause instanceof RangeError;
            if (!isOom || attempt === 14) break;
            if (attempt === 0 || this.#mem64PendingReclaim === 0 || this.#mem64PendingReclaim < prevPending) {
              this.#evictOne(true);
              prevPending = this.#mem64PendingReclaim;
            }
            globalThis.gc?.();
            const delay = Math.min(200, 25 * (attempt + 1));
            await new Promise((r) => { const t = setTimeout(r, delay); t.unref?.(); });
          }
        }
        if (!mem) {
          this.#mem64Logical = Math.max(0, this.#mem64Logical - 1);
          this.#notifyAllocSlot();
          req.reject(lastErr ?? new RangeError('WebAssembly.Memory(): could not allocate memory'));
          continue;
        }
        req.resolve({ memory: mem, maxPages: req.maxPages });
      }
    } finally {
      this.#allocRunning = false;
      if (!this.#stopped && (this.#allocWakeQ.length || this.#allocSpawnQ.length)) {
        queueMicrotask(() => this.#pumpAllocQueue());
      }
    }
  }

  #allowZeroWorker(procStr) {
    if (procStr === '1') return false;
    const raw = this.#extra?.hibernateMain ?? globalThis.GEX_HIBERNATE_MAIN ?? globalThis.process?.env?.GEX_HIBERNATE_MAIN;
    const on = (raw === 1 || raw === true || raw === '1')
      || (this.#mem64Capped() && raw !== 0 && raw !== false && raw !== '0');
    if (!on) return false;
    const p = this.#liveProcs.get(procStr);
    return !p?.pinned;
  }

  #isAuxWorker(k) {
    const s = String(k);
    return s.includes(':fjit') || s.includes(':spare') || this.#spares.some((sp) => sp.ref.key === k);
  }

  /** Hibernated thread Workers keyed by `pid` (Number, for main) or `pid:tid`. */
  #hibernated = new Map();
  /** Respawn counts for hibernated threads by wake cause (diagnostics). */
  #hibRespawns = { notify: 0, timer: 0, immediate: 0, cantHib: 0, snap: 0 };
  /** Skip-reason tallies for idle threads that did not hibernate (diagnostics). */
  #hibSkips = new Map();
  /** Per-Worker module retention telemetry when `GEX_MEM_AUDIT=1`. */
  // Keyed by Worker object so `#park` + spare reuse never double-counts.
  #workerAudit = new Map();
  #departedWorkerAudit = {
    workers: 0,
    compiles: 0,
    unitHits: 0,
    evicted: 0,
    restored: 0,
    coldRefills: 0,
    fillMs: 0,
    iComp: 0,
    iInst: 0,
    iGrow: 0,
    unitRelaySkipped: 0,
    unitHistC: [0, 0, 0, 0],
    unitHistB: [0, 0, 0, 0],
  };
  // Per-process incarnation records for shared-memory counters (`xlate[0..11]`,
  // `sysUs`, `sysCalls`), folded once on `procDead` or `execAway`.
  #procAudit = new Map();
  #departedProcAudit = {
    procs: 0,
    xlate: new Array(12).fill(0),
    sysUs: 0,
    sysCalls: 0,
  };
  #unitAdds = 0;
  #unitReoffers = 0;
  #unitCapEvictions = 0;
  #unitDropDeletes = 0;

  #reuseStack(key) {
    if (!this.#stacks) return undefined;
    const slice = this.#stackOf.get(key);
    if (slice === undefined) return this.#nextKernelStack(key);
    return this.#stacks.area + slice * this.#stacks.size;
  }

  /** Clear `rec.slot`'s wait-queue bitmap bits in global kernel memory before
   *  returning its stack slice to `#stacksFree` (matches `hosts/kernel/src/wait.rs`). */
  #clearHibQueues(rec) {
    const wqDir = this.#stacks?.wqDir;
    const km = this.#kernel?.memory;
    const slot = rec?.slot;
    if (!wqDir || !km || !rec?.queues?.length || !(slot >= 0) || slot >= 2048) return;
    const u32 = new Uint32Array(km.buffer);
    const dirIdx = wqDir >>> 2;
    const wordOff = slot >>> 5;
    const clearMask = (~(1 << (slot & 31))) >>> 0;
    for (let i = 0; i < rec.queues.length; i++) {
      const q = rec.queues[i] >>> 0;
      if (!q) continue;
      const c = q >>> 10;
      if (c >= 256) continue;
      const chunkAddr = Atomics.load(u32, dirIdx + c) >>> 0;
      if (!chunkAddr) continue;
      const qAddr = chunkAddr + (q & 1023) * 320;
      Atomics.and(u32, (qAddr >>> 2) + wordOff, clearMask);
    }
  }

  /** Drop all hibernated thread records for `procStr` (or all when `null`),
   *  cancelling timers and returning kernel stacks to `#stacksFree`. */
  #purgeHibernated(procStr = null) {
    for (const [key, rec] of [...this.#hibernated]) {
      if (procStr !== null && rec.proc !== procStr) continue;
      this.#hibernated.delete(key);
      if (rec.timer) { clearTimeout(rec.timer); rec.timer = null; }
      rec.memory = null;
      const slice = this.#stackOf.get(key);
      if (slice !== undefined) {
        if (rec.slot === slice) this.#clearHibQueues(rec);
        this.#stackOf.delete(key);
        this.#stacksFree.push(slice);
      }
    }
  }

  /** Handle a wait/timer wakeup for a hibernated record looked up strictly by
   *  primitive key/waitWord/seq so no closure retains `rec` or `rec.memory`. */
  #onHibWake(hibKey, waitWord, seq, cause) {
    const rec = this.#hibernated.get(hibKey);
    if (!rec || rec.waitWord !== waitWord || rec.seq !== seq) return;
    if (this.#snapping) {
      rec.woken = true;
      rec.wokenCause ??= cause;
      return;
    }
    this.#wakeHibernated(hibKey, rec, cause);
  }

  /** Arm `Atomics.waitAsync` + optional deadline timer for a hibernated record
   *  using ONLY primitive arguments so V8 closures cannot retain `rec` or its
   *  `WebAssembly.Memory`. */
  #armHibWake(hibKey, waitWord, seq, deadlineMs, deadlineAt, detachAt = null, waitKind = null) {
    const words = new Int32Array(this.#kernel.memory.buffer);
    const wa = Atomics.waitAsync(words, waitWord >>> 2, seq);
    if (!wa.async) {
      if (detachAt !== null) {
        const curSeq = Atomics.load(words, waitWord >>> 2);
        const dt = typeof detachAt === 'number' ? Math.max(0, Date.now() - detachAt) : 0;
        const wk = String(waitKind || '?');
        this.#hibImm.count++;
        this.#hibImm.sumDt += dt;
        if (dt > this.#hibImm.maxDt) this.#hibImm.maxDt = dt;
        this.#hibImm.sumDelta += ((curSeq - seq) | 0);
        this.#hibImm.byKind.set(wk, (this.#hibImm.byKind.get(wk) ?? 0) + 1);
      }
      this.#onHibWake(hibKey, waitWord, seq, 'immediate');
      return;
    }
    wa.value.then(() => this.#onHibWake(hibKey, waitWord, seq, 'notify'));
    const rec = this.#hibernated.get(hibKey);
    if (deadlineMs > 0 && rec && rec.waitWord === waitWord && rec.seq === seq && !rec.woken) {
      const now = Date.now();
      const remMs = deadlineAt > 0
        ? Math.min(deadlineMs, Math.max(0, Math.round(deadlineAt - now)))
        : Math.max(1, Math.ceil(deadlineMs));
      if (remMs <= 0) {
        this.#onHibWake(hibKey, waitWord, seq, 'timer');
      } else {
        rec.deadlineAt = now + remMs;
        rec.timer = setTimeout(() => this.#onHibWake(hibKey, waitWord, seq, 'timer'), Math.min(remMs, 0x7fffffff));
        rec.timer.unref?.();
      }
    }
  }

  #noteModuleStore(proc, execGen, sab, excludeWorker = null) {
    if (!sab) return;
    const gen = execGen ?? 0;
    const procEntry = this.#liveProcs.get(proc);
    if (procEntry) procEntry.moduleStore = { gen, sab };
    for (const existing of this.#hibernated.values()) {
      if (existing.proc === proc && (existing.execGen ?? 0) === gen && !existing.moduleStore) {
        existing.moduleStore = sab;
      }
    }
    const spareRec = this.#spareRec.get(proc);
    if (spareRec && (spareRec.execGen ?? 0) === gen && !spareRec.moduleStore) {
      spareRec.moduleStore = sab;
    }
    for (const [k, worker] of this.#workers) {
      if (worker === excludeWorker) continue;
      if (String(k).split(':')[0] === proc) {
        try { worker.postMessage({ kind: 'moduleStore', sab }); } catch {}
      }
    }
  }

  /** Handle a Worker's `hibernate` message in a dedicated method so `#onMessage`'s
   *  shared closure context cannot retain `m.hib.memory`. */
  #handleHibernate(pid, w, hib) {
    this.#departAudit(w, pid, hib?.memAudit ?? null);
    const proc = String(pid).split(':')[0];
    const hibKey = hib.wasMain ? Number(proc) : pid;
    const slice = this.#stackOf.get(pid);
    this.#workers.delete(pid);
    this.#snapWait?.parked.delete(String(pid));
    const hasOtherLive = [...this.#workers.keys()].some(
      (k) => String(k).split(':')[0] === proc && !this.#isAuxWorker(k),
    );
    const allowZero = !hasOtherLive
      && !this.#snapping
      && this.#allowZeroWorker(proc)
      && (hib.gfxLive ?? 0) === 0;
    const backoff = hib.backoff ?? 1;
    const st = this.#stacks;
    const canHib = !!(st && this.#kernel?.memory && slice !== undefined && hib.slot === slice
      && (hasOtherLive || allowZero));
    const waitWord = canHib ? (st.wsAddr + 4 * slice) : 0;
    const procEntry = this.#liveProcs.get(proc);
    let recOwnsMem = !!hib.ownsMemory;
    if (procEntry && recOwnsMem && !procEntry.hostCountsMem) {
      // Transfer `wasmMemoryGone` accounting to `ProcessHost` once main
      // hibernates so death while hibernated, eviction, or sibling `execve`
      // never leaks or double-decrements the tab memory counter.
      procEntry.hostCountsMem = true;
      recOwnsMem = false;
    }
    if (procEntry && procEntry.mem64) {
      if (Array.isArray(hib.dirtyRuns)) {
        procEntry.dirtyRuns = this.#mergeDirtyRuns(procEntry.dirtyRuns, hib.dirtyRuns);
        // If this is the last real Worker of `proc` hibernating with a complete
        // authoritative scan, clear any earlier thread-exit taint.
        if (!hasOtherLive) procEntry.dirtyTainted = false;
      } else {
        procEntry.dirtyTainted = true;
      }
    }
    const hibGen = hib.execGen ?? 0;
    if (hib.moduleStore) {
      this.#noteModuleStore(proc, hibGen, hib.moduleStore, w);
    } else if (procEntry?.moduleStore && procEntry.moduleStore.gen !== hibGen) {
      procEntry.moduleStore = null;
    }
    const effectiveModuleStore = hib.moduleStore
      ?? (procEntry?.moduleStore && procEntry.moduleStore.gen === hibGen ? procEntry.moduleStore.sab : undefined);
    const rec = {
      key: hibKey,
      pid: Number(proc),
      proc,
      tid: hib.tid,
      wasMain: !!hib.wasMain,
      ctx: hib.ctx,
      pc: hib.pc,
      slot: slice ?? hib.slot,
      waitWord,
      seq: hib.seq,
      queues: hib.queues,
      deadlineMs: hib.deadlineMs,
      deadlineAt: 0,
      execGen: hib.execGen,
      cloneAt: hib.cloneAt,
      procOpts: hib.procOpts,
      memory: hib.memory,
      ownsMemory: recOwnsMem,
      memoryId: hib.memoryId,
      moduleStore: effectiveModuleStore,
      lazyInherited: hib.lazyInherited,
      inheritedDenseRefs: hib.inheritedDenseRefs,
      compat: hib.compat,
      mem64: hib.mem64,
      park: hib.park,
      parkReport: hib.parkReport,
      backoff,
      hibAt: performance.now(),
      timer: null,
      woken: false,
      wokenCause: null,
      wokenForce: false,
      wokenSuppress: false,
      memoryRestored: false,
      resetClock: false,
    };
    const hibSeq = hib.seq;
    const hibDeadlineMs = hib.deadlineMs;
    const hibDeadlineAt = hib.deadlineAt ?? 0;
    const hibDetachAt = hib.detachAt ?? null;
    const hibWaitKind = hib.waitKind ?? null;
    this.#hibernated.set(hibKey, rec);
    if (this.#snapping) this.#snapWait?.check();
    if (!canHib) {
      w.terminate();
      this.#wakeHibernated(hibKey, rec, 'cantHib', true, !hasOtherLive && !this.#snapping);
      return;
    }
    if (!hasOtherLive) {
      this.#dropSpares(proc);
      if (procEntry) {
        procEntry.state = 'quiescent';
        procEntry.quiescentAt = performance.now();
      }
    }
    w.terminate();
    this.#armHibWake(hibKey, waitWord, hibSeq, hibDeadlineMs, hibDeadlineAt, hibDetachAt, hibWaitKind);
    if (!hasOtherLive) {
      this.#notifyAllocSlot();
      this.#maybeEvictSoft();
    }
  }

  /** Coalesced async restoration of an evicted `memory64` process onto a fresh
   *  main-thread-allocated `WebAssembly.Memory`. */
  #restoreEvicted(procEntry) {
    if (procEntry.state === 'restoring' && procEntry.restorePromise) return procEntry.restorePromise;
    if (procEntry.state !== 'evicted' || !procEntry.evictedImage) return Promise.resolve();
    procEntry.state = 'restoring';
    const img = procEntry.evictedImage;
    const initPages = Math.max(1, Math.ceil(snapLength(img) / 65536));
    const maxPages = Math.max(initPages, img.maxPages || this.#mem64DefaultMaxPages());
    const promise = (async () => {
      const { memory, maxPages: allocatedMax } = await this.#requestMem64({
        pid: procEntry.pid,
        initPages,
        maxPages,
        priority: 'wake',
        isCancelled: () => this.#stopped || this.#liveProcs.get(procEntry.proc) !== procEntry,
      });
      if (this.#stopped || this.#liveProcs.get(procEntry.proc) !== procEntry) {
        wasmMemoryGone('a process memory64', this.#kernel?.spare);
        this.#mem64Logical = Math.max(0, this.#mem64Logical - 1);
        this.#notifyAllocSlot();
        return;
      }
      // Mark accounting flags BEFORE `snapFill` so any fill failure releases
      // both the tab-memory count and `#mem64Logical` cleanly in `.catch`.
      procEntry.hostCountsMem = true;
      procEntry.mem64Counted = true;
      procEntry.maxPages = allocatedMax;
      snapFill(memory, img);
      procEntry.evictedImage = null;
      procEntry.evictedBytes = 0;
      procEntry.dirtyRuns = null;
      procEntry.dirtyTainted = false;
      procEntry.lastWokeAt = performance.now();
      this.#restores++;
      if (MEMORIES) (globalThis.__gexMemories ??= new Map()).set(procEntry.pid, memory);
      for (const r of this.#hibernated.values()) {
        if (r.proc !== procEntry.proc) continue;
        r.memory = memory;
        if (!r.moduleStore && procEntry.moduleStore && procEntry.moduleStore.gen === (r.execGen ?? 0)) {
          r.moduleStore = procEntry.moduleStore.sab;
        }
        r.ownsMemory = false;
        r.memoryId = undefined;
        r.memoryRestored = true;
      }
      if (this.#snapping) {
        procEntry.state = 'quiescent';
        procEntry.quiescentAt = performance.now();
        return;
      }
      procEntry.state = 'resident';
      for (const [hk, r] of [...this.#hibernated]) {
        if (r.proc !== procEntry.proc || !r.woken) continue;
        if (this.#hibernated.get(hk) !== r) continue;
        this.#wakeHibernatedNow(hk, r, r.wokenCause ?? 'notify', !!r.wokenForce, !!r.wokenSuppress);
      }
    })().catch(async (err) => {
      if (this.#liveProcs.get(procEntry.proc) === procEntry) {
        this.#onOutput(2, `gex: pid ${procEntry.pid} failed to restore evicted memory: ${err?.message ?? err}\n`, procEntry.pid);
        this.#liveProcs.delete(procEntry.proc);
        this.#purgeHibernated(procEntry.proc);
        this.#releaseHostMem(procEntry);
        this.#usdDrop(procEntry.pid);
        // Notify the global kernel that this process died so parent `wait4`
        // does not hang.
        if (!this.#stopped && this.#kernel?.memory && this.#stacks) {
          let stackSlice;
          try {
            const stack = this.#nextKernelStack(`oom:${procEntry.pid}`);
            stackSlice = this.#stackOf.get(`oom:${procEntry.pid}`);
            const w = this.#newWorker();
            const rt = await this.#runtimeFor(procEntry.pid);
            await new Promise((done) => {
              let sent = false;
              const fin = () => {
                clearTimeout(t);
                w.terminate();
                done();
              };
              const t = setTimeout(fin, 2000);
              t.unref?.();
              const onMsg = (m) => {
                const d = m?.data ?? m;
                if (d?.kind === 'ready' && !sent) {
                  sent = true;
                  w.postMessage({
                    kind: 'noMemory',
                    kernel: rt.kernel,
                    kernelStack: stack,
                    pid: procEntry.pid,
                    vportChannel: this.#extra?.vportChannel,
                    pageFs: this.#extra?.pageFs,
                    gfxOwnerId: w[GFX_OWNER],
                    gfxOwnerLock: w[GFX_OWNER] ? `${this.#ownerLockPrefix}${w[GFX_OWNER]}` : undefined,
                  });
                } else if (d?.kind === 'noMemoryDone') {
                  fin();
                }
              };
              w.addEventListener?.('message', onMsg);
              w.on?.('message', onMsg);
              w.addEventListener?.('error', fin);
              w.on?.('error', fin);
            });
          } catch {} finally {
            if (stackSlice !== undefined) {
              this.#stackOf.delete(`oom:${procEntry.pid}`);
              this.#stacksFree.push(stackSlice);
            }
          }
        }
        if (!procEntry.settled) {
          procEntry.settled = true;
          procEntry.reject?.(err instanceof Error ? err : new Error(String(err)));
        }
      }
    }).finally(() => {
      if (procEntry.restorePromise === promise) procEntry.restorePromise = null;
    });
    procEntry.restorePromise = promise;
    return promise;
  }

  /** Respawn a hibernated thread Worker onto its preserved kernel stack (or
   *  trigger coalesced async restoration if its process's memory64 was evicted). */
  #wakeHibernated(key, rec, cause = 'notify', force = false, suppressHib = false) {
    if (this.#hibernated.get(key) !== rec) return;
    const procEntry = this.#liveProcs.get(rec.proc);
    if (procEntry && (procEntry.state === 'evicted' || procEntry.state === 'restoring')) {
      if (rec.timer) { clearTimeout(rec.timer); rec.timer = null; }
      rec.woken = true;
      rec.wokenCause ??= cause;
      rec.wokenForce = rec.wokenForce || force;
      rec.wokenSuppress = rec.wokenSuppress || suppressHib;
      if (procEntry.state === 'evicted') this.#restoreEvicted(procEntry);
      return;
    }
    this.#wakeHibernatedNow(key, rec, cause, force, suppressHib);
  }

  #wakeHibernatedNow(key, rec, cause = 'notify', force = false, suppressHib = false) {
    if (this.#hibernated.get(key) !== rec) return;
    this.#hibernated.delete(key);
    if (rec.timer) { clearTimeout(rec.timer); rec.timer = null; }
    // If the process already exited (not in `#liveProcs`, no live Workers and
    // nothing starting), release the preserved kernel stack instead of
    // respawning into a dead pid.
    const procEntry = this.#liveProcs.get(rec.proc);
    const alive = force
      || !!procEntry
      || [...this.#workers.keys()].some((k) => String(k).split(':')[0] === rec.proc)
      || [...this.#pending.keys()].some((k) => String(k).split(':')[0] === rec.proc);
    if (!alive) {
      rec.memory = null;
      const slice = this.#stackOf.get(key);
      if (slice !== undefined) {
        if (rec.slot === slice) this.#clearHibQueues(rec);
        this.#stackOf.delete(key);
        this.#stacksFree.push(slice);
      }
      return;
    }
    if (procEntry) {
      procEntry.state = 'resident';
      procEntry.dirtyRuns = null;
      procEntry.dirtyTainted = false;
      procEntry.lastWokeAt = performance.now();
    }
    this.#hibRespawns[cause] = (this.#hibRespawns[cause] ?? 0) + 1;
    const sleptMs = rec.hibAt ? performance.now() - rec.hibAt : Infinity;
    const nextBackoff = (cause === 'notify' || cause === 'immediate')
      ? (sleptMs < 30_000 ? Math.min((rec.backoff ?? 1) * 2, 4) : 1)
      : (cause === 'timer' && sleptMs >= 30_000 ? 1 : (rec.backoff ?? 1));
    const lazyEntry = this.#procLazy.get(rec.proc);
    const lazyInherited = (lazyEntry && lazyEntry.gen === rec.execGen ? lazyEntry.list : undefined) ?? rec.lazyInherited;
    const inheritedDenseRefs = (lazyEntry && lazyEntry.gen === rec.execGen ? lazyEntry.denseRefs : undefined) ?? rec.inheritedDenseRefs;
    const wakeKey = rec.wasMain ? Number(rec.pid) : key;
    const memRestored = !!rec.memoryRestored;
    const resetClock = !!rec.resetClock;
    rec.memoryRestored = false;
    rec.resetClock = false;
    const mem = rec.memory;
    const ms = rec.moduleStore;
    rec.memory = null;
    rec.moduleStore = null;
    this.#threadWorker(rec.pid, wakeKey, {
      kind: 'thread',
      hibernateResume: true,
      hibMain: rec.wasMain || undefined,
      memoryRestored: memRestored || undefined,
      resetClock: resetClock || undefined,
      tid: rec.tid,
      ctx: rec.ctx,
      pc: rec.pc,
      prevSlot: rec.slot,
      prevQueues: rec.queues,
      execGen: rec.execGen,
      backoff: nextBackoff,
      noHibernateUntilRun: suppressHib,
      memory: mem,
      ownsMemory: rec.ownsMemory,
      memoryId: rec.memoryId,
      moduleStore: ms,
      compat: rec.compat,
      mem64: rec.mem64,
      park: rec.park,
      parkReport: rec.parkReport,
      procOpts: rec.procOpts,
      cloneAt: rec.cloneAt,
      lazyInherited,
      inheritedDenseRefs,
      fromSnap: rec.fromSnap || undefined,
    });
  }

  /** Live Worker counts (`total` includes `spares`; `warm` is the idle pool). */
  get workerStats() {
    let mainLive = 0, threadLive = 0;
    for (const k of this.#workers.keys()) {
      if (String(k).includes(':')) threadLive++;
      else mainLive++;
    }
    let quiescentProcs = 0, evictedProcs = 0, restoringProcs = 0, evictedBytes = 0;
    for (const p of this.#liveProcs.values()) {
      if (p.state === 'quiescent') quiescentProcs++;
      else if (p.state === 'evicted') { evictedProcs++; evictedBytes += p.evictedBytes ?? 0; }
      else if (p.state === 'restoring') restoringProcs++;
    }
    const hibByBackoff = {};
    for (const rec of this.#hibernated.values()) {
      const b = rec.backoff ?? 1;
      hibByBackoff[b] = (hibByBackoff[b] ?? 0) + 1;
    }
    return {
      total: this.#workers.size,
      hib: this.#hibernated.size,
      liveProcs: this.#liveProcs.size,
      quiescentProcs,
      evictedProcs,
      restoringProcs,
      evictions: this.#evictions,
      restores: this.#restores,
      evictedBytes,
      mem64Logical: this.#mem64Logical,
      mem64PendingReclaim: this.#mem64PendingReclaim,
      mem64Occupied: this.#mem64Logical + this.#mem64PendingReclaim,
      spares: this.#spares.length,
      warm: this.#warm.length,
      hibRespawns: { ...this.#hibRespawns },
      hibSkips: Object.fromEntries(this.#hibSkips),
      hibDiag: {
        mainLive,
        threadLive,
        hibByBackoff,
        imm: {
          count: this.#hibImm.count,
          avgDt: this.#hibImm.count ? +(this.#hibImm.sumDt / this.#hibImm.count).toFixed(1) : 0,
          maxDt: +this.#hibImm.maxDt.toFixed(1),
          avgDelta: this.#hibImm.count ? +(this.#hibImm.sumDelta / this.#hibImm.count).toFixed(2) : 0,
          byKind: Object.fromEntries(this.#hibImm.byKind),
        },
      },
    };
  }

  /** Page-wide and per-process cached module counts for memory census. */
  get moduleStats() {
    let procMods = 0;
    for (const c of this.#moduleCache.values()) procMods += c.size;
    return {
      page: this.#pageModules.size,
      cgen: this.#cgenModules.size,
      late: this.#lateModules.size,
      plan: this.#planModules.size,
      units: this.#unitModules.size,
      procCaches: this.#moduleCache.size,
      procMods,
    };
  }

  /** Aggregated module retention & eviction telemetry across live Workers (`GEX_MEM_AUDIT=1`). */
  #updateProcAudit(proc, s) {
    if (!s || s.skipProc) return;
    const hasXlate = Array.isArray(s.xlate) && s.xlate.length >= 12;
    const hasSys = typeof s.sysUs === 'number' || typeof s.sysCalls === 'number';
    if (!hasXlate && !hasSys) return;
    const hasGen = typeof s.execGen === 'number';
    const gen = hasGen ? (s.execGen >>> 0) : null;
    const bx = Array.isArray(s.procBase?.xlate) && s.procBase.xlate.length >= 12 ? s.procBase.xlate : null;
    const hasBase = Boolean(bx || typeof s.procBase?.sysUs === 'number' || typeof s.procBase?.sysCalls === 'number');
    let rec = this.#procAudit.get(proc);
    if (!rec) {
      rec = {
        execGen: gen,
        baseSet: hasBase,
        xlateLast: bx ? bx.slice(0, 12) : new Array(12).fill(0),
        xlateBase: bx ? bx.slice(0, 12) : new Array(12).fill(0),
        xlateAccum: new Array(12).fill(0),
        sysUsLast: s.procBase?.sysUs ?? 0,
        sysUsBase: s.procBase?.sysUs ?? 0,
        sysUsAccum: 0,
        sysCallsLast: s.procBase?.sysCalls ?? 0,
        sysCallsBase: s.procBase?.sysCalls ?? 0,
        sysCallsAccum: 0,
      };
      this.#procAudit.set(proc, rec);
    } else if (!rec.baseSet && hasBase) {
      // Allow a delayed main-Worker fork baseline to initialize an existing
      // record if a sibling thread reported first (always applies to gen 0).
      if (rec.execGen === null || rec.execGen === 0) {
        if (bx) {
          for (let i = 0; i < 12; i++) {
            rec.xlateBase[i] = bx[i];
            if (rec.xlateLast[i] < bx[i]) rec.xlateLast[i] = bx[i];
          }
        }
        if (typeof s.procBase?.sysUs === 'number') {
          rec.sysUsBase = s.procBase.sysUs;
          if (rec.sysUsLast < rec.sysUsBase) rec.sysUsLast = rec.sysUsBase;
        }
        if (typeof s.procBase?.sysCalls === 'number') {
          rec.sysCallsBase = s.procBase.sysCalls;
          if (rec.sysCallsLast < rec.sysCallsBase) rec.sysCallsLast = rec.sysCallsBase;
        }
      }
      rec.baseSet = true;
    }

    if (hasGen) {
      if (rec.execGen === null) {
        rec.execGen = gen;
      } else if (gen < rec.execGen) {
        // Stale delayed report from an earlier execve generation.
        return;
      } else if (gen > rec.execGen) {
        // Genuine execve generation advance: fold prior generation delta.
        for (let i = 0; i < 12; i++) {
          rec.xlateAccum[i] += Math.max(0, rec.xlateLast[i] - rec.xlateBase[i]);
          rec.xlateLast[i] = 0;
          rec.xlateBase[i] = 0;
        }
        rec.sysUsAccum += Math.max(0, rec.sysUsLast - rec.sysUsBase);
        rec.sysUsLast = 0;
        rec.sysUsBase = 0;
        rec.sysCallsAccum += Math.max(0, rec.sysCallsLast - rec.sysCallsBase);
        rec.sysCallsLast = 0;
        rec.sysCallsBase = 0;
        rec.execGen = gen;
        rec.baseSet = true;
      }
      // Within the same execution generation, sibling reports may arrive out of
      // order; maintain monotonic high-water marks so reordering never inflates.
      if (hasXlate) {
        for (let i = 0; i < 12; i++) {
          const v = Number(s.xlate[i]) || 0;
          if (v > rec.xlateLast[i]) rec.xlateLast[i] = v;
        }
      }
      if (typeof s.sysUs === 'number' && s.sysUs > rec.sysUsLast) {
        rec.sysUsLast = s.sysUs;
      }
      if (typeof s.sysCalls === 'number' && s.sysCalls > rec.sysCallsLast) {
        rec.sysCallsLast = s.sysCalls;
      }
      return;
    }

    // Fallback when `execGen` is absent (synthetic callers): treat drops from
    // non-sibling reports as resets, while taking high-water max for siblings.
    const isSibling = (s.tid ?? 0) > 0;
    if (hasXlate) {
      for (let i = 0; i < 12; i++) {
        const v = Number(s.xlate[i]) || 0;
        if (v < rec.xlateLast[i]) {
          if (isSibling) continue;
          rec.xlateAccum[i] += Math.max(0, rec.xlateLast[i] - rec.xlateBase[i]);
          rec.xlateBase[i] = 0;
        }
        rec.xlateLast[i] = v;
      }
    }
    if (typeof s.sysUs === 'number') {
      const v = s.sysUs;
      if (v < rec.sysUsLast) {
        if (!isSibling) {
          rec.sysUsAccum += Math.max(0, rec.sysUsLast - rec.sysUsBase);
          rec.sysUsBase = 0;
          rec.sysUsLast = v;
        }
      } else {
        rec.sysUsLast = v;
      }
    }
    if (typeof s.sysCalls === 'number') {
      const v = s.sysCalls;
      if (v < rec.sysCallsLast) {
        if (!isSibling) {
          rec.sysCallsAccum += Math.max(0, rec.sysCallsLast - rec.sysCallsBase);
          rec.sysCallsBase = 0;
          rec.sysCallsLast = v;
        }
      } else {
        rec.sysCallsLast = v;
      }
    }
  }

  #recordAudit(pid, w, s) {
    if (!w || !s || typeof s !== 'object') return;
    this.#workerAudit.set(w, { key: String(pid), stats: s });
    this.#updateProcAudit(String(pid).split(':')[0], s);
  }

  #departAudit(w, pid = null, finalStats = null) {
    if (!w) return;
    const prev = this.#workerAudit.get(w);
    this.#workerAudit.delete(w);
    const s = finalStats ?? prev?.stats ?? null;
    const keyStr = pid !== null && pid !== undefined ? String(pid) : prev?.key;
    if (finalStats && keyStr) {
      this.#updateProcAudit(keyStr.split(':')[0], finalStats);
    }
    if (!s) return;
    const d = this.#departedWorkerAudit;
    d.workers++;
    d.compiles += s.compiles ?? 0;
    d.unitHits += s.unitHits ?? 0;
    d.evicted += s.evicted ?? 0;
    d.restored += s.restored ?? 0;
    d.coldRefills += s.coldRefills ?? 0;
    d.fillMs += s.fillMs ?? 0;
    d.iComp += s.iComp ?? 0;
    d.iInst += s.iInst ?? 0;
    d.iGrow += s.iGrow ?? 0;
    d.unitRelaySkipped += s.unitRelaySkipped ?? 0;
    if (Array.isArray(s.unitHistC)) {
      for (let i = 0; i < 4; i++) d.unitHistC[i] += s.unitHistC[i] ?? 0;
    }
    if (Array.isArray(s.unitHistB)) {
      for (let i = 0; i < 4; i++) d.unitHistB[i] += s.unitHistB[i] ?? 0;
    }
  }

  #departProcAudit(proc) {
    const rec = this.#procAudit.get(proc);
    if (!rec) return;
    this.#procAudit.delete(proc);
    const d = this.#departedProcAudit;
    d.procs++;
    for (let i = 0; i < 12; i++) {
      d.xlate[i] += rec.xlateAccum[i] + Math.max(0, rec.xlateLast[i] - rec.xlateBase[i]);
    }
    d.sysUs += rec.sysUsAccum + Math.max(0, rec.sysUsLast - rec.sysUsBase);
    d.sysCalls += rec.sysCallsAccum + Math.max(0, rec.sysCallsLast - rec.sysCallsBase);
  }

  get memAuditSummary() {
    const agg = {
      reported: 0, mainRep: 0, thrRep: 0, forkedMain: 0,
      compiled: 0, evictable: 0, pureNonEvict: 0, nonPure: 0,
      stashed: 0, evicted: 0, restored: 0,
      lazyInh: 0, lazyInst: 0, shared: 0,
      regCnt: 0, regHeapM: 0, regExtM: 0, blocks: 0,
      compiles: 0, unitHits: 0, withStore: 0,
      coldCnt: 0, coldKiB: 0, coldRefills: 0, fillMs: 0,
      iComp: 0, iInst: 0, iGrow: 0,
      unitRelaySkipped: 0,
    };
    const liveHistC = [0, 0, 0, 0];
    const liveHistB = [0, 0, 0, 0];
    const seenProcs = new Set();
    const byWorker = [];
    const liveWorkers = new Set(this.#workers.values());
    for (const [w, rec] of this.#workerAudit) {
      if (!liveWorkers.has(w)) continue;
      const k = rec.key;
      const s = rec.stats;
      agg.reported++;
      if (s.tid === 0) {
        agg.mainRep++;
        if (s.forked) agg.forkedMain++;
      } else {
        agg.thrRep++;
      }
      agg.compiled += s.compiled;
      agg.evictable += s.evictable;
      agg.pureNonEvict += s.pureNonEvict;
      agg.nonPure += s.nonPure;
      agg.stashed += s.stashed;
      agg.evicted += s.evicted;
      agg.restored += s.restored;
      agg.lazyInh += s.lazyInh;
      agg.lazyInst += s.lazyInst;
      agg.shared += s.shared;
      agg.blocks += s.blocks;
      agg.compiles += s.compiles;
      agg.unitHits += s.unitHits;
      agg.coldCnt += s.coldCnt ?? 0;
      agg.coldKiB += s.coldKiB ?? 0;
      agg.coldRefills += s.coldRefills ?? 0;
      agg.fillMs += s.fillMs ?? 0;
      agg.iComp += s.iComp ?? 0;
      agg.iInst += s.iInst ?? 0;
      agg.iGrow += s.iGrow ?? 0;
      agg.unitRelaySkipped += s.unitRelaySkipped ?? 0;
      if (Array.isArray(s.unitHistC)) {
        for (let i = 0; i < 4; i++) liveHistC[i] += s.unitHistC[i] ?? 0;
      }
      if (Array.isArray(s.unitHistB)) {
        for (let i = 0; i < 4; i++) liveHistB[i] += s.unitHistB[i] ?? 0;
      }
      const proc = String(k).split(':')[0];
      if (!seenProcs.has(proc)) {
        seenProcs.add(proc);
        agg.regCnt += s.regCnt;
        agg.regHeapM += s.regHeapM;
        agg.regExtM += s.regExtM;
        if (s.hasStore) agg.withStore++;
      }
      byWorker.push({ k, ...s });
    }
    const dw = this.#departedWorkerAudit;
    const dp = this.#departedProcAudit;
    const cumXlate = dp.xlate.slice();
    let cumSysUs = dp.sysUs;
    let cumSysCalls = dp.sysCalls;
    for (const rec of this.#procAudit.values()) {
      for (let i = 0; i < 12; i++) {
        cumXlate[i] += rec.xlateAccum[i] + Math.max(0, rec.xlateLast[i] - rec.xlateBase[i]);
      }
      cumSysUs += rec.sysUsAccum + Math.max(0, rec.sysUsLast - rec.sysUsBase);
      cumSysCalls += rec.sysCallsAccum + Math.max(0, rec.sysCallsLast - rec.sysCallsBase);
    }
    const cumHistC = liveHistC.map((v, i) => v + dw.unitHistC[i]);
    const cumHistB = liveHistB.map((v, i) => v + dw.unitHistB[i]);
    const cum = {
      departedWorkers: dw.workers,
      departedProcs: dp.procs,
      liveProcs: this.#procAudit.size,
      compiles: agg.compiles + dw.compiles,
      unitHits: agg.unitHits + dw.unitHits,
      evicted: agg.evicted + dw.evicted,
      restored: agg.restored + dw.restored,
      coldRefills: agg.coldRefills + dw.coldRefills,
      fillMs: agg.fillMs + dw.fillMs,
      iComp: agg.iComp + dw.iComp,
      iInst: agg.iInst + dw.iInst,
      iGrow: agg.iGrow + dw.iGrow,
      xlate: cumXlate,
      sysUs: cumSysUs,
      sysCalls: cumSysCalls,
    };
    const unit = {
      cacheMods: this.#unitModules.size,
      cacheBytes: this.#unitBytes,
      adds: this.#unitAdds,
      reoffers: this.#unitReoffers,
      capEvictions: this.#unitCapEvictions,
      dropDeletes: this.#unitDropDeletes,
      relaySkipped: agg.unitRelaySkipped + dw.unitRelaySkipped,
      histC: cumHistC,
      histB: cumHistB,
    };
    byWorker.sort((a, b) => (b.compiled + b.lazyInh) - (a.compiled + a.lazyInh));
    let procLazyProcs = 0, procLazyEntries = 0, procRefProcs = 0, procRefEntries = 0;
    const uniqLazyMods = new Set();
    for (const rec of this.#procLazy.values()) {
      if (rec.list?.length) {
        procLazyProcs++;
        procLazyEntries += rec.list.length;
        for (const item of rec.list) if (item?.[0]) uniqLazyMods.add(item[0]);
      }
      if (rec.denseRefs) {
        const cnt = new Uint32Array(rec.denseRefs, 0, 1)[0] >>> 0;
        if (cnt > 0) {
          procRefProcs++;
          procRefEntries += cnt;
        }
      }
    }
    const topEv = byWorker
      .filter((w) => (w.evicted ?? 0) > 0)
      .sort((a, b) => (b.evicted - a.evicted) || ((b.fillMs ?? 0) - (a.fillMs ?? 0)))
      .slice(0, 8);
    return {
      ...agg,
      cum,
      unit,
      procLazyProcs,
      procLazyEntries,
      procLazyUniq: uniqLazyMods.size,
      procRefProcs,
      procRefEntries,
      top: byWorker.slice(0, 8),
      topEv,
    };
  }

  /** Registered process `WebAssembly.Memory` VA ranges for Linux `smaps` census. */
  get memRanges() { return this.#memRanges; }
  /** Registered process `moduleStore` VA ranges for Linux `smaps` census. */
  get storeRanges() { return this.#storeRanges; }
  /** Cross-process deduplicated compressed cold store SAB, or null. */
  get sharedColdStore() { return this.#sharedColdStore; }
  /** Counters for `sharedColdStore` (hits, misses, savedBytes, full, usedBytes). */
  get sharedColdStoreStats() {
    return this.#sharedColdStore ? coldStoreStats(this.#sharedColdStore) : null;
  }

  /**
   * Where the global kernel's per-Worker stacks are (`Gex#kernelStacks`'s
   * shape), said by whatever instance of it came first when no process of
   * this host did: a page with no pid 1 of its own. Before this no Worker
   * is given a stack, so none may start.
   */
  useKernelStacks(stacks) {
    if (this.#stacks) return;
    this.#stacks = stacks;
    this.#preattachOne();
  }

  /**
   * Start process `pid` (the global kernel's `k_spawn` made it) on a
   * program, from no parent Worker: the record a posix_spawn child's exec
   * hands its new Worker (`Gex#vforkExecRecord`, run by `#adoptExec`), with
   * the page's own parts. `exec` is the command (vfork.rs
   * `stage_exec_parts`), `fds` its descriptors (`adopt_fds_text` lines, each
   * end already held for `pid`), `opts` its run options with the identity.
   * Resolves with its exit status.
   */
  spawnExec({ pid, exec, fds, cwd = '/', wasmImage = null, opts = {} }) {
    this.#flavourOf.delete(pid);
    const child = {
      pid,
      // Its first thread's registers, at the first context
      // (`gex_abi::ctx_addr(0)`), as a loaded program's are.
      ctx: 0x1000n,
      pc: 0n, sp: 0n, tls: 0n, compat: 0, wasm32: 0n, brk: 0n, windowsSpace: 0,
      image: [], vmaBlob: null, slots: 0, pages: null, shared: null, modules: [],
      opts, exec, wasmImage, fds, cwd, state: new Uint8Array(0), exe: null,
      // (no execve named it: the shim's `gex_page_program`)
      page: true,
    };
    return this.#spawn(pid, { kind: 'adopt', child });
  }

  /** Run a single non-blocking live xcache checkpoint using the orchestrator's
   *  global kernel exports (`kExp`), serialized via `#saveGate`. */
  async xcacheCheckpoint(kExp, { name = this.#extra?.xcache, minBytes = 8 << 20, label = '' } = {}) {
    if (!name || !kExp || !this.#kernel?.memory) return { saved: false, reason: 'disabled', bytes: 0 };
    return xcSaveCheckpoint(kExp, this.#kernel.memory, name, minBytes, this.#saveGate, label);
  }

  /**
   * Run `elf` as pid 1 and resolve with its exit status. Children are stopped
   * when it exits -- a page done with a program is done with its daemons.
   */
  async start({ elf, files = {}, args = [], opts = {}, transfer = [] }) {
    this.#stopped = false;
    watchLibraries();
    // One of the few default lines: what pid 1 runs. Its execs say their own
    // (the shim's `do_exec`).
    const what = [opts.argv0, ...args].filter((a) => typeof a === 'string' && a).join(' ');
    if (logRoutine()) inform(`[gex] pid 1: start ${what.length > 200 ? `${what.slice(0, 200)}...` : what || '(program)'}`);
    const status = await this.#spawn(1, {
      kind: 'run',
      elf,
      files,
      args,
      opts,
      transfer,
    });
    await this.stop();
    return status;
  }

  /** Deliver a line of standard input to pid 1. */
  pushStdin(bytes) {
    this.#first?.postMessage({ kind: 'stdin', bytes });
  }

  /** Say there will be no more input. */
  endStdin() {
    this.#first?.postMessage({ kind: 'eof' });
  }

  /** Tell every process the terminal changed size. */
  resize(rows, cols) {
    for (const w of this.#workers.values()) w.postMessage({ kind: 'winsize', rows, cols });
  }

  /**
   * A session snapshot: every thread of every process stopped where it waits
   * (the snapshot flavour's programs, libgex-snap), the global
   * kernel's memory and each process's memory and module store copied, and
   * the threads let go on (`resume`) or stopped. Each thread is one of this
   * host's Workers; a Worker whose thread does not stop within `timeout` ms
   * (one in a call that is not left so, computing, or not built so) refuses
   * the snapshot, and the threads go on. `{ kernel, memories, stores, meta,
   * stopMs, copyMs }` (or `{ kernel: null, memories, stores, meta, procCount,
   * stopMs, copyMs }` when `stream` writes memories directly while parked), or
   * `{ refused, stopMs }`.
   */
  async snapshot({ timeout = 10000, resume = true, sources = null, onParked = null, stream = null } = {}) {
    if (this.#restored) return { refused: SNAP_RESTORED, stopMs: 0 };
    const st = this.#stacks;
    if (!this.#kernel?.memory || (st && !st.snapWord)) throw new Error('snapshot: no global kernel with a snapshot word');
    if (!st) return { refused: 'kernel not ready', stopMs: 0 };
    if (this.#snapping) return { refused: 'snapshot already in progress', stopMs: 0 };
    if (this.#snapping) return { refused: 'snapshot already in progress', stopMs: 0 };
    // Set `#snapping = true` synchronously first so concurrent snapshots are
    // rejected and no new evicted restores can begin while draining in-flight ones.
    this.#snapping = true;
    try {
      const restoreDeadline = performance.now() + timeout;
      for (;;) {
        const inflightRestores = [];
        for (const p of this.#liveProcs.values()) {
          if (p.state === 'restoring' && p.restorePromise) inflightRestores.push(p.restorePromise);
        }
        if (!inflightRestores.length) break;
        const rem = restoreDeadline - performance.now();
        if (rem <= 0) {
          return { refused: 'timed out waiting for in-flight evicted process restore', stopMs: performance.now() - t0 };
        }
        let timer;
        const done = await Promise.race([
          Promise.allSettled(inflightRestores).then(() => true),
          new Promise((res) => { timer = setTimeout(() => res(false), rem); timer.unref?.(); }),
        ]);
        clearTimeout(timer);
        if (!done) {
          return { refused: 'timed out waiting for in-flight evicted process restore', stopMs: performance.now() - t0 };
        }
      }
      // Spares hold no thread: let go rather than stopped (one waits for its
      // thread in JS, not at the snapshot word). Their processes start new
      // ones as their next threads come, restored ones too (`atThread`).
      const spares = this.#spares.splice(0);
      for (const sp of spares) this.#letSpareGo(sp);
      const t00 = performance.now();
      while (spares.some((sp) => this.#workers.has(sp.ref.key)) && performance.now() - t00 < timeout) await new Promise((r) => setTimeout(r, 10));
      if (this.#pending.size) return { refused: `still starting: ${[...this.#pending.keys()].join(' ')}`, stopMs: 0 };
      const live = () => [...this.#workers.keys()].map(String);
      const parked = new Map();
      const words = new Int32Array(this.#kernel.memory.buffer);
      const wake = () => {
        const base = st.wsAddr >>> 2;
        const skip = new Set();
        for (const r of this.#hibernated.values()) skip.add(r.slot);
        for (let i = 0; i < st.wsCount; i++) {
          if (skip.has(i)) continue;
          Atomics.add(words, base + i, 1);
          Atomics.notify(words, base + i);
        }
      };
      const t0 = performance.now();
      let timer;
      const all = new Promise((res) => {
        this.#snapWait = {
          parked,
          check: () => {
            if (this.#pending.size === 0 && this.#spares.length === 0 && live().every((k) => parked.has(k))) res(true);
          },
        };
        timer = setTimeout(() => res(false), timeout);
      });
      Atomics.store(words, st.snapWord >>> 2, 1);
      wake();
      // Pre-wake every resident hibernated main thread (so it is elected primary
      // rather than a sibling colliding with main's key on restore) and one
      // thread of any resident zero-Worker quiescent process so Phase 2 can scan
      // its memory. Evicted processes already have their captured sparse image
      // and are emitted directly without allocating a `WebAssembly.Memory`.
      const preWakePids = new Set();
      for (const [hk, rec] of [...this.#hibernated]) {
        if (this.#liveProcs.get(rec.proc)?.state === 'evicted') continue;
        if (rec.wasMain) {
          preWakePids.add(rec.proc);
          this.#wakeHibernated(hk, rec, 'snap', true, false);
        }
      }
      for (const [hk, rec] of [...this.#hibernated]) {
        if (preWakePids.has(rec.proc)) continue;
        if (this.#liveProcs.get(rec.proc)?.state === 'evicted') continue;
        const hasLiveOrPend = [...this.#workers.keys()].some((k) => String(k).split(':')[0] === rec.proc && !this.#isAuxWorker(k))
          || [...this.#pending.keys()].some((k) => String(k).split(':')[0] === rec.proc && !this.#isAuxWorker(k));
        if (!hasLiveOrPend) {
          preWakePids.add(rec.proc);
          this.#wakeHibernated(hk, rec, 'snap', true, false);
        }
      }
      this.#snapWait.check();
      const ok = await all;
      // when the session stopped, on the clock every Worker shares
      // (`hostNowNs`): a restored one skips the time since
      const at = snapNow();
      const snapAtMs = Date.now();
      clearTimeout(timer);
      this.#snapWait = null;
      const stopMs = performance.now() - t0;
      const release = () => {
        if (st.extents) for (let i = 0; i < 4; i++) Atomics.store(words, (st.extents >>> 2) + i, 0);
        Atomics.store(words, st.snapWord >>> 2, 0);
        Atomics.notify(words, st.snapWord >>> 2);
        wake();
      };
      if (!ok) {
        release();
        const missing = live().filter((k) => !parked.has(k));
        const pending = [...this.#pending.keys()].map(String);
        const why = [
          missing.length ? `not stopped: ${missing.join(' ')}` : '',
          pending.length ? `still starting: ${pending.join(' ')}` : '',
        ].filter(Boolean).join('; ') || 'timed out';
        return { refused: why, stopMs };
      }
      // Snapshot the actual live Worker set at quiescence so any thread or
      // process spawned mid-stop is included and exited ones are omitted.
      // Re-verify quiescence in case a Worker appeared between `res(true)` and
      // this continuation so we never dereference an unparked entry.
      const want = live();
      if (this.#pending.size > 0 || this.#spares.length > 0 || want.some((k) => !parked.has(k))) {
        release();
        const missing = want.filter((k) => !parked.has(k));
        const pending = [...this.#pending.keys()].map(String);
        const why = [
          missing.length ? `not stopped: ${missing.join(' ')}` : '',
          pending.length ? `still starting: ${pending.join(' ')}` : '',
          this.#spares.length ? `spares active: ${this.#spares.length}` : '',
        ].filter(Boolean).join('; ') || 'quiescence lost';
        return { refused: why, stopMs };
      }
      let settled = false;
      try {
        // Elect one primary thread per live pid (preferring the main Worker
        // `!k.includes(':')`, falling back to any surviving thread if the main
        // thread exited) and one Phase-2 mem64 dirty-run scanner per mem64 pid.
        const electedMain = new Map();
        const scannerKeyOfPid = new Map();
        for (const key of want) {
          const m = parked.get(key);
          if (!m || m.fjitHelper) continue;
          const pid = Number(key.split(':')[0]);
          const isMain = !key.includes(':');
          if (!electedMain.has(pid) || isMain) electedMain.set(pid, key);
          if (m.canScan64 && (!scannerKeyOfPid.has(pid) || isMain)) {
            scannerKeyOfPid.set(pid, key);
          }
        }
        // Refuse if any hibernated thread belongs to a non-evicted process with
        // no live parked Worker (which would drop the process's memory image) or
        // lacks a valid kernel wait slot/word.
        for (const r of this.#hibernated.values()) {
          const isEvicted = this.#liveProcs.get(r.proc)?.state === 'evicted' && !!this.#liveProcs.get(r.proc)?.evictedImage;
          if (!electedMain.has(r.pid) && !isEvicted) {
            settled = true;
            release();
            return { refused: `hibernated thread ${r.key} has no live parked worker for pid ${r.pid}`, stopMs };
          }
          if (!(r.slot > 0) || !(r.waitWord > 0)) {
            settled = true;
            release();
            return { refused: `hibernated thread ${r.key} has invalid wait slot ${r.slot}`, stopMs };
          }
        }
        // Phase 2: while every thread of every process is parked and quiescent,
        // ask each mem64 process's elected Worker to report its dirty ranges via
        // `gex_image_runs64` so `snapTake` never touches clean high-arena pages.
        const scanners = [...scannerKeyOfPid.values()];
        const scanRuns = new Map();
        if (scanners.length) {
          if (this.#snapScanTable) {
            const maxPairs = (this.#snapScanTable.length - 1) >>> 1;
            const n = Math.min(scanners.length, maxPairs);
            for (let i = 0; i < n; i++) {
              const k = scanners[i], m = parked.get(k);
              const pid = Number(k.split(':')[0]);
              Atomics.store(this.#snapScanTable, 1 + i * 2, (m.pid || pid) | 0);
              Atomics.store(this.#snapScanTable, 2 + i * 2, (m.tid ?? 0) | 0);
            }
            Atomics.store(this.#snapScanTable, 0, n);
          }
          let scanTimer;
          const scanOk = await new Promise((res) => {
            this.#snapRunsWait = {
              runs: scanRuns,
              check: () => { if (scanners.every((k) => scanRuns.has(k))) res(true); },
            };
            scanTimer = setTimeout(() => res(false), timeout);
            Atomics.store(words, st.snapWord >>> 2, 2);
            Atomics.notify(words, st.snapWord >>> 2);
            this.#snapRunsWait.check();
          });
          clearTimeout(scanTimer);
          this.#snapRunsWait = null;
          if (this.#snapScanTable) Atomics.store(this.#snapScanTable, 0, 0);
          if (!scanOk) {
            settled = true;
            release();
            return { refused: `dirty-run scan timed out: ${scanners.filter((k) => !scanRuns.has(k)).join(' ')}`, stopMs };
          }
        }
        // The kernel's pages that still hold a source's bytes (the page's
        // bundle, its lazy files' chunks), by reference; the rest copied (or
        // streamed directly from parked shared memory when `stream` is set).
        const kb = this.#kernel.memory.buffer;
        const byRef = snapRefs(kb, snapExtents(kb, st.extents), sources);
        const zeroRanges = [[st.snapWord, 4]];
        if (st.extents) zeroRanges.push([st.extents, 16]);
        zeroRanges.sort((a, b) => a[0] - b[0]);
        let kernel = null;
        if (stream) {
          const { length, spans } = snapScan(kb, byRef.skip);
          await stream.onKernel(kb, length, spans, byRef.refs, byRef.sources, zeroRanges);
        } else {
          kernel = snapTake(kb, byRef.skip);
          kernel.refs = byRef.refs;
          kernel.sources = byRef.sources;
          for (const [at, bytes] of kernel.runs) {
            const dv = new DataView(bytes.buffer);
            if (st.snapWord >= at && st.snapWord < at + bytes.length) dv.setInt32(st.snapWord - at, 0, true);
            if (st.extents) for (let i = 0; i < 16; i += 4) if (st.extents + i >= at && st.extents + i < at + bytes.length) dv.setInt32(st.extents + i - at, 0, true);
          }
        }
        const seenPids = new Set();
        const memories = new Map(), stores = new Map(), maxPages = {}, procMem64 = {};
        const threads = [];
        for (const key of want) {
          const m = parked.get(key);
          if (m.fjitHelper) continue;
          const pid = Number(key.split(':')[0]);
          if (!seenPids.has(pid)) {
            seenPids.add(pid);
            const sk = scannerKeyOfPid.get(pid);
            const dirty = sk ? (scanRuns.get(sk) ?? null) : null;
            if (stream) {
              const { length, spans } = snapScan(m.memory.buffer, null, dirty);
              await stream.onMemory(pid, m.memory.buffer, length, spans);
            } else {
              memories.set(pid, snapTake(m.memory.buffer, null, dirty));
            }
            maxPages[pid] = m.maxPages;
            procMem64[pid] = m.mem64 ?? this.#mem64(pid);
            if (m.moduleStore) {
              const rawUsed = Number(Atomics.load(new BigInt64Array(m.moduleStore, 0, 1), 0));
              const used = Math.max(0, Math.min(rawUsed, m.moduleStore.byteLength));
              if (stream) {
                await stream.onStore(pid, m.moduleStore, used);
              } else {
                stores.set(pid, new Uint8Array(m.moduleStore, 0, used).slice());
              }
            }
          }
          threads.push({
            key,
            pid,
            tid: m.tid,
            pc: m.entry,
            sp: m.start,
            ctx: m.ctx ?? 0n,
            mode: m.mode ?? 'wasmprog',
            main: key === electedMain.get(pid),
          });
        }
        // Emit evicted processes directly from their captured sparse images
        // without allocating a `WebAssembly.Memory`.
        for (const p of this.#liveProcs.values()) {
          if (p.state !== 'evicted' || !p.evictedImage || seenPids.has(p.pid)) continue;
          seenPids.add(p.pid);
          const img = p.evictedImage;
          if (stream) {
            if (typeof stream.onEvictedMemory !== 'function') {
              throw new Error(`snapshot: stream lacks onEvictedMemory for evicted pid ${p.pid}`);
            }
            await stream.onEvictedMemory(p.pid, img);
          } else {
            memories.set(p.pid, {
              length: img.length,
              runs: img.runs.map(([at, bytes]) => [at, bytes.slice()]),
            });
          }
          maxPages[p.pid] = img.maxPages ?? p.maxPages ?? this.#mem64DefaultMaxPages();
          procMem64[p.pid] = !!p.mem64;
          let ms = null;
          for (const r of this.#hibernated.values()) {
            if (r.proc === p.proc && r.moduleStore) { ms = r.moduleStore; break; }
          }
          if (ms) {
            const rawUsed = Number(Atomics.load(new BigInt64Array(ms, 0, 1), 0));
            const used = Math.max(0, Math.min(rawUsed, ms.byteLength));
            if (stream) await stream.onStore(p.pid, ms, used);
            else stores.set(p.pid, new Uint8Array(ms, 0, used).slice());
          }
        }
        for (const r of this.#hibernated.values()) {
          if (!seenPids.has(r.pid)) continue;
          const isEvicted = this.#liveProcs.get(r.proc)?.state === 'evicted';
          const remDeadlineMs = r.deadlineAt > 0
            ? Math.max(1, Math.ceil(r.deadlineAt - snapAtMs))
            : (r.deadlineMs > 0 ? Math.ceil(r.deadlineMs) : 0);
          threads.push({
            key: r.key,
            pid: r.pid,
            tid: r.tid,
            pc: r.pc,
            sp: 0n,
            ctx: BigInt(r.ctx),
            mode: 'blocked',
            main: false,
            wasMain: !!r.wasMain || undefined,
            evicted: isEvicted || undefined,
            hibernated: true,
            slot: r.slot,
            seq: r.seq,
            queues: Array.from(r.queues ?? []),
            deadlineMs: remDeadlineMs,
            execGen: r.execGen,
            cloneAt: r.cloneAt,
            compat: r.compat,
            mem64: r.mem64,
            park: r.park,
            parkReport: r.parkReport,
            backoff: r.backoff ?? 1,
            woken: !!r.woken,
            wokenCause: r.wokenCause ?? null,
          });
        }
        let savedSharedCold = false;
        if (this.#sharedColdStore) {
          const coldUsed = coldStoreUsedBytes(this.#sharedColdStore);
          if (coldUsed > 0) {
            if (stream) {
              await stream.onStore(0, this.#sharedColdStore, coldUsed);
            } else {
              stores.set(0, new Uint8Array(this.#sharedColdStore, 0, coldUsed).slice());
            }
            savedSharedCold = true;
          }
        }
        const big64 = !!(globalThis.GEX_BIG64 || globalThis.process?.env?.GEX_BIG64 === '1');
        const meta = {
          version: 2,
          mem64: !!this.#extra?.mem64,
          m64Layout: this.#extra?.mem64 ? { big64, maxPages: big64 ? 1048576 : 262144 } : undefined,
          procMem64,
          sharedColdStore: savedSharedCold ? 1 : undefined,
          stacks: { ...st },
          threads,
          maxPages,
          flavourOf: [...this.#flavourOf],
          at,
          // what the references are to (`restore` takes only the same)
          bundle: byRef.refs.length ? sources.id ?? null : null,
          door: this.#door ? { ...this.#door, memory: undefined, module: undefined } : null,
        };
        const copyMs = performance.now() - t0 - stopMs;
        // Capture host-side resources (gfxstream, DMA, PageFs handles, /gexdata)
        // while every Worker is still parked so host and guest state stay atomic.
        if (onParked) await onParked();
        settled = true;
        if (resume) release();
        else this.stop();
        return { kernel, memories, stores, meta, procCount: seenPids.size, stopMs, copyMs };
      } finally {
        if (!settled) {
          if (this.#snapScanTable) Atomics.store(this.#snapScanTable, 0, 0);
          if (resume) release();
          else this.stop();
        }
      }
    } finally {
      this.#snapping = false;
      for (const [k, rec] of [...this.#hibernated]) {
        if (rec.woken) this.#wakeHibernated(k, rec, rec.wokenCause ?? 'notify');
      }
    }
  }
  #snapping = false;
  #snapWait = null;
  #snapRunsWait = null;

  /**
   * Run a session from a snapshot (`snapshot`) in place of `start`: the global
   * kernel's memory as it held it (this host's kernel memory, before any
   * Worker attaches), each process's memory and module store, and every
   * thread in a Worker of its own, entering where its libc's record says
   * (`Gex#snapThread`). A process's first Worker comes up before its others
   * (it frees the snapshot's shim slots). Resolves with pid 1's status;
   * `onRunning(ms)` once every thread's Worker is up.
   */
  /** Whether this session can take a snapshot: not once it is a restored
   *  one (its programs run without the recording's code), so a page shows
   *  no snapshot control then. */
  get snapshotAllowed() { return !this.#restored; }
  #restored = false;
  #spawnRestoredThread(pid, t, memory, moduleStore, tsLen, reset, door, attachTimeoutMs) {
    const key = String(t.main ? pid : t.key);
    const tidNum = t.tid;
    let entry;
    const attached = new Promise((resolve, reject) => {
      const fail = (err) => {
        if (this.#snapUp.get(key) !== entry) return;
        this.#snapUp.delete(key);
        clearTimeout(entry.timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      };
      const timer = setTimeout(
        () => fail(new Error(`restore: ${key} (pid ${pid} tid ${tidNum}) timed out waiting for snap-attached after ${attachTimeoutMs} ms`)),
        attachTimeoutMs,
      );
      timer.unref?.();
      entry = {
        resolve: () => {
          if (this.#snapUp.get(key) !== entry) return;
          this.#snapUp.delete(key);
          clearTimeout(timer);
          resolve();
        },
        reject: fail,
        timer,
      };
      this.#snapUp.set(key, entry);
    });
    attached.catch(() => {});
    const done = this.#spawn(t.main ? pid : t.key, {
      kind: 'thread', tid: tidNum, memory, moduleStore, hostAllocMem: true,
      ctx: BigInt(t.ctx ?? 0n), pc: BigInt(t.pc ?? 0n),
      snap: { pc: t.pc ?? 0n, sp: t.sp ?? 0n, ctx: t.ctx ?? 0n, mode: t.mode ?? 'wasmprog', door },
      snapMain: t.main || undefined, snapThreads: tsLen, snapReset: reset || undefined,
    });
    // Release local strong refs before attaching `.then` callbacks so no
    // long-lived closure retains `memory` or `moduleStore`.
    memory = null;
    moduleStore = null;
    done.then(
      (code) => entry.reject(new Error(`restore: ${key} (pid ${pid} tid ${tidNum}) exited (${code}) before snap-attached`)),
      (err) => entry.reject(new Error(`restore: ${key} (pid ${pid} tid ${tidNum}) failed before snap-attached: ${err?.message ?? err}`)),
    );
    return { attached, done };
  }

  async restore({ kernel, memories, stores = new Map(), meta }, { onRunning, sources = null } = {}) {
    const t0 = performance.now();
    this.#stopped = false;
    this.#restored = true;
    watchLibraries();
    if (!this.#kernel?.memory) throw new Error('restore: no global kernel');
    if (meta.m64Layout) {
      const hostBig64 = !!(globalThis.GEX_BIG64 || globalThis.process?.env?.GEX_BIG64 === '1');
      if (!!meta.m64Layout.big64 !== hostBig64) {
        throw new Error(
          `restore: snapshot m64Layout (big64=${!!meta.m64Layout.big64}, maxPages=${meta.m64Layout.maxPages}) `
          + `does not match this runtime (big64=${hostBig64})`,
        );
      }
    }
    if (kernel.refs?.length && (!sources || (sources.id ?? null) !== meta.bundle)) {
      throw new Error(`restore: the snapshot's pages are by reference to bundle ${meta.bundle}, and this session's is ${sources?.id ?? 'none'}`);
    }
    const km = this.#kernel.memory;
    const grow = Math.ceil((snapLength(kernel) - km.buffer.byteLength) / 65536);
    if (grow > 0) km.grow(grow);
    snapFill(km, kernel, sources);
    // Every restored thread waits, attached, until all are (`snapRelease`).
    const words = new Int32Array(km.buffer), word = meta.stacks.snapWord >>> 2;
    Atomics.store(words, word, 1);
    this.#stacks = meta.stacks;
    // Reserve saved kernel stack slices for hibernated threads synchronously
    // before any Worker is spawned or preattached, so `#nextKernelStack` never
    // hands a hibernated wait-slot slice to a live restored Worker.
    const hibSlots = new Set();
    const maxWorkerSlot = (this.#stacks.count ?? 0) - HELPER_STACK_COUNT;
    const wsCount = this.#stacks.wsCount ?? 2048;
    const wsAddr = this.#stacks.wsAddr >>> 0;
    const usedSlices = new Set(this.#stackOf.values());
    let maxReservedSlot = 0;
    for (const t of meta.threads) {
      if (!t.hibernated) continue;
      const slot = t.slot;
      if (t.main || !Number.isInteger(slot) || slot <= 0 || slot > maxWorkerSlot || slot >= wsCount || slot >= 2048 || !wsAddr || !Array.isArray(t.queues)) {
        throw new Error(`restore: invalid hibernated thread record ${t.key} (slot=${slot})`);
      }
      if (hibSlots.has(slot) || usedSlices.has(slot)) {
        throw new Error(`restore: duplicate or in-use kernel stack slot ${slot} for hibernated thread ${t.key}`);
      }
      hibSlots.add(slot);
      if (slot > maxReservedSlot) maxReservedSlot = slot;
    }
    if (hibSlots.size) {
      if (this.#stacksFree.length) {
        this.#stacksFree = this.#stacksFree.filter((s) => !hibSlots.has(s));
      }
      const inFree = new Set(this.#stacksFree);
      for (let s = this.#stacksTaken + 1; s <= maxReservedSlot; s++) {
        if (!hibSlots.has(s) && !usedSlices.has(s) && !inFree.has(s)) {
          this.#stacksFree.push(s);
          inFree.add(s);
        }
      }
      if (maxReservedSlot > this.#stacksTaken) this.#stacksTaken = maxReservedSlot;
      for (const t of meta.threads) {
        if (t.hibernated) {
          const hk = t.wasMain ? Number(t.pid) : String(t.key);
          this.#stackOf.set(hk, t.slot);
        }
      }
    }
    const hostMem64 = !!this.#extra?.mem64;
    if (meta.procMem64) {
      for (const [p, is64] of Object.entries(meta.procMem64)) {
        const pid = Number(p);
        if (!!is64 !== hostMem64) this.#flavourOf.set(pid, !!is64);
        else this.#flavourOf.delete(pid);
      }
    } else {
      const snapMem64 = !!meta.mem64;
      const saved = new Map(meta.flavourOf ?? []);
      for (const pid of memories.keys()) {
        const is64 = saved.has(pid) ? !!saved.get(pid) : snapMem64;
        if (is64 !== hostMem64) this.#flavourOf.set(pid, is64);
        else this.#flavourOf.delete(pid);
      }
    }
    const hibCount = hibSlots.size;
    if (meta.sharedColdStore) {
      const csb = stores.get(0);
      if (!csb) {
        throw new Error('restore: snapshot requires sharedColdStore (store-0.bin) which is missing');
      }
      this.#sharedColdStore = restoreColdStore(csb, { maxBytes: sharedColdStoreMaxBytes() });
    }
    inform(`[gex] restore: ${meta.threads.length} threads (${meta.threads.length - hibCount} live, ${hibCount} hibernated) of ${memories.size} processes`);
    const byPid = new Map();
    for (const t of meta.threads) {
      if (!byPid.has(t.pid)) byPid.set(t.pid, []);
      byPid.get(t.pid).push(t);
    }
    const attachTimeoutRaw = Number(globalThis.GEX_SNAP_RESTORE_TIMEOUT_MS ?? globalThis.process?.env?.GEX_SNAP_RESTORE_TIMEOUT_MS ?? 120000);
    const attachTimeoutMs = Number.isFinite(attachTimeoutRaw) && attachTimeoutRaw > 0 ? attachTimeoutRaw : 120000;
    let first = null;
    const ups = [];
    const restoredHib = [];
    // The wineserver's process first: its Worker publishes the door
    // (`Gex#snapThread`), which the others' start messages then carry.
    const order = [...byPid].sort(([a], [b]) => (b === meta.door?.pid) - (a === meta.door?.pid));
    // Preflight resident memory64 count against hard cap before mutating host state.
    if (this.#mem64Capped()) {
      let residentM64 = 0;
      for (const [pid, ts] of order) {
        if (this.#mem64(pid) && !(ts.length > 0 && ts.every((t) => t.hibernated))) residentM64++;
      }
      const hard = this.#mem64HardMax();
      if (residentM64 > hard) {
        throw new RangeError(`snapshot requires ${residentM64} resident memory64 processes, exceeding hard cap (${hard})`);
      }
    }
    try {
      for (const [pid, ts] of order) {
        const bytes = memories.get(pid);
        const is64 = this.#mem64(pid);
        const initPages = Math.max(1, Math.ceil(snapLength(bytes) / 65536));
        const rawMax = meta.maxPages?.[pid];
        const defaultM64Pages = this.#mem64DefaultMaxPages();
        const maxPages = Math.max(initPages, rawMax !== undefined ? Number(rawMax) : (is64 ? defaultM64Pages : 65536));
        let moduleStore;
        const sb = stores.get(pid);
        if (sb) {
          const initBytes = Math.max(1 << 20, sb.length);
          for (const max of MODULE_STORE_MAX) {
            if (max < initBytes) continue;
            try {
              moduleStore = new SharedArrayBuffer(initBytes, { maxByteLength: max });
              break;
            } catch {}
          }
          if (!moduleStore) moduleStore = new SharedArrayBuffer(initBytes, { maxByteLength: initBytes });
          if (typeof sb.fillInto === 'function') sb.fillInto(moduleStore);
          else new Uint8Array(moduleStore).set(sb);
        }
        const allHib = is64 && ts.length > 0 && ts.every((t) => t.hibernated);
        if (allHib) {
          // Lazily restore evicted / zero-Worker processes without allocating a
          // `WebAssembly.Memory` up front; `#wakeHibernated` materializes on demand.
          const img = typeof bytes?.fillInto === 'function'
            ? { length: snapLength(bytes), maxPages, fillInto: (m, s) => bytes.fillInto(m, s) }
            : (bytes?.runs
              ? { length: bytes.length, runs: bytes.runs, maxPages }
              : { length: bytes.byteLength, runs: [[0, bytes]], maxPages });
          let evictedBytes = 0;
          if (img.runs) for (const [, b] of img.runs) evictedBytes += b.byteLength;
          this.#liveProcs.set(String(pid), {
            pid: Number(pid),
            proc: String(pid),
            state: 'evicted',
            resolve: () => {},
            reject: () => {},
            pinned: Number(pid) === 1,
            mem64: is64,
            maxPages,
            hostCountsMem: false,
            mem64Counted: false,
            dirtyRuns: null,
            dirtyTainted: false,
            evictedImage: img,
            evictedBytes,
            evictedAt: performance.now(),
          });
          for (const t of ts) {
            const key = t.wasMain ? Number(pid) : String(t.key);
            const rec = {
              key,
              pid: Number(pid),
              proc: String(pid),
              tid: t.tid,
              wasMain: !!t.wasMain,
              ctx: Number(t.ctx ?? 0n),
              pc: BigInt(t.pc ?? 0n),
              slot: t.slot,
              waitWord: wsAddr + 4 * t.slot,
              seq: t.seq | 0,
              queues: Uint32Array.from(t.queues),
              deadlineMs: Number(t.deadlineMs ?? 0),
              deadlineAt: 0,
              execGen: t.execGen ?? 0,
              cloneAt: t.cloneAt,
              procOpts: undefined,
              memory: null,
              ownsMemory: false,
              memoryId: undefined,
              moduleStore,
              compat: t.compat,
              mem64: t.mem64 ?? is64,
              park: t.park,
              parkReport: t.parkReport,
              backoff: t.backoff ?? 1,
              hibAt: performance.now(),
              timer: null,
              woken: !!t.woken,
              wokenCause: t.wokenCause ?? null,
              wokenForce: false,
              wokenSuppress: false,
              fromSnap: false,
              resetClock: true,
              memoryRestored: false,
            };
            this.#hibernated.set(key, rec);
            restoredHib.push(rec);
          }
          continue;
        }
        const memory = wasmMemory(
          is64
            ? { address: 'i64', initial: BigInt(initPages), maximum: BigInt(maxPages), shared: true }
            : { initial: initPages, maximum: maxPages, shared: true },
          is64 ? 'a restored process memory64' : 'a restored process memory',
          this.#kernel?.spare,
        );
        if (is64) {
          this.#mem64Logical++;
        }
        this.#liveProcs.set(String(pid), {
          pid: Number(pid),
          proc: String(pid),
          state: 'resident',
          resolve: () => {},
          reject: () => {},
          pinned: Number(pid) === 1,
          mem64: is64,
          maxPages,
          hostCountsMem: true,
          mem64Counted: is64,
          dirtyRuns: null,
          dirtyTainted: false,
          lastWokeAt: performance.now(),
        });
        snapFill(memory, bytes);
        if (MEMORIES) (globalThis.__gexMemories ??= new Map()).set(pid, memory);
        const main = ts.find((t) => t.main);
        if (!main) throw new Error(`restore: pid ${pid} has no first thread`);
        const m = this.#spawnRestoredThread(pid, main, memory, moduleStore, ts.length, true, pid === meta.door?.pid ? meta.door.area : undefined, attachTimeoutMs);
        if (pid === 1) first = m.done;
        else m.done.catch((e) => console.error(`[gex] restore: pid ${pid}: ${e?.message ?? e}`));
        await m.attached;
        for (const t of ts) {
          if (t === main) continue;
          if (t.hibernated) {
            const key = t.wasMain ? Number(pid) : String(t.key);
            const rec = {
              key,
              pid: Number(pid),
              proc: String(pid),
              tid: t.tid,
              wasMain: !!t.wasMain,
              ctx: Number(t.ctx ?? 0n),
              pc: BigInt(t.pc ?? 0n),
              slot: t.slot,
              waitWord: wsAddr + 4 * t.slot,
              seq: t.seq | 0,
              queues: Uint32Array.from(t.queues),
              deadlineMs: Number(t.deadlineMs ?? 0),
              deadlineAt: 0,
              execGen: t.execGen ?? 0,
              cloneAt: t.cloneAt,
              procOpts: undefined,
              memory,
              ownsMemory: false,
              memoryId: undefined,
              moduleStore,
              compat: t.compat,
              mem64: t.mem64 ?? is64,
              park: t.park,
              parkReport: t.parkReport,
              backoff: t.backoff ?? 1,
              hibAt: performance.now(),
              timer: null,
              woken: !!t.woken,
              wokenCause: t.wokenCause ?? null,
              wokenForce: false,
              wokenSuppress: false,
              fromSnap: true,
              resetClock: false,
              memoryRestored: false,
            };
            this.#hibernated.set(key, rec);
            restoredHib.push(rec);
          } else {
            ups.push(this.#spawnRestoredThread(pid, t, memory, moduleStore, ts.length, false, undefined, attachTimeoutMs).attached);
          }
        }
      }
      if (!first) throw new Error('restore: no pid 1');
      await Promise.all(ups);
    } catch (err) {
      await this.stop();
      throw err;
    }
    // All live Workers attached: advance `monoHeld`, clear the snapshot
    // barrier, and synchronously arm restored hibernated waiters before
    // notifying `onRunning` so clocks and wakeups stay consistent.
    const held = meta.at ? BigInt(snapNow()) - BigInt(meta.at) : 0n;
    if (held > 0n && meta.stacks.monoHeld) Atomics.add(new BigUint64Array(km.buffer), meta.stacks.monoHeld >>> 3, held);
    Atomics.store(words, word, 0);
    Atomics.notify(words, word);
    for (const rec of restoredHib) {
      if (this.#hibernated.get(rec.key) !== rec) continue;
      if (rec.woken) {
        this.#wakeHibernated(rec.key, rec, rec.wokenCause ?? 'immediate');
        continue;
      }
      this.#armHibWake(rec.key, rec.waitWord, rec.seq, rec.deadlineMs, 0);
    }
    restoredHib.length = 0;
    onRunning?.(performance.now() - t0);
    const status = await first;
    await this.stop();
    return status;
  }
  /** A restored thread's Worker is up (`snap-attached`): by key. */
  #snapUp = new Map();

  /** Stop every Worker, whatever it is doing -- once no process is inside a
   *  save of the translation store (xcache.mjs's gate): a Worker ended
   *  during its write loses the save. No save starts once this is called,
   *  so the wait ends. Resolves when they are stopped. */
  stop() {
    const g = this.#saveGate;
    if (g) Atomics.or(g, 0, XC_STOP);
    if (!xcBusy(g)) {
      this.#end();
      return Promise.resolve();
    }
    return (async () => {
      const t0 = performance.now();
      while (xcBusy(g) && performance.now() - t0 < SAVE_WAIT_MS) await xcSleep(5);
      if (xcBusy(g)) console.log(`[gex] xcache: a save still under way after ${SAVE_WAIT_MS / 1000} s; stopping anyway`);
      this.#end();
    })();
  }

  #saveGate;

  #end() {
    this.#stopped = true;
    clearTimeout(this.#recycleTimer);
    this.#recycled.length = 0;
    clearTimeout(this.#evictTimer);
    this.#evictTimer = null;
    this.#pendingEvict.clear();
    for (const req of [...this.#allocWakeQ, ...this.#allocSpawnQ]) {
      req.reject(new Error('ProcessHost stopped'));
    }
    this.#allocWakeQ.length = 0;
    this.#allocSpawnQ.length = 0;
    this.#notifyAllocSlot();
    for (const done of this.#noMemWaiters.values()) done();
    this.#noMemWaiters.clear();
    for (const [k, entry] of [...this.#snapUp]) {
      this.#snapUp.delete(k);
      clearTimeout(entry.timer);
      entry.reject(new Error(`restore: stopped while waiting for ${k} to attach`));
    }
    for (const p of this.#liveProcs.values()) {
      this.#releaseHostMem(p);
      p.evictedImage = null;
    }
    this.#liveProcs.clear();
    this.#purgeHibernated(null);
    for (const [k, w] of this.#workers) {
      this.#departAudit(w, k);
      w.terminate();
    }
    this.#workers.clear();
    for (const proc of [...this.#procAudit.keys()]) this.#departProcAudit(proc);
    for (const { mem, id } of this.#cowPending.values()) {
      try { this.#onMemGone?.(0n, 0n, id, mem); } catch {}
    }
    this.#cowPending.clear();
    for (const r of this.#memRanges.values()) {
      try { this.#onMemGone?.(r.lo, r.hi - r.lo, r.memId ?? 0n, null); } catch {}
    }
    this.#memRanges.clear();
    this.#storeRanges.clear();
    // Including the warm ones nobody claimed.
    for (const w of this.#warm) w.terminate();
    this.#warm = [];
    this.#usdClock?.terminate();
    this.#usdClock = null;
    this.#usdPids.clear();
    // A later `start` saves again (a Worker cut off inside a save left its count).
    if (this.#saveGate) this.#saveGate.fill(0);
  }

  #newWorker() {
    const w = this.#makeWorker();
    const gfxCh = this.#extra?.gfxstreamChannel;
    const vpCh = this.#extra?.vportChannel;
    const pfs = this.#extra?.pageFs;
    if (gfxCh || vpCh || pfs) {
      if (this.#nextGfxOwner >= 0x7fffffff) this.#nextGfxOwner = 1;
      const id = ++this.#nextGfxOwner;
      const lockName = `${this.#ownerLockPrefix}${id}`;
      w[GFX_OWNER] = id;
      let recovered = false;
      const onDead = () => {
        if (recovered) return;
        recovered = true;
        if (gfxCh) recoverGfxLock(gfxCh, id);
        if (vpCh) recoverVportLock(vpCh, id);
        if (pfs) recoverPageFsOwner(pfs, id);
      };
      if (typeof w.on === 'function') {
        w.on('exit', onDead);
      } else if (typeof w.terminate === 'function') {
        // Browser Web Workers have no 'exit' event and may keep executing briefly
        // after terminate(). Wait on the per-Worker Web Lock held by the Worker
        // until the browser tears down the thread, then run recovery once.
        const origTerminate = w.terminate.bind(w);
        w.terminate = () => {
          try { return origTerminate(); } finally {
            if (typeof navigator !== 'undefined' && navigator.locks?.request) {
              navigator.locks.request(lockName, () => { onDead(); }).catch(() => { onDead(); });
            } else {
              onDead();
            }
          }
        };
      }
    }
    return w;
  }

  /**
   * One process in one Worker. `msg` is `run` (load a program) or `adopt` (a
   * forked child, from its parent's fork record).
   */
  #spawn(pid, msg) {
    // When this process was asked for, to measure the gap before it runs.
    this.#asked.set(pid, performance.now());
    return new Promise((resolve, reject) => {
      // A pooled Worker holds the page flavour's runtime and modules: one of
      // the other flavour starts in a Worker of its own.
      const w = this.#foreign(pid) ? this.#newWorker() : this.#takeWorker(msg.kind === 'adopt' && !!msg.child?.exec);
      this.#workers.set(pid, w);
      const isMainKey = !String(pid).includes(':');
      if (isMainKey) {
        const procStr = String(pid);
        const existing = this.#liveProcs.get(procStr);
        if (existing) {
          existing.state = 'resident';
          existing.resolve = resolve;
          existing.reject = reject;
          existing.settled = false;
          existing.dirtyRuns = null;
          existing.dirtyTainted = false;
          existing.lastWokeAt = performance.now();
        } else {
          this.#liveProcs.set(procStr, {
            pid: Number(pid),
            proc: procStr,
            state: 'resident',
            resolve,
            reject,
            settled: false,
            pinned: Number(pid) === 1,
            mem64: this.#mem64(Number(pid)),
            maxPages: this.#mem64(Number(pid)) ? this.#mem64DefaultMaxPages() : 65536,
            hostCountsMem: false,
            mem64Counted: false,
            dirtyRuns: null,
            dirtyTainted: false,
            lastWokeAt: performance.now(),
          });
        }
      }
      workerRan(w, pid);
      if (pid === 1) this.#first = w;
      const onEvent = (e) => this.#onMessage(pid, w, e.data, resolve, reject);
      const onMsg = (m) => this.#onMessage(pid, w, m, resolve, reject);
      w.addEventListener?.('message', onEvent);
      w.on?.('message', onMsg);
      const fail = (e) => {
        workerFailed(pid, 'process', e);
        this.#departAudit(w, pid);
        this.#workers.delete(pid);
        this.#pending.delete(pid);
        if (typeof w.on !== 'function') {
          try { w.terminate?.(); } catch {}
        }
        if (isMainKey) {
          const procStr = String(pid);
          this.#departProcAudit(procStr);
          const pe = this.#liveProcs.get(procStr);
          this.#liveProcs.delete(procStr);
          this.#purgeHibernated(procStr);
          this.#releaseHostMem(pe);
          this.#usdDrop(Number(procStr));
        }
        reject(e instanceof Error ? e : new Error(e?.message ?? String(e)));
      };
      w.addEventListener?.('error', fail);
      w.on?.('error', fail);
      w.addEventListener?.('messageerror', fail);
      w[LISTENING] = { onEvent, onMsg, fail };
      this.#pending.set(pid, { ...msg, pid });
      const kind = msg.kind;
      // The listeners above live as long as the process and share this
      // scope: holding `msg` here kept a fork's whole record (every module
      // its parent had, with their metadata) on this thread for the child's
      // life, and a child's record names its parent's modules too -- some
      // twenty thousand modules on a desktop's page. `#pending` has it until
      // the Worker is ready.
      msg = null;
      // `#pending` pins the whole fork record (image bytes included) until the
      // child reports ready. A child that never starts leaves ~19 MB pinned.
      // See task 145.
      if (this.#extra?.debugExit) {
        let held = 0;
        for (const r of this.#pending.values()) {
          for (const g of r.image ?? []) held += g.bytes?.byteLength ?? 0;
        }
        console.error(
          `[pending] ${this.#pending.size} records holding ${held} bytes`,
        );
      }
      // One line per process, to `debug`: a process that never starts leaves
      // no other trace -- the fork is logged by the parent, the exit by the
      // child. #137.
      narrate(`[host] pid ${pid}: worker taken, ${kind} held for ready`);
      // And now whatever it said while it was still in the pool.
      const held = w[EARLY];
      if (held) {
        delete w[EARLY];
        w.removeEventListener?.('message', held.buf);
        w.off?.('message', held.buf);
        for (const m of held.early) this.#onMessage(pid, w, m, resolve, reject);
      }
    });
  }

  /**
   * A Worker, from the pool if one is warm. Tops up after the take, so the
   * Worker started now serves the next process, not this one.
   */
  #takeWorker(exec = false) {
    // An exec'd child takes the Worker with a runtime made ahead, anything
    // else one without (`#preattach`). Never hand a preattached Worker to a
    // thread or fork: it would drop the preattached linear memory uncollected
    // while parked in Atomics.wait.
    let i = this.#warm.findIndex((x) => (x[STACK_KEY] !== undefined) === exec);
    if (i < 0 && exec && this.#warm.length) i = 0;
    const w = i < 0 ? null : this.#warm.splice(i, 1)[0];
    if (w) this.#warmUsed++;
    const got = w ?? this.#newWorker();
    this.#topUp();
    this.#preattachOne();
    return got;
  }

  /// Start Workers up to the pool size, one per call so a burst of forks does
  /// not spend its first moments making Workers it will not reach. Called on
  /// a take and again when a pooled Worker is ready, so the pool fills one
  /// Worker after another: called on a take alone, a take removed one and
  /// added one, and the pool never held more than one Worker. The second
  /// and third processes of a pipeline (`echo a | cat | cat`) then each
  /// waited about 20 ms for a Worker made at their fork (demo page).
  #topUp() {
    if (this.#warm.length >= this.#warmWanted) return;
    try {
      const w = this.#newWorker();
      this.#pool(w, false);
      this.#warmMade++;
    } catch {
      // Cannot make another Worker: the next `#takeWorker` makes one itself.
    }
  }

  /** Into the pool: a new Worker at the back, a given-back one at the front
   *  (its JS is compiled and warm, so the next process takes it first). */
  #pool(w, givenBack) {
    // Buffer whatever it says before `#spawn` attaches its listener: a
    // pooled Worker announces itself while still sitting in the array, and
    // that message would otherwise be delivered to nobody and dropped. A
    // given-back Worker's last process may still say something on its way
    // out: nothing before its next `ready` is kept.
    const early = [];
    let readied = !givenBack;
    // A given-back Worker is ready again once it has reset.
    w[READY] = false;
    const buf = (e) => {
      const m = e && e.data !== undefined ? e.data : e;
      if (m?.kind === 'ready') readied = true;
      if (!readied) return;
      early.push(m);
      // Listening now (`ready` is posted once its handler is on).
      if (m?.kind === 'ready') {
        w[READY] = true;
        if (!w[POOLED]) this.#poolModules(w);
        if (this.#warm.includes(w)) this.#preattachOne();
      }
      // Still pooled (not taken, the host not stopped): start the next.
      if (m?.kind === 'ready' && !givenBack && this.#warm.includes(w)) this.#topUp();
    };
    w.addEventListener?.('message', buf);
    w.on?.('message', buf);
    w[EARLY] = { early, buf };
    if (givenBack) this.#warm.unshift(w);
    else this.#warm.push(w);
  }

  /**
   * A Worker whose process exited cleanly, back into the pool for the next
   * process rather than ended: a new Worker compiles and warms the runtime's
   * JS on every process's way in and out. The Worker resets its realm
   * (worker.mjs `reset`) and makes a new runtime on a new memory, as a new
   * one does. False when it is not wanted (the pool is full, the Worker has
   * run `REUSE_MAX` processes), and then it is ended as before.
   */
  #giveBack(w) {
    if (this.#mem64Capped() && !!this.#extra?.mem64) return false;
    const n = (w[REUSES] ?? 0) + 1;
    const l = w[LISTENING];
    if (!l || n > REUSE_MAX || this.#warm.length >= this.#warmWanted + GIVEN_BACK_MAX) return false;
    delete w[LISTENING];
    delete w[HAS_UNITS];
    w.removeEventListener?.('message', l.onEvent);
    w.off?.('message', l.onMsg);
    w.removeEventListener?.('error', l.fail);
    w.removeEventListener?.('messageerror', l.fail);
    w.off?.('error', l.fail);
    w[REUSES] = n;
    this.#reused++;
    this.#pool(w, true);
    w.postMessage({ kind: 'reset' });
    return true;
  }
  #reused = 0;

  /// How the pool is doing, for the per-run line.
  get warmStats() {
    return { made: this.#warmMade, used: this.#warmUsed, idle: this.#warm.length, reused: this.#reused };
  }

  /// Send a Worker the closure metadata only -- which library owns which
  /// pages. Sending all compiled modules up front cost 549ms per fork; each
  /// module is fetched later, when a branch lands in it (`#sendLibrary`).
  #streamClosure(w, closure) {
    const metas = (closure ?? []).map((e) => (e instanceof Uint8Array ? e : e.meta));
    // Which program each library images, where it is one: every closure root
    // claims `PIE_BASE`, so this tells `ls`'s pages from `bash`'s.
    const programs = (closure ?? []).map((e) => (e instanceof Uint8Array ? '' : (e.program ?? '')));
    try {
      w.postMessage({ kind: 'closureMeta', metas, programs });
    } catch (e) {
      this.#onOutput(2, `gex: the closure metadata did not reach a worker: ${e.message}\n`, 0);
    }
  }

  /// Hand one compiled closure library to the Worker that asked, fetching and
  /// compiling it now on first ask. A closure entry may arrive with only
  /// metadata and a `url`; the compile is kept and reused by reference.
  async #sendLibrary(w, i) {
    const entry = (this.#extra?.closure ?? [])[i];
    if (!entry) return;
    try {
      if (!(entry instanceof Uint8Array) && !entry.mod && entry.url) {
        entry.fetching ??= (async () => {
          const t0 = performance.now();
          const res = await fetch(entry.url);
          if (!res.ok) throw new Error(`${entry.url}: ${res.status} ${res.statusText}`);
          const bytes = new Uint8Array(await res.arrayBuffer());
          const mod = await WebAssembly.compile(bytes);
          narrate(
            `[gex] closure library ${i}: ${(bytes.length / 1048576).toFixed(1)} MiB `
            + `fetched and compiled in ${Math.round(performance.now() - t0)}ms`,
          );
          return mod;
        })();
        entry.mod = await entry.fetching;
      }
      w.postMessage({
        kind: 'closureModule',
        i,
        mod: entry instanceof Uint8Array ? entry : entry.mod,
      });
    } catch (e) {
      // Loud, not fatal: a missing library costs the guest the translation it
      // would have saved, nothing else.
      console.error(`[gex] closure library ${i} did not reach a worker:`, e);
      this.#onOutput(2, `gex: closure library ${i} did not reach a worker: ${e.message}\n`, 0);
    }
  }

  #nextKernelStack(key) {
    if (!this.#stacks) return undefined;
    const reuse = this.#stacksFree.pop();
    if (reuse !== undefined) {
      this.#stackOf.set(key, reuse);
      return this.#stacks.area + reuse * this.#stacks.size;
    }
    // Slice 0 belongs to nobody: the first Worker uses the linked-in stack.
    const n = ++this.#stacksTaken;
    this.#stackOf.set(key, n);
    // The top slices are the page helpers' that take a stack of their own,
    // one each (lazy-fetch.mjs `HELPER_STACKS`: tty.mjs, hostx.js,
    // persist-worker.js, fs-opened-worker.js). Slice n's stack is the one
    // below the top `area + n * size`, so the highest a Worker may have is
    // the one under the lowest helper's.
    if (n > this.#stacks.count - HELPER_STACK_COUNT) {
      throw new Error(
        `the global kernel has ${this.#stacks.count} stacks and this is Worker ${n + 1}. ` +
          'Raise STACK_COUNT in hosts/kernel.',
      );
    }
    return this.#stacks.area + n * this.#stacks.size;
  }

  /**
   * A kernel stack slice for something that is not a guest Worker but calls
   * into the global kernel from a realm of its own (a page's drop Worker,
   * `runtime/src/host/drop.js`). Undefined until the first Worker has said
   * where the stacks are. Give it back with `releaseKernelStack(key)`.
   */
  takeKernelStack(key) {
    return this.#nextKernelStack(`ext:${key}`);
  }

  releaseKernelStack(key) {
    const slice = this.#stackOf.get(`ext:${key}`);
    if (slice === undefined) return;
    this.#stackOf.delete(`ext:${key}`);
    this.#stacksFree.push(slice);
  }

  /** Whether the Worker `key` is inside a wineserver door call: it holds
   *  the door lock. */
  #inDoor(key) {
    const d = this.#door;
    if (!d) return false;
    const i32 = new Int32Array(d.memory.buffer);
    const a = d.area >> 2;
    const parts = String(key).split(':');
    return Atomics.load(i32, a) !== 0 && i32[a + 30] === Number(parts[0]) && i32[a + 29] === Number(parts[parts.length - 1]);
  }

  /** A Worker has ended: stop it, and put its kernel stack back. `reuse`:
   *  its process exited cleanly, and it may go back to the pool instead. */
  #release(key, w, reuse = false, procExiting = false) {
    // Not inside a door call: a Worker stopped there would leave the door
    // lock held and the server's pump waiting for it forever (a process the
    // server kills from inside its own request, as `terminate_process`
    // does). It finishes the call first; the guest it then goes back to
    // runs a moment longer, as a signal's target does.
    if (this.#inDoor(key)) {
      const t0 = Date.now();
      if (globalThis.GEX_DOOR_STATS || globalThis.process?.env?.GEX_DOOR_STATS) console.error(`[host] ${key}: ended inside a wineserver door call; stopped when it leaves`);
      const again = () => {
        if (this.#inDoor(key) && Date.now() - t0 < 10000) { setTimeout(again, 1); return; }
        if (this.#inDoor(key)) {
          // Stopped inside a door call: its handler is cut off midway, so
          // the server is poisoned (area +124) and the lock given up; the
          // pump takes it, sees the poison and ends the server, as when
          // wineserver dies.
          const i32 = new Int32Array(this.#door.memory.buffer);
          const a = this.#door.area >> 2;
          console.error(`[host] ${key}: still inside a wineserver door call after 10 s; stopped, and the server is poisoned`);
          Atomics.store(i32, a + 31, i32[a + 29] || -1);
          Atomics.store(i32, a, 0);
          Atomics.notify(i32, a);
        }
        this.#releaseNow(key, w, false, procExiting);
      };
      setTimeout(again, 1);
      return;
    }
    this.#releaseNow(key, w, reuse, procExiting);
  }

  /** Start thread Worker `key` of process `pid` from its start record
   *  `rec`, sent when the Worker is ready. Its messages are delivered under
   *  the returned `ref.key`, which a spare's thread renames. */
  #threadWorker(pid, key, rec) {
    // From the warm pool, as a process's: a fresh Worker was ~100 ms of
    // script load and shim instantiation before the thread could start,
    // and a starting Wine process makes its threads one after another
    // (61 of them before one program's first window, 13.5 s in all).
    const w2 = this.#foreign(pid) ? this.#newWorker() : this.#takeWorker();
    this.#workers.set(key, w2);
    workerRan(w2, key);
    // Keyed by the thread, so its end stops the right Worker and frees the
    // right kernel stack.
    const ref = { key };
    this.#refOf.set(w2, ref);
    const isHibMain = !!rec.hibMain;
    const procStr = String(pid);
    const procEntry = this.#liveProcs.get(procStr);
    if (procEntry && !String(key).includes(':spare') && !String(key).includes(':fjit')) {
      procEntry.dirtyRuns = null;
      procEntry.dirtyTainted = false;
      procEntry.lastWokeAt = performance.now();
    }
    const onRes = isHibMain && procEntry ? procEntry.resolve : () => {};
    const onRej = isHibMain && procEntry ? procEntry.reject : () => {};
    const deliver = (mm) => this.#onMessage(ref.key, w2, mm, onRes, onRej);
    w2.addEventListener?.('message', (e) => deliver(e.data));
    w2.on?.('message', deliver);
    // A thread that throws, said out loud: a thread Worker had no `error`
    // listener, so an exception was swallowed and read as a hang.
    // Captures only primitives (`isHibMain`, `procStr`), never `rec` or `rec.memory`.
    const threadFailed = (e) => {
      workerFailed(pid, `thread ${ref.key}`, e);
      this.#departAudit(w2, ref.key);
      this.#workers.delete(ref.key);
      this.#pending.delete(ref.key);
      if (typeof w2.on !== 'function') {
        try { w2.terminate?.(); } catch {}
      }
      this.#onOutput(2, `gex: thread ${ref.key} failed: ${e?.message ?? String(e)}\n`, pid);
      crashed(`thread ${ref.key}: ${e?.message ?? String(e)}`);
      if (isHibMain) {
        this.#departProcAudit(procStr);
        const pe = this.#liveProcs.get(procStr);
        this.#liveProcs.delete(procStr);
        this.#purgeHibernated(procStr);
        this.#releaseHostMem(pe);
        this.#usdDrop(Number(procStr));
        onRej(e instanceof Error ? e : new Error(e?.message ?? String(e)));
      }
    };
    w2.addEventListener?.('error', threadFailed);
    w2.addEventListener?.('messageerror', threadFailed);
    w2.on?.('error', threadFailed);
    // Sent from the `ready` case, which finds it here.
    this.#pending.set(key, rec);
    // A pooled Worker's 'ready' came while it sat in the pool: deliver it
    // now that `#pending` names this thread.
    const held = w2[EARLY];
    if (held) {
      delete w2[EARLY];
      w2.removeEventListener?.('message', held.buf);
      w2.off?.('message', held.buf);
      for (const mm of held.early) deliver(mm);
    }
    return { w: w2, ref };
  }

  /** A Worker for process `proc`'s next thread, started on what the process
   *  offered (`threadSpare`): it instantiates the process's modules and
   *  waits (`Gex#adoptThread`). The page's oldest spare goes past SPARE_MAX. */
  #startSpare(proc) {
    if (this.#snapping) return;
    const rec = this.#spareRec.get(proc);
    if (!rec) return;
    const key = `${proc}:spare${++this.#spareSeq}`;
    const { w, ref } = this.#threadWorker(proc, key, {
      kind: 'thread',
      spare: true,
      memory: rec.memory,
      moduleStore: rec.moduleStore,
      compat: rec.compat,
      procOpts: rec.procOpts,
      park: !(SP_CODE && single.on),
    });
    const sp = { proc, key, w, ref, gen: rec.execGen };
    this.#spares.push(sp);
    this.#spareIdle(sp);
    if (logNamed('spare')) console.warn(`[spare] ${key}: started (${this.#spares.length} waiting on the page)`);
    while (this.#spares.length > SPARE_MAX) this.#letSpareGo(this.#spares.shift());
  }

  /** Process `proc` has started a thread, `before` before it: from its
   *  second thread on it keeps a spare, and once it starts two within
   *  SPARE_RATE_MS (a burst) SPARES_PER_PROC of them, all started at once,
   *  since a spare takes longer to come up than a burst's next start; parked
   *  Workers counted. */
  #topUpSpares(proc, before) {
    const now = Date.now();
    const starts = (this.#startsOf.get(proc) ?? []).filter((t) => now - t < SPARE_RATE_MS);
    starts.push(now);
    this.#startsOf.set(proc, starts);
    if (before < 1) return;
    const want = starts.length >= 2 ? SPARES_PER_PROC : 1;
    let have = this.#spares.filter((x) => x.proc === proc).length;
    for (; have < want && this.#spareRec.has(proc); have++) this.#startSpare(proc);
  }

  /** Spare `sp` let go when SPARE_IDLE_MS passes without a thread for it. */
  #spareIdle(sp) {
    const { key } = sp;
    const idle = setTimeout(() => {
      const i = this.#spares.indexOf(sp);
      if (i < 0) return;
      this.#spares.splice(i, 1);
      if (logNamed('spare')) console.warn(`[spare] ${key}: let go, no thread in ${SPARE_IDLE_MS / 1000} s`);
      this.#letSpareGo(sp);
    }, SPARE_IDLE_MS);
    // Not what keeps a host's event loop alive.
    idle.unref?.();
  }

  /** Thread Worker `key` of process `proc`, its thread ended (`park`):
   *  kept as the process's spare, under a spare's key, for its next thread
   *  of program `gen` (the Worker's, which `#takeSpare` checks). A process
   *  need not have offered spares: a Wine process, whose modules are not a
   *  wasm32 program's, never does. False when it is not kept (the process
   *  has another program now, PARKED_MAX of its Workers wait already, or
   *  this one has run REUSE_MAX threads): it is let go and ends as before. */
  #park(proc, key, w, gen) {
    if (this.#snapping) return false;
    const rec = this.#spareRec.get(proc);
    const ref = this.#refOf.get(w);
    const ran = (w[THREADS_RUN] ?? 1) + 1;
    const no = !ref ? 'no ref' : rec && rec.execGen !== gen ? 'another program' : this.#foreign(proc) ? 'other flavour'
      : this.#inDoor(key) ? 'in a door call' : ran > REUSE_MAX ? 'REUSE_MAX threads run'
      : this.#spares.filter((x) => x.proc === proc && x.parked).length >= PARKED_MAX ? 'PARKED_MAX waiting' : '';
    if (no) {
      if (logNamed('spare')) console.warn(`[spare] ${key}: ended, its Worker not kept (${no})`);
      return false;
    }
    w[THREADS_RUN] = ran;
    const spareKey = `${proc}:spare${++this.#spareSeq}`;
    this.#workers.delete(key);
    const auditRec = this.#workerAudit.get(w);
    if (auditRec) auditRec.key = spareKey;
    this.#workers.set(spareKey, w);
    workerRan(w, spareKey);
    const slice = this.#stackOf.get(key);
    if (slice !== undefined) {
      this.#stackOf.delete(key);
      this.#stackOf.set(spareKey, slice);
    }
    ref.key = spareKey;
    const sp = { proc, key: spareKey, w, ref, gen, parked: true };
    this.#spares.push(sp);
    this.#spareIdle(sp);
    if (logNamed('spare')) console.warn(`[spare] ${spareKey}: ${key} ended, waits for the next thread (${this.#spares.length} waiting on the page)`);
    while (this.#spares.length > SPARE_MAX) this.#letSpareGo(this.#spares.shift());
    return true;
  }

  /** Process `proc`'s spare for a thread of its program `gen`, taken; null
   *  with none (one caught up with an earlier program is let go). */
  #takeSpare(proc, gen) {
    // A ready one first: a parked Worker, or a spare caught up and waiting
    // (`spareWaiting`); then one still catching up; then one still starting.
    let i = this.#spares.findIndex((x) => x.proc === proc && (x.parked || x.waiting));
    if (i < 0) i = this.#spares.findIndex((x) => x.proc === proc && !this.#pending.has(x.ref.key));
    if (i < 0) i = this.#spares.findIndex((x) => x.proc === proc);
    if (i < 0) return null;
    const [sp] = this.#spares.splice(i, 1);
    if (gen === sp.gen) return sp;
    this.#letSpareGo(sp);
    this.#dropSpares(proc);
    return null;
  }

  /** Let a spare go: it gives back what it took of its process and ends,
   *  its exit releasing it (or now, if it never started). */
  #letSpareGo(sp) {
    if (this.#pending.has(sp.ref.key)) {
      this.#pending.delete(sp.ref.key);
      this.#releaseNow(sp.ref.key, sp.w);
      return;
    }
    sp.w.postMessage({ kind: 'spareGo', thread: null });
  }

  /** Process `proc`'s spares and their record, let go. */
  #dropSpares(proc) {
    this.#spareRec.delete(proc);
    this.#threadsOf.delete(proc);
    this.#startsOf.delete(proc);
    const mine = this.#spares.filter((x) => x.proc === proc);
    if (!mine.length) return;
    this.#spares = this.#spares.filter((x) => x.proc !== proc);
    for (const sp of mine) this.#letSpareGo(sp);
  }

  #releaseNow(key, w, reuse = false, procExiting = false) {
    this.#departAudit(w, key);
    this.#workers.delete(key);
    this.#snapWait?.parked.delete(String(key));
    // A spare that ended without a thread (let go, or its start failed).
    const at = this.#spares.findIndex((x) => x.w === w);
    if (at >= 0) this.#spares.splice(at, 1);
    // The last Worker of a process gone: drop its shared-module cache so a long
    // page does not accumulate every process's compiled modules forever.
    const proc = String(key).split(':')[0];
    // Only spares left: the process has ended (or gone on in another Worker
    // as another program), and they end with it, unasked -- its memory goes.
    const left = [...this.#workers.keys()].filter((k) => String(k).split(':')[0] === proc);
    const hasHib = [...this.#hibernated.values()].some((r) => r.proc === proc);
    if (left.length && left.every((k) => this.#isAuxWorker(k))) {
      if (hasHib && !procExiting) {
        // Process is alive with hibernated threads: let spares go cleanly via
        // `#letSpareGo` (never hard-terminate while they hold shim slots).
        this.#dropSpares(proc);
      } else {
        this.#spareRec.delete(proc);
        this.#procLazy.delete(proc);
        this.#threadsOf.delete(proc);
        this.#startsOf.delete(proc);
        for (const sp of this.#spares.filter((x) => x.proc === proc)) {
          this.#departAudit(sp.w, sp.ref.key);
          this.#workers.delete(sp.ref.key);
          this.#pending.delete(sp.ref.key);
          const s2 = this.#stackOf.get(sp.ref.key);
          if (s2 !== undefined) {
            this.#stackOf.delete(sp.ref.key);
            this.#stacksFree.push(s2);
          }
          sp.w.terminate();
        }
        this.#spares = this.#spares.filter((x) => x.proc !== proc);
        for (const fk of left.filter((k) => String(k).includes(':fjit'))) {
          const fw = this.#workers.get(fk);
          this.#departAudit(fw, fk);
          this.#workers.delete(fk);
          this.#pending.delete(fk);
          const s2 = this.#stackOf.get(fk);
          if (s2 !== undefined) {
            this.#stackOf.delete(fk);
            this.#stacksFree.push(s2);
          }
          fw?.terminate();
        }
        left.length = 0;
      }
    }
    const nonAuxLeft = left.filter((k) => !this.#isAuxWorker(k));
    const wasAux = this.#isAuxWorker(key);
    let procDead = !nonAuxLeft.length;
    if (!wasAux && !procExiting) {
      // A real guest Worker exited without hibernating: any earlier thread's
      // `dirtyRuns` may now be stale until a future Worker hibernates and scans.
      const pe = this.#liveProcs.get(proc);
      if (pe) pe.dirtyTainted = true;
    }
    if (procDead && !procExiting && hasHib) {
      if (this.#allowZeroWorker(proc)) {
        const p = this.#liveProcs.get(proc);
        if (p && p.state !== 'evicted' && p.state !== 'restoring') {
          p.state = 'quiescent';
          p.quiescentAt = performance.now();
        }
        procDead = false;
      } else {
        // Main thread exited (`pthread_exit` / `threadGone`) while sibling
        // threads remain hibernated: wake one hibernated sibling so the process
        // keeps a live Worker instead of tearing down its records.
        for (const [hk, hrec] of this.#hibernated) {
          if (hrec.proc === proc) {
            this.#wakeHibernated(hk, hrec, 'notify', true, true);
            procDead = false;
            break;
          }
        }
      }
    }
    if (procDead) {
      this.#departProcAudit(proc);
      const deadProc = this.#liveProcs.get(proc);
      this.#liveProcs.delete(proc);
      this.#purgeHibernated(proc);
      this.#usdDrop(Number(proc));
      this.#releaseHostMem(deadProc);
      const mr = this.#memRanges.get(Number(proc));
      if (mr) {
        this.#memRanges.delete(Number(proc));
        try { this.#onMemGone?.(mr.lo, mr.hi - mr.lo, mr.memId ?? 0n, null); } catch {}
      }
      this.#storeRanges.delete(Number(proc));
      this.#moduleCache.delete(proc);
      this.#procLazy.delete(proc);
      // Drop the spare record (which holds a strong ref to the process's
      // WebAssembly.Memory and moduleStore) even when no spare Worker is left
      // alive for `proc` (e.g. spares timed out after SPARE_IDLE_MS); otherwise
      // every exited multi-threaded process leaks its full linear memory.
      this.#spareRec.delete(proc);
      this.#threadsOf.delete(proc);
      this.#startsOf.delete(proc);
      this.#asked.delete(Number(proc));
      this.#asked.delete(proc);
    }
    const slice = this.#stackOf.get(key);
    if (slice !== undefined) {
      this.#stackOf.delete(key);
      this.#stacksFree.push(slice);
    }
    // Not the other flavour's: the pool is the page flavour's (`#other`).
    const reused = reuse && !this.#foreign(key) && !(this.#mem64Capped() && this.#mem64(Number(proc))) && this.#giveBack(w);
    if (procDead) this.#flavourOf.delete(Number(proc));
    if (!reused) w.terminate();
    this.#snapWait?.check();
    if (!procDead && !nonAuxLeft.length && hasHib) {
      this.#notifyAllocSlot();
      this.#maybeEvictSoft();
    }
    // Periodically collect on the main thread so dead WebAssembly.Memorys and
    // NativeModules dropped above are reclaimed promptly.
    if (procDead && (++this.#endedCount & 7) === 0) globalThis.gc?.();
  }

  #endedCount = 0;

  /** Keep an exited process's zeroed memory for a fork child, dropping the
   *  oldest past RECYCLE_COUNT or RECYCLE_BYTES, and all of them once
   *  RECYCLE_KEEP_MS passes with no exit. */
  #keepMemory(mem) {
    if (this.#mem64Capped()) return;
    this.#recycled.push(mem);
    clearTimeout(this.#recycleTimer);
    this.#recycleTimer = setTimeout(() => {
      narrate(`[host] ${this.#recycled.length} kept memories let go: no exit in ${RECYCLE_KEEP_MS / 1000} s`);
      this.#recycled.length = 0;
      this.#recycleTimer = null;
    }, RECYCLE_KEEP_MS);
    // Node: not a reason to stay up.
    this.#recycleTimer.unref?.();
    let bytes = this.#recycled.reduce((n, x) => n + x.buffer.byteLength, 0);
    while (this.#recycled.length > RECYCLE_COUNT || (this.#recycled.length > 1 && bytes > RECYCLE_BYTES)) {
      bytes -= this.#recycled.shift().buffer.byteLength;
    }
    if (bytes > RECYCLE_BYTES) this.#recycled.length = 0;
  }

  /** A kept memory for a child whose image ends at `need` bytes, taken: the
   *  smallest that already covers it, up to twice its size (the slack is
   *  zeroed, already-touched pages the shim's arena grows into without a
   *  `memory.grow`); otherwise the largest smaller one, which `growTo`
   *  extends. A memory never shrinks, so one more than twice the child's is
   *  left for a bigger child. */
  #takeMemory(need) {
    if (this.#mem64Capped()) return undefined;
    let best = -1;
    let bestN = 0;
    for (let i = 0; i < this.#recycled.length; i++) {
      const n = this.#recycled[i].buffer.byteLength;
      const fits = n >= need && n <= 2 * need;
      const better = best < 0
        || (fits && (bestN < need || n < bestN))
        || (!fits && n < need && bestN < need && n > bestN);
      if ((fits || n < need) && better) {
        best = i;
        bestN = n;
      }
    }
    return best < 0 ? undefined : this.#recycled.splice(best, 1)[0];
  }

  /** The one Worker that advances every Wine process's KUSER_SHARED_DATA
   *  clocks (usd-clock.mjs), made at the first process that asks
   *  (`gex.usd_tick`); it holds no runtime. In the single-thread build, the
   *  clock itself, driven the same way. */
  #usdClock = null;
  #usdPids = new Set();
  #usdTick(pid, m) {
    if (!(m.memory instanceof WebAssembly.Memory)) return;
    const proc = Number(String(pid).split(':')[0]);
    if (!this.#usdClock) {
      // The single-thread build's processes are fibers of this realm: the
      // clock is here, its timer stopped with the host (a fiber's end would
      // leave it running, and Node's run with it).
      this.#usdClock = SP_CODE && single.on ? UsdClock.inRealm() : this.#makeWorker();
      if (this.#door) this.#usdClock.postMessage({ kind: 'usdClock', op: 'door', door: this.#door });
    }
    this.#usdPids.add(proc);
    this.#usdClock.postMessage({ kind: 'usdClock', op: 'add', pid: proc, memory: m.memory, at: m.at, clock: m.clock });
  }
  /** Process proc ended: its page is no longer written (nor its memory held). */
  #usdDrop(proc) {
    if (!this.#usdPids.delete(proc)) return;
    this.#usdClock?.postMessage({ kind: 'usdClock', op: 'drop', pid: proc });
  }

  #onMessage(pid, w, m, resolve, reject) {
    switch (m?.kind) {
      case 'ready': {
        // How long the Worker took to exist and load its bundle.
        if (this.#extra?.debugExit && this.#asked.has(pid)) {
          const t = performance.now() - this.#asked.get(pid);
          this.#onOutput(2, `[gex] pid ${pid}: worker ready after ${Math.round(t)}ms\n`, pid);
        }
        const msg = this.#pending.get(pid);
        this.#pending.delete(pid);
        this.#snapWait?.check();
        narrate(`[host] pid ${pid}: ready, ${msg ? `sending ${msg.kind}` : 'NOTHING HELD'}`);
        if (msg) {
          // Awaited: compiling the shim cannot be synchronous in a browser, and
          // in capped memory64 mode the main thread is the sole memory64 allocator.
          this.#runtimeFor(pid).then(async (rt) => {
            const needHostMem = this.#mem64Capped()
              && rt.mem64
              && (msg.kind === 'run' || msg.kind === 'adopt')
              && !msg.memory
              && !msg.recycledMemory
              && !msg.child?.cowMemory;
            let hostMem = undefined;
            let hostAllocMem = undefined;
            if (needHostMem) {
              const procStr = String(pid);
              const maxPages = this.#mem64DefaultMaxPages();
              try {
                const got = await this.#requestMem64({
                  pid: Number(pid),
                  initPages: 1792,
                  maxPages,
                  priority: 'spawn',
                  isCancelled: () => this.#stopped || !this.#workers.has(pid),
                });
                hostMem = got.memory;
                hostAllocMem = true;
                const pe = this.#liveProcs.get(procStr);
                if (pe) {
                  pe.hostCountsMem = true;
                  pe.mem64Counted = true;
                  pe.maxPages = got.maxPages;
                } else {
                  wasmMemoryGone('a process memory64', this.#kernel?.spare);
                  this.#mem64Logical = Math.max(0, this.#mem64Logical - 1);
                  this.#notifyAllocSlot();
                  return;
                }
              } catch (allocErr) {
                if (!this.#stopped && this.#workers.has(pid)) {
                  const stack = this.#stackFor(w, pid);
                  await new Promise((done) => {
                    const fin = () => {
                      clearTimeout(t);
                      this.#noMemWaiters.delete(pid);
                      done();
                    };
                    const t = setTimeout(fin, 2000);
                    t.unref?.();
                    this.#noMemWaiters.set(pid, fin);
                    try {
                      w.postMessage({
                        kind: 'noMemory',
                        kernel: rt.kernel,
                        kernelStack: stack,
                        child: msg.child,
                        pid: Number(pid),
                        vportChannel: this.#extra?.vportChannel,
                        pageFs: this.#extra?.pageFs,
                        gfxOwnerId: w[GFX_OWNER],
                        gfxOwnerLock: w[GFX_OWNER] ? `${this.#ownerLockPrefix}${w[GFX_OWNER]}` : undefined,
                      });
                    } catch {
                      fin();
                    }
                  });
                }
                throw allocErr;
              }
            }
            if (this.#stopped || !this.#workers.has(pid)) {
              if (hostAllocMem) {
                const pe = this.#liveProcs.get(String(pid));
                this.#releaseHostMem(pe);
              }
              return;
            }
            // The closure goes after, one library per message: all at once does
            // not cross (Chromium `DataCloneError, out of memory`). The guest
            // runs while they arrive -- the miss path forgives a module not yet
            // landed and asks again when it shows up.
            const { closure, ...extra } = this.#extra;
            const tPost = logNamed('unitstall') ? performance.now() : -1;
            w.postMessage({
              ...extra,
              noCow: this.#mem64Capped() ? true : extra.noCow,
              gfxOwnerId: w[GFX_OWNER],
              gfxOwnerLock: w[GFX_OWNER] ? `${this.#ownerLockPrefix}${w[GFX_OWNER]}` : undefined,
              // How many to wait for. The Worker installs them before it runs
              // the guest, so it has to know when it has them all.
              closureCount: (closure ?? []).length,
              ...msg,
              memory: hostMem ?? msg.memory,
              hostAllocMem: hostAllocMem ?? msg.hostAllocMem,
              outputAck: this.#outputAck(w),
              outputSeq: this.#outputSeqBuf(),
              kernelStack: msg.hibernateResume ? this.#reuseStack(pid) : this.#stackFor(w, pid),
              // Compiled once here, not from bytes in every Worker.
              shim: rt.shim,
              guest: rt.guest,
              kernel: rt.kernel,
              mem64: rt.mem64,
              pageFlavours: this.#pageFlavours(),
              otherGate: this.#otherGate?.buffer,
              otherLoad: this.#otherLoadFn(),
              saveGate: this.#saveGate,
              // A thread joins its process: every module the process's Workers
              // have compiled so far, so it does not fetch and compile them all
              // again (each thread of a game spent ~3 s doing that, one after the
              // other, at start-up). The `start` closure above meant to send
              // these, but this is the path that runs. A fork has its own memory
              // and registry, so only threads (pid `proc:tid`).
              sharedModules: this.#sharedFor(pid, msg.kind === 'thread', w),
              unitFiles: this.#unitFilePack(),
              // the wineserver's door, if one is up (`doorPublish`)
              door: this.#door ?? undefined,
              doorWord: this.#doorWord ?? undefined,
              snapScanTable: this.#snapScanTable?.buffer,
              sharedColdStore: this.#sharedColdStore ?? undefined,
              memories: MEMORIES || undefined,
              // A fork child's memory: an exited process's, zeroed, if one fits.
              recycledMemory: !hostMem && msg.kind === 'adopt' && msg.child && !msg.child.exec && !msg.child.cowMemory && !this.#foreign(pid)
                ? this.#takeMemory(imageExtent(msg.child))
                : undefined,
            // `transfer`: buffers the caller gives up (the page's bundle), moved
            // rather than copied, and freed by the Worker once loaded.
            }, [...forkTransfer(msg.child), ...(msg.child?.bulk ? [msg.child.bulk] : []), ...(msg.bulk ? [msg.bulk] : []), ...(msg.transfer ?? [])]);
            hostMem = null;
            this.#cowPending.delete(pid);
            if (msg.child) {
              msg.child.cowMemory = null;
              msg.child.cowMemoryId = null;
            }
            if (tPost >= 0) console.warn(`[host-post] ${pid} ${msg.kind}: ${(performance.now() - tPost).toFixed(1)} ms`);
            // Timed separately: the fork-to-adopt gap is 549ms and unaccounted --
            // this `postMessage` (the 15.4 MiB image copy) or the closure below.
            const tSent = performance.now();
            if (TEST_FORK_RECORDS) this.#checkForkRecord(pid);
            this.#streamClosure(w, closure);
            if (this.#extra?.debugExit) {
              this.#onOutput(
                2,
                `[gex] pid ${pid}: sent ${(closure ?? []).length} closure modules in `
                  + `${Math.round(performance.now() - tSent)}ms\n`,
                pid,
              );
            }
          }).catch((e) => {
            // Its runtime or memory could not be had: clean up and end the process.
            const isMainKey = !String(pid).includes(':');
            if (isMainKey) {
              const procStr = String(pid);
              const pe = this.#liveProcs.get(procStr);
              this.#liveProcs.delete(procStr);
              this.#purgeHibernated(procStr);
              this.#releaseHostMem(pe);
              this.#usdDrop(Number(procStr));
            }
            this.#releaseNow(pid, w, false, isMainKey);
            this.#onOutput(2, `gex: process ${pid} could not start: ${e?.message ?? e}\n`, pid);
            reject(e);
          });
        }
        break;
      }
      case 'noMemoryDone': {
        this.#noMemWaiters.get(pid)?.();
        break;
      }
      case 'note':
        relayNote(m.note, pid);
        this.#onNote?.(m.note, pid);
        break;
      case 'memRange':
        if (typeof m.lo === 'bigint' && typeof m.hi === 'bigint' && m.hi > m.lo) {
          this.#memRanges.set(Number(m.pid ?? pid), {
            lo: m.lo,
            hi: m.hi,
            memId: typeof m.memId === 'bigint' ? m.memId : 0n,
            label: String(m.label || ''),
          });
        }
        break;
      case 'storeRange': {
        const spid = Number(m.pid ?? pid);
        if (typeof m.lo === 'bigint' && typeof m.hi === 'bigint' && m.hi > m.lo && this.#memRanges.has(spid)) {
          this.#storeRanges.set(spid, { lo: m.lo, hi: m.hi });
        }
        break;
      }
      case 'loadOther':
        // An exec waits on the gate (`#otherGate`) for the answer.
        this.#loadOther().catch(() => {});
        break;
      case 'usdTick':
        this.#usdTick(pid, m);
        break;
      case 'doorPublish': {
        // The wineserver's door: every Worker of
        // the session, now and later, gets the server's memory and module.
        this.#door = m.door;
        narrate(`[host] wineserver pid ${m.door?.pid} published its door`);
        for (const [, other] of this.#workers) other.postMessage({ kind: 'door', door: m.door });
        this.#usdClock?.postMessage({ kind: 'usdClock', op: 'door', door: m.door });
        break;
      }
      case 'wantLibrary':
        this.#sendLibrary(w, m.i);
        break;
      case 'snap-parked':
        this.#snapWait?.parked.set(String(pid), m);
        this.#snapWait?.check();
        break;
      case 'snap-runs':
        this.#snapRunsWait?.runs.set(String(pid), m.runs);
        this.#snapRunsWait?.check();
        break;
      case 'snap-attached': {
        const entry = this.#snapUp.get(String(pid));
        entry?.resolve();
        break;
      }
      case 'kernelStacks':
        this.#stacks = m;
        // A pooled Worker that was ready before the stacks were known.
        this.#preattachOne();
        break;
      case 'output': {
        this.#inOrder(m.seq, () => {
          this.#onOutput(m.fd, m.text, pid, m);
          if (!m.noAck) {
            // Delivered: the Worker may now let its exit be seen.
            const a = this.#outputAcks.get(w);
            if (a) {
              Atomics.add(a, 0, 1);
              Atomics.notify(a, 0);
            }
          }
        });
        break;
      }
      case 'droppedModules': {
        // A Worker let go of modules its process can no longer reach
        // (`Gex#reapDead`): the relay forgets them, so their code can go.
        // Its siblings and the Workers in the pool hold them too (relayed
        // and pooled), and so does the page's unit cache: all of them let go,
        // or the code stays. A unit dropped here is compiled again if the
        // same bytes come back (a DLL loaded again).
        const proc = String(pid).split(':')[0];
        const keys = m.keys ?? [];
        const cache = this.#moduleCache.get(proc);
        const units = [];
        for (const k of keys) {
          if (cache?.has(k)) {
            cache.delete(k);
            cache.bytes = (cache.bytes ?? 0) - regKeyBytes(k);
          }
          if (this.#unitModules.delete(k)) {
            this.#unitBytes -= Number(k.split(':')[1]);
            this.#unitDropDeletes++;
            units.push(k);
          }
        }
        for (const [key, other] of this.#workers) {
          if (other !== w && String(key).split(':')[0] === proc) other.postMessage({ kind: 'droppedModules', keys });
        }
        if (units.length) {
          this.#evictPageKeys(units);
        }
        break;
      }
      case 'unitFile': {
        if (typeof m.rel === 'string' && !this.#unitFiles.has(m.rel) && this.#unitFiles.size < UNIT_FILES) {
          this.#unitFiles.set(m.rel, m.bytes ?? null);
        }
        break;
      }
      case 'prefetchUnit': {
        // A unit a Worker published, its Module not yet compiled anywhere:
        // compiled here while the process runs on, to be every Worker's
        // before its first call there (`Gex#unitWant` compiles it itself
        // when this has not arrived).
        const name = `cgen:${m.key}`;
        const proc = String(pid).split(':')[0];
        if (typeof m.key !== 'string' || typeof m.url !== 'string') break;
        // Kept or on its way: to the asking process, which started before
        // the page had it and so was not handed it.
        const kept = this.#cgenModules.get(name);
        if (kept) { this.#cgenToProc(name, kept, proc); break; }
        const asking = this.#cgenFetching.get(m.key);
        if (asking) { asking.add(proc); break; }
        this.#cgenFetching.set(m.key, new Set([proc]));
        const t0 = performance.now();
        const timed = logNamed('unitstall');
        (this.#unitModule ? this.#unitModule(m.url) : fetch(m.url)
          .then((r) => { if (!r.ok) throw new Error(`${r.status}`); return r.arrayBuffer(); })
          .then((b) => WebAssembly.compile(b)))
          .then((mod) => {
            if (timed) console.warn(`[unit-pf] ${m.key.slice(0, 16)}: compiled ahead in ${Math.round(performance.now() - t0)} ms`);
            // A Worker's own compile may have come in first: that one, then.
            const had = this.#cgenModules.get(name);
            if (!had) this.#cgenShare(name, mod, null, proc);
            for (const other of this.#cgenFetching.get(m.key) ?? []) {
              if (had || other !== proc) this.#cgenToProc(name, had ?? mod, other);
            }
          })
          .catch((err) => { if (timed) console.warn(`[unit-pf] ${m.key.slice(0, 16)}: ${err?.message ?? err}`); })
          .finally(() => this.#cgenFetching.delete(m.key));
        break;
      }
      case 'compiledModule': {
        // A Worker compiled a module with content key `m.key`. Remember it for this process
        // and relay it to the process's other live Workers so none recompiles
        // the same bytes. `WebAssembly.Module` crosses `postMessage` by
        // reference, so this is cheap. See `#moduleCache`.
        const proc = String(pid).split(':')[0];
        let cache = this.#moduleCache.get(proc);
        if (!cache) this.#moduleCache.set(proc, (cache = new Map()));
        if (this.#extra?.fillTime) this.#relayCensus();
        if (typeof m.key === 'string' && (m.key.startsWith('cgen:') || m.key.startsWith('cold:'))) {
          this.#cgenShare(m.key, m.mod, w, String(pid).split(':')[0]);
          break;
        }
        if (typeof m.key === 'string' && m.key.startsWith('plan:')) {
          if (!this.#planModules.has(m.key)) {
            this.#planModules.set(m.key, m.mod);
            this.#poolModule(m.key, m.mod);
            const evicted = [];
            while (this.#planModules.size > PLAN_PAGE_MODULES) {
              const oldest = this.#planModules.keys().next().value;
              this.#planModules.delete(oldest);
              evicted.push(oldest);
            }
            this.#evictPageKeys(evicted);
            // and to the process's live Workers, which install the same
            // modules (not into its module cache, whose count it would take)
            for (const [key, other] of this.#workers) {
              if (other !== w && String(key).split(':')[0] === proc) other.postMessage({ kind: 'sharedModule', key: m.key, mod: m.mod });
            }
          }
          break;
        }
        if (typeof m.key === 'string' && m.key.startsWith('late:')) {
          if (!this.#lateModules.has(m.key)) {
            this.#lateModules.set(m.key, m.mod);
            this.#poolModule(m.key, m.mod);
            const evicted = [];
            while (this.#lateModules.size > LATE_PAGE_MODULES) {
              const oldest = this.#lateModules.keys().next().value;
              this.#lateModules.delete(oldest);
              evicted.push(oldest);
            }
            this.#evictPageKeys(evicted);
            for (const [key, other] of this.#workers) {
              if (other !== w && String(key).split(':')[0] === proc) other.postMessage({ kind: 'sharedModule', key: m.key, mod: m.mod });
            }
          }
          break;
        }
        if (typeof m.key === 'string' && m.key.startsWith('wasm:')) {
          const isNew = !this.#pageModules.has(m.key);
          this.#pageModules.delete(m.key);
          this.#pageModules.set(m.key, m.mod);
          this.#poolModule(m.key, m.mod);
          let bytes = 0;
          for (const k of this.#pageModules.keys()) bytes += keyBytes(k);
          const evicted = [];
          while (this.#pageModules.size > 1 && (this.#pageModules.size > PAGE_MODULES || bytes > PAGE_MODULE_BYTES)) {
            const oldest = this.#pageModules.keys().next().value;
            bytes -= keyBytes(oldest);
            this.#pageModules.delete(oldest);
            evicted.push(oldest);
          }
          this.#evictPageKeys(evicted);
          if (isNew) {
            for (const [key, other] of this.#workers) {
              if (other !== w && String(key).split(':')[0] === proc) other.postMessage({ kind: 'sharedModule', key: m.key, mod: m.mod });
            }
          }
          break;
        }
        // A translation unit for the page's cache (`Gex#unitKey`): kept
        // for processes to come, not relayed -- the process's own Workers
        // share it by its content key.
        if (typeof m.key === 'string' && m.key.startsWith('u:')) {
          if (w) w[HAS_UNITS] = true;
          if (this.#extra?.unitCache) {
            if (this.#unitModules.has(m.key)) {
              this.#unitReoffers++;
              const prev = this.#unitModules.get(m.key);
              this.#unitModules.delete(m.key);
              this.#unitModules.set(m.key, prev);
            } else {
              this.#unitAdds++;
              this.#unitModules.set(m.key, m.mod);
              this.#unitBytes += Number(m.key.split(':')[1]);
              const evicted = [];
              const maxBytes = unitModuleBytes();
              const maxMods = unitCacheModules();
              while ((this.#unitBytes > maxBytes || this.#unitModules.size > maxMods) && this.#unitModules.size > 1) {
                const oldest = this.#unitModules.keys().next().value;
                this.#unitBytes -= Number(oldest.split(':')[1]);
                this.#unitModules.delete(oldest);
                this.#unitCapEvictions++;
                evicted.push(oldest);
              }
              this.#evictPageKeys(evicted);
            }
          }
          break;
        }
        if (typeof m.key === 'string' && !cache.has(m.key)) {
          cache.set(m.key, m.mod);
          cache.bytes = (cache.bytes ?? 0) + regKeyBytes(m.key);
          while ((cache.bytes > PROCESS_MODULE_BYTES || cache.size > RELAY_MODULES) && cache.size > 1) {
            const oldest = cache.keys().next().value;
            cache.bytes -= regKeyBytes(oldest);
            cache.delete(oldest);
            if (!cache.capped) {
              cache.capped = true;
              console.error(`[host] process ${proc}'s compiled-module relay passed ${PROCESS_MODULE_BYTES >> 20} MiB: dropping the oldest (a pc translated over and over? see the "LIVELOCK?" line)`);
            }
          }
          if (this.#extra?.shareTrace) console.warn(`[share] host cached ${m.key.slice(0, 30)} from ${pid} (${cache.size} for process ${proc})`);
          for (const [key, other] of this.#workers) {
            if (other !== w && String(key).split(':')[0] === proc) {
              other.postMessage({ kind: 'sharedModule', key: m.key, mod: m.mod });
            }
          }
        }
        break;
      }
      case 'fork': {
        const c = m.child?.forkCost;
        if (c) {
          const hop1 = Math.round(performance.timeOrigin + performance.now() - c.sentAt);
          narrate(
            `[gex] fork -> pid ${m.child.pid}: image ${(c.bytes / 1048576).toFixed(1)} MiB`
              + ` in ${c.regions} regions, built ${c.buildMs}ms,`
              + ` ${hop1}ms to reach the host`,
          );
          c.atHost = performance.now();
        }
        this.#forked++;
        {
          // The exec'd program's memory, or the parent's.
          const f = m.child.mem64 ?? this.#mem64(pid);
          if (f !== !!this.#extra?.mem64) this.#flavourOf.set(m.child.pid, f);
          else this.#flavourOf.delete(m.child.pid);
        }
        this.#onFork(m.child, pid);
        if (TEST_FORK_RECORDS) this.#forkRecords.set(m.child.pid, new WeakRef(m.child));
        // Started and let run -- nobody waits for a child. The handler below
        // outlives this call by the child's whole life, so it holds the pid
        // alone, and the message is let go (see `#spawn`).
        const child = m.child.pid;
        if (m.child.cowMemory) {
          this.#cowPending.set(child, { mem: m.child.cowMemory, id: m.child.cowMemoryId ?? 0n });
        }
        const syncFork = !m.child.exec;
        if (syncFork) this.#forkReady.set(child, w);
        this.#spawn(child, { kind: 'adopt', child: m.child }).catch((e) => {
          const orphan = this.#cowPending.get(child);
          if (orphan) {
            this.#cowPending.delete(child);
            try { this.#onMemGone?.(0n, 0n, orphan.id, orphan.mem); } catch {}
          }
          if (syncFork) {
            const p = this.#forkReady.get(child);
            this.#forkReady.delete(child);
            try { p?.postMessage({ kind: 'fork-ready', pid: child }); } catch {}
          }
          this.#onOutput(2, `gex: process ${child} failed: ${e.message}\n`, pid);
          // As an event too: this is caught, so no `error` fires and a harness
          // may miss the line above. See task 146.
          crashed(`pid ${child}: ${e.message}`);
        });
        m = null;
        break;
      }
      case 'fork-ready': {
        const parent = this.#forkReady.get(m.pid);
        if (parent) {
          this.#forkReady.delete(m.pid);
          try { parent.postMessage({ kind: 'fork-ready', pid: m.pid }); } catch {}
        }
        break;
      }
      case 'execAway': {
        // The process's exec of a program of the other memory flavour (a
        // wasm32 one in a 64-bit memory's page: shim lib.rs `exec_away`):
        // its Worker has ended without the process, which goes on in a new
        // one with that flavour's runtime, as a posix_spawn child's exec
        // does, and ends there.
        const child = m.child;
        this.#departAudit(w, pid, m.memAudit ?? null);
        this.#departProcAudit(String(pid).split(':')[0]);
        this.#purgeHibernated(String(pid));
        this.#dropSpares(String(pid));
        this.#moduleCache.delete(String(pid));
        this.#procLazy.delete(String(pid));
        this.#releaseNow(pid, w);
        if (child.mem64 !== undefined && child.mem64 !== !!this.#extra?.mem64) this.#flavourOf.set(Number(pid), child.mem64);
        else this.#flavourOf.delete(Number(pid));
        this.#spawn(pid, { kind: 'adopt', child }).then(resolve, reject);
        break;
      }
      case 'hib-skip': {
        if (typeof m.reason === 'string') {
          this.#hibSkips.set(m.reason, (this.#hibSkips.get(m.reason) ?? 0) + 1);
        }
        break;
      }
      case 'mem-audit': {
        if (this.#workers.get(pid) === w && m.stats && typeof m.stats === 'object') {
          this.#recordAudit(pid, w, m.stats);
        }
        break;
      }
      case 'hibernate': {
        const hib = m.hib;
        m.hib = null;
        this.#handleHibernate(pid, w, hib);
        break;
      }
      case 'thread': {
        // A thread of a running process: same memory, same kernel, its own
        // Worker. Nothing waits for it.
        this.#threads++;
        const key = `${pid}:${m.thread.tid}`;
        const proc = String(pid).split(':')[0];
        // A threaded process's memory, for a harness (`MEMORIES`).
        if (MEMORIES && m.thread.memory) (globalThis.__gexMemories ??= new Map()).set(Number(proc), m.thread.memory);
        if (globalThis.GEX_ATTACH_TRACE) console.error(`[spawn] host got 'thread' for ${key}, taking a Worker (t=${Date.now()})`);
        const before = this.#threadsOf.get(proc);
        if (before !== undefined) this.#threadsOf.set(proc, before + 1);
        const execGen = m.thread.execGen ?? 0;
        if (m.thread.lazyInherited?.length || m.thread.inheritedDenseRefs) {
          this.#procLazy.set(proc, {
            gen: execGen,
            list: m.thread.lazyInherited?.length ? m.thread.lazyInherited : undefined,
            denseRefs: m.thread.inheritedDenseRefs ?? undefined,
          });
        } else {
          const prevLazy = this.#procLazy.get(proc);
          if (prevLazy && prevLazy.gen !== execGen) this.#procLazy.delete(proc);
        }
        const lazyRec = this.#procLazy.get(proc);
        const lazyInherited = lazyRec && lazyRec.gen === execGen ? lazyRec.list : undefined;
        const inheritedDenseRefs = lazyRec && lazyRec.gen === execGen ? lazyRec.denseRefs : undefined;
        if (m.thread.moduleStore) {
          this.#noteModuleStore(proc, m.thread.execGen, m.thread.moduleStore, w);
        }
        const spare = this.#takeSpare(proc, m.thread.execGen);
        if (spare) {
          // The thread goes to the Worker already caught up with its
          // process; the memory it was posted with is not needed.
          m.thread.bulk?.close?.();
          this.#workers.delete(spare.key);
          this.#workers.set(key, spare.w);
          const spareAudit = this.#workerAudit.get(spare.w);
          if (spareAudit) spareAudit.key = String(key);
          workerRan(spare.w, key);
          const slice = this.#stackOf.get(spare.key);
          if (slice !== undefined) {
            this.#stackOf.delete(spare.key);
            this.#stackOf.set(key, slice);
          }
          const held = this.#pending.get(spare.key);
          if (held) {
            this.#pending.delete(spare.key);
            this.#pending.set(key, held);
          }
          spare.ref.key = key;
          if (logNamed('spare')) console.warn(`[spare] ${key}: on ${spare.key}, ${spare.parked || spare.waiting ? 'ready' : held ? 'still starting' : 'catching up'}`);
          const { tid, ctx, pc, procOpts, cloneAt, moduleStore } = m.thread;
          spare.w.postMessage({ kind: 'spareGo', thread: { tid, ctx, pc, procOpts, cloneAt, moduleStore, execGen, lazyInherited: spare.parked ? undefined : lazyInherited, inheritedDenseRefs: spare.parked ? undefined : inheritedDenseRefs } });
        } else {
          this.#threadWorker(pid, key, { kind: 'thread', ...m.thread, lazyInherited, inheritedDenseRefs, park: !this.#foreign(proc) && !!this.#extra?.shared && !(SP_CODE && single.on) });
        }
        // The next spares, for a process that starts more than one thread.
        if (before !== undefined) this.#topUpSpares(proc, before);
        break;
      }
      case 'spareWaiting': {
        // A spare has caught up with its process and waits for a thread.
        const sp = this.#spares.find((x) => x.w === w);
        if (sp) sp.waiting = true;
        break;
      }
      case 'park': {
        // A thread has ended and its process runs on (`Gex#parkThread`): its
        // Worker waits for the process's next thread, or is let go. Because
        // this thread exited without scanning `dirtyRuns`, taint the process
        // until a future Worker hibernates and scans.
        const proc = String(pid).split(':')[0];
        const pe = this.#liveProcs.get(proc);
        if (pe) pe.dirtyTainted = true;
        if (!this.#park(proc, pid, w, m.gen)) w.postMessage({ kind: 'spareGo', thread: null });
        break;
      }
      case 'moduleStore': {
        const proc = String(pid).split(':')[0];
        this.#noteModuleStore(proc, m.execGen, m.sab, w);
        break;
      }
      case 'threadSpare': {
        // A program with many modules has started (`Gex#offerSpare`): a
        // Worker for its first thread, caught up with them meanwhile.
        const proc = String(pid).split(':')[0];
        if (m.spare?.moduleStore) this.#noteModuleStore(proc, m.spare.execGen, m.spare.moduleStore, w);
        // Offered again at a thread's start (`atThread`) by each Worker
        // that starts threads: the record the process has is kept.
        if (m.spare.atThread && this.#spareRec.get(proc)?.execGen === m.spare.execGen) break;
        this.#dropSpares(proc);
        if (this.#foreign(proc) || !this.#extra?.shared || (SP_CODE && single.on)) break;
        this.#spareRec.set(proc, m.spare);
        this.#threadsOf.set(proc, 0);
        // A program served with many modules: one for its first thread. At
        // a thread's start, spares come as its next threads do.
        if (!m.spare.atThread) this.#startSpare(proc);
        break;
      }
      case 'fjitHelper': {
        // The hot tier's helper for a process (`Gex#fjitHelperDue`): a
        // Worker on its memory, started as a spare is but never given a
        // thread (not among `#spares`), that translates and compiles what
        // the process's safepoints find hot (`Gex#fjitServe`) until the
        // process exits or runs another program. Where a spare could not be
        // started, nor can it: the process then translates inline.
        const proc = String(pid).split(':')[0];
        if (m.spare?.moduleStore) this.#noteModuleStore(proc, m.spare.execGen, m.spare.moduleStore, w);
        if (this.#foreign(proc) || !this.#extra?.shared || (SP_CODE && single.on)) {
          w.postMessage({ kind: 'fjitHelperNo' });
          break;
        }
        const s = m.spare;
        this.#threadWorker(proc, `${proc}:fjit${++this.#spareSeq}`, {
          kind: 'thread',
          spare: true,
          fjitHelper: true,
          memory: s.memory,
          moduleStore: s.moduleStore,
          compat: s.compat,
          procOpts: s.procOpts,
          execGen: s.execGen,
          park: false,
        });
        break;
      }
      case 'stdin': {
        // Only pid 1 has a terminal; a child reads the inherited descriptor,
        // which is the kernel's business, not this file's.
        if (!this.#readStdin) {
          w.postMessage({ kind: 'eof' });
          break;
        }
        Promise.resolve(this.#readStdin(m.lflag)).then((bytes) => {
          // `true` means "input is already in the shared queue you read from".
          if (bytes === true) w.postMessage({ kind: 'stdin', bytes: true });
          else if (bytes && bytes.length) w.postMessage({ kind: 'stdin', bytes });
          else w.postMessage({ kind: 'eof' });
        });
        break;
      }
      case 'exit':
        this.#departAudit(w, pid, m.memAudit ?? null);
        if (m.threadGone) {
          // Not the process's end: it goes on in another Worker.
          const c = this.#carried.get(pid);
          this.#release(pid, w);
          if (c && 'status' in c) {
            this.#carried.delete(pid);
            resolve(c.status);
          } else {
            this.#carried.set(pid, { resolve });
          }
          break;
        }
        if (m.carries) {
          // A thread Worker that took its process over by `execve`: its exit
          // is the process's, owed to whoever waits on the first Worker.
          const proc = Number(String(pid).split(':')[0]);
          this.#departProcAudit(String(proc));
          this.#purgeHibernated(String(proc));
          const c = this.#carried.get(proc);
          this.#onExit(m, proc);
          forgetMemory(proc);
          this.#usdDrop(proc);
          this.#release(pid, w);
          if (c?.resolve) {
            this.#carried.delete(proc);
            c.resolve(m.status);
          } else {
            this.#carried.set(proc, { status: m.status });
          }
          break;
        }
        // The wineserver ended: its door goes with it. A program started
        // after it starts a server of its own (Wine's loader asks
        // `door_missing`), and one would otherwise wait for a dead server.
        //
        // Its clients go with it, as on Linux when their pipes close: the
        // door is poisoned (area +124), so a call waiting for the lock, which
        // the server's pump may have held as it ended, or made before the
        // Worker hears of the end, goes by the pipe and finds the server
        // gone.
        if (this.#door && pid === this.#door.pid) {
          const i32 = new Int32Array(this.#door.memory.buffer), a = this.#door.area >> 2;
          if (!Atomics.load(i32, a + 31)) Atomics.store(i32, a + 31, -1);
          if (this.#doorWord) Atomics.compareExchange(this.#doorWord, 0, this.#door.pid, 0);
          Atomics.notify(i32, a);
          this.#door = null;
          for (const [, other] of this.#workers) other.postMessage({ kind: 'door', door: null });
          this.#usdClock?.postMessage({ kind: 'usdClock', op: 'door', door: null });
        }
        // Kept for the page flavour's fork children only.
        if (m.recycle instanceof WebAssembly.Memory && !this.#foreign(pid)) this.#keepMemory(m.recycle);
        if (this.#extra?.exitTrace) {
          this.#onOutput(
            2,
            `[gex] worker ${pid} ended with status ${m.status}` +
              `${m.exitPc ? ` at pc 0x${m.exitPc.toString(16)}` : ''}` +
              ` (guest ${m.guestMillis ?? -1}ms)\n`,
            typeof pid === 'number' ? pid : 0,
          );
        }
        // How its Worker's traps went on (`Gex.traps`): straight on, or
        // through each step.
        if (m.traps && logNamed('traps')) {
          const t = m.traps;
          console.error(`[gex] pid ${pid}: traps straight on/through each step: run loop ${t.loop}/${t.loopFull}, call-outs ${t.callout}/${t.calloutFull}, native calls ${t.native}/${t.nativeFull}`);
        }
        // `?systime=1`: where the process's syscall time went, by call (asked
        // for, so said whatever the log level).
        if (m.sysTimes) console.log(`[gex] pid ${pid}: syscalls ${m.sysTimes}${m.cmdline ? ` {${m.cmdline}}` : ''}`);
        // The page passes no `onExit`, so these per-process numbers were
        // computed and thrown away. Printed here, except under run-node
        // (`ownExitLines`), which prints its own.
        if (!this.#extra?.ownExitLines && m.millis !== undefined && logOn('debug')) {
          // How long the process existed, against what it can account for.
          const lived = this.#asked.has(pid)
            ? Math.round(performance.now() - this.#asked.get(pid))
            : 0;
          this.#asked.delete(pid);
          console.log(
            // `guest` is the time inside `gex.run`; `lived` minus `guest` is
            // Worker creation, adoption and the wait for a start message. The
            // two must be separable -- a cost has been blamed on the wrong side.
            `[gex] pid ${pid}: lived ${lived}ms (guest ${m.guestMillis ?? -1}ms)` +
              (m.cmdline ? ` {${m.cmdline}}` : '') +
              // What the runtime still held on exit. -1 without GEX_HEAP_COUNTERS=1.
              (m.heapKib >= 0 ? `, runtime holds ${Math.round(m.heapKib / 1024)} MiB` : '') +
              // Dispatch slots the page has left. A budget nothing refills, so
              // this only falls, and how fast it falls is what says how many
              // more processes the run can translate code in.
              (m.slotsLeftK >= 0 ? `, ${m.slotsLeftK}k dispatch slots left` : '') +
              // What this process's memory grew to. One memory per process, so
              // this times the number live at once is what the tab costs.
              // Its size, not what is used: a memory64 is 8 GiB from the start.
              (m.memoryMib !== undefined ? `, memory size ${m.memoryMib} MiB` : '') +
              // Its pages that hold anything: what the browser keeps resident.
              (m.touchedMib !== undefined ? `, resident ${m.touchedMib} MiB` : '') +
              // The memory grown beyond that, ahead of need (address space only).
              (m.headroomMib ? `, headroom ${m.headroomMib} MiB` : '') +
              // And what that memory went on, which is the only way to tell a
              // guest that really maps a lot from a runtime spending it: the
              // guest's accessible mappings (its VmRSS, in either memory
              // flavour), the runtime's heap, Worker stacks.
              (m.arena ? `, in use ${(m.guestMib ?? m.arena[0]) + m.arena[1] + m.arena[2]} MiB (maps ${m.guestMib ?? m.arena[0]}, heap ${m.arena[1]}, stacks ${m.arena[2]})` : '') +
              // Dense modules this Worker left for a miss, and those a miss took.
              (m.fill?.denseLeft ? `, dense modules ${m.fill.denseWanted} wanted of ${m.fill.denseLeft} left (${m.fill.denseAsks} asks, ${m.fill.denseFillMs.toFixed(1)} ms, worst ${m.fill.denseFillWorst.toFixed(2)} ms)` : '') +
              (m.fill ? `, tables blocks ${m.fill.blocksLen} ftab ${m.fill.ftabLen}` : '') +
              // The one memory every process shares: the filesystem and the
              // store of translated modules live in it, and it only grows.
              (this.#kernel?.memory
                ? `, kernel ${Math.round(this.#kernel.memory.buffer.byteLength / 1048576)} MiB`
                : '') +
              // What the fork wrote into this process. There is no
              // copy-on-write, so this is paid in full, per fork.
              // A posix_spawn child that ran in its parent's Worker, in its
              // memory, until its exec: no copy, and this long to the exec.
              (m.vforkMs !== undefined ? `, forked in place (${m.vforkMs.toFixed(1)}ms to exec, nothing copied)` : '') +
              // A Worker given back after an earlier process (`#giveBack`).
              (m.workerRuns > 1 ? `, on a given-back worker (its process ${m.workerRuns})` : '') +
              (m.forkCopied
                ? `, fork copied ${Math.round(m.forkCopied / 1048576)} MiB`
                  + (m.forkZeros ? `, left ${Math.round(m.forkZeros / 1048576)} MiB of zeros alone` : '')
                  + (m.forkSkipped ? ` and skipped ${Math.round(m.forkSkipped / 1048576)}` : '')
                : '') +
              `, ${m.millis}ms translating ${m.blocks} blocks` +
              // Of those, ones on a page the closure already had: if most of
              // `blocks`, the fill is failing to reach the guest, not a
              // recompiler coverage gap.
              (m.liftInClosure ? ` (${m.liftInClosure} on closure pages)` : '') +
              // Why those misses translated rather than being filled.
              (m.liftWhy && m.liftWhy.some((n) => n)
                ? ` why[nofill=${m.liftWhy[0]} unowned=${m.liftWhy[1]} asked=${m.liftWhy[2]} fresh=${m.liftWhy[3]}]`
                : '') +
              (m.liftSlots ? ` slots[${m.liftSlots}]` : '') +
              (m.waits && (m.waits.park || m.waits.turn || m.waits.nap || m.waits.net)
                ? `, waited park=${m.waits.park} turn=${m.waits.turn} nap=${m.waits.nap} net=${m.waits.net ?? 0}`
                : '') +
              (m.byObject ? ` [${m.byObject}]` : '') +
              (m.xlate ? ` xlate[insns=${m.xlate[0]} wasmKiB=${Math.round(m.xlate[1] / 1024)} units=${m.xlate[2]} smc=${m.xlate[3]} retiredPages=${m.xlate[4]} retires=${m.xlate[5]} relift=${m.xlate[6]}blk/${Math.round((m.xlate[8] ?? 0) / 1024)}KiB anon=${m.xlate[7]}blk/${Math.round((m.xlate[9] ?? 0) / 1024)}KiB]` : '') +
              (m.installs ? `, ${m.installMs}ms installing ${m.installs} modules` +
            ` (${m.compileMs}ms compile${m.compiles !== undefined ? ` of ${m.compiles}` : ''}${m.unitHits ? `, ${m.unitHits} from the unit cache` : ''}, ${m.instantiateMs}ms instantiate, ${m.growMs}ms grow)` : '') +
          `, worker start ${(m.shimCompileMs ?? 0) + (m.shimInstMs ?? 0) + (m.guestInstMs ?? 0)}ms` + ` (shim ${m.shimCompileMs}c/${m.shimInstMs}i, guest ${m.guestInstMs}i)` +
              (m.loader && m.loader.calls
                ? `, ld.so ${m.loader.calls} syscalls, last at ${m.loader.doneMs}ms`
                : '') +
              (m.loader && m.loader.link && m.loader.link !== 'off'
                ? `, link ${m.loader.link}` +
                  (m.loader.cost && m.loader.cost[0]
                    ? ` (${m.loader.cost[0]} regions, ` +
                      `${Math.round(m.loader.cost[1] / 1024)} KiB reread in ${m.loader.cost[3]}ms, ` +
                      `${Math.round(m.loader.cost[2] / 1024)} KiB copied in ${m.loader.cost[4]}ms)`
                    : '')
                : '') +
              (m.fill && (m.fill.filled || m.fill.unanswered)
                ? `, fill ${m.fill.filled} answered ${m.fill.unanswered} not`
                  + (m.fill.sysN ? `, sys ${m.fill.sysN}x ${m.fill.sysMs}ms` : '')
                  + ` (${m.fill.now ?? 0} fast, ${m.fill.nowMs ?? 0}ms[base ${m.fill.faBase ?? 0} init ${m.fill.faInit ?? 0}];`
                  + ` ${m.fill.slow ?? 0} slow, ${m.fill.slowMs ?? 0}ms;`
                  + ` ${m.fill.pub ?? 0} published, ${m.fill.pubMs ?? 0}ms,`
                  + ` grew ${m.fill.grew ?? 0} slots in ${m.fill.growMs ?? 0}ms,`
                  + ` want ${m.fill.wantMs ?? 0}ms inst ${m.fill.instMs ?? 0}ms`
                  + ` (grow ${m.fill.iGrow ?? 0} comp ${m.fill.iComp ?? 0}`
                  + ` inst ${m.fill.iInst ?? 0};`
                  + ` ${m.fill.iGrows ?? 0} grows +${m.fill.iAdded ?? 0}`
                  + ` copying ${m.fill.iCopied ?? 0}, tables ${m.fill.tlen ?? ''})`
                  + (m.fill.bigGrows ? `, big [${m.fill.bigGrows}]` : '')
                  + (m.fill.tn ? `, tn [${m.fill.tn}]` : '')
                  + ` tail ${m.fill.tailMs ?? 0}ms`
                  + (m.fill.strictGrows ? ` retry ${m.fill.strictGrows}x/${m.fill.strictSlots}` : '')
                  + `)`
                : '') +
              (m.reuse
                ? `, reuse have=${m.reuse[0]} hit=${m.reuse[1]} miss=${m.reuse[2]}` +
                  ` noident=${m.reuse[3]} served=${m.reuse[4]} stored=${m.reuse[5]} writable=${m.reuse[9]} nocode=${m.reuse[10]}`
                : ''),
          );
        }
        // The guest's own hot spots, when `?hot=1` asked for them.
        for (const line of m.hot ?? []) {
          this.#onOutput(2, `[hot] pid ${pid}: ${line}\n`, pid);
        }
        // Before the release: releasing terminates the Worker.
        this.#onExit(m, pid);
        // A thread's Worker ending (a thread's end, a spare let go) is not
        // its process's: the process's memory stays where a harness reads it.
        const mainExit = !String(pid).includes(':') && !m.threadGone;
        const procExiting = mainExit || !!m.procExited;
        const procStr = String(pid).split(':')[0];
        const exitingProc = procExiting ? this.#liveProcs.get(procStr) : null;
        if (procExiting) {
          this.#departProcAudit(procStr);
          this.#liveProcs.delete(procStr);
          this.#purgeHibernated(procStr);
          this.#usdDrop(Number(procStr));
          this.#releaseHostMem(exitingProc);
          forgetMemory(Number(procStr));
        }
        this.#release(pid, w, !!m.giveBack, procExiting);
        if (mainExit) {
          if (exitingProc) exitingProc.settled = true;
          resolve(m.status);
        } else if (procExiting && exitingProc && !exitingProc.settled) {
          exitingProc.settled = true;
          exitingProc.resolve?.(m.status);
        }
        break;
      case 'threw': {
        this.#departAudit(w, pid);
        const isMainKey = !String(pid).includes(':');
        if (isMainKey) {
          // A process that fell over has ended as surely as one that exited:
          // its host lets go of it the same way, or its windows stay on the
          // screen, drawn from a block nobody writes again. Before the
          // release, as for an exit.
          const procStr = String(pid);
          this.#departProcAudit(procStr);
          const pe = this.#liveProcs.get(procStr);
          this.#liveProcs.delete(procStr);
          this.#purgeHibernated(procStr);
          this.#usdDrop(Number(procStr));
          this.#releaseHostMem(pe);
          this.#onExit({ threw: true, message: m.message }, pid);
          forgetMemory(pid);
        }
        this.#release(pid, w, false, isMainKey);
        // Here as well as in the Worker: only this side knows which process
        // fell over, and a child's promise often has nobody awaiting it.
        // (one that outgrew its lowered memory: the kernel's line says so)
        if (!m.outgrew) console.error(`[gex] pid ${pid} threw: ${m.message}\n${m.stack ?? ''}`);
        // As an event: the console line is INFO to a watcher and easy to miss.
        // See task 146.
        crashed(`pid ${pid} threw: ${m.message}`);
        reject(
          Object.assign(new Error(`pid ${pid}: ${m.message}`), { guestStack: m.stack }),
        );
        break;
      }
      case 'wl': {
        const pe = this.#liveProcs.get(String(pid).split(':')[0]);
        if (pe) pe.hasWayland = true;
        this.#onOther(m, pid, w);
        break;
      }
      default:
        this.#onOther(m, pid, w);
        break;
    }
  }
}
