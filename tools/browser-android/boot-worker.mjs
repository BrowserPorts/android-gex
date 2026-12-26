// Dedicated orchestrator Worker running `ProcessHost` + global kernel +
// PageFs mounting + vport WebSocket bridge for Android 17 in the browser.
//
// Running `ProcessHost` off the main thread keeps UI rendering smooth during
// `memory64` eviction copies and avoids browser background-tab timer clamping.

import { ProcessHost } from '../../hosts/browser/js/host.mjs';
import { helperStackTop, kernelThread, lazyFetch, processMemories, spareMemories } from '../../hosts/browser/js/lazy-fetch.mjs';
import { blockIo } from '../../hosts/browser/js/blocks.mjs';
import { pageFs, setPageFs } from '../../hosts/browser/js/page-fs.mjs';
import { createWsVportConnector, makeVportChannel, serveVports, VPORT_BLUETOOTH, VPORT_MODEM } from '../../hosts/browser/js/vport-bridge.mjs';
import { xcCacheName, xcPrune } from '../../hosts/browser/js/xcache.mjs';

function base64ToU8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Fetch the guest Worker's ES module graph once into in-memory blob: URLs so
// Chrome spawns dozens of concurrent Workers with zero HTTP cache lock races.
const REL_SPEC = /(["'`])((?:\.\.?\/)[A-Za-z0-9_./-]+\.m?js)\1/g;
async function buildWorkerBlobGraph(entryUrl) {
  const blobs = new Map();
  const created = [];
  const busy = new Set();
  const makeBlob = (code) => {
    const b = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
    created.push(b);
    return b;
  };
  try {
    const visit = async (u) => {
      if (blobs.has(u)) return blobs.get(u);
      if (busy.has(u)) throw new Error(`import cycle at ${u}`);
      busy.add(u);
      const resp = await fetch(u);
      if (!resp.ok) throw new Error(`fetch ${u}: ${resp.status}`);
      let code = await resp.text();
      if (/\bimport\.meta\.url\b/.test(code)) {
        code = `const __gexModuleUrl = ${JSON.stringify(u)};\n${code.replace(/\bimport\.meta\.url\b/g, '__gexModuleUrl')}`;
      }
      const deps = [...new Set([...code.matchAll(REL_SPEC)].map((m) => new URL(m[2], u).href))];
      for (const d of deps) await visit(d);
      code = code.replace(REL_SPEC, (_m, q, s) => `${q}${blobs.get(new URL(s, u).href)}${q}`);
      const b = makeBlob(code);
      blobs.set(u, b);
      busy.delete(u);
      return b;
    };
    const prelude = makeBlob(`globalThis.GEX_BASE = ${JSON.stringify(entryUrl)};\n`);
    const root = await visit(entryUrl);
    return makeBlob(`import ${JSON.stringify(prelude)};\nimport ${JSON.stringify(root)};\n`);
  } catch (e) {
    for (const b of created) {
      try { URL.revokeObjectURL(b); } catch {}
    }
    throw e;
  }
}

let host = null;
let hostKExp = null;
let activeXcacheName = '';
let xcacheTimer = null;
let xcacheInFlight = false;
let xcachePruned = false;
let xcacheLastSavedBytes = 0;
let xcacheDisabled = false;
let xcacheBackoffMs = 15000;
let xcacheNextAt = 0;
let vportServer = null;
let statsTimer = null;
const stdinQueue = [];
const stdinWaiters = [];

function pushConsoleBytes(bytes) {
  if (!bytes || !bytes.length) return;
  if (stdinWaiters.length > 0) {
    stdinWaiters.shift()(bytes);
  } else {
    stdinQueue.push(bytes);
  }
}

function emit(kind, payload = {}) {
  self.postMessage({ kind, ...payload });
}

self.onmessage = async (ev) => {
  const msg = ev.data;
  if (msg?.kind === 'stdin' && host) {
    if (typeof msg.text === 'string') {
      pushConsoleBytes(new TextEncoder().encode(msg.text));
    } else if (msg.bytes instanceof Uint8Array) {
      pushConsoleBytes(msg.bytes);
    }
    return;
  }
  if (msg?.kind === 'stop') {
    if (statsTimer) { clearInterval(statsTimer); statsTimer = null; }
    if (xcacheTimer) { clearInterval(xcacheTimer); xcacheTimer = null; }
    if (host && hostKExp && activeXcacheName && !xcacheInFlight && !xcacheDisabled) {
      xcacheInFlight = true;
      let cpTimer = null;
      try {
        await Promise.race([
          host.xcacheCheckpoint(hostKExp, { name: activeXcacheName, minBytes: 2 << 20, label: 'stop' }),
          new Promise((r) => { cpTimer = setTimeout(r, 5000); }),
        ]);
      } catch {} finally {
        if (cpTimer) clearTimeout(cpTimer);
        xcacheInFlight = false;
      }
    }
    try { await host?.stop(); } catch {}
    try { vportServer?.stop(); } catch {}
    host = null;
    hostKExp = null;
    activeXcacheName = '';
    vportServer = null;
    emit('stopped');
    self.close();
    return;
  }
  if (msg?.kind !== 'start') return;

  try {
    const {
      baseUrl,
      bootConfig,
      gfxstreamChannel,
      pageFsCtl,
      pageFsMounts,
      mem64LiveMax = 44,
      mem64HardMax = 50,
      hibernateMs = 2000,
      timeScale = 8,
    } = msg;

    // Ensure 16 GiB memory64 mode in this orchestrator realm (GEX_BIG64=0).
    globalThis.GEX_MEM64 = 1;
    globalThis.GEX_BIG64 = 0;

    emit('phase', { phase: 'loading_wasm', detail: 'Fetching kernel, runtime shim, and seed modules...' });

    const root = baseUrl.replace(/\/+$/, '');
    const fetchBytes = async (rel) => {
      const r = await fetch(`${root}/${rel}`);
      if (!r.ok) throw new Error(`GET /${rel} failed (${r.status})`);
      return new Uint8Array(await r.arrayBuffer());
    };

    const [kernelBytes, shimBytes, seedBytes] = await Promise.all([
      fetchBytes('runtime/files/out/gex/gex_kernel.m64.wasm'),
      fetchBytes('runtime/files/out/gex/gex_browser.m64.shared.wasm'),
      fetchBytes('runtime/files/out/gex/seed.m64.shared.wasm'),
    ]);

    emit('phase', { phase: 'compiling_kernel', detail: 'Compiling global kernel & mounting Android partitions...' });

    const kernel = {
      module: await WebAssembly.compile(kernelBytes),
      memory: new WebAssembly.Memory({ initial: 2048, maximum: 65536, shared: true }),
      spare: spareMemories(),
    };

    // Mount every PageFs partition into the global kernel before PID 1 starts.
    // We are in a dedicated Worker (not main thread), so `page_fs` SAB waits are legal.
    setPageFs({ ctl: pageFsCtl, ownerId: 1 });
    const scratch = new WebAssembly.Memory({ address: 'i64', initial: 1n, maximum: 1n, shared: true });
    const kInst = new WebAssembly.Instance(kernel.module, {
      env: {
        memory: kernel.memory,
        ...processMemories(scratch, true, kernel.spare),
        lazy_fetch: lazyFetch(kernel.memory),
        block_io: blockIo(kernel.memory),
        page_fs: pageFs(kernel.memory),
      },
    });
    const kExp = kInst.exports;
    hostKExp = kExp;
    kernelThread(kExp, helperStackTop(kExp, 'hostFwd'));
    const enc = new TextEncoder();
    for (const [gpath, id, ro] of pageFsMounts) {
      const b = enc.encode(gpath);
      new Uint8Array(scratch.buffer, 0, b.length).set(b);
      if (ro && kExp.k_pagefs_mount_ro) kExp.k_pagefs_mount_ro(0n, b.length, id);
      else kExp.k_pagefs_mount(0n, b.length, id);
    }

    // Optional virtio-serial ports (modem / bluetooth) over WebSocket bridge.
    let vportChannel = undefined;
    let vportMask = 0;
    const wsProto = root.startsWith('https://') ? 'wss://' : 'ws://';
    const wsBase = `${wsProto}${root.replace(/^https?:\/\//, '')}/ws/vport`;
    if (bootConfig.vports?.modem) vportMask |= VPORT_MODEM;
    if (bootConfig.vports?.bluetooth) vportMask |= VPORT_BLUETOOTH;
    if (vportMask) {
      vportChannel = makeVportChannel();
      vportServer = serveVports(
        {
          modem: bootConfig.vports?.modem ? 'modem' : undefined,
          bluetooth: bootConfig.vports?.bluetooth ? 'bluetooth' : undefined,
        },
        vportChannel,
        { createConnection: createWsVportConnector(wsBase) },
      );
    }

    // Prepare root filesystem overlay files, top-level files, dirs, symlinks.
    const files = {};
    const modes = {};
    const mtimes = {};
    const symlinks = { ...(bootConfig.topSymlinks ?? {}) };
    const dirs = [...(bootConfig.writableDirs ?? []), '/data/local', '/data/local/tmp', '/gexdata', '/gexlog'];

    for (const tf of bootConfig.topFiles ?? []) {
      files[tf.path] = base64ToU8(tf.b64);
      modes[tf.path] = tf.mode ?? 0o644;
      mtimes[tf.path] = tf.mtime ?? 0;
    }

    // Top-level overlay files (e.g. /firststage, /init.ranchu.rc).
    // Partition-internal overlays (/vendor/etc/fstab.ranchu) are served by PageFs.
    const partPrefixes = new Set((bootConfig.partitions ?? []).map((p) => `/${p}/`));
    let elf = null;
    for (const [gp, info] of Object.entries(bootConfig.overlays ?? {})) {
      const bytes = base64ToU8(info.b64);
      if (gp === '/firststage') elf = bytes;
      const insidePart = [...partPrefixes].some((pref) => gp.startsWith(pref));
      if (!insidePart) {
        files[gp] = bytes;
        modes[gp] = info.mode ?? 0o644;
        mtimes[gp] = typeof info.mtime === 'number' ? info.mtime : Math.trunc(Date.now() / 1000);
      }
    }
    if (!elf) throw new Error('Missing /firststage binary in /api/boot-config');

    // Deterministic, auto-invalidating OPFS xcache key derived from actual
    // runtime emission options (disabled if manifestEtag is absent or opted out).
    const XCACHE_PREFIX = 'android17-';
    const cgenMode = bootConfig.cgenUrl ? (1 | 4) : 0;
    const cgenUrlAbs = bootConfig.cgenUrl ? `${root}${bootConfig.cgenUrl}` : '';
    const elfUnitsStr = bootConfig.elfUnits || '';
    const xcacheSwitches = [
      `m64=${globalThis.GEX_MEM64 ? 1 : 0}`,
      `big64=${globalThis.GEX_BIG64 ? 1 : 0}`,
      'ng=1',
      'dense=1',
      `fjit=${msg.fjit ?? 0}`,
      `cgen=${cgenMode}`,
      `cgend=${bootConfig.cgenDigest ?? ''}`,
      `elfu=${elfUnitsStr}`,
    ].join(':');
    activeXcacheName = (msg.xcache !== false && bootConfig.manifestEtag)
      ? xcCacheName({
          prefix: XCACHE_PREFIX,
          manifestEtag: bootConfig.manifestEtag,
          kernelBytes,
          shimBytes,
          seedBytes,
          switches: xcacheSwitches,
        })
      : '';
    xcachePruned = false;
    xcacheLastSavedBytes = 0;
    xcacheDisabled = false;
    xcacheBackoffMs = 15000;
    xcacheNextAt = 0;

    const workerRealUrl = new URL('../../hosts/browser/js/worker.mjs', import.meta.url).href;
    let workerBlobUrl = workerRealUrl;
    try {
      workerBlobUrl = await buildWorkerBlobGraph(workerRealUrl);
    } catch (e) {
      console.warn(`[browser-android] worker blob graph fallback: ${e?.message ?? e}`);
    }
    let workerSerial = 0;
    const outDecoders = new Map();
    const outCarries = new Map();

    host = new ProcessHost({
      makeWorker: () => new Worker(workerBlobUrl, { type: 'module', name: `gex-w${++workerSerial}` }),
      shim: shimBytes,
      guest: seedBytes,
      kernel,
      extra: {
        rawOutput: true,
        forwardKmsg: true,
        shared: true,
        mem64: true,
        dense: undefined, // dense dispatch is default
        nullGuard: 1,
        timeScale,
        emulatorHost: true,
        hibernateMain: 1,
        hibernateMs,
        mem64LiveMax,
        mem64HardMax,
        mem64SpawnTimeoutMs: 60000,
        unitCache: 1,
        fjit: msg.fjit || undefined,
        coldEvictMs: msg.coldEvictMs || undefined,
        cgen: cgenMode ? { mode: cgenMode, url: cgenUrlAbs } : undefined,
        elfUnits: elfUnitsStr || undefined,
        xcache: activeXcacheName || undefined,
        xcacheHostManaged: activeXcacheName ? true : undefined,
        gfxstreamChannel,
        vportChannel,
        vportMask: vportMask || undefined,
        pageFs: { ctl: pageFsCtl },
        bootconfig: bootConfig.bootconfig,
      },
      onOutput: (fd, text, pid, m) => {
        const key = `${pid ?? 0}:${fd ?? 1}`;
        let s;
        if (m?.bytes) {
          let dec = outDecoders.get(key);
          if (!dec) { dec = new TextDecoder(); outDecoders.set(key, dec); }
          s = dec.decode(m.bytes, { stream: true });
        } else {
          s = String(text ?? '');
        }
        if (!s) return;
        const combined = (outCarries.get(key) ?? '') + s;
        const lines = combined.split('\n');
        outCarries.set(key, lines.pop() ?? '');
        if (lines.length > 0) emit('console', { fd, pid, lines });
      },
      readStdin: () => {
        if (stdinQueue.length > 0) return stdinQueue.shift();
        return new Promise((resolve) => { stdinWaiters.push(resolve); });
      },
      onExit: (m, pid) => {
        const prefix = `${pid ?? 0}:`;
        for (const key of [...outCarries.keys()]) {
          if (!key.startsWith(prefix)) continue;
          const tail = outCarries.get(key);
          const fd = Number(key.slice(prefix.length)) || 1;
          if (tail) emit('console', { fd, pid, lines: [tail] });
          outCarries.delete(key);
          outDecoders.delete(key);
        }
        if (pid === 1) emit('initExit', { status: m.status, threw: !!m.threw });
      },
    });

    const tStart = performance.now();
    statsTimer = setInterval(() => {
      if (!host) return;
      const ws = host.workerStats;
      emit('telemetry', {
        uptimeMs: Math.round(performance.now() - tStart),
        workers: ws.total,
        hibernated: ws.hib,
        hibRespawns: ws.hibRespawns,
        procs: ws.liveProcs,
        mem64Logical: ws.mem64Logical,
        mem64PendingReclaim: ws.mem64PendingReclaim,
        mem64Occupied: ws.mem64Occupied,
        mem64Evicted: ws.evictedProcs,
        mem64Evictions: ws.evictions,
        mem64Restores: ws.restores,
        mem64EvictedBytes: ws.evictedBytes,
        mem64SoftMax: mem64LiveMax,
        mem64HardMax: mem64HardMax,
      });
    }, 1000);

    if (activeXcacheName && hostKExp?.k_store_unsaved_bytes) {
      xcacheTimer = setInterval(async () => {
        if (!host || !hostKExp || !activeXcacheName || xcacheInFlight || xcacheDisabled) return;
        if (Date.now() < xcacheNextAt) return;
        const unsaved = hostKExp.k_store_unsaved_bytes() >>> 0;
        const threshold = Math.max(8 << 20, Math.floor(xcacheLastSavedBytes * 0.25));
        if (unsaved < threshold) return;
        xcacheInFlight = true;
        try {
          const res = await host.xcacheCheckpoint(hostKExp, {
            name: activeXcacheName,
            minBytes: threshold,
            label: 'growth',
          });
          if (res?.saved) {
            xcacheLastSavedBytes = res.bytes;
            xcacheBackoffMs = 15000;
            xcacheNextAt = 0;
            if (!xcachePruned) {
              xcachePruned = true;
              xcPrune(XCACHE_PREFIX, activeXcacheName).catch(() => {});
            }
          } else if (res?.reason === 'over_mark_limit') {
            xcacheDisabled = true;
          } else if (res?.reason === 'error' || res?.reason === 'oom') {
            xcacheBackoffMs = Math.min(600_000, xcacheBackoffMs * 4);
            xcacheNextAt = Date.now() + xcacheBackoffMs;
          }
        } catch {
          xcacheBackoffMs = Math.min(600_000, xcacheBackoffMs * 4);
          xcacheNextAt = Date.now() + xcacheBackoffMs;
        } finally {
          xcacheInFlight = false;
        }
      }, 15000);
    }

    emit('phase', { phase: 'booting', detail: 'Starting Android 17 PID 1 (/firststage)...' });

    const status = await host.start({
      elf,
      files,
      args: ['/firststage'],
      opts: {
        uid: 0,
        gid: 0,
        stdin: null, // Hold stdin open (never send EOF) so Android console shell stays alive.
        dirs,
        symlinks,
        modes,
        mtimes,
      },
    });

    emit('exited', { status });
  } catch (e) {
    emit('error', { message: String(e?.stack ?? e) });
  } finally {
    if (statsTimer) { clearInterval(statsTimer); statsTimer = null; }
    if (xcacheTimer) { clearInterval(xcacheTimer); xcacheTimer = null; }
  }
};
