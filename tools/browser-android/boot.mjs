// Main-thread controller for booting Android 17 in stock Chrome.
//
// Coordinates:
//   1. Dedicated WebGL2 OffscreenCanvas Worker (`gfxstream-web-worker.mjs`)
//   2. Dedicated PageFs Worker (`pagefs-web-worker.mjs`)
//   3. Dedicated ProcessHost orchestrator Worker (`boot-worker.mjs`)
//
// Exposes a decoupled callback/event surface so the UI stays cleanly separated
// from runtime internals.

import { makeGfxstreamChannel } from '../../hosts/browser/js/gfxstream-bridge.mjs';
import { startWebGfxstream } from '../../hosts/browser/js/gfxstream-web.mjs';
import { makePageFsControl, markPageFsDead } from '../../hosts/browser/js/page-fs.mjs';

export async function startBrowserAndroid(canvas, {
  baseUrl = window.location.origin,
  mem64LiveMax = 44,
  mem64HardMax = 50,
  hibernateMs = 2000,
  timeScale = 8,
  xcache = undefined,
  fjit = undefined,
  coldEvictMs = undefined,
  onPhase = null,
  onFrame = null,
  onKmsg = null,
  onLogcat = null,
  onTelemetry = null,
  onGfxLog = null,
  onError = null,
  onExit = null,
} = {}) {
  if (!window.crossOriginIsolated) {
    throw new Error('SharedArrayBuffer requires Cross-Origin-Opener-Policy & Cross-Origin-Embedder-Policy headers');
  }

  const root = baseUrl.replace(/\/+$/, '');
  onPhase?.('fetching_config', 'Fetching Android 17 boot configuration...');
  const cfgAc = new AbortController();
  const cfgTimer = setTimeout(() => cfgAc.abort(), 30000);
  let cfgResp;
  try {
    cfgResp = await fetch(`${root}/api/boot-config`, { signal: cfgAc.signal });
  } finally {
    clearTimeout(cfgTimer);
  }
  if (!cfgResp.ok) throw new Error(`GET /api/boot-config failed (${cfgResp.status})`);
  const bootConfig = await cfgResp.json();

  const width = bootConfig.display?.width ?? 1080;
  const height = bootConfig.display?.height ?? 1920;
  const dpi = bootConfig.display?.dpi ?? 420;
  canvas.width = width;
  canvas.height = height;

  let stopped = false;
  let stopPromise = null;
  let gfx = null;
  let pageFsCtl = null;
  let pageFsWorker = null;
  let bootWorker = null;
  let rejectPageFs = null;
  let resolveBootStopped = null;
  let frames = 0;

  const stop = () => {
    if (stopPromise) return stopPromise;
    stopped = true;
    if (rejectPageFs) {
      const rej = rejectPageFs;
      rejectPageFs = null;
      rej(new Error('stopped'));
    }
    stopPromise = (async () => {
      // Stop orchestrator FIRST (allowing its bounded pre-stop xcache checkpoint
      // and host.stop() to finish while PageFs is still alive so stat checks
      // never fail with EIO).
      if (bootWorker) {
        const bw = bootWorker;
        await new Promise((done) => {
          let settled = false;
          const finish = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolveBootStopped = null;
            try { bw.terminate(); } catch {}
            done();
          };
          resolveBootStopped = finish;
          const timer = setTimeout(finish, 10000);
          try { bw.postMessage({ kind: 'stop' }); } catch { finish(); }
        });
      }
      if (pageFsCtl) markPageFsDead(pageFsCtl);
      if (pageFsWorker) {
        const pw = pageFsWorker;
        try { pw.postMessage({ kind: 'stop' }); } catch {}
        setTimeout(() => { try { pw.terminate(); } catch {} }, 250);
      }
      try { gfx?.stop(); } catch {}
    })();
    return stopPromise;
  };

  try {
    // 1. Start WebGL2 OffscreenCanvas gfxstream Worker first and await ready.
    onPhase?.('starting_gpu', `Initializing WebGL2 OffscreenCanvas (${width}x${height} @ ${dpi} dpi)...`);
    const gfxstreamChannel = makeGfxstreamChannel();
    gfx = startWebGfxstream(canvas, gfxstreamChannel, {
      wasmUrl: `${root}/runtime/files/out/gex/gex_gfxstream_web.wasm`,
      width,
      height,
      dpi,
      onPresent: (info) => {
        frames++;
        onFrame?.({ ...info, frames });
      },
      onLog: (text) => onGfxLog?.(text),
      onDead: (err) => {
        onError?.(err);
        stop();
      },
    });
    await Promise.race([
      gfx.ready,
      new Promise((_, reject) => setTimeout(() => reject(new Error('WebGL2 GPU Worker startup timed out')), 30000)),
    ]);
    if (stopped) throw new Error('stopped');

    // 2. Start dedicated PageFs Worker and load immutable sysroot manifest.
    onPhase?.('starting_pagefs', 'Loading Android 17 sysroot manifest into PageFs Worker...');
    pageFsCtl = makePageFsControl();
    pageFsWorker = new Worker(new URL('../../hosts/browser/js/pagefs-web-worker.mjs', import.meta.url), { type: 'module' });
    const pageFsMounts = await new Promise((resolve, reject) => {
      let settled = false;
      const readyTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        rejectPageFs = null;
        reject(new Error('PageFs Worker startup timed out'));
      }, 45000);
      rejectPageFs = (e) => {
        if (settled) return;
        settled = true;
        clearTimeout(readyTimer);
        reject(e);
      };
      pageFsWorker.onmessage = (ev) => {
        const m = ev.data;
        if (m?.kind === 'ready' && !settled) {
          settled = true;
          clearTimeout(readyTimer);
          rejectPageFs = null;
          resolve(m.mounts);
        } else if (m?.kind === 'error') {
          const err = new Error(m.message || 'PageFs Worker error');
          if (!settled) { settled = true; clearTimeout(readyTimer); rejectPageFs = null; reject(err); }
          else { markPageFsDead(pageFsCtl); onError?.(err); stop(); }
        } else if (m?.kind === 'logcat' && Array.isArray(m.lines)) {
          onLogcat?.(m.lines);
        }
      };
      pageFsWorker.onerror = (ev) => {
        const err = new Error(ev?.message || 'PageFs Worker crashed');
        if (!settled) { settled = true; clearTimeout(readyTimer); rejectPageFs = null; reject(err); }
        else { markPageFsDead(pageFsCtl); onError?.(err); stop(); }
      };
      pageFsWorker.postMessage({
        kind: 'init',
        ctl: pageFsCtl,
        baseUrl: root,
        manifestUrl: `${root}/api/sysroot-manifest`,
        topSymlinks: bootConfig.topSymlinks ?? {},
        overlays: bootConfig.overlays ?? {},
      });
    });
    if (stopped) throw new Error('stopped');

    // 3. Start dedicated ProcessHost orchestrator Worker.
    onPhase?.('starting_host', 'Launching Android 17 orchestrator Worker...');
    bootWorker = new Worker(new URL('./boot-worker.mjs', import.meta.url), { type: 'module' });
    bootWorker.onmessage = (ev) => {
      const m = ev.data;
      if (!m) return;
      if (m.kind === 'stopped') { resolveBootStopped?.(); return; }
      if (m.kind === 'phase') onPhase?.(m.phase, m.detail);
      else if (m.kind === 'console') onKmsg?.(m.lines, m.fd, m.pid);
      else if (m.kind === 'telemetry') onTelemetry?.({ ...m, frames });
      else if (m.kind === 'error') { onError?.(new Error(m.message)); stop(); }
      else if (m.kind === 'exited' || m.kind === 'initExit') onExit?.(m);
    };
    bootWorker.onerror = (ev) => {
      resolveBootStopped?.();
      onError?.(new Error(ev?.message || 'Orchestrator Worker crashed'));
      stop();
    };

    if (stopped) throw new Error('stopped');
    bootWorker.postMessage({
      kind: 'start',
      baseUrl: root,
      bootConfig,
      gfxstreamChannel,
      pageFsCtl,
      pageFsMounts,
      mem64LiveMax,
      mem64HardMax,
      hibernateMs,
      timeScale,
      xcache,
      fjit,
      coldEvictMs,
    });
  } catch (e) {
    await stop();
    throw e;
  }

  return {
    bootConfig,
    sendConsoleInput(text) {
      bootWorker?.postMessage({ kind: 'stdin', text });
    },
    stop,
  };
}
