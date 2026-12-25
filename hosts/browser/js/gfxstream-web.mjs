// Main-thread launcher for the browser WebGL2 OffscreenCanvas gfxstream Worker.
//
// Transfers control of `<canvas>` to `gfxstream-web-worker.mjs`, which loads
// `gex_gfxstream_web.wasm` and serves `gfxstream-bridge.mjs` over the shared
// RPC channel using `Atomics.waitAsync`.

import {
  GFX_HOST,
  GFX_LOCK,
  GFX_STATE,
  GFX_STOPPED,
  gfxSlowMs,
} from './gfxstream-bridge.mjs';

export function startWebGfxstream(
  canvas,
  channel,
  {
    wasmUrl,
    wasmBytes = null,
    width = 1080,
    height = 1920,
    dpi = 420,
    slowMs = gfxSlowMs(),
    onPresent = null,
    onLog = (text) => console.warn(text),
    onDead = null,
  } = {},
) {
  const offscreen = canvas instanceof OffscreenCanvas ? canvas : canvas.transferControlToOffscreen();
  const worker = new Worker(new URL('./gfxstream-web-worker.mjs', import.meta.url), { type: 'module' });
  const ctl = channel ? new Int32Array(channel.control) : null;

  let up = false;
  let stopping = false;
  let deadNotified = false;
  let nextDirectId = 1;
  const directWaiters = new Map();

  const rejectDirectWaiters = (reason) => {
    const err = reason instanceof Error ? reason : new Error(String(reason));
    for (const w of directWaiters.values()) w.reject(err);
    directWaiters.clear();
  };

  const closeLane = (reason = 'gfxstream stopped') => {
    rejectDirectWaiters(reason);
    if (!ctl) return;
    Atomics.store(ctl, GFX_HOST, -1);
    Atomics.store(ctl, GFX_STATE, GFX_STOPPED);
    Atomics.notify(ctl, GFX_STATE, Infinity);
    Atomics.notify(ctl, GFX_LOCK, Infinity);
  };

  const ready = new Promise((resolve, reject) => {
    worker.onmessage = (ev) => {
      const m = ev.data;
      if (m?.kind === 'ready') {
        up = true;
        resolve();
      } else if (m?.kind === 'error') {
        closeLane();
        const err = new Error(m.message || 'gfxstream-web-worker failed');
        if (!up) reject(err);
        else if (!stopping && !deadNotified) {
          deadNotified = true;
          onDead?.(err);
        }
      } else if (m?.kind === 'present') {
        onPresent?.(m);
      } else if (m?.kind === 'log') {
        onLog?.(m.text);
      } else if (m?.kind === 'directTestResult') {
        const w = directWaiters.get(m.id);
        if (w) {
          directWaiters.delete(m.id);
          if (m.error) w.reject(new Error(m.error));
          else w.resolve(m.results);
        }
      }
    };
    worker.onerror = (ev) => {
      closeLane();
      const err = new Error(ev?.message || 'gfxstream-web-worker error');
      if (!up) reject(err);
      else if (!stopping && !deadNotified) {
        deadNotified = true;
        onDead?.(err);
      }
    };
  });

  const transfer = [offscreen];
  if (wasmBytes instanceof ArrayBuffer) transfer.push(wasmBytes);
  worker.postMessage(
    { kind: 'init', canvas: offscreen, channel, wasmUrl, wasmBytes, width, height, dpi, slowMs },
    transfer,
  );

  return {
    ready,
    worker,
    directTest(ops) {
      const id = nextDirectId++;
      return new Promise((resolve, reject) => {
        directWaiters.set(id, { resolve, reject });
        worker.postMessage({ kind: 'directTest', id, ops });
      });
    },
    stop() {
      stopping = true;
      closeLane();
      try { worker.postMessage({ kind: 'stop' }); } catch {}
      worker.terminate();
    },
  };
}
