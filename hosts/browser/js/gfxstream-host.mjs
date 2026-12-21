// Node-only launcher for the dedicated gfxstream RPC Worker.
//
// Kept separate from `gfxstream-bridge.mjs` because `worker.mjs` imports the
// bridge into browser bundles, and `runtime/build.sh` emits a Worker chunk
// wherever `new Worker(new URL(...))` appears.

import { Worker } from 'node:worker_threads';
import {
  GFX_HOST,
  GFX_LOCK,
  GFX_STATE,
  GFX_STOPPED,
  gfxSlowMs,
} from './gfxstream-bridge.mjs';

export function serveGfxstreamWorker(
  addonPath,
  channel,
  { slowMs = gfxSlowMs(), onDead } = {},
) {
  const ctl = new Int32Array(channel.control);
  const worker = new Worker(new URL('./gfxstream-worker.mjs', import.meta.url), {
    workerData: { addonPath, channel, slowMs },
    execArgv: [],
    resourceLimits: { stackSizeMb: 8 },
  });
  let up = false;
  let stopping = false;
  let failure = null;
  let deadNotified = false;

  const closeLane = () => {
    Atomics.store(ctl, GFX_HOST, -1); // first: bars new clients
    Atomics.store(ctl, GFX_STATE, GFX_STOPPED);
    Atomics.notify(ctl, GFX_STATE, Infinity);
    Atomics.notify(ctl, GFX_LOCK, Infinity);
  };

  const ready = new Promise((resolve, reject) => {
    worker.once('message', () => {
      up = true;
      worker.unref();
      resolve();
    });
    worker.on('error', (e) => {
      failure = e;
    });
    worker.once('exit', (code) => {
      closeLane();
      const err = failure ?? new Error(`gfxstream worker exited (${code})`);
      if (!up) {
        if (stopping) resolve();
        else reject(err);
      } else if (!stopping && !deadNotified) {
        deadNotified = true;
        onDead?.(err);
      }
    });
  });

  return {
    ready,
    worker,
    stop() {
      stopping = true;
      closeLane();
    },
  };
}
