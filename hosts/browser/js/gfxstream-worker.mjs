// Dedicated Node Worker serving the gfxstream SharedArrayBuffer RPC channel
// off the main event loop via blocking `Atomics.wait`.
//
// Main must `process.dlopen` the native addon first and keep it loaded for the
// lifetime of the process so teardown of this Worker cannot unmap code that
// Rust `gex-node-render` threads are still running.

import { writeSync } from 'node:fs';
import { parentPort, workerData } from 'node:worker_threads';
import {
  GFX_HOST,
  GFX_REQUEST,
  GFX_STATE,
  GFX_STOPPED,
  createGfxstreamDispatcher,
} from './gfxstream-bridge.mjs';

const { addonPath, channel, slowMs = 0 } = workerData;

const mod = { exports: {} };
process.dlopen(mod, addonPath);
const glAddon = mod.exports;

const ctl = new Int32Array(channel.control);
const dispatchOne = createGfxstreamDispatcher(glAddon, channel, {
  slowMs,
  onError(e) {
    try {
      writeSync(2, `[gex-gfxstream-worker] ${e?.stack ?? e}\n`);
    } catch {}
  },
});

// Claim HOST atomically so a `stop()` issued before startup finishes cannot be
// undone by a blind store.
if (Atomics.compareExchange(ctl, GFX_HOST, 0, 1) !== 0) {
  process.exit(0);
}

parentPort.postMessage({ kind: 'ready' });

for (;;) {
  if (Atomics.load(ctl, GFX_HOST) <= 0) break;
  const st = Atomics.load(ctl, GFX_STATE);
  if (st === GFX_REQUEST) {
    dispatchOne();
    continue;
  }
  if (st === GFX_STOPPED) break;
  Atomics.wait(ctl, GFX_STATE, st, 250);
}
