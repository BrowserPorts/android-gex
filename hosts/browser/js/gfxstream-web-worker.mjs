// Dedicated browser WebGL2 OffscreenCanvas Worker serving the gfxstream
// SharedArrayBuffer RPC channel (`gfxstream-bridge.mjs`) via `Atomics.waitAsync`
// and `gex_gfxstream_web.wasm`.
//
// Never spin-blocks on `Atomics.wait`: WebGL2 `clientWaitSync` only signals
// after yielding to the browser event loop, and back-to-back requests yield
// every `BUDGET_MS` so canvas presentation and fence completion stay responsive.

import {
  GFX_ARG0,
  GFX_ARG1,
  GFX_HOST,
  GFX_HOST_US,
  GFX_LEN,
  GFX_LOCK,
  GFX_OP,
  GFX_REPLY,
  GFX_REQUEST,
  GFX_RESULT,
  GFX_STATE,
  GFX_STOPPED,
} from './gfxstream-bridge.mjs';
import { WebGl2GfxBackend } from './gfxstream-web-gl.mjs';

const OP_OPEN = 1;
const OP_WRITE = 2;
const OP_READ = 3;
const OP_POLL = 4;
const OP_CLOSE = 5;
const OP_WAIT_FENCE = 6;
const OP_DMA_ALLOC = 7;
const OP_DMA_FREE = 8;
const OP_DMA_READ = 9;
const OP_DMA_WRITE = 10;
const OP_DMA_CHANGES = 11;

const GFX_BLOCKED = -1000;
const BUDGET_MS = 8;

let backend = null;
let wasm = null;
let scratchPtr = 0;
let scratchCap = 0;
let active = false;
let inFlight = false;
let fatal = false;
let ctl = null;
let data = null;

// Zero-clamp event-loop yielder (avoids nested `setTimeout(..., 0)` 4 ms clamping).
const yieldChan = new MessageChannel();
let yieldCb = null;
yieldChan.port1.onmessage = () => {
  const cb = yieldCb;
  yieldCb = null;
  if (cb) cb();
};
function yieldMacrotask(cb) {
  yieldCb = cb;
  yieldChan.port2.postMessage(0);
}

function failFatal(reason) {
  if (fatal) return;
  fatal = true;
  active = false;
  if (ctl) {
    Atomics.store(ctl, GFX_HOST, -1);
    Atomics.store(ctl, GFX_STATE, GFX_STOPPED);
    Atomics.notify(ctl, GFX_STATE, Infinity);
    Atomics.notify(ctl, GFX_LOCK, Infinity);
  }
  self.postMessage({ kind: 'error', message: String(reason) });
}

function ensureScratch(need) {
  if (need <= scratchCap && scratchPtr) return scratchPtr;
  if (scratchPtr) wasm.gfx_free(scratchPtr, scratchCap);
  const cap = Math.max(64 * 1024, need);
  scratchPtr = wasm.gfx_alloc(cap) >>> 0;
  if (!scratchPtr) {
    scratchCap = 0;
    throw new Error(`gfx_alloc(${cap}) returned null`);
  }
  scratchCap = cap;
  return scratchPtr;
}

function finishReply(res, t0, slowMs) {
  if (slowMs > 0) {
    const hostUs = Math.min(0x7fffffff, Math.max(0, Math.round((performance.now() - t0) * 1000)));
    Atomics.store(ctl, GFX_HOST_US, hostUs);
  }
  Atomics.store(ctl, GFX_RESULT, res | 0);
  Atomics.compareExchange(ctl, GFX_STATE, GFX_REQUEST, GFX_REPLY);
  Atomics.notify(ctl, GFX_STATE, 1);
  inFlight = false;
}

function pollFenceAsync(lo, hi, onDone) {
  const step = () => {
    if (!active || fatal || backend.contextLost) {
      if (backend?.contextLost) failFatal('WebGL2 context lost');
      onDone(-5);
      return;
    }
    try {
      if (wasm.gfx_poll_fence(lo >>> 0, hi >>> 0)) {
        onDone(0);
        return;
      }
    } catch (e) {
      failFatal(`gfx_poll_fence trapped: ${e?.stack ?? e}`);
      onDone(-5);
      return;
    }
    setTimeout(step, 1);
  };
  yieldMacrotask(step);
}

function resumeBlockedWriteAsync(handle, deadlineMs, lastBlockedKey, onDone) {
  const step = () => {
    if (!active || fatal || backend.contextLost) {
      if (backend?.contextLost) failFatal('WebGL2 context lost');
      onDone(-5);
      return;
    }
    const timedOut = deadlineMs !== Infinity && performance.now() >= deadlineMs;
    let res;
    try {
      res = wasm.gfx_write_resume(handle >>> 0, timedOut ? 1 : 0) | 0;
    } catch (e) {
      failFatal(`gfx_write_resume trapped: ${e?.stack ?? e}`);
      onDone(-5);
      return;
    }
    if (res === GFX_BLOCKED) {
      const key = `${wasm.gfx_blocked_kind()}:${wasm.gfx_blocked_handle_lo()}:${wasm.gfx_blocked_handle_hi()}`;
      let nextDeadline = deadlineMs;
      if (key !== lastBlockedKey) {
        const nextTimeout = wasm.gfx_blocked_timeout_ms() >>> 0;
        nextDeadline = nextTimeout === 0xffffffff ? Infinity : (performance.now() + nextTimeout);
      }
      setTimeout(() => resumeBlockedWriteAsync(handle, nextDeadline, key, onDone), 1);
      return;
    }
    onDone(res);
  };
  yieldMacrotask(step);
}

function dispatchOne(slowMs, onContinue) {
  if (inFlight) return false;
  if (Atomics.load(ctl, GFX_STATE) !== GFX_REQUEST) return false;
  inFlight = true;
  const t0 = slowMs > 0 ? performance.now() : 0;
  const op = Atomics.load(ctl, GFX_OP);
  const arg0 = Atomics.load(ctl, GFX_ARG0) >>> 0;
  const arg1 = Atomics.load(ctl, GFX_ARG1) >>> 0;
  const len = Atomics.load(ctl, GFX_LEN) >>> 0;

  let res = -5;
  try {
    if (backend.contextLost) {
      res = -5;
    } else if (op === OP_OPEN) {
      const n = Math.min(len, data.byteLength);
      const ptr = ensureScratch(n);
      new Uint8Array(wasm.memory.buffer, ptr, n).set(data.subarray(0, n));
      res = wasm.gfx_open(ptr, n) | 0;
    } else if (op === OP_WRITE) {
      const n = Math.min(len, data.byteLength);
      const ptr = ensureScratch(n);
      new Uint8Array(wasm.memory.buffer, ptr, n).set(data.subarray(0, n));
      res = wasm.gfx_write(arg0, ptr, n) | 0;
      if (res === GFX_BLOCKED) {
        const timeoutMs = wasm.gfx_blocked_timeout_ms() >>> 0;
        const deadlineMs = timeoutMs === 0xffffffff ? Infinity : (performance.now() + timeoutMs);
        const key = `${wasm.gfx_blocked_kind()}:${wasm.gfx_blocked_handle_lo()}:${wasm.gfx_blocked_handle_hi()}`;
        resumeBlockedWriteAsync(arg0, deadlineMs, key, (finalRes) => {
          finishReply(finalRes, t0, slowMs);
          onContinue();
        });
        return 'async';
      }
    } else if (op === OP_READ) {
      const cap = Math.min(len, data.byteLength);
      const ptr = ensureScratch(cap);
      res = wasm.gfx_read(arg0, ptr, cap) | 0;
      if (res > 0) {
        data.set(new Uint8Array(wasm.memory.buffer, ptr, res), 0);
      }
    } else if (op === OP_POLL) {
      res = wasm.gfx_poll(arg0) | 0;
    } else if (op === OP_CLOSE) {
      wasm.gfx_close(arg0);
      res = 0;
    } else if (op === OP_WAIT_FENCE) {
      if (wasm.gfx_poll_fence(arg0, arg1)) {
        res = 0;
      } else {
        pollFenceAsync(arg0, arg1, (finalRes) => {
          finishReply(finalRes, t0, slowMs);
          onContinue();
        });
        return 'async';
      }
    } else if (op === OP_DMA_ALLOC) {
      res = wasm.gfx_dma_alloc(arg0) | 0;
    } else if (op === OP_DMA_FREE) {
      wasm.gfx_dma_free(arg0);
      res = 0;
    } else if (op === OP_DMA_READ) {
      const cap = Math.min(len, data.byteLength);
      const ptr = ensureScratch(cap);
      res = wasm.gfx_dma_read(arg0, ptr, cap) | 0;
      if (res === 1 && cap > 0) {
        data.set(new Uint8Array(wasm.memory.buffer, ptr, cap), 0);
      }
    } else if (op === OP_DMA_WRITE) {
      const n = Math.min(len, data.byteLength);
      const ptr = ensureScratch(n);
      new Uint8Array(wasm.memory.buffer, ptr, n).set(data.subarray(0, n));
      res = wasm.gfx_dma_write(arg0, ptr, n) | 0;
    } else if (op === OP_DMA_CHANGES) {
      res = wasm.gfx_dma_changes() | 0;
    }
  } catch (e) {
    self.postMessage({ kind: 'log', text: `[gex-gfxstream-web] op ${op} threw: ${e?.stack ?? e}` });
    failFatal(`gfxstream op ${op} failed: ${e?.message ?? e}`);
    res = -5;
  }
  finishReply(res, t0, slowMs);
  return true;
}

function startRpcLoop(slowMs) {
  function pump() {
    if (!active || inFlight) return;
    const tSlice = performance.now();
    for (;;) {
      const st = Atomics.load(ctl, GFX_STATE);
      if (st === GFX_REQUEST) {
        const r = dispatchOne(slowMs, pump);
        if (r === 'async') return;
        if (performance.now() - tSlice >= BUDGET_MS) {
          yieldMacrotask(pump);
          return;
        }
        continue;
      }
      if (st === GFX_STOPPED || Atomics.load(ctl, GFX_HOST) <= 0) {
        active = false;
        return;
      }
      const w = Atomics.waitAsync(ctl, GFX_STATE, st);
      if (!w.async) {
        if (!active || inFlight) return;
        continue;
      }
      w.value.then(() => {
        if (!active || inFlight) return;
        pump();
      });
      return;
    }
  }
  pump();
}

self.onmessage = async (ev) => {
  const msg = ev.data;
  if (msg?.kind === 'init') {
    try {
      const { canvas, channel, wasmUrl, wasmBytes, width = 1080, height = 1920, dpi = 420, slowMs = 0 } = msg;
      backend = new WebGl2GfxBackend(canvas, {
        onLog: (text) => self.postMessage({ kind: 'log', text }),
        onPresent: (info) => self.postMessage({ kind: 'present', ...info }),
        onContextLost: () => failFatal('WebGL2 context lost'),
      });
      const bytes = wasmBytes ?? await (await fetch(wasmUrl)).arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, backend.imports());
      wasm = instance.exports;
      backend.attachWasm(wasm);
      const rc = wasm.gfx_init(width | 0, height | 0, dpi | 0);
      if (rc !== 0) throw new Error(`gfx_init(${width}, ${height}, ${dpi}) failed (${rc})`);
      if (channel) {
        ctl = new Int32Array(channel.control);
        data = new Uint8Array(channel.data);
        if (Atomics.compareExchange(ctl, GFX_HOST, 0, 1) !== 0) {
          self.postMessage({ kind: 'error', message: 'gfxstream channel already claimed' });
          return;
        }
        active = true;
        startRpcLoop(slowMs);
      }
      self.postMessage({ kind: 'ready' });
    } catch (e) {
      self.postMessage({ kind: 'error', message: String(e?.stack ?? e) });
    }
    return;
  }
  if (msg?.kind === 'directTest') {
    // Direct wire-stream test hook (used by browser unit tests without SAB RPC).
    try {
      const ops = msg.ops ?? [];
      const results = [];
      for (const item of ops) {
        if (item.op === 'open') {
          const enc = new TextEncoder().encode(item.name);
          const ptr = ensureScratch(enc.length);
          new Uint8Array(wasm.memory.buffer, ptr, enc.length).set(enc);
          results.push(wasm.gfx_open(ptr, enc.length) | 0);
        } else if (item.op === 'write') {
          const buf = item.bytes instanceof Uint8Array ? item.bytes : new Uint8Array(item.bytes);
          const ptr = ensureScratch(buf.length);
          new Uint8Array(wasm.memory.buffer, ptr, buf.length).set(buf);
          let r = wasm.gfx_write(item.handle >>> 0, ptr, buf.length) | 0;
          while (r === GFX_BLOCKED) {
            await new Promise((res) => setTimeout(res, 2));
            r = wasm.gfx_write_resume(item.handle >>> 0, 0) | 0;
          }
          results.push(r);
        } else if (item.op === 'read') {
          const cap = item.cap >>> 0;
          const ptr = ensureScratch(cap);
          const n = wasm.gfx_read(item.handle >>> 0, ptr, cap) | 0;
          results.push(n > 0 ? new Uint8Array(wasm.memory.buffer, ptr, n).slice() : n);
        } else if (item.op === 'close') {
          wasm.gfx_close(item.handle >>> 0);
          results.push(0);
        } else if (item.op === 'readCanvasPixel') {
          const gl = backend.gl;
          const px = new Uint8Array(4);
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          gl.readPixels(item.x | 0, item.y | 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
          results.push(Array.from(px));
        } else if (item.op === 'stats') {
          results.push({ posts: wasm.gfx_posts() >>> 0, colorBuffers: wasm.gfx_color_buffer_count() >>> 0 });
        }
      }
      self.postMessage({ kind: 'directTestResult', id: msg.id, results });
    } catch (e) {
      self.postMessage({ kind: 'directTestResult', id: msg.id, error: String(e?.stack ?? e) });
    }
    return;
  }
  if (msg?.kind === 'stop') {
    active = false;
    if (ctl) {
      Atomics.store(ctl, GFX_HOST, -1);
      Atomics.store(ctl, GFX_STATE, GFX_STOPPED);
      Atomics.notify(ctl, GFX_STATE, Infinity);
      Atomics.notify(ctl, GFX_LOCK, Infinity);
    }
    self.close();
  }
};
