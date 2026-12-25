// Android emulator graphics pipes (`goldfish_pipe_dprctd`) and sync fences
// (`goldfish_sync`) bridged from Worker processes to the host renderer
// (`gex_node_gl.node`: Bomberfish's `metalgldrv` on macOS, Mesa on Linux).
//
// Same SharedArrayBuffer + Atomics.wait/waitAsync RPC pattern as gl-bridge.mjs:
// the Worker claims LOCK, writes op/args/payload into shared memory, stores
// REQUEST into STATE, and blocks on Atomics.wait while the host thread runs
// `glAddon.gfxstream*` and stores REPLY.

export const GFX_STATE = 0; // 0 idle, 1 request, 2 reply, 3 stopped
export const GFX_OP = 1;
export const GFX_ARG0 = 2;
export const GFX_ARG1 = 3;
export const GFX_LEN = 4;
export const GFX_RESULT = 5;
export const GFX_LOCK = 6;
export const GFX_HOST = 7; // 0 not yet, 1 served, -1 unavailable
export const GFX_HOST_US = 8; // optional host-side glAddon execution time in microseconds

export const GFX_IDLE = 0;
export const GFX_REQUEST = 1;
export const GFX_REPLY = 2;
export const GFX_STOPPED = 3;

const STATE = GFX_STATE;
const OP = GFX_OP;
const ARG0 = GFX_ARG0;
const ARG1 = GFX_ARG1;
const LEN = GFX_LEN;
const RESULT = GFX_RESULT;
const LOCK = GFX_LOCK;
const HOST = GFX_HOST;
const HOST_US = GFX_HOST_US;

const IDLE = GFX_IDLE;
const REQUEST = GFX_REQUEST;
const REPLY = GFX_REPLY;
const STOPPED = GFX_STOPPED;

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

const OP_NAMES = [
  '', 'open', 'write', 'read', 'poll', 'close',
  'waitFence', 'dmaAlloc', 'dmaFree', 'dmaRead', 'dmaWrite', 'dmaChanges',
];

export function gfxSlowMs() {
  const raw = globalThis.GEX_GFX_SLOW_MS ?? globalThis.process?.env?.GEX_GFX_SLOW_MS;
  if (raw === undefined || raw === '') return 0;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export const GFXSTREAM_DATA_BYTES = 4 * 1024 * 1024;

export function makeGfxstreamChannel() {
  return {
    control: new SharedArrayBuffer(64),
    data: new SharedArrayBuffer(GFXSTREAM_DATA_BYTES),
  };
}

export function createGfxstreamDispatcher(
  glAddon,
  channel,
  { slowMs = gfxSlowMs(), onError = (e) => console.error('[gex-gfxstream-bridge]', e) } = {},
) {
  const ctl = new Int32Array(channel.control);
  const data = new Uint8Array(channel.data);
  const dec = new TextDecoder();

  return function dispatchOne() {
    if (Atomics.load(ctl, STATE) !== REQUEST) return false;
    const t0 = slowMs > 0 ? performance.now() : 0;
    const op = Atomics.load(ctl, OP);
    const arg0 = Atomics.load(ctl, ARG0) >>> 0;
    const arg1 = Atomics.load(ctl, ARG1) >>> 0;
    const len = Atomics.load(ctl, LEN) >>> 0;
    let res = -5;
    try {
      if (op === OP_OPEN) {
        const name = dec.decode(data.slice(0, len));
        res = glAddon.gfxstreamOpen(name) | 0;
      } else if (op === OP_WRITE) {
        const slice = data.subarray(0, len);
        res = glAddon.gfxstreamWrite(arg0, slice) | 0;
      } else if (op === OP_READ) {
        const cap = Math.min(len, data.byteLength);
        const slice = data.subarray(0, cap);
        res = glAddon.gfxstreamRead(arg0, slice) | 0;
      } else if (op === OP_POLL) {
        res = glAddon.gfxstreamPoll(arg0) | 0;
      } else if (op === OP_CLOSE) {
        glAddon.gfxstreamClose(arg0);
        res = 0;
      } else if (op === OP_WAIT_FENCE) {
        glAddon.gfxstreamWaitFence(arg0, arg1);
        res = 0;
      } else if (op === OP_DMA_ALLOC) {
        res = glAddon.gfxstreamDmaAlloc(arg0) | 0;
      } else if (op === OP_DMA_FREE) {
        glAddon.gfxstreamDmaFree(arg0);
        res = 0;
      } else if (op === OP_DMA_READ) {
        const cap = Math.min(len, data.byteLength);
        res = glAddon.gfxstreamDmaRead(arg0, data.subarray(0, cap)) | 0;
      } else if (op === OP_DMA_WRITE) {
        const slice = data.subarray(0, len);
        res = glAddon.gfxstreamDmaWrite(arg0, slice) | 0;
      } else if (op === OP_DMA_CHANGES) {
        res = glAddon.gfxstreamDmaChanges() | 0;
      }
    } catch (e) {
      onError(e);
      res = -5;
    }
    if (slowMs > 0) {
      const hostUs = Math.min(0x7fffffff, Math.max(0, Math.round((performance.now() - t0) * 1000)));
      Atomics.store(ctl, HOST_US, hostUs);
    }
    Atomics.store(ctl, RESULT, res);
    Atomics.compareExchange(ctl, STATE, REQUEST, REPLY);
    Atomics.notify(ctl, STATE, 1);
    return true;
  };
}

export async function waitGfxstreamIdle(channel, timeoutMs = 5000) {
  if (!channel) return;
  const ctl = new Int32Array(channel.control);
  if (Atomics.load(ctl, STATE) !== REQUEST) return;
  const deadline = performance.now() + timeoutMs;
  while (Atomics.load(ctl, STATE) === REQUEST) {
    if (Atomics.load(ctl, HOST) <= 0) return;
    if (performance.now() >= deadline) {
      throw new Error(`gfxstream still busy (STATE=REQUEST) after ${timeoutMs} ms`);
    }
    await new Promise((r) => setTimeout(r, 5));
  }
}

export function recoverGfxLock(channel, id) {
  if (!channel || !id) return;
  const owner = id | 0;
  if (owner <= 0) return;
  const ctl = new Int32Array(channel.control);
  const step = () => {
    if (Atomics.load(ctl, HOST) <= 0 || Atomics.load(ctl, LOCK) !== owner) return;
    if (Atomics.load(ctl, STATE) === REQUEST) {
      Atomics.notify(ctl, STATE, 1);
      const t = setTimeout(step, 5);
      t.unref?.();
      return;
    }
    Atomics.compareExchange(ctl, STATE, REPLY, IDLE);
    if (Atomics.compareExchange(ctl, LOCK, owner, 0) === owner) {
      Atomics.notify(ctl, LOCK, 1);
    }
  };
  step();
}

export function serveGfxstream(glAddon, channel) {
  const ctl = new Int32Array(channel.control);
  const handleOne = createGfxstreamDispatcher(glAddon, channel);
  let active = Atomics.compareExchange(ctl, HOST, 0, 1) === 0;

  function armWait() {
    if (!active) return;
    for (;;) {
      const st = Atomics.load(ctl, STATE);
      if (st === REQUEST) {
        handleOne();
        continue;
      }
      if (st === STOPPED || Atomics.load(ctl, HOST) <= 0) {
        active = false;
        return;
      }
      const w = Atomics.waitAsync(ctl, STATE, st);
      if (!w.async) {
        if (!active) return;
        continue;
      }
      w.value.then(() => {
        if (!active) return;
        armWait();
      });
      return;
    }
  }
  armWait();

  return {
    wake: handleOne,
    stop() {
      active = false;
      Atomics.store(ctl, HOST, -1);
      Atomics.store(ctl, STATE, STOPPED);
      Atomics.notify(ctl, STATE, Infinity);
      Atomics.notify(ctl, LOCK, Infinity);
    },
  };
}

export class GfxstreamProxy {
  #ctl;
  #data;
  #slowMs;
  #ownerId;
  #fenceErrLogged = false;

  constructor(channel, ownerId = 1) {
    this.#ctl = new Int32Array(channel.control);
    this.#data = new Uint8Array(channel.data);
    this.#slowMs = gfxSlowMs();
    const id = ownerId | 0;
    this.#ownerId = id > 0 ? id : 1;
  }

  #call(op, arg0, arg1, len, fill, take) {
    const ctl = this.#ctl;
    if (Atomics.load(ctl, HOST) <= 0) return -5;
    const me = this.#ownerId;
    const slowMs = this.#slowMs;
    const t0 = slowMs > 0 ? performance.now() : 0;
    let held;
    while ((held = Atomics.compareExchange(ctl, LOCK, 0, me)) !== 0) {
      if (Atomics.load(ctl, HOST) <= 0) return -5;
      Atomics.wait(ctl, LOCK, held, 5);
    }
    try {
      if (Atomics.load(ctl, HOST) <= 0) return -5;
      const tLock = slowMs > 0 ? performance.now() : 0;
      if (fill) fill(this.#data);
      Atomics.store(ctl, OP, op);
      Atomics.store(ctl, ARG0, arg0 | 0);
      Atomics.store(ctl, ARG1, arg1 | 0);
      Atomics.store(ctl, LEN, len | 0);
      Atomics.store(ctl, STATE, REQUEST);
      Atomics.notify(ctl, STATE, 1);
      while (Atomics.load(ctl, STATE) === REQUEST) {
        if (Atomics.load(ctl, HOST) < 0) return -5;
        Atomics.wait(ctl, STATE, REQUEST, 50);
      }
      if (Atomics.load(ctl, HOST) < 0) return -5;
      const res = Atomics.load(ctl, RESULT);
      const hostUs = slowMs > 0 ? (Atomics.load(ctl, HOST_US) >>> 0) : 0;
      if (take && res > 0) take(this.#data, res);
      Atomics.compareExchange(ctl, STATE, REPLY, IDLE);
      if (slowMs > 0) {
        const tDone = performance.now();
        const totalMs = tDone - t0;
        if (totalMs >= slowMs) {
          const lockMs = tLock - t0;
          const rpcMs = tDone - tLock;
          console.error(
            `[gfx-slow] op=${OP_NAMES[op] || op} arg0=${arg0 >>> 0} len=${len >>> 0} res=${res} `
            + `total=${totalMs.toFixed(1)}ms lock=${lockMs.toFixed(1)}ms rpc=${rpcMs.toFixed(1)}ms host=${(hostUs / 1000).toFixed(1)}ms`,
          );
        }
      }
      return res;
    } finally {
      if (Atomics.compareExchange(ctl, LOCK, me, 0) === me) {
        Atomics.notify(ctl, LOCK, 1);
      }
    }
  }

  open(memory, ptr, len) {
    const at = Number(ptr);
    const n = Math.min(len >>> 0, this.#data.byteLength);
    const src = new Uint8Array(memory.buffer, at, n);
    return this.#call(OP_OPEN, 0, 0, n, (dst) => dst.set(src, 0), null);
  }

  write(memory, handle, ptr, len) {
    const at = Number(ptr);
    const n = Math.min(len >>> 0, this.#data.byteLength);
    const src = new Uint8Array(memory.buffer, at, n);
    return this.#call(OP_WRITE, handle >>> 0, 0, n, (dst) => dst.set(src, 0), null);
  }

  read(memory, handle, ptr, len) {
    const at = Number(ptr);
    const n = Math.min(len >>> 0, this.#data.byteLength);
    const dst = new Uint8Array(memory.buffer, at, n);
    return this.#call(OP_READ, handle >>> 0, 0, n, null, (src, got) => {
      dst.set(src.subarray(0, got), 0);
    });
  }

  poll(handle) {
    return this.#call(OP_POLL, handle >>> 0, 0, 0, null, null) >>> 0;
  }

  close(handle) {
    this.#call(OP_CLOSE, handle >>> 0, 0, 0, null, null);
  }

  waitFence(lo, hi) {
    const res = this.#call(OP_WAIT_FENCE, lo >>> 0, hi >>> 0, 0, null, null);
    if (res < 0) {
      if (!this.#fenceErrLogged) {
        this.#fenceErrLogged = true;
        console.error(`[gex-gfxstream-bridge] waitFence(${lo >>> 0}, ${hi >>> 0}) failed: ${res}`);
      }
    } else if (this.#fenceErrLogged) {
      this.#fenceErrLogged = false;
    }
    return res;
  }

  dmaAlloc(size) {
    return this.#call(OP_DMA_ALLOC, size >>> 0, 0, 0, null, null);
  }

  dmaFree(offset) {
    this.#call(OP_DMA_FREE, offset >>> 0, 0, 0, null, null);
  }

  dmaRead(memory, offset, ptr, len) {
    const at = Number(ptr);
    const total = len >>> 0;
    const cap = this.#data.byteLength;
    let off = offset >>> 0;
    let done = 0;
    while (done < total) {
      const chunk = Math.min(total - done, cap);
      const dst = new Uint8Array(memory.buffer, at + done, chunk);
      const ok = this.#call(OP_DMA_READ, off, 0, chunk, null, (src) => {
        dst.set(src.subarray(0, chunk), 0);
      });
      if (ok !== 1) return 0;
      off += chunk;
      done += chunk;
    }
    return 1;
  }

  dmaWrite(memory, offset, ptr, len) {
    const at = Number(ptr);
    const total = len >>> 0;
    const cap = this.#data.byteLength;
    let off = offset >>> 0;
    let done = 0;
    while (done < total) {
      const chunk = Math.min(total - done, cap);
      const src = new Uint8Array(memory.buffer, at + done, chunk);
      const ok = this.#call(OP_DMA_WRITE, off, 0, chunk, (dst) => dst.set(src, 0), null);
      if (ok !== 1) return 0;
      off += chunk;
      done += chunk;
    }
    return 1;
  }

  dmaChanges() {
    return this.#call(OP_DMA_CHANGES, 0, 0, 0, null, null) >>> 0;
  }
}
