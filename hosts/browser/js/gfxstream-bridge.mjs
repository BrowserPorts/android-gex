// Android emulator graphics pipes (`goldfish_pipe_dprctd`) and sync fences
// (`goldfish_sync`) bridged from Worker processes to the host renderer
// (`gex_node_gl.node`: Bomberfish's `metalgldrv` on macOS, Mesa on Linux).
//
// Same SharedArrayBuffer + Atomics.wait/waitAsync RPC pattern as gl-bridge.mjs:
// the Worker claims LOCK, writes op/args/payload into shared memory, stores
// REQUEST into STATE, and blocks on Atomics.wait while the host thread runs
// `glAddon.gfxstream*` and stores REPLY.

const STATE = 0; // 0 idle, 1 request, 2 reply
const OP = 1;
const ARG0 = 2;
const ARG1 = 3;
const LEN = 4;
const RESULT = 5;
const LOCK = 6;
const HOST = 7; // 0 not yet, 1 served, -1 unavailable

const IDLE = 0;
const REQUEST = 1;
const REPLY = 2;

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

export const GFXSTREAM_DATA_BYTES = 4 * 1024 * 1024;

export function makeGfxstreamChannel() {
  return {
    control: new SharedArrayBuffer(64),
    data: new SharedArrayBuffer(GFXSTREAM_DATA_BYTES),
  };
}

export function serveGfxstream(glAddon, channel) {
  const ctl = new Int32Array(channel.control);
  const data = new Uint8Array(channel.data);
  const dec = new TextDecoder();
  Atomics.store(ctl, HOST, 1);
  let active = true;

  function handleOne() {
    if (Atomics.load(ctl, STATE) !== REQUEST) return;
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
      console.error('[gex-gfxstream-bridge]', e);
      res = -5;
    }
    Atomics.store(ctl, RESULT, res);
    Atomics.store(ctl, STATE, REPLY);
    Atomics.notify(ctl, STATE, 1);
  }

  function armWait() {
    if (!active) return;
    for (;;) {
      const st = Atomics.load(ctl, STATE);
      if (st === REQUEST) {
        handleOne();
        continue;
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
      Atomics.store(ctl, STATE, REPLY);
      Atomics.notify(ctl, STATE, Infinity);
    },
  };
}

export class GfxstreamProxy {
  #ctl;
  #data;

  constructor(channel) {
    this.#ctl = new Int32Array(channel.control);
    this.#data = new Uint8Array(channel.data);
  }

  #call(op, arg0, arg1, len, fill, take) {
    const ctl = this.#ctl;
    if (Atomics.load(ctl, HOST) <= 0) return -5;
    while (Atomics.compareExchange(ctl, LOCK, 0, 1) !== 0) {
      Atomics.wait(ctl, LOCK, 1, 5);
    }
    try {
      if (fill) fill(this.#data);
      Atomics.store(ctl, OP, op);
      Atomics.store(ctl, ARG0, arg0 | 0);
      Atomics.store(ctl, ARG1, arg1 | 0);
      Atomics.store(ctl, LEN, len | 0);
      Atomics.store(ctl, STATE, REQUEST);
      Atomics.notify(ctl, STATE, 1);
      while (Atomics.load(ctl, STATE) === REQUEST) {
        Atomics.wait(ctl, STATE, REQUEST, 50);
        if (Atomics.load(ctl, HOST) < 0) return -5;
      }
      const res = Atomics.load(ctl, RESULT);
      if (take && res > 0) take(this.#data, res);
      Atomics.store(ctl, STATE, IDLE);
      Atomics.notify(ctl, STATE, 1);
      return res;
    } finally {
      Atomics.store(ctl, LOCK, 0);
      Atomics.notify(ctl, LOCK, 1);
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
    this.#call(OP_WAIT_FENCE, lo >>> 0, hi >>> 0, 0, null, null);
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
