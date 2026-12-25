// Android emulator virtio-serial ports (`vport0pN`: `modem`, `bluetooth`)
// bridged from Worker processes to host Unix/TCP sockets (`GEX_EMULATOR_MODEM`,
// `GEX_EMULATOR_BLUETOOTH`).
//
// Same SharedArrayBuffer + Atomics.wait/waitAsync RPC pattern as
// `gfxstream-bridge.mjs`: the Worker claims LOCK, writes op/args/payload into
// shared memory, stores REQUEST into STATE, and blocks on Atomics.wait while
// the host thread runs the socket op and stores REPLY.
//
// Browser/bundler-safe: no top-level Node builtin imports; `serveVports` takes
// `createConnection` from `node:net` (or resolves it via `process.getBuiltinModule`).

const STATE = 0; // 0 idle, 1 request, 2 reply
const OP = 1;
const ARG0 = 2;
const LEN = 3;
const RESULT = 4;
const LOCK = 5;
const HOST = 6; // 0 not yet, 1 served, -1 unavailable
const DEAD_OWNER = 7; // ownerId being recovered while STATE === REQUEST

const IDLE = 0;
const REQUEST = 1;
const REPLY = 2;

const OP_OPEN = 1;
const OP_WRITE = 2;
const OP_READ = 3;
const OP_CLOSE = 4;
const OP_POLL = 5;

const EAGAIN = -11;
const EIO = -5;
const EPIPE = -32;

const CONNECT_TIMEOUT_MS = 5000;
const MAX_INBOX_BYTES = 1024 * 1024;
// Keep packed OP_POLL results strictly non-negative i32 (`(buffered << 2) | bits <= 0x7fffffff`)
// so negative RPC errors (e.g. EIO = -5) are unambiguously detected by `VportProxy.poll`.
const POLL_MAX_BUFFERED = 0x1fffffff;

export const VPORT_DATA_BYTES = 64 * 1024;
export const VPORT_MODEM = 1 << 0;
export const VPORT_BLUETOOTH = 1 << 1;

function concatU8(chunks) {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function u8ToBase64(bytes) {
  if (typeof globalThis.Buffer === 'function') {
    return globalThis.Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function base64ToU8(b64) {
  if (typeof globalThis.Buffer === 'function') {
    const b = globalThis.Buffer.from(b64, 'base64');
    return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Reclaim the vport SAB lock if a Worker holding `ownerId` terminated mid-call. */
export function recoverVportLock(channel, ownerId) {
  if (!channel || !ownerId) return;
  const owner = ownerId | 0;
  if (owner <= 0) return;
  const ctl = new Int32Array(channel.control);
  const step = () => {
    if (Atomics.load(ctl, HOST) <= 0 || Atomics.load(ctl, LOCK) !== owner) return;
    if (Atomics.load(ctl, STATE) === REQUEST) {
      Atomics.store(ctl, DEAD_OWNER, owner);
      Atomics.notify(ctl, STATE, 1);
      const t = setTimeout(step, 5);
      t.unref?.();
      return;
    }
    Atomics.compareExchange(ctl, DEAD_OWNER, owner, 0);
    Atomics.compareExchange(ctl, STATE, REPLY, IDLE);
    if (Atomics.compareExchange(ctl, LOCK, owner, 0) === owner) {
      Atomics.notify(ctl, LOCK, 1);
    }
  };
  step();
}

/** Browser WebSocket adapter matching the Node socket contract `serveVports` expects. */
export function createWsVportConnector(baseWsUrl) {
  const WS_HIGH_WATER = 256 * 1024;
  const MAX_PENDING_RX_BYTES = 4 * 1024 * 1024;
  return function createConnection(opts) {
    const name = opts?.path === 'modem' || opts?.vportName === 'modem'
      ? 'modem'
      : (opts?.vportName || (opts?.path ? 'modem' : 'bluetooth'));
    const url = `${baseWsUrl.replace(/\/+$/, '')}/${encodeURIComponent(name)}`;
    const ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';
    const listeners = new Map();
    const pendingRx = [];
    let pendingRxBytes = 0;
    let paused = false;
    let drainTimer = null;

    const emit = (ev, ...args) => {
      const list = listeners.get(ev);
      if (!list) return;
      for (const fn of [...list]) fn(...args);
    };

    const sock = {
      writable: false,
      destroyed: false,
      setNoDelay() {},
      on(ev, fn) {
        let s = listeners.get(ev);
        if (!s) { s = new Set(); listeners.set(ev, s); }
        s.add(fn);
        return sock;
      },
      once(ev, fn) {
        const wrap = (...args) => { sock.off(ev, wrap); fn(...args); };
        wrap._orig = fn;
        return sock.on(ev, wrap);
      },
      off(ev, fn) {
        const s = listeners.get(ev);
        if (!s) return sock;
        if (!s.delete(fn)) {
          for (const candidate of s) {
            if (candidate._orig === fn) {
              s.delete(candidate);
              break;
            }
          }
        }
        return sock;
      },
      pause() { paused = true; },
      resume() {
        if (!paused) return;
        paused = false;
        while (!paused && pendingRx.length > 0 && !sock.destroyed) {
          const c = pendingRx.shift();
          pendingRxBytes -= c.byteLength;
          emit('data', c);
        }
      },
      write(chunk) {
        if (sock.destroyed || !sock.writable || ws.readyState !== WebSocket.OPEN) return false;
        ws.send(chunk);
        if (ws.bufferedAmount >= WS_HIGH_WATER) {
          if (!drainTimer) {
            drainTimer = setInterval(() => {
              if (sock.destroyed || ws.readyState !== WebSocket.OPEN) {
                clearInterval(drainTimer);
                drainTimer = null;
                return;
              }
              if (ws.bufferedAmount < (WS_HIGH_WATER >> 1)) {
                clearInterval(drainTimer);
                drainTimer = null;
                emit('drain');
              }
            }, 5);
          }
          return false;
        }
        return true;
      },
      destroy() {
        if (sock.destroyed) return;
        sock.destroyed = true;
        sock.writable = false;
        if (drainTimer) { clearInterval(drainTimer); drainTimer = null; }
        pendingRx.length = 0;
        pendingRxBytes = 0;
        try { ws.close(); } catch {}
      },
    };

    ws.onopen = () => {
      if (sock.destroyed) return;
      sock.writable = true;
      emit('connect');
    };
    ws.onmessage = (ev) => {
      if (sock.destroyed) return;
      const chunk = ev.data instanceof ArrayBuffer
        ? new Uint8Array(ev.data)
        : new TextEncoder().encode(String(ev.data ?? ''));
      if (!chunk.byteLength) return;
      if (paused) {
        pendingRxBytes += chunk.byteLength;
        if (pendingRxBytes > MAX_PENDING_RX_BYTES) {
          sock.destroy();
          emit('error', new Error(`WebSocket vport ${name} paused RX overflow`));
          emit('close');
          return;
        }
        pendingRx.push(chunk);
      } else {
        emit('data', chunk);
      }
    };
    ws.onerror = () => {
      if (sock.destroyed) return;
      sock.writable = false;
      emit('error', new Error(`WebSocket vport ${name} error`));
    };
    ws.onclose = () => {
      sock.writable = false;
      if (drainTimer) { clearInterval(drainTimer); drainTimer = null; }
      if (!sock.destroyed) {
        sock.destroyed = true;
        emit('end');
        emit('close');
      }
    };
    return sock;
  };
}

export function makeVportChannel() {
  return {
    control: new SharedArrayBuffer(64),
    data: new SharedArrayBuffer(VPORT_DATA_BYTES),
  };
}

/** Parse `host:port` or `[ipv6]:port` for `GEX_EMULATOR_BLUETOOTH`. */
function parseHostPort(spec) {
  if (typeof spec !== 'string') return null;
  const s = spec.trim();
  if (!s) return null;
  let host, portStr;
  if (s.startsWith('[')) {
    const close = s.indexOf(']:');
    if (close < 0) return null;
    host = s.slice(1, close);
    portStr = s.slice(close + 2);
  } else {
    const colon = s.lastIndexOf(':');
    if (colon <= 0) return null;
    host = s.slice(0, colon);
    portStr = s.slice(colon + 1);
  }
  const port = Number(portStr);
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null;
  return { host, port };
}

export function serveVports(config, channel, { createConnection } = {}) {
  const injected = typeof createConnection === 'function';
  const connectFn = createConnection ?? globalThis.process?.getBuiltinModule?.('node:net')?.createConnection;
  if (typeof connectFn !== 'function') {
    throw new Error('serveVports requires node:net createConnection');
  }
  const ctl = new Int32Array(channel.control);
  const data = new Uint8Array(channel.data);
  const dec = new TextDecoder();

  const handles = new Map();
  const reservedHandles = new Set();
  const inFlight = new Set();
  // 15-bit epoch (1..=0x7fff) in the upper half of handle IDs; `snapshot()`
  // persists `epoch`/`seq` and `restore()` advances `epoch` so newly opened
  // ports never collide with handles saved in guest memory.
  let epoch = 1 + (Math.floor(Math.random() * 0x7ffe) | 0);
  let seq = 0;

  function allocHandle() {
    for (let tries = 0; tries < 0x10000; tries++) {
      seq++;
      if (seq > 0xffff) {
        seq = 1;
        epoch = (epoch % 0x7fff) + 1;
      }
      const h = ((epoch << 16) | seq) | 0;
      if (h > 0 && !handles.has(h) && !reservedHandles.has(h)) return h;
    }
    return -1;
  }

  function connectPort(name) {
    return new Promise((resolve, reject) => {
      let sock;
      if (name === 'modem' && config.modem) {
        sock = connectFn({ path: config.modem, vportName: 'modem' });
      } else if (name === 'bluetooth' && config.bluetooth) {
        if (injected && config.bluetooth === 'bluetooth') {
          sock = connectFn({ vportName: 'bluetooth' });
        } else {
          const hp = parseHostPort(config.bluetooth);
          if (!hp) {
            reject(new Error(`invalid bluetooth address: ${config.bluetooth}`));
            return;
          }
          sock = connectFn({ host: hp.host, port: hp.port, vportName: 'bluetooth' });
          sock.setNoDelay(true);
        }
      } else {
        reject(new Error(`unconfigured virtio port: ${name}`));
        return;
      }
      inFlight.add(sock);
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        inFlight.delete(sock);
        sock.destroy();
        reject(new Error(`connect ${name} timed out`));
      }, CONNECT_TIMEOUT_MS);
      timer.unref?.();

      const onConnect = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        inFlight.delete(sock);
        // Keep an error listener installed across the Promise microtask boundary
        // until attachSocket installs the permanent handler.
        let earlyError = false;
        const onEarlyError = () => {
          earlyError = true;
          sock.destroy();
        };
        sock.on('error', onEarlyError);
        sock.off('error', onError);
        resolve({ sock, onEarlyError, hadEarlyError: () => earlyError });
      };
      const onError = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        inFlight.delete(sock);
        sock.off('connect', onConnect);
        sock.destroy();
        reject(err);
      };
      sock.once('connect', onConnect);
      sock.once('error', onError);
    });
  }

  function attachSocket(entry, sock, onEarlyError, hadEarlyError) {
    sock.on('data', (chunk) => {
      if (entry.closed || !chunk?.length) return;
      entry.chunks.push(chunk);
      entry.buffered += chunk.length;
      if (!entry.paused && entry.buffered >= MAX_INBOX_BYTES) {
        entry.paused = true;
        sock.pause();
      }
    });
    sock.on('end', () => {
      entry.closed = true;
      entry.needDrain = false;
    });
    sock.on('close', () => {
      entry.closed = true;
      entry.needDrain = false;
    });
    sock.on('error', () => {
      entry.closed = true;
      entry.needDrain = false;
      sock.destroy();
    });
    if (onEarlyError) sock.off('error', onEarlyError);
    if (hadEarlyError?.() || sock.destroyed) {
      entry.closed = true;
    }
  }

  let active = true;
  let pendingAsync = false;

  function reply(res) {
    if (!active) return;
    Atomics.store(ctl, RESULT, res | 0);
    Atomics.store(ctl, STATE, REPLY);
    Atomics.notify(ctl, STATE, 1);
  }

  function handleOne() {
    if (Atomics.load(ctl, STATE) !== REQUEST) return false;
    const op = Atomics.load(ctl, OP);
    const arg0 = Atomics.load(ctl, ARG0) >>> 0;
    const len = Atomics.load(ctl, LEN) >>> 0;

    if (op === OP_OPEN) {
      const cap = Math.min(len, data.byteLength);
      const name = dec.decode(data.slice(0, cap));
      const reqOwner = Atomics.load(ctl, LOCK);
      pendingAsync = true;
      connectPort(name).then(
        ({ sock, onEarlyError, hadEarlyError }) => {
          pendingAsync = false;
          if (!active) {
            sock.destroy();
            return;
          }
          if (reqOwner > 0 && Atomics.load(ctl, DEAD_OWNER) === reqOwner) {
            sock.destroy();
            reply(EIO);
            armWait();
            return;
          }
          const h = allocHandle();
          if (h <= 0) {
            sock.destroy();
            reply(EIO);
          } else {
            const entry = { name, sock, chunks: [], buffered: 0, closed: false, paused: false, needDrain: false };
            attachSocket(entry, sock, onEarlyError, hadEarlyError);
            handles.set(h, entry);
            reply(h);
          }
          armWait();
        },
        (err) => {
          pendingAsync = false;
          if (!active) return;
          console.error(`[gex-vport-bridge] virtio port ${name}: ${err?.message ?? err}`);
          reply(EIO);
          armWait();
        },
      );
      return true;
    }

    let res = EIO;
    try {
      if (op === OP_WRITE) {
        const entry = handles.get(arg0);
        if (!entry || entry.closed || !entry.sock || entry.sock.destroyed || !entry.sock.writable) {
          res = EPIPE;
        } else if (entry.needDrain) {
          res = EAGAIN;
        } else {
          const cap = Math.min(len, data.byteLength);
          // Copy out of the shared buffer before queuing async socket I/O.
          const copy = data.slice(0, cap);
          const ok = entry.sock.write(copy);
          if (!ok && !entry.closed) {
            entry.needDrain = true;
            entry.sock.once('drain', () => {
              entry.needDrain = false;
            });
          }
          res = copy.length;
        }
      } else if (op === OP_READ) {
        const entry = handles.get(arg0);
        if (!entry) {
          res = 0;
        } else if (entry.chunks.length === 0) {
          res = entry.closed ? 0 : EAGAIN;
        } else {
          const cap = Math.min(len, data.byteLength);
          let off = 0;
          while (off < cap && entry.chunks.length > 0) {
            const head = entry.chunks[0];
            const take = Math.min(head.length, cap - off);
            data.set(head.subarray(0, take), off);
            off += take;
            entry.buffered -= take;
            if (take === head.length) {
              entry.chunks.shift();
            } else {
              entry.chunks[0] = head.subarray(take);
            }
          }
          if (entry.paused && entry.buffered < (MAX_INBOX_BYTES >> 1) && entry.sock && !entry.sock.destroyed) {
            entry.paused = false;
            entry.sock.resume();
          }
          res = off;
        }
      } else if (op === OP_POLL) {
        const entry = handles.get(arg0);
        if (!entry) {
          res = 1; // closed, not writable, 0 buffered
        } else {
          const closedBit = entry.closed ? 1 : 0;
          const writableBit = (!entry.closed && !entry.needDrain && entry.sock && !entry.sock.destroyed && entry.sock.writable) ? 2 : 0;
          const buffered = Math.min(entry.buffered, POLL_MAX_BUFFERED);
          res = ((buffered << 2) | writableBit | closedBit) | 0;
        }
      } else if (op === OP_CLOSE) {
        const entry = handles.get(arg0);
        if (entry) {
          handles.delete(arg0);
          entry.closed = true;
          entry.chunks.length = 0;
          entry.buffered = 0;
          entry.sock?.destroy();
        }
        res = 0;
      }
    } catch (e) {
      console.error('[gex-vport-bridge]', e);
      res = EIO;
    }
    reply(res);
    return false;
  }

  function armWait() {
    if (!active || pendingAsync) return;
    for (;;) {
      const st = Atomics.load(ctl, STATE);
      if (st === REQUEST) {
        if (handleOne()) return;
        continue;
      }
      const w = Atomics.waitAsync(ctl, STATE, st);
      if (!w.async) {
        if (!active || pendingAsync) return;
        continue;
      }
      w.value.then(() => {
        if (!active || pendingAsync) return;
        armWait();
      });
      return;
    }
  }

  Atomics.store(ctl, HOST, 1);
  armWait();

  return {
    snapshot() {
      const open = [];
      for (const [handle, entry] of handles.entries()) {
        if (entry.closed && entry.chunks.length === 0) continue;
        const item = { handle, name: entry.name, closed: entry.closed };
        if (entry.chunks.length > 0) {
          item.pending = u8ToBase64(concatU8(entry.chunks));
        }
        open.push(item);
      }
      return { epoch, seq, open };
    },
    async restore(saved) {
      if (Number.isInteger(saved?.epoch) && saved.epoch >= 1 && saved.epoch <= 0x7fff) {
        // Advance past the snapshotted epoch so newly allocated handles cannot
        // collide with open or closed handles still held in guest memory.
        epoch = (saved.epoch % 0x7fff) + 1;
        seq = 0;
      }
      let restored = 0;
      let skipped = 0;
      for (const item of saved?.open ?? []) {
        const handle = item.handle | 0;
        if (handle <= 0) continue;
        reservedHandles.add(handle);
        const pendingBuf = item.pending ? base64ToU8(item.pending) : null;
        const chunks = pendingBuf?.length ? [pendingBuf] : [];
        const buffered = pendingBuf?.length ?? 0;
        if (item.closed) {
          if (chunks.length > 0) {
            handles.set(handle, { name: item.name, sock: null, chunks, buffered, closed: true, paused: false, needDrain: false });
          }
          skipped++;
          continue;
        }
        try {
          const { sock, onEarlyError, hadEarlyError } = await connectPort(item.name);
          const entry = { name: item.name, sock, chunks, buffered, closed: false, paused: false, needDrain: false };
          attachSocket(entry, sock, onEarlyError, hadEarlyError);
          handles.set(handle, entry);
          restored++;
        } catch (err) {
          console.error(`[gex-vport-bridge] restore port ${item.name} (${handle}): ${err?.message ?? err}`);
          if (chunks.length > 0) {
            handles.set(handle, { name: item.name, sock: null, chunks, buffered, closed: true, paused: false, needDrain: false });
          }
          skipped++;
        }
      }
      return { restored, skipped };
    },
    stop() {
      active = false;
      for (const sock of inFlight) sock.destroy();
      inFlight.clear();
      for (const entry of handles.values()) {
        entry.closed = true;
        entry.sock?.destroy();
      }
      handles.clear();
      Atomics.store(ctl, HOST, -1);
      Atomics.store(ctl, STATE, REPLY);
      Atomics.notify(ctl, STATE, Infinity);
    },
  };
}

export class VportProxy {
  #ctl;
  #data;
  #ownerId;

  constructor(channel, ownerId = 1) {
    this.#ctl = new Int32Array(channel.control);
    this.#data = new Uint8Array(channel.data);
    const id = ownerId | 0;
    this.#ownerId = id > 0 ? id : 1;
  }

  #call(op, arg0, len, fill, take, errVal = EIO) {
    const ctl = this.#ctl;
    if (Atomics.load(ctl, HOST) <= 0) return errVal;
    const me = this.#ownerId;
    let held;
    while ((held = Atomics.compareExchange(ctl, LOCK, 0, me)) !== 0) {
      if (Atomics.load(ctl, HOST) <= 0) return errVal;
      Atomics.wait(ctl, LOCK, held, 5);
    }
    try {
      if (Atomics.load(ctl, HOST) <= 0) return errVal;
      if (fill) fill(this.#data);
      Atomics.store(ctl, OP, op);
      Atomics.store(ctl, ARG0, arg0 | 0);
      Atomics.store(ctl, LEN, len | 0);
      Atomics.store(ctl, STATE, REQUEST);
      Atomics.notify(ctl, STATE, 1);
      while (Atomics.load(ctl, STATE) === REQUEST) {
        Atomics.wait(ctl, STATE, REQUEST, 50);
        if (Atomics.load(ctl, HOST) < 0) return errVal;
      }
      if (Atomics.load(ctl, HOST) < 0) return errVal;
      const res = Atomics.load(ctl, RESULT);
      if (take && res > 0) take(this.#data, res);
      Atomics.compareExchange(ctl, STATE, REPLY, IDLE);
      Atomics.notify(ctl, STATE, 1);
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
    if (n === 0) return EIO;
    const src = new Uint8Array(memory.buffer, at, n);
    return this.#call(OP_OPEN, 0, n, (dst) => dst.set(src, 0), null);
  }

  write(memory, handle, ptr, len) {
    const at = Number(ptr);
    const n = Math.min(len >>> 0, this.#data.byteLength);
    if (n === 0) return 0;
    const src = new Uint8Array(memory.buffer, at, n);
    return this.#call(OP_WRITE, handle >>> 0, n, (dst) => dst.set(src, 0), null);
  }

  read(memory, handle, ptr, len) {
    const at = Number(ptr);
    const n = Math.min(len >>> 0, this.#data.byteLength);
    if (n === 0) return 0;
    const dst = new Uint8Array(memory.buffer, at, n);
    return this.#call(OP_READ, handle >>> 0, n, null, (src, got) => {
      dst.set(src.subarray(0, got), 0);
    });
  }

  poll(handle) {
    const r = this.#call(OP_POLL, handle >>> 0, 0, null, null, 1);
    return r < 0 ? 1 : (r >>> 0);
  }

  close(handle) {
    this.#call(OP_CLOSE, handle >>> 0, 0, null, null);
  }
}
