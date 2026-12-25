// Integration tests for Milestone B1.5 Phase 2: zero-Worker process hibernation
// (main thread hibernation + explicit process liveness in ProcessHost).
//
// Runs real AArch64 static ELFs under stock Node (16 GiB memory64) with
// GEX_HIBERNATE_MAIN=1 and deterministic `readStdin` handshakes (no flaky sleeps).
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { ProcessHost } from '../../hosts/browser/js/host.mjs';
import { spareMemories } from '../../hosts/browser/js/lazy-fetch.mjs';

const ROOT = join(import.meta.dirname, '..', '..');
const PUB = join(ROOT, 'runtime', 'files', 'out', 'gex');
const SHIM64 = join(PUB, 'gex_browser.m64.shared.wasm');
const KERNEL64 = join(PUB, 'gex_kernel.m64.wasm');
const SEED64 = join(PUB, 'seed.m64.shared.wasm');

const HAVE_M64 = existsSync(SHIM64) && existsSync(KERNEL64) && existsSync(SEED64);

// Minimal AArch64 instruction encoders for small deterministic static ELFs.
const movz = (rd, imm16, hw = 0) => (0xd2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
const movk = (rd, imm16, hw = 0) => (0xf2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
const movReg = (rd, rm) => (0xaa0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0;
const addImm = (rd, rn, imm12) => (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
const ldrW = (rt, rn, offBytes = 0) => (0xb9400000 | (((offBytes >>> 2) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const strB = (rt, rn, offBytes = 0) => (0x39000000 | ((offBytes & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const ldrB = (rt, rn, offBytes = 0) => (0x39400000 | ((offBytes & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const cmpImm = (rn, imm12) => (0xf100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0;
const svc0 = () => 0xd4000001 >>> 0;
const cbz = (rt, offInsns) => (0xb4000000 | (((offInsns & 0x7ffff) << 5) >>> 0) | (rt & 31)) >>> 0;
const cbnz = (rt, offInsns) => (0xb5000000 | (((offInsns & 0x7ffff) << 5) >>> 0) | (rt & 31)) >>> 0;
const beq = (offInsns) => (0x54000000 | (((offInsns & 0x7ffff) << 5) >>> 0)) >>> 0;
const b = (offInsns) => (0x14000000 | (offInsns & 0x03ffffff)) >>> 0;
const movAddr = (rd, addr) => [
  movz(rd, addr & 0xffff, 0),
  movk(rd, (addr >>> 16) & 0xffff, 1),
];

// Linux AArch64 syscall numbers
const SYS_CLOSE = 57;
const SYS_PIPE2 = 59;
const SYS_READ = 63;
const SYS_WRITE = 64;
const SYS_EXIT_GROUP = 94;
const SYS_NANOSLEEP = 101;
const SYS_KILL = 129;
const SYS_CLONE = 220;
const SYS_WAIT4 = 260;

/** Build a static AArch64 ELF from an array of 32-bit instructions and a data buffer.
 *  Code maps at 0x0100_1000; data maps at 0x0100_2000 (RW). */
function buildStaticAArch64Elf(insns, dataBytes) {
  const BASE = 0x0100_0000;
  const CODE_OFF = 0x1000;
  const DATA_OFF = 0x2000;
  const CODE_VA = BASE + CODE_OFF;
  const TOTAL = DATA_OFF + Math.max(0x1000, (dataBytes.length + 0xfff) & ~0xfff);
  const elf = Buffer.alloc(TOTAL);

  // ELF64 header
  elf.write('\x7fELF', 0, 'latin1');
  elf[4] = 2; elf[5] = 1; elf[6] = 1;
  elf.writeUInt16LE(2, 16); // ET_EXEC
  elf.writeUInt16LE(183, 18); // EM_AARCH64
  elf.writeUInt32LE(1, 20);
  elf.writeBigUInt64LE(BigInt(CODE_VA), 24);
  elf.writeBigUInt64LE(64n, 32);
  elf.writeUInt16LE(64, 52);
  elf.writeUInt16LE(56, 54);
  elf.writeUInt16LE(2, 56); // 2 PT_LOAD segments

  // PHDR 0: RX code
  elf.writeUInt32LE(1, 64);
  elf.writeUInt32LE(5, 68);
  elf.writeBigUInt64LE(0n, 72);
  elf.writeBigUInt64LE(BigInt(BASE), 80);
  elf.writeBigUInt64LE(BigInt(BASE), 88);
  elf.writeBigUInt64LE(BigInt(DATA_OFF), 96);
  elf.writeBigUInt64LE(BigInt(DATA_OFF), 104);
  elf.writeBigUInt64LE(0x1000n, 112);

  // PHDR 1: RW data
  const p1 = 64 + 56;
  const dsz = BigInt(TOTAL - DATA_OFF);
  elf.writeUInt32LE(1, p1);
  elf.writeUInt32LE(6, p1 + 4);
  elf.writeBigUInt64LE(BigInt(DATA_OFF), p1 + 8);
  elf.writeBigUInt64LE(BigInt(BASE + DATA_OFF), p1 + 16);
  elf.writeBigUInt64LE(BigInt(BASE + DATA_OFF), p1 + 24);
  elf.writeBigUInt64LE(dsz, p1 + 32);
  elf.writeBigUInt64LE(dsz, p1 + 40);
  elf.writeBigUInt64LE(0x1000n, p1 + 48);

  for (let i = 0; i < insns.length; i++) elf.writeUInt32LE(insns[i] >>> 0, CODE_OFF + i * 4);
  Buffer.from(dataBytes).copy(elf, DATA_OFF);
  return elf;
}

/**
 * Build a controller-child ELF:
 *   Data layout at DATA_VA (0x0100_2000):
 *     +0x00: pipe fds [rfd: i32, wfd: i32]
 *     +0x10: stdin command byte buffer (16 bytes)
 *     +0x20: wait4 wstatus (i32)
 *     +0x30: "CHILD:____\n" (11 bytes; ____ overwritten by 4 bytes read from pipe)
 *     +0x40: "OK!\n" (4 bytes)
 *     +0x50: "STAT:_\n" (7 bytes; byte 5 filled with '0' + (wstatus & 0x7f))
 *
 *   Parent (pid 1) opens pipe, forks child (pid 2), then loops reading 1-byte commands from stdin:
 *     'W' -> write "OK!\n" to pipe wfd, close wfd, wait4(child), print exit/signal byte, exit 0
 *     'K' -> kill(child, SIGKILL=9), wait4(child), print signal byte ('9'), exit 0
 *     'S' -> kill(child, SIGSTOP=19), loop back to read next stdin command
 *     'C' -> kill(child, SIGCONT=18), loop back to read next stdin command
 *
 *   Child (pid 2) closes wfd, blocks on read(rfd, &buf[6], 4), writes "CHILD:OK!\n" to stdout, exit 0.
 */
function buildPipeForkElf() {
  const DATA = 0x0100_2000;
  const FDS = DATA + 0x00;
  const CMD = DATA + 0x10;
  const WSTAT = DATA + 0x20;
  const CHILD_MSG = DATA + 0x30;
  const PAYLOAD = DATA + 0x40;
  const STAT_MSG = DATA + 0x50;
  const TS = DATA + 0x60; // struct timespec { tv_sec: 0, tv_nsec: 400_000_000 }

  const data = Buffer.alloc(0x100);
  data.write('CHILD:____\n', 0x30, 'ascii');
  data.write('OK!\n', 0x40, 'ascii');
  data.write('STAT:_\n', 0x50, 'ascii');
  data.writeBigInt64LE(0n, 0x60);
  data.writeBigInt64LE(400_000_000n, 0x68);

  const insns = [];
  const labels = new Map();
  const fixups = [];
  const emit = (...xs) => insns.push(...xs);
  const label = (name) => labels.set(name, insns.length);
  const branch = (fn, name) => { fixups.push([insns.length, fn, name]); insns.push(0); };

  // pipe2(FDS, 0)
  emit(...movAddr(0, FDS), movz(1, 0), movz(8, SYS_PIPE2), svc0());
  // x20 = rfd, x21 = wfd
  emit(...movAddr(9, FDS), ldrW(20, 9, 0), ldrW(21, 9, 4));

  // clone(SIGCHLD=17, 0, 0, 0, 0)
  emit(movz(0, 17), movz(1, 0), movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0());
  branch((off) => cbz(0, off), 'child');

  // --- PARENT ---
  // x19 = child_pid; close(rfd)
  emit(movReg(19, 0), movReg(0, 20), movz(8, SYS_CLOSE), svc0());

  label('cmd_loop');
  // read(0, CMD, 1)
  emit(movz(0, 0), ...movAddr(1, CMD), movz(2, 1), movz(8, SYS_READ), svc0());
  // if n <= 0 -> exit 2
  branch((off) => cbz(0, off), 'parent_eof');
  emit(...movAddr(9, CMD), ldrB(10, 9, 0));

  // 'W' (0x57) -> write payload + wait
  emit(cmpImm(10, 0x57));
  branch((off) => beq(off), 'do_write');
  // 'K' (0x4b) -> SIGKILL + wait
  emit(cmpImm(10, 0x4b));
  branch((off) => beq(off), 'do_kill');
  // 'S' (0x53) -> SIGSTOP + loop
  emit(cmpImm(10, 0x53));
  branch((off) => beq(off), 'do_stop');
  // 'C' (0x43) -> SIGCONT + loop
  emit(cmpImm(10, 0x43));
  branch((off) => beq(off), 'do_cont');
  // 'Z' (0x5a) -> nanosleep(400ms) (real kernel wait so snapshot barrier parks PID 1) + loop
  emit(cmpImm(10, 0x5a));
  branch((off) => beq(off), 'do_sleep');
  branch((off) => b(off), 'cmd_loop');

  label('do_sleep');
  emit(...movAddr(0, TS), movz(1, 0), movz(8, SYS_NANOSLEEP), svc0());
  branch((off) => b(off), 'cmd_loop');

  label('do_stop');
  emit(movReg(0, 19), movz(1, 19), movz(8, SYS_KILL), svc0());
  branch((off) => b(off), 'cmd_loop');

  label('do_cont');
  emit(movReg(0, 19), movz(1, 18), movz(8, SYS_KILL), svc0());
  branch((off) => b(off), 'cmd_loop');

  label('do_kill');
  emit(movReg(0, 19), movz(1, 9), movz(8, SYS_KILL), svc0());
  branch((off) => b(off), 'do_wait');

  label('do_write');
  emit(movReg(0, 21), ...movAddr(1, PAYLOAD), movz(2, 4), movz(8, SYS_WRITE), svc0());
  emit(movReg(0, 21), movz(8, SYS_CLOSE), svc0());

  label('do_wait');
  // wait4(x19, WSTAT, 0, 0)
  emit(movReg(0, 19), ...movAddr(1, WSTAT), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0());
  // Format STAT:<'0' + (wstatus & 0x7f)>\n
  emit(...movAddr(9, WSTAT), ldrW(10, 9, 0));
  emit(addImm(10, 10, 0x30)); // '0' + status (works for 0 and SIGKILL=9 -> '0' or '9')
  emit(...movAddr(11, STAT_MSG), strB(10, 11, 5));
  emit(movz(0, 1), ...movAddr(1, STAT_MSG), movz(2, 7), movz(8, SYS_WRITE), svc0());
  emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

  label('parent_eof');
  emit(movz(0, 2), movz(8, SYS_EXIT_GROUP), svc0());

  // --- CHILD ---
  label('child');
  // close(wfd)
  emit(movReg(0, 21), movz(8, SYS_CLOSE), svc0());
  // read(rfd, CHILD_MSG + 6, 4) — blocks in kernel pipe waitq, hibernates main thread!
  emit(movReg(0, 20), ...movAddr(1, CHILD_MSG + 6), movz(2, 4), movz(8, SYS_READ), svc0());
  // write(1, CHILD_MSG, 11)
  emit(movz(0, 1), ...movAddr(1, CHILD_MSG), movz(2, 11), movz(8, SYS_WRITE), svc0());
  emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

  for (const [at, fn, name] of fixups) {
    const target = labels.get(name);
    assert.ok(target !== undefined, `missing label ${name}`);
    insns[at] = fn(target - at);
  }
  return buildStaticAArch64Elf(insns, data);
}

const KERNEL_MOD = HAVE_M64 ? await WebAssembly.compile(readFileSync(KERNEL64)) : null;

function makeKernelSpec() {
  return {
    module: KERNEL_MOD,
    memory: new WebAssembly.Memory({ initial: 2048, maximum: 65536, shared: true }),
    spare: spareMemories(),
  };
}

function makeHost({ onOut, stdinQueue }) {
  const shimWasm = readFileSync(SHIM64);
  const guestWasm = readFileSync(SEED64);
  let pendingStdinResolve = null;
  const pushStdin = (str) => {
    const bytes = new TextEncoder().encode(str);
    if (pendingStdinResolve) {
      const r = pendingStdinResolve;
      pendingStdinResolve = null;
      r(bytes);
    } else {
      stdinQueue.push(bytes);
    }
  };
  const host = new ProcessHost({
    makeWorker: () => new Worker(new URL('../../hosts/browser/js/worker.mjs', import.meta.url)),
    shim: shimWasm,
    guest: guestWasm,
    kernel: makeKernelSpec(),
    extra: {
      shared: true,
      mem64: true,
      rawOutput: true,
      hibernateMs: 250,
      hibernateMain: 1,
      opts: { dense: 1, hibernateMs: 250, hibernateMain: 1 },
    },
    onOutput: (fd, text, pid, m) => {
      if (fd === 1) {
        onOut(m?.bytes ? Buffer.from(m.bytes).toString('utf8') : String(text));
      }
    },
    readStdin: () => {
      if (stdinQueue.length) return Promise.resolve(stdinQueue.shift());
      return new Promise((r) => { pendingStdinResolve = r; });
    },
  });
  return { host, pushStdin };
}

async function waitFor(pred, timeoutMs = 15000, label = 'condition') {
  const t0 = performance.now();
  while (performance.now() - t0 < timeoutMs) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`timed out after ${timeoutMs} ms waiting for ${label}`);
}

const elf = buildPipeForkElf();

test('1. Unthreaded pipe-blocked child drops to 0 live Workers, wakes on pipe write, exits 0', { skip: !HAVE_M64 }, async () => {
  let stdout = '';
  const { host, pushStdin } = makeHost({ onOut: (s) => { stdout += s; }, stdinQueue: [] });
  try {
    const done = host.start({ elf, args: ['/pipe-fork'], env: [], opts: { dense: 1, hibernateMs: 250, hibernateMain: 1 } });
    // Wait until pid 2 hibernates its main thread and drops to 0 live Workers!
    await waitFor(
      () => host.workerStats.quiescentProcs >= 1 && host.workerStats.total === 1,
      15000,
      `zero-Worker quiescent child (got ${JSON.stringify(host.workerStats)})`,
    );
    assert.equal(host.workerStats.total, 1, 'only PID 1 should have a live Worker');
    assert.equal(host.workerStats.quiescentProcs, 1, 'PID 2 should be quiescent');
    assert.equal(host.workerStats.hib, 1, 'PID 2 main thread should be in #hibernated');
    assert.ok(host.pids.includes(2), `host.pids should still include quiescent pid 2 (got ${host.pids})`);

    // Unblock parent to write "OK!\n" to pipe and wait4(pid 2).
    pushStdin('W');
    const code = await done;
    assert.equal(code, 0);
    assert.ok(stdout.includes('CHILD:OK!\n'), `expected CHILD:OK! in stdout, got: ${JSON.stringify(stdout)}`);
    assert.ok(stdout.includes('STAT:0\n'), `expected STAT:0 in stdout, got: ${JSON.stringify(stdout)}`);
    assert.equal(host.workerStats.quiescentProcs, 0);
  } finally {
    await host.stop();
  }
});

test('2. SIGKILL delivered to a 0-Worker quiescent child wakes it and wait4 reaps signal 9', { skip: !HAVE_M64 }, async () => {
  let stdout = '';
  const { host, pushStdin } = makeHost({ onOut: (s) => { stdout += s; }, stdinQueue: [] });
  try {
    const done = host.start({ elf, args: ['/pipe-fork'], env: [], opts: { dense: 1, hibernateMs: 250, hibernateMain: 1 } });
    await waitFor(
      () => host.workerStats.quiescentProcs >= 1 && host.workerStats.total === 1,
      15000,
      'zero-Worker quiescent child before SIGKILL',
    );
    pushStdin('K');
    const code = await done;
    assert.equal(code, 0);
    assert.ok(stdout.includes('STAT:9\n'), `expected STAT:9 (WTERMSIG=9) in stdout, got: ${JSON.stringify(stdout)}`);
    assert.equal(host.workerStats.quiescentProcs, 0);
    assert.equal(host.workerStats.hib, 0);
  } finally {
    await host.stop();
  }
});

test('3. SIGSTOP + SIGCONT on a 0-Worker quiescent child stops, resumes, and completes pipe read', { skip: !HAVE_M64 }, async () => {
  let stdout = '';
  const { host, pushStdin } = makeHost({ onOut: (s) => { stdout += s; }, stdinQueue: [] });
  try {
    const done = host.start({ elf, args: ['/pipe-fork'], env: [], opts: { dense: 1, hibernateMs: 250, hibernateMain: 1 } });
    await waitFor(
      () => host.workerStats.quiescentProcs >= 1 && host.workerStats.total === 1,
      15000,
      'zero-Worker quiescent child before SIGSTOP',
    );
    pushStdin('S');
    await new Promise((r) => setTimeout(r, 250));
    pushStdin('C');
    await new Promise((r) => setTimeout(r, 150));
    pushStdin('W');
    const code = await done;
    assert.equal(code, 0);
    assert.ok(stdout.includes('CHILD:OK!\n'), `expected CHILD:OK! after SIGSTOP+SIGCONT, got: ${JSON.stringify(stdout)}`);
    assert.ok(stdout.includes('STAT:0\n'), `expected STAT:0, got: ${JSON.stringify(stdout)}`);
  } finally {
    await host.stop();
  }
});

test('4. Snapshot capture + restore while child is in 0-Worker quiescent state', { skip: !HAVE_M64 }, async () => {
  let stdout1 = '';
  const { host: host1, pushStdin: pushStdin1 } = makeHost({ onOut: (s) => { stdout1 += s; }, stdinQueue: [] });
  let snap;
  try {
    host1.start({ elf, args: ['/pipe-fork'], env: [], opts: { dense: 1, hibernateMs: 250, hibernateMain: 1 } }).catch(() => {});
    await waitFor(
      () => host1.workerStats.quiescentProcs >= 1 && host1.workerStats.total === 1,
      15000,
      'zero-Worker quiescent child before snapshot',
    );
    // Move PID 1 from JS readStdin into a kernel nanosleep(400ms) so snapWord parks it immediately.
    pushStdin1('Z');
    await new Promise((r) => setTimeout(r, 50));
    snap = await host1.snapshot({ resume: false, timeout: 15000 });
    assert.ok(!snap.refused, `snapshot refused: ${snap.refused}`);
    assert.equal(snap.procCount, 2, 'snapshot should capture both PID 1 and quiescent PID 2');
  } finally {
    await host1.stop();
  }

  let stdout2 = '';
  const { host: host2, pushStdin: pushStdin2 } = makeHost({ onOut: (s) => { stdout2 += s; }, stdinQueue: [] });
  try {
    const done2 = host2.restore(snap);
    pushStdin2('W');
    const code2 = await done2;
    assert.equal(code2, 0);
    assert.ok(stdout2.includes('CHILD:OK!\n'), `restored child did not echo CHILD:OK!: ${JSON.stringify(stdout2)}`);
    assert.ok(stdout2.includes('STAT:0\n'), `restored parent did not reap 0: ${JSON.stringify(stdout2)}`);
  } finally {
    await host2.stop();
  }
});

test('5. Default GEX_HIBERNATE_MAIN off keeps main thread resident', { skip: !HAVE_M64 }, async () => {
  let stdout = '';
  const shimWasm = readFileSync(SHIM64);
  const guestWasm = readFileSync(SEED64);
  const stdinQueue = [];
  let pendingStdinResolve = null;
  const pushStdin = (str) => {
    const bytes = new TextEncoder().encode(str);
    if (pendingStdinResolve) {
      const r = pendingStdinResolve;
      pendingStdinResolve = null;
      r(bytes);
    } else {
      stdinQueue.push(bytes);
    }
  };
  const host = new ProcessHost({
    makeWorker: () => new Worker(new URL('../../hosts/browser/js/worker.mjs', import.meta.url)),
    shim: shimWasm,
    guest: guestWasm,
    kernel: makeKernelSpec(),
    extra: { shared: true, mem64: true, rawOutput: true, hibernateMs: 200, hibernateMain: 0, opts: { dense: 1, hibernateMs: 200, hibernateMain: 0 } },
    onOutput: (fd, text, pid, m) => { if (fd === 1) stdout += m?.bytes ? Buffer.from(m.bytes).toString('utf8') : String(text); },
    readStdin: () => (stdinQueue.length ? Promise.resolve(stdinQueue.shift()) : new Promise((r) => { pendingStdinResolve = r; })),
  });
  try {
    const done = host.start({ elf, args: ['/pipe-fork'], env: [], opts: { dense: 1, hibernateMs: 200, hibernateMain: 0 } });
    await waitFor(() => host.workerStats.total === 2, 10000);
    await new Promise((r) => setTimeout(r, 700));
    assert.equal(host.workerStats.quiescentProcs, 0);
    assert.equal(host.workerStats.total, 2);
    pushStdin('W');
    assert.equal(await done, 0);
    assert.ok(stdout.includes('CHILD:OK!\n'));
  } finally {
    await host.stop();
  }
});
