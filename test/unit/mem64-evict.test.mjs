// Integration tests for Milestone B1.5 Phase 3: whole-process memory64
// eviction, coalesced async restoration, centralized main-thread allocation,
// GC reclaim hygiene, multi-threaded dirtyRuns union/tainting, sibling
// exit_group while evicted, bounded spawn OOM, and evicted snapshot/lazy-restore.
//
// Runs real AArch64 static ELFs under stock Node (16 GiB memory64) with
// `--expose-gc` and `setTabMemoriesMax(...)`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { ProcessHost } from '../../hosts/browser/js/host.mjs';
import { setTabMemoriesMax, spareMemories, tabMemories } from '../../hosts/browser/js/lazy-fetch.mjs';

const ROOT = join(import.meta.dirname, '..', '..');
const PUB = join(ROOT, 'runtime', 'files', 'out', 'gex');
const SHIM64 = join(PUB, 'gex_browser.m64.shared.wasm');
const KERNEL64 = join(PUB, 'gex_kernel.m64.wasm');
const SEED64 = join(PUB, 'seed.m64.shared.wasm');
const HAVE_M64 = existsSync(SHIM64) && existsSync(KERNEL64) && existsSync(SEED64);

// Minimal AArch64 instruction encoders
const movz = (rd, imm16, hw = 0) => (0xd2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
const movk = (rd, imm16, hw = 0) => (0xf2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
const movn = (rd, imm16, hw = 0) => (0x92800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
const movReg = (rd, rm) => (0xaa0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0;
const addImm = (rd, rn, imm12) => (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
const subImm = (rd, rn, imm12) => (0xd1000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
const addReg = (rd, rn, rm) => (0x8b000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
const lslImm3 = (rd, rn) => (0xd37df000 | ((rn & 31) << 5) | (rd & 31)) >>> 0; // UBFM rd, rn, #61, #60 => rd = rn << 3
const ldrW = (rt, rn, offBytes = 0) => (0xb9400000 | (((offBytes >>> 2) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const strW = (rt, rn, offBytes = 0) => (0xb9000000 | (((offBytes >>> 2) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const ldrX = (rt, rn, offBytes = 0) => (0xf9400000 | (((offBytes >>> 3) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const strX = (rt, rn, offBytes = 0) => (0xf9000000 | (((offBytes >>> 3) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const ldrB = (rt, rn, offBytes = 0) => (0x39400000 | ((offBytes & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const strB = (rt, rn, offBytes = 0) => (0x39000000 | ((offBytes & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
const cmpImm = (rn, imm12) => (0xf100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0;
const cmpReg = (rn, rm) => (0xeb00001f | ((rm & 31) << 16) | ((rn & 31) << 5)) >>> 0;
const svc0 = () => 0xd4000001 >>> 0;
const cbz = (rt, offInsns) => (0xb4000000 | (((offInsns & 0x7ffff) << 5) >>> 0) | (rt & 31)) >>> 0;
const cbnz = (rt, offInsns) => (0xb5000000 | (((offInsns & 0x7ffff) << 5) >>> 0) | (rt & 31)) >>> 0;
const beq = (offInsns) => (0x54000000 | (((offInsns & 0x7ffff) << 5) >>> 0)) >>> 0;
const bne = (offInsns) => (0x54000001 | (((offInsns & 0x7ffff) << 5) >>> 0)) >>> 0;
const blt = (offInsns) => (0x5400000b | (((offInsns & 0x7ffff) << 5) >>> 0)) >>> 0;
const bge = (offInsns) => (0x5400000a | (((offInsns & 0x7ffff) << 5) >>> 0)) >>> 0;
const b = (offInsns) => (0x14000000 | (offInsns & 0x03ffffff)) >>> 0;
const movAddr = (rd, addr) => [
  movz(rd, addr & 0xffff, 0),
  movk(rd, (addr >>> 16) & 0xffff, 1),
];

// Linux AArch64 syscalls
const SYS_CLOSE = 57;
const SYS_PIPE2 = 59;
const SYS_READ = 63;
const SYS_WRITE = 64;
const SYS_EXIT = 93;
const SYS_EXIT_GROUP = 94;
const SYS_NANOSLEEP = 101;
const SYS_KILL = 129;
const SYS_CLONE = 220;
const SYS_MMAP = 222;
const SYS_WAIT4 = 260;

// clone flags for creating a thread sharing VM + sighand + files
const CLONE_THREAD_FLAGS = 0x00010f00; // CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD
const PROT_RW = 3;
const MAP_PRIVATE_ANON = 0x22;

function buildStaticAArch64Elf(insns, dataBytes) {
  const BASE = 0x0100_0000;
  const CODE_OFF = 0x1000;
  const DATA_OFF = 0x2000;
  const CODE_VA = BASE + CODE_OFF;
  const TOTAL = DATA_OFF + Math.max(0x1000, (dataBytes.length + 0xfff) & ~0xfff);
  const elf = Buffer.alloc(TOTAL);

  elf.write('\x7fELF', 0, 'latin1');
  elf[4] = 2; elf[5] = 1; elf[6] = 1;
  elf.writeUInt16LE(2, 16);
  elf.writeUInt16LE(183, 18);
  elf.writeUInt32LE(1, 20);
  elf.writeBigUInt64LE(BigInt(CODE_VA), 24);
  elf.writeBigUInt64LE(64n, 32);
  elf.writeUInt16LE(64, 52);
  elf.writeUInt16LE(56, 54);
  elf.writeUInt16LE(2, 56);

  elf.writeUInt32LE(1, 64);
  elf.writeUInt32LE(5, 68);
  elf.writeBigUInt64LE(0n, 72);
  elf.writeBigUInt64LE(BigInt(BASE), 80);
  elf.writeBigUInt64LE(BigInt(BASE), 88);
  elf.writeBigUInt64LE(BigInt(DATA_OFF), 96);
  elf.writeBigUInt64LE(BigInt(DATA_OFF), 104);
  elf.writeBigUInt64LE(0x1000n, 112);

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

function assemble(build) {
  const insns = [];
  const labels = new Map();
  const fixups = [];
  const emit = (...xs) => insns.push(...xs);
  const label = (name) => labels.set(name, insns.length);
  const branch = (fn, name) => { fixups.push([insns.length, fn, name]); insns.push(0); };
  const data = build({ emit, label, branch });
  for (const [at, fn, name] of fixups) {
    const target = labels.get(name);
    assert.ok(target !== undefined, `missing label ${name}`);
    insns[at] = fn(target - at);
  }
  return buildStaticAArch64Elf(insns, data);
}

/**
 * Multi-child eviction ELF:
 *   Spawns `N` children (up to 32). Each child `i`:
 *     - maps a fresh 64 KiB anonymous region via `mmap(0, 65536, PROT_RW, MAP_PRIVATE|MAP_ANON, -1, 0)`
 *     - writes unique signature `0x5A5A0000 + i` at offset 0 and `0xA5A50000 + i` at offset 4096
 *     - writes 1 byte 'R' to ready pipe (so parent knows it mapped & is about to block)
 *     - blocks on read(wake_rfd[i], &cmd, 1)
 *     - upon wake: verifies BOTH words in its mmap'd region (exit 77 on mismatch!)
 *     - exits 0
 *   Parent waits for all N 'R' bytes, prints "READY\n", then reads 1-byte stdin commands:
 *     'W' -> wakes all children in reverse order (i = N-1..0), wait4 all, checks all wstatus==0, prints "DONE\n", exits 0 (or 55 on mismatch)
 *     'K' -> SIGKILLs child 0 (oldest/LRU -> evicted), wait4(child0), verifies wstatus==9, prints "KILLED\n", wakes remaining N-1, wait4 all, prints "DONE\n", exits 0
 *     'Z' -> nanosleep(400ms) (for snapshot barrier) and loops
 */
function buildMultiChildElf(nChildren) {
  const DATA = 0x0100_2000;
  const PIDS = DATA + 0x000; // N * 8 bytes (u64)
  const WFDS = DATA + 0x100; // N * 8 bytes (u64)
  const READY_PIPE = DATA + 0x200; // [rfd, wfd]
  const TMP_PIPE = DATA + 0x210; // [rfd, wfd]
  const BUF = DATA + 0x220;
  const WSTAT = DATA + 0x230;
  const TS = DATA + 0x240;
  const MSG_READY = DATA + 0x260; // "READY\n" (6)
  const MSG_KILLED = DATA + 0x270; // "KILLED\n" (7)
  const MSG_DONE = DATA + 0x280; // "DONE\n" (5)

  return assemble(({ emit, label, branch }) => {
    const data = Buffer.alloc(0x400);
    data.writeBigInt64LE(0n, 0x240);
    data.writeBigInt64LE(400_000_000n, 0x248);
    data.write('READY\n', 0x260, 'ascii');
    data.write('KILLED\n', 0x270, 'ascii');
    data.write('DONE\n', 0x280, 'ascii');

    // pipe2(READY_PIPE, 0): x22 = ready_rfd, x23 = ready_wfd
    emit(...movAddr(0, READY_PIPE), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, READY_PIPE), ldrW(22, 9, 0), ldrW(23, 9, 4));

    // x19 = i = 0 .. nChildren-1
    emit(movz(19, 0));
    label('spawn_loop');
    emit(cmpImm(19, nChildren));
    branch((off) => bge(off), 'spawn_done');

    // pipe2(TMP_PIPE, 0): x20 = wake_rfd, x21 = wake_wfd
    emit(...movAddr(0, TMP_PIPE), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, TMP_PIPE), ldrW(20, 9, 0), ldrW(21, 9, 4));

    // clone(SIGCHLD=17, 0, 0, 0, 0)
    emit(movz(0, 17), movz(1, 0), movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0());
    branch((off) => cbz(0, off), 'child');

    // parent: store pid in PIDS[i], wake_wfd in WFDS[i], close(wake_rfd)
    emit(lslImm3(10, 19));
    emit(...movAddr(9, PIDS), addReg(9, 9, 10), strX(0, 9, 0));
    emit(...movAddr(9, WFDS), addReg(9, 9, 10), strX(21, 9, 0));
    emit(movReg(0, 20), movz(8, SYS_CLOSE), svc0());
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'spawn_loop');

    // wait for N 'R' bytes on ready_rfd
    label('spawn_done');
    emit(movReg(0, 23), movz(8, SYS_CLOSE), svc0());
    emit(movz(19, 0));
    label('ready_loop');
    emit(cmpImm(19, nChildren));
    branch((off) => bge(off), 'all_ready');
    emit(movReg(0, 22), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'ready_loop');

    label('all_ready');
    emit(movz(0, 1), ...movAddr(1, MSG_READY), movz(2, 6), movz(8, SYS_WRITE), svc0());

    // command loop
    label('cmd_loop');
    emit(movz(0, 0), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    branch((off) => cbz(0, off), 'parent_eof');
    emit(...movAddr(9, BUF), ldrB(10, 9, 0));
    emit(cmpImm(10, 0x57)); // 'W'
    branch((off) => beq(off), 'do_wake_all');
    emit(cmpImm(10, 0x4b)); // 'K'
    branch((off) => beq(off), 'do_kill_first');
    emit(cmpImm(10, 0x5a)); // 'Z'
    branch((off) => beq(off), 'do_sleep');
    branch((off) => b(off), 'cmd_loop');

    label('do_sleep');
    emit(...movAddr(0, TS), movz(1, 0), movz(8, SYS_NANOSLEEP), svc0());
    branch((off) => b(off), 'cmd_loop');

    label('do_kill_first');
    // kill(PIDS[0], SIGKILL=9)
    emit(...movAddr(9, PIDS), ldrX(0, 9, 0), movz(1, 9), movz(8, SYS_KILL), svc0());
    // wait4(PIDS[0], WSTAT, 0, 0)
    emit(...movAddr(9, PIDS), ldrX(0, 9, 0), ...movAddr(1, WSTAT), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0());
    emit(...movAddr(9, WSTAT), ldrW(10, 9, 0), cmpImm(10, 9));
    branch((off) => bne(off), 'bad_status');
    emit(movz(0, 1), ...movAddr(1, MSG_KILLED), movz(2, 7), movz(8, SYS_WRITE), svc0());
    // wake & wait remaining children 1..N-1
    emit(movz(24, 1)); // startIdx = 1
    branch((off) => b(off), 'wake_from_24');

    label('do_wake_all');
    emit(movz(24, 0)); // startIdx = 0

    label('wake_from_24');
    // wake in reverse order: i = nChildren - 1 down to x24
    emit(movz(19, nChildren - 1));
    label('wake_loop');
    emit(cmpReg(19, 24));
    branch((off) => blt(off), 'wait_start');
    emit(lslImm3(10, 19), ...movAddr(9, WFDS), addReg(9, 9, 10), ldrX(25, 9, 0));
    emit(movReg(0, 25), ...movAddr(1, MSG_DONE), movz(2, 1), movz(8, SYS_WRITE), svc0());
    emit(movReg(0, 25), movz(8, SYS_CLOSE), svc0());
    emit(subImm(19, 19, 1));
    branch((off) => b(off), 'wake_loop');

    label('wait_start');
    emit(movReg(19, 24));
    label('wait_loop');
    emit(cmpImm(19, nChildren));
    branch((off) => bge(off), 'all_done');
    emit(lslImm3(10, 19), ...movAddr(9, PIDS), addReg(9, 9, 10), ldrX(0, 9, 0));
    emit(...movAddr(1, WSTAT), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0());
    emit(...movAddr(9, WSTAT), ldrW(10, 9, 0));
    branch((off) => cbnz(10, off), 'bad_status');
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'wait_loop');

    label('all_done');
    emit(movz(0, 1), ...movAddr(1, MSG_DONE), movz(2, 5), movz(8, SYS_WRITE), svc0());
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    label('bad_status');
    emit(movz(0, 55), movz(8, SYS_EXIT_GROUP), svc0());

    label('parent_eof');
    emit(movz(0, 2), movz(8, SYS_EXIT_GROUP), svc0());

    // --- CHILD (x19 = index, x20 = wake_rfd, x21 = wake_wfd, x23 = ready_wfd) ---
    label('child');
    emit(movReg(0, 21), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 22), movz(8, SYS_CLOSE), svc0());
    // mmap(0, 65536, PROT_RW=3, MAP_PRIVATE|MAP_ANON=0x22, -1, 0)
    emit(movz(0, 0), movz(1, 1, 1), movz(2, PROT_RW), movz(3, MAP_PRIVATE_ANON), movn(4, 0), movz(5, 0), movz(8, SYS_MMAP), svc0());
    emit(movReg(26, 0)); // x26 = mmap addr
    // Write unique signatures at +0 and +4096
    emit(movz(11, 0x5a5a, 1), addReg(11, 11, 19), strX(11, 26, 0));
    emit(movz(12, 0xa5a5, 1), addReg(12, 12, 19), addImm(13, 26, 0x800), addImm(13, 13, 0x800), strX(12, 13, 0));
    // Signal ready to parent
    emit(movReg(0, 23), ...movAddr(1, MSG_READY), movz(2, 1), movz(8, SYS_WRITE), svc0());
    emit(movReg(0, 23), movz(8, SYS_CLOSE), svc0());
    // Block on wake_rfd
    emit(movReg(0, 20), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    // Verify signatures survived eviction + restore
    emit(movz(11, 0x5a5a, 1), addReg(11, 11, 19), ldrX(14, 26, 0), cmpReg(14, 11));
    branch((off) => bne(off), 'child_corrupt');
    emit(movz(12, 0xa5a5, 1), addReg(12, 12, 19), addImm(13, 26, 0x800), addImm(13, 13, 0x800), ldrX(15, 13, 0), cmpReg(15, 12));
    branch((off) => bne(off), 'child_corrupt');
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    label('child_corrupt');
    emit(movz(0, 77), movz(8, SYS_EXIT_GROUP), svc0());

    return data;
  });
}

/**
 * Multi-threaded child ELF testing:
 *   mode = 'hib_both':
 *     Child forks thread: main blocks on pipeA immediately (hibernates first);
 *     thread sleeps 120ms, mmaps 64 KiB, writes 0xCAFE0000+idx, stores addr at SHARED_PTR,
 *     writes 'R' to ready pipe, then blocks on pipeB (hibernates LAST).
 *     On 'W', parent writes pipeA AND pipeB back-to-back (simultaneous multi-thread wake!).
 *     Both main and thread verify *SHARED_PTR == 0xCAFE0000+idx; thread exits via SYS_EXIT(0),
 *     main waits on pipeC (which thread writes before SYS_EXIT) and calls exit_group(0).
 *   mode = 'thread_exit':
 *     Same as above, except thread writes 'R' and immediately calls SYS_EXIT(0) without hibernating!
 *     (Tests B1: exiting thread sets dirtyTainted so child isn't evicted with stale runs.)
 *     On 'W', parent writes pipeA -> main verifies *SHARED_PTR == 0xCAFE0000+idx and exits 0.
 *   mode = 'sibling_exit_group':
 *     Same as 'hib_both', except on 'X' parent writes pipeB ONLY -> thread wakes (restoring evicted
 *     process!) and calls exit_group(42) while main stays blocked on pipeA. Parent wait4 checks 42<<8.
 */
function buildMtChildElf(nChildren, mode) {
  const DATA = 0x0100_2000;
  const PIDS = DATA + 0x000;
  const WFDS_A = DATA + 0x080;
  const WFDS_B = DATA + 0x100;
  const READY_PIPE = DATA + 0x180;
  const PIPE_A = DATA + 0x190;
  const PIPE_B = DATA + 0x1a0;
  const PIPE_C = DATA + 0x1b0;
  const BUF = DATA + 0x1c0;
  const WSTAT = DATA + 0x1d0;
  const SHARED_PTR = DATA + 0x1e0;
  const TS = DATA + 0x200; // 120ms delay so main hibernates BEFORE thread maps
  const MSG_READY = DATA + 0x220;
  const MSG_DONE = DATA + 0x230;

  return assemble(({ emit, label, branch }) => {
    const data = Buffer.alloc(0x400);
    data.writeBigInt64LE(0n, 0x200);
    data.writeBigInt64LE(120_000_000n, 0x208);
    data.write('READY\n', 0x220, 'ascii');
    data.write('DONE\n', 0x230, 'ascii');

    emit(...movAddr(0, READY_PIPE), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, READY_PIPE), ldrW(22, 9, 0), ldrW(23, 9, 4));

    emit(movz(19, 0));
    label('spawn_loop');
    emit(cmpImm(19, nChildren));
    branch((off) => bge(off), 'spawn_done');

    emit(...movAddr(0, PIPE_A), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, PIPE_A), ldrW(20, 9, 0), ldrW(21, 9, 4)); // A: r=x20, w=x21
    emit(...movAddr(0, PIPE_B), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, PIPE_B), ldrW(24, 9, 0), ldrW(25, 9, 4)); // B: r=x24, w=x25

    emit(movz(0, 17), movz(1, 0), movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0());
    branch((off) => cbz(0, off), 'child');

    emit(lslImm3(10, 19));
    emit(...movAddr(9, PIDS), addReg(9, 9, 10), strX(0, 9, 0));
    emit(...movAddr(9, WFDS_A), addReg(9, 9, 10), strX(21, 9, 0));
    emit(...movAddr(9, WFDS_B), addReg(9, 9, 10), strX(25, 9, 0));
    emit(movReg(0, 20), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 24), movz(8, SYS_CLOSE), svc0());
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'spawn_loop');

    label('spawn_done');
    emit(movReg(0, 23), movz(8, SYS_CLOSE), svc0());
    emit(movz(19, 0));
    label('ready_loop');
    emit(cmpImm(19, nChildren));
    branch((off) => bge(off), 'all_ready');
    emit(movReg(0, 22), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'ready_loop');

    label('all_ready');
    emit(movz(0, 1), ...movAddr(1, MSG_READY), movz(2, 6), movz(8, SYS_WRITE), svc0());
    // Wait for 1 command byte on stdin
    emit(movz(0, 0), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());

    // Wake all children
    emit(movz(19, nChildren - 1));
    label('wake_loop');
    emit(cmpImm(19, 0));
    branch((off) => blt(off), 'wait_start');
    emit(lslImm3(10, 19));
    if (mode === 'hib_both') {
      // Write pipeA and pipeB back-to-back -> simultaneous wake of main & thread!
      emit(...movAddr(9, WFDS_A), addReg(9, 9, 10), ldrX(26, 9, 0));
      emit(movReg(0, 26), ...movAddr(1, MSG_DONE), movz(2, 1), movz(8, SYS_WRITE), svc0());
      emit(movReg(0, 26), movz(8, SYS_CLOSE), svc0());
      emit(...movAddr(9, WFDS_B), addReg(9, 9, 10), ldrX(26, 9, 0));
      emit(movReg(0, 26), ...movAddr(1, MSG_DONE), movz(2, 1), movz(8, SYS_WRITE), svc0());
      emit(movReg(0, 26), movz(8, SYS_CLOSE), svc0());
    } else if (mode === 'thread_exit') {
      emit(...movAddr(9, WFDS_A), addReg(9, 9, 10), ldrX(26, 9, 0));
      emit(movReg(0, 26), ...movAddr(1, MSG_DONE), movz(2, 1), movz(8, SYS_WRITE), svc0());
      emit(movReg(0, 26), movz(8, SYS_CLOSE), svc0());
    } else {
      // sibling_exit_group: wake ONLY pipeB (thread), leave main blocked on pipeA!
      emit(...movAddr(9, WFDS_B), addReg(9, 9, 10), ldrX(26, 9, 0));
      emit(movReg(0, 26), ...movAddr(1, MSG_DONE), movz(2, 1), movz(8, SYS_WRITE), svc0());
      emit(movReg(0, 26), movz(8, SYS_CLOSE), svc0());
    }
    emit(subImm(19, 19, 1));
    branch((off) => b(off), 'wake_loop');

    label('wait_start');
    emit(movz(19, 0));
    label('wait_loop');
    emit(cmpImm(19, nChildren));
    branch((off) => bge(off), 'all_done');
    emit(lslImm3(10, 19), ...movAddr(9, PIDS), addReg(9, 9, 10), ldrX(0, 9, 0));
    emit(...movAddr(1, WSTAT), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0());
    emit(...movAddr(9, WSTAT), ldrW(10, 9, 0));
    if (mode === 'sibling_exit_group') {
      // Expect exit code 42 -> wstatus == (42 << 8) == 0x2a00
      emit(movz(11, 0x2a00), cmpReg(10, 11));
      branch((off) => bne(off), 'bad_status');
    } else {
      branch((off) => cbnz(10, off), 'bad_status');
    }
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'wait_loop');

    label('all_done');
    emit(movz(0, 1), ...movAddr(1, MSG_DONE), movz(2, 5), movz(8, SYS_WRITE), svc0());
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    label('bad_status');
    emit(movz(0, 55), movz(8, SYS_EXIT_GROUP), svc0());

    // --- CHILD ---
    label('child');
    emit(movReg(0, 21), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 25), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 22), movz(8, SYS_CLOSE), svc0());
    // Internal pipeC so main waits for thread to verify before exit_group
    emit(...movAddr(0, PIPE_C), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, PIPE_C), ldrW(27, 9, 0), ldrW(28, 9, 4));
    // Allocate 64 KiB thread stack via mmap
    emit(movz(0, 0), movz(1, 1, 1), movz(2, PROT_RW), movz(3, MAP_PRIVATE_ANON), movn(4, 0), movz(5, 0), movz(8, SYS_MMAP), svc0());
    // stack top = addr + 0xf000
    emit(movz(1, 0xf000), addReg(1, 0, 1));
    // clone(CLONE_THREAD_FLAGS, stack_top, 0, 0, 0)
    emit(movz(0, CLONE_THREAD_FLAGS & 0xffff, 0), movk(0, (CLONE_THREAD_FLAGS >>> 16) & 0xffff, 1));
    emit(movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0());
    branch((off) => cbz(0, off), 'thread_entry');

    // Child main thread: immediately block on pipeA (hibernates FIRST!)
    emit(movReg(0, 20), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    if (mode === 'hib_both') {
      // Wait for thread's confirmation byte on pipeC
      emit(movReg(0, 27), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    }
    // Verify *SHARED_PTR == 0xCAFE0000 + i
    emit(...movAddr(9, SHARED_PTR), ldrX(26, 9, 0));
    emit(movz(11, 0xcafe, 1), addReg(11, 11, 19), ldrX(14, 26, 0), cmpReg(14, 11));
    branch((off) => bne(off), 'child_corrupt');
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    // Child sibling thread: sleep 120ms so main hibernates first, then mmap & write!
    label('thread_entry');
    emit(...movAddr(0, TS), movz(1, 0), movz(8, SYS_NANOSLEEP), svc0());
    emit(movz(0, 0), movz(1, 1, 1), movz(2, PROT_RW), movz(3, MAP_PRIVATE_ANON), movn(4, 0), movz(5, 0), movz(8, SYS_MMAP), svc0());
    emit(movReg(26, 0));
    emit(movz(11, 0xcafe, 1), addReg(11, 11, 19), strX(11, 26, 0));
    emit(...movAddr(9, SHARED_PTR), strX(26, 9, 0));
    // Tell parent ready
    emit(movReg(0, 23), ...movAddr(1, MSG_READY), movz(2, 1), movz(8, SYS_WRITE), svc0());
    emit(movReg(0, 23), movz(8, SYS_CLOSE), svc0());
    if (mode === 'thread_exit') {
      // Exit thread WITHOUT hibernating!
      emit(movz(0, 0), movz(8, SYS_EXIT), svc0());
    } else {
      // Hibernate thread on pipeB (last out!)
      emit(movReg(0, 24), ...movAddr(1, BUF + 4), movz(2, 1), movz(8, SYS_READ), svc0());
      if (mode === 'sibling_exit_group') {
        emit(movz(0, 42), movz(8, SYS_EXIT_GROUP), svc0());
      } else {
        // Verify *SHARED_PTR == 0xCAFE0000 + i, notify main on pipeC, exit thread
        emit(...movAddr(9, SHARED_PTR), ldrX(26, 9, 0));
        emit(movz(11, 0xcafe, 1), addReg(11, 11, 19), ldrX(14, 26, 0), cmpReg(14, 11));
        branch((off) => bne(off), 'child_corrupt');
        emit(movReg(0, 28), ...movAddr(1, MSG_DONE), movz(2, 1), movz(8, SYS_WRITE), svc0());
        emit(movz(0, 0), movz(8, SYS_EXIT), svc0());
      }
    }

    label('child_corrupt');
    emit(movz(0, 77), movz(8, SYS_EXIT_GROUP), svc0());

    return data;
  });
}

/**
 * Spawn-OOM ELF:
 *   Spawns 2 children that block on a pipe (with hibernateMs=60000 so they stay resident),
 *   waits for both to signal ready, then forks a 3rd child that will fail memory64 allocation
 *   at the cap. Calls wait4(child3) — must return promptly with nonzero status (never hang!).
 *   Then wakes children 1 & 2, waits for them, prints "OOM_OK\n", exits 0.
 */
function buildSpawnOomElf() {
  const DATA = 0x0100_2000;
  const PIDS = DATA + 0x000;
  const WFDS = DATA + 0x040;
  const READY_PIPE = DATA + 0x080;
  const TMP_PIPE = DATA + 0x090;
  const BUF = DATA + 0x0a0;
  const WSTAT = DATA + 0x0b0;
  const MSG_OK = DATA + 0x0c0;

  return assemble(({ emit, label, branch }) => {
    const data = Buffer.alloc(0x200);
    data.write('OOM_OK\n', 0x0c0, 'ascii');

    emit(...movAddr(0, READY_PIPE), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, READY_PIPE), ldrW(22, 9, 0), ldrW(23, 9, 4));

    // Fork 2 resident children (PID 1 + 2 = 3 == softMax)
    emit(movz(19, 0));
    label('spawn2');
    emit(cmpImm(19, 2));
    branch((off) => bge(off), 'wait_ready2');
    emit(...movAddr(0, TMP_PIPE), movz(1, 0), movz(8, SYS_PIPE2), svc0());
    emit(...movAddr(9, TMP_PIPE), ldrW(20, 9, 0), ldrW(21, 9, 4));
    emit(movz(0, 17), movz(1, 0), movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0());
    branch((off) => cbz(0, off), 'child_hold');
    emit(lslImm3(10, 19));
    emit(...movAddr(9, PIDS), addReg(9, 9, 10), strX(0, 9, 0));
    emit(...movAddr(9, WFDS), addReg(9, 9, 10), strX(21, 9, 0));
    emit(movReg(0, 20), movz(8, SYS_CLOSE), svc0());
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'spawn2');

    label('wait_ready2');
    emit(movReg(0, 23), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 22), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    emit(movReg(0, 22), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());

    // Fork 3rd child — should hit cap & end via endUnstarted (`k_proc_no_memory`)!
    emit(movz(0, 17), movz(1, 0), movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0());
    branch((off) => cbz(0, off), 'child_oom');
    emit(movReg(25, 0));
    emit(movReg(0, 25), ...movAddr(1, WSTAT), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0());
    emit(...movAddr(9, WSTAT), ldrW(10, 9, 0));
    // Must be nonzero (killed by OOM, not clean exit 0)
    branch((off) => cbz(10, off), 'bad_status');

    // Now release the 2 resident children and reap them
    emit(movz(19, 0));
    label('wake2');
    emit(cmpImm(19, 2));
    branch((off) => bge(off), 'done');
    emit(lslImm3(10, 19), ...movAddr(9, WFDS), addReg(9, 9, 10), ldrX(26, 9, 0));
    emit(movReg(0, 26), ...movAddr(1, MSG_OK), movz(2, 1), movz(8, SYS_WRITE), svc0());
    emit(movReg(0, 26), movz(8, SYS_CLOSE), svc0());
    emit(lslImm3(10, 19), ...movAddr(9, PIDS), addReg(9, 9, 10), ldrX(0, 9, 0));
    emit(...movAddr(1, WSTAT), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0());
    emit(addImm(19, 19, 1));
    branch((off) => b(off), 'wake2');

    label('done');
    emit(movz(0, 1), ...movAddr(1, MSG_OK), movz(2, 7), movz(8, SYS_WRITE), svc0());
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    label('bad_status');
    emit(movz(0, 55), movz(8, SYS_EXIT_GROUP), svc0());

    label('child_hold');
    emit(movReg(0, 21), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 22), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 23), ...movAddr(1, MSG_OK), movz(2, 1), movz(8, SYS_WRITE), svc0());
    emit(movReg(0, 23), movz(8, SYS_CLOSE), svc0());
    emit(movReg(0, 20), ...movAddr(1, BUF), movz(2, 1), movz(8, SYS_READ), svc0());
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    label('child_oom');
    emit(movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0());

    return data;
  });
}

const KERNEL_MOD = HAVE_M64 ? await WebAssembly.compile(readFileSync(KERNEL64)) : null;

function makeKernelSpec() {
  return {
    module: KERNEL_MOD,
    memory: new WebAssembly.Memory({ initial: 2048, maximum: 65536, shared: true }),
    spare: spareMemories(),
  };
}

function makeHost({ onOut, stdinQueue, extra = {}, kernel = makeKernelSpec() }) {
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
    kernel,
    extra: {
      shared: true,
      mem64: true,
      hibernateMs: 40,
      hibernateMain: 1,
      mem64CooldownMs: 0,
      ...extra,
    },
    onOutput: (fd, text) => onOut(fd, text),
    readStdin: () => {
      if (stdinQueue.length) return Promise.resolve(stdinQueue.shift());
      return new Promise((r) => { pendingStdinResolve = r; });
    },
  });
  return { host, kernel, pushStdin };
}

async function waitFor(pred, timeoutMs = 15000, desc = 'condition') {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for ${desc}`);
}

async function gcAndSettle(host = null) {
  for (let i = 0; i < 6; i++) {
    globalThis.gc?.();
    await new Promise((r) => setTimeout(r, 20));
    if (host && host.workerStats.mem64Occupied === host.workerStats.mem64Logical) break;
  }
}

test('1. 20 concurrent AArch64 memory64 processes under strict cap (evict, restore, integrity, GC reclaim)', { skip: !HAVE_M64 }, async () => {
  const elf = buildMultiChildElf(20);
  let out = '';
  const kernel = makeKernelSpec();
  const baseLive = tabMemories(kernel.spare, { reset: true }).live;
  // Cap allows 2 spares + 7 max resident + 1 spare margin = 10 total memories
  setTabMemoriesMax(baseLive + 8, kernel.spare);
  const { host, pushStdin } = makeHost({
    kernel,
    onOut: (fd, text) => { if (fd === 1) out += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 6, mem64HardMax: 7 },
  });
  try {
    const runP = host.start({ elf, opts: { argv0: '/evict-20' } });
    await waitFor(() => out.includes('READY\n'), 30000, '20 children ready');
    await waitFor(() => host.workerStats.evictedProcs >= 14, 10000, 'at least 14 evicted processes');
    const stMid = host.workerStats;
    assert.ok(stMid.evictedProcs >= 14, `expected >= 14 evicted, got ${stMid.evictedProcs}`);
    assert.ok(stMid.evictions >= 14, `expected >= 14 evictions, got ${stMid.evictions}`);
    assert.ok(stMid.mem64Logical <= 7, `expected mem64Logical <= 7, got ${stMid.mem64Logical}`);
    assert.ok(host.pids.length >= 21, `expected >= 21 live pids (incl. evicted), got ${host.pids.length}`);

    if (typeof globalThis.gc === 'function') {
      await gcAndSettle(host);
      assert.equal(
        host.workerStats.mem64Occupied,
        host.workerStats.mem64Logical,
        `expected all evicted memories GC-reclaimed (occupied=${host.workerStats.mem64Occupied}, logical=${host.workerStats.mem64Logical})`,
      );
    }

    pushStdin('W');
    const code = await runP;
    assert.equal(code, 0, `expected exit 0, got ${code}; out=${JSON.stringify(out)}`);
    assert.ok(out.includes('DONE\n'), `expected DONE, got ${JSON.stringify(out)}`);
    assert.ok(host.workerStats.restores >= 14, `expected >= 14 restores, got ${host.workerStats.restores}`);
    const tm = tabMemories(kernel.spare);
    assert.ok(tm.peak <= baseLive + 8, `tabMemories peak ${tm.peak} exceeded cap ${baseLive + 8}`);
  } finally {
    await host.stop();
    setTabMemoriesMax(0, kernel.spare);
  }
  await gcAndSettle(host);
  assert.equal(host.workerStats.mem64Logical, 0, 'mem64Logical must return to 0');
  if (typeof globalThis.gc === 'function') {
    assert.equal(host.workerStats.mem64Occupied, 0, 'mem64Occupied must return to 0 after GC');
  }
  assert.equal(tabMemories(kernel.spare).live, baseLive, 'tabMemories.live must return to baseline');
});

test('2. SIGKILL delivered to an evicted process reaps signal 9 cleanly', { skip: !HAVE_M64 }, async () => {
  const elf = buildMultiChildElf(5);
  let out = '';
  const kernel = makeKernelSpec();
  const baseLive = tabMemories(kernel.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive + 6, kernel.spare);
  const { host, pushStdin } = makeHost({
    kernel,
    onOut: (fd, text) => { if (fd === 1) out += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 3, mem64HardMax: 4 },
  });
  try {
    const runP = host.start({ elf, opts: { argv0: '/evict-kill' } });
    await waitFor(() => out.includes('READY\n'), 20000, '5 children ready');
    await waitFor(() => host.workerStats.evictedProcs >= 3, 10000, 'at least 3 evicted');
    pushStdin('K');
    const code = await runP;
    assert.equal(code, 0, `expected exit 0, got ${code}; out=${JSON.stringify(out)}`);
    assert.ok(out.includes('KILLED\n') && out.includes('DONE\n'), `expected KILLED+DONE, got ${JSON.stringify(out)}`);
  } finally {
    await host.stop();
    setTabMemoriesMax(0, kernel.spare);
  }
  assert.equal(host.workerStats.mem64Logical, 0);
  assert.equal(tabMemories(kernel.spare).live, baseLive);
});

test('3. Thread last out by hibernating (new high mapping) + simultaneous multi-thread wake coalescing', { skip: !HAVE_M64 }, async () => {
  const elf = buildMtChildElf(4, 'hib_both');
  let out = '';
  const kernel = makeKernelSpec();
  const baseLive = tabMemories(kernel.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive + 6, kernel.spare);
  const { host, pushStdin } = makeHost({
    kernel,
    onOut: (fd, text) => { if (fd === 1) out += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 3, mem64HardMax: 4 },
  });
  try {
    const runP = host.start({ elf, opts: { argv0: '/mt-hib-both' } });
    await waitFor(() => out.includes('READY\n'), 20000, '4 MT children ready');
    await waitFor(() => host.workerStats.evictedProcs >= 2, 10000, 'at least 2 MT children evicted');
    const evictedBefore = host.workerStats.evictedProcs;
    const restoresBefore = host.workerStats.restores;
    pushStdin('W');
    const code = await runP;
    assert.equal(code, 0, `expected exit 0, got ${code}; out=${JSON.stringify(out)}`);
    assert.ok(out.includes('DONE\n'));
    const restoresDelta = host.workerStats.restores - restoresBefore;
    assert.equal(
      restoresDelta,
      evictedBefore,
      `simultaneous multi-thread wakes must coalesce into 1 restore per evicted pid (restores=${restoresDelta}, evicted=${evictedBefore})`,
    );
  } finally {
    await host.stop();
    setTabMemoriesMax(0, kernel.spare);
  }
  assert.equal(host.workerStats.mem64Logical, 0);
  assert.equal(tabMemories(kernel.spare).live, baseLive);
});

test('4. Thread last out by exiting (new high mapping) preserves mapping across taint/refresh/eviction', { skip: !HAVE_M64 }, async () => {
  const elf = buildMtChildElf(2, 'thread_exit');
  let out = '';
  const kernel = makeKernelSpec();
  const baseLive = tabMemories(kernel.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive + 7, kernel.spare);
  const { host, pushStdin } = makeHost({
    kernel,
    onOut: (fd, text) => { if (fd === 1) out += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 3, mem64HardMax: 4 },
  });
  try {
    const runP = host.start({ elf, opts: { argv0: '/mt-thread-exit' } });
    await waitFor(() => out.includes('READY\n'), 20000, '2 MT thread-exit children ready');
    await new Promise((r) => setTimeout(r, 250));
    pushStdin('W');
    const code = await runP;
    assert.equal(code, 0, `expected exit 0 (both children verified thread-allocated high mapping), got ${code}`);
    assert.ok(out.includes('DONE\n'), `expected DONE, got ${JSON.stringify(out)}`);
    assert.ok(tabMemories(kernel.spare).peak <= baseLive + 7, 'exceeded memory cap');
  } finally {
    await host.stop();
    setTabMemoriesMax(0, kernel.spare);
  }
  assert.equal(host.workerStats.mem64Logical, 0);
  assert.equal(tabMemories(kernel.spare).live, baseLive);
});

test('5. Sibling exit_group(42) while main is evicted settles child and reclaims memory', { skip: !HAVE_M64 }, async () => {
  const elf = buildMtChildElf(4, 'sibling_exit_group');
  let out = '';
  const kernel = makeKernelSpec();
  const baseLive = tabMemories(kernel.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive + 6, kernel.spare);
  const { host, pushStdin } = makeHost({
    kernel,
    onOut: (fd, text) => { if (fd === 1) out += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 3, mem64HardMax: 4 },
  });
  try {
    const runP = host.start({ elf, opts: { argv0: '/mt-sib-exit' } });
    await waitFor(() => out.includes('READY\n'), 20000, '4 MT sibling-exit children ready');
    await waitFor(() => host.workerStats.evictedProcs >= 2, 10000, 'at least 2 MT children evicted');
    pushStdin('X');
    const code = await runP;
    assert.equal(code, 0, `expected exit 0 (parent saw 42<<8 for all children), got ${code}`);
    assert.ok(out.includes('DONE\n'));
  } finally {
    await host.stop();
    setTabMemoriesMax(0, kernel.spare);
  }
  assert.equal(host.workerStats.mem64Logical, 0);
  assert.equal(tabMemories(kernel.spare).live, baseLive);
});

test('6. Spawn failure at cap ends unstarted child cleanly so parent wait4 does not hang', { skip: !HAVE_M64 }, async () => {
  const elf = buildSpawnOomElf();
  let out = '';
  const kernel = makeKernelSpec();
  const baseLive = tabMemories(kernel.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive + 6, kernel.spare);
  const { host } = makeHost({
    kernel,
    onOut: (fd, text) => { if (fd === 1) out += text; },
    stdinQueue: [],
    extra: {
      mem64LiveMax: 3,
      mem64HardMax: 4,
      mem64SpawnTimeoutMs: 350,
      hibernateMs: 60000, // prevent children from hibernating so cap stays full
    },
  });
  try {
    const code = await host.start({ elf, opts: { argv0: '/spawn-oom' } });
    assert.equal(code, 0, `expected exit 0, got ${code}; out=${JSON.stringify(out)}`);
    assert.ok(out.includes('OOM_OK\n'), `expected OOM_OK, got ${JSON.stringify(out)}`);
  } finally {
    await host.stop();
    setTabMemoriesMax(0, kernel.spare);
  }
  assert.equal(host.workerStats.mem64Logical, 0);
  assert.equal(tabMemories(kernel.spare).live, baseLive);
});

test('7. Snapshot + lazy restore while processes are evicted stays strictly under cap', { skip: !HAVE_M64 }, async () => {
  const elf = buildMultiChildElf(8);
  let out1 = '';
  const kernel1 = makeKernelSpec();
  const baseLive1 = tabMemories(kernel1.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive1 + 7, kernel1.spare);
  const { host: host1, pushStdin: push1 } = makeHost({
    kernel: kernel1,
    onOut: (fd, text) => { if (fd === 1) out1 += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 4, mem64HardMax: 5 },
  });
  let snap;
  try {
    const run1 = host1.start({ elf, opts: { argv0: '/evict-snap' } });
    run1.catch(() => {});
    await waitFor(() => out1.includes('READY\n'), 25000, '8 children ready');
    await waitFor(() => host1.workerStats.evictedProcs >= 5, 10000, 'at least 5 evicted before snap');
    const restoresBeforeSnap = host1.workerStats.restores;
    // Put PID 1 into a real kernel nanosleep so the snapshot barrier parks it cleanly.
    push1('Z');
    await new Promise((r) => setTimeout(r, 80));
    snap = await host1.snapshot({ resume: false, timeout: 10000 });
    assert.ok(!snap.refused, `snapshot refused: ${snap.refused}`);
    assert.equal(host1.workerStats.restores, restoresBeforeSnap, 'snapshot must not wake/restore evicted processes');
    assert.ok(snap.meta.threads.some((t) => t.evicted), 'snapshot meta must record evicted threads');
  } finally {
    await host1.stop();
    setTabMemoriesMax(0, kernel1.spare);
  }

  let out2 = '';
  const kernel2 = makeKernelSpec();
  const baseLive2 = tabMemories(kernel2.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive2 + 7, kernel2.spare);
  const { host: host2, pushStdin: push2 } = makeHost({
    kernel: kernel2,
    onOut: (fd, text) => { if (fd === 1) out2 += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 4, mem64HardMax: 5 },
  });
  try {
    let evictedAtRestore = 0;
    const restoreP = host2.restore(snap, {
      onRunning: () => {
        evictedAtRestore = host2.workerStats.evictedProcs;
        setTimeout(() => push2('W'), 50);
      },
    });
    const code = await restoreP;
    assert.ok(evictedAtRestore >= 5, `expected >= 5 lazily evicted procs at restore, got ${evictedAtRestore}`);
    assert.equal(code, 0, `restored run expected exit 0, got ${code}; out2=${JSON.stringify(out2)}`);
    assert.ok(out2.includes('DONE\n'), `expected DONE after restore, got ${JSON.stringify(out2)}`);
    assert.ok(tabMemories(kernel2.spare).peak <= baseLive2 + 7, 'restored run exceeded cap');
  } finally {
    await host2.stop();
    setTabMemoriesMax(0, kernel2.spare);
  }
  assert.equal(host2.workerStats.mem64Logical, 0);
  assert.equal(tabMemories(kernel2.spare).live, baseLive2);
});

test('8. Uncapped restore of evicted snapshot + streamed onEvictedMemory + concurrent snapshot refusal', { skip: !HAVE_M64 }, async () => {
  const elf = buildMultiChildElf(6);
  let out1 = '';
  const kernel1 = makeKernelSpec();
  const baseLive1 = tabMemories(kernel1.spare, { reset: true }).live;
  setTabMemoriesMax(baseLive1 + 7, kernel1.spare);
  const { host: host1, pushStdin: push1 } = makeHost({
    kernel: kernel1,
    onOut: (fd, text) => { if (fd === 1) out1 += text; },
    stdinQueue: [],
    extra: { mem64LiveMax: 3, mem64HardMax: 4 },
  });
  let streamedKernel = null;
  const streamedMems = new Map();
  const streamedStores = new Map();
  let evictedStreamedCount = 0;
  let snap;
  try {
    const run1 = host1.start({ elf, opts: { argv0: '/evict-stream' } });
    run1.catch(() => {});
    await waitFor(() => out1.includes('READY\n'), 20000, '6 children ready');
    await waitFor(() => host1.workerStats.evictedProcs >= 4, 10000, 'at least 4 evicted');
    push1('Z');
    await new Promise((r) => setTimeout(r, 80));
    const snap1P = host1.snapshot({
      resume: false,
      timeout: 10000,
      stream: {
        onKernel(buffer, length, spans, refs, sources, zeroRanges) {
          const runs = spans.map(([at, len]) => {
            const b = new Uint8Array(buffer, at, len).slice();
            for (const [zAt, zLen] of zeroRanges ?? []) {
              if (zAt >= at && zAt + zLen <= at + len) b.fill(0, zAt - at, zAt - at + zLen);
            }
            return [at, b];
          });
          streamedKernel = { length, runs, refs, sources };
        },
        onMemory(pid, buffer, length, spans) {
          streamedMems.set(pid, { length, runs: spans.map(([at, len]) => [at, new Uint8Array(buffer, at, len).slice()]) });
        },
        onEvictedMemory(pid, img) {
          evictedStreamedCount++;
          streamedMems.set(pid, { length: img.length, runs: img.runs.map(([at, b]) => [at, b.slice()]) });
        },
        onStore(pid, sab, used) {
          streamedStores.set(pid, new Uint8Array(sab, 0, used).slice());
        },
      },
    });
    const concurrent = await host1.snapshot({ resume: true, timeout: 1000 });
    assert.equal(concurrent.refused, 'snapshot already in progress');
    snap = await snap1P;
    assert.ok(!snap.refused, `streamed snapshot refused: ${snap.refused}`);
    assert.ok(evictedStreamedCount >= 4, `expected >= 4 evicted processes streamed via onEvictedMemory, got ${evictedStreamedCount}`);
  } finally {
    await host1.stop();
    setTabMemoriesMax(0, kernel1.spare);
  }

  // Restore into an UNCAPPED host (no mem64LiveMax!) — must NOT hang on wake!
  let out2 = '';
  const kernel2 = makeKernelSpec();
  const baseLive2 = tabMemories(kernel2.spare, { reset: true }).live;
  const { host: host2, pushStdin: push2 } = makeHost({
    kernel: kernel2,
    onOut: (fd, text) => { if (fd === 1) out2 += text; },
    stdinQueue: [],
    extra: {}, // uncapped!
  });
  try {
    const restoreP = host2.restore(
      { kernel: streamedKernel, memories: streamedMems, stores: streamedStores, meta: snap.meta },
      { onRunning: () => setTimeout(() => push2('W'), 50) },
    );
    const code = await restoreP;
    assert.equal(code, 0, `uncapped restore expected exit 0, got ${code}`);
    assert.ok(out2.includes('DONE\n'));
  } finally {
    await host2.stop();
  }
  assert.equal(host2.workerStats.mem64Logical, 0);
  // Uncapped host2 allows 1 preattached warm Worker whose memory is terminated
  // on stop() without running releaseWorker.
  assert.ok(tabMemories(kernel2.spare).live <= baseLive2 + 1);
});

