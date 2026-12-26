// Unit & integration tests for Round 2 (P0): cumulative mem-audit attribution,
// per-process counter de-duplication / fork baseline subtraction, parked Worker
// accounting, late message rejection, and unitCache size histogram telemetry.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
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

class FakeWorker extends EventEmitter {
  posted = [];
  terminated = false;
  postMessage(m) {
    this.posted.push(m);
  }
  terminate() {
    this.terminated = true;
    this.emit('exit', 0);
  }
}

function makeStats(over = {}) {
  return {
    tid: 0,
    forked: 0,
    compiled: 5,
    evictable: 3,
    pureNonEvict: 1,
    nonPure: 1,
    stashed: 0,
    evicted: 2,
    restored: 1,
    lazyInh: 0,
    lazyInst: 0,
    shared: 1,
    regCnt: 10,
    regHeapM: 1,
    regExtM: 2,
    blocks: 4096,
    compiles: 7,
    unitHits: 3,
    denseMode: 1,
    hasStore: 1,
    coldCnt: 1,
    coldKiB: 64,
    coldRefills: 1,
    fillMs: 15,
    iComp: 10,
    iInst: 4,
    iGrow: 1,
    unitRelaySkipped: 4,
    unitHistC: [1, 2, 1, 0],
    unitHistB: [8000, 50000, 100000, 0],
    xlate: [100, 4096, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    sysUs: 2000,
    sysCalls: 12,
    execGen: 0,
    procBase: null,
    ...over,
  };
}

test('1. ProcessHost memAudit: per-process de-duplication, fork baseline, drop reset, late msg rejection, unit cache counters', async () => {
  const workers = [];
  const host = new ProcessHost({
    makeWorker: () => {
      const w = new FakeWorker();
      workers.push(w);
      return w;
    },
    extra: { shared: true, unitCache: 1 },
  });

  // Start PID 1 (won't finish until FakeWorker emits exit).
  const p1 = host.start({ elf: new Uint8Array([0]), args: ['/init'] });
  const w1 = workers[0];
  w1.emit('message', { kind: 'ready' });

  // PID 1 reports audit stats.
  w1.emit('message', { kind: 'mem-audit', stats: makeStats({ compiles: 10, xlate: [500, 10000, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 5000, sysCalls: 40 }) });

  // Spawn a sibling thread on PID 1 reporting the SAME per-process xlate/sysUs/sysCalls.
  w1.emit('message', { kind: 'thread', thread: { tid: 2, ctx: 0, pc: 0, execGen: 0 } });
  const w1t2 = workers[1];
  w1t2.emit('message', { kind: 'ready' });
  w1t2.emit('message', { kind: 'mem-audit', stats: makeStats({ tid: 2, compiles: 4, xlate: [550, 12000, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 5500, sysCalls: 45 }) });

  let ma = host.memAuditSummary;
  assert.equal(ma.cum.compiles, 14, 'per-Worker compiles should sum across sibling threads');
  assert.equal(ma.cum.xlate[0], 550, 'per-Process xlate must NOT double-count across sibling threads');
  assert.equal(ma.cum.sysUs, 5500, 'per-Process sysUs must NOT double-count across sibling threads');
  assert.equal(ma.cum.sysCalls, 45, 'per-Process sysCalls must NOT double-count across sibling threads');
  assert.equal('blocks' in ma.cum, false, 'blocks (table length) must not be folded into cum');

  // Fork child PID 2 inheriting parent baseline (xlate[0]=550, sysUs=5500, sysCalls=45).
  w1.emit('message', { kind: 'fork', child: { pid: 2, exec: false } });
  const w2 = workers[2];
  w2.emit('message', { kind: 'ready' });
  w2.emit('message', {
    kind: 'mem-audit',
    stats: makeStats({
      compiles: 6,
      xlate: [650, 15000, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      sysUs: 6500,
      sysCalls: 55,
      procBase: {
        xlate: [550, 12000, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        sysUs: 5500,
        sysCalls: 45,
      },
    }),
  });

  ma = host.memAuditSummary;
  assert.equal(ma.cum.xlate[0], 550 + 100, 'forked child must subtract parent baseline');
  assert.equal(ma.cum.sysUs, 5500 + 1000, 'forked child sysUs must subtract parent baseline');
  assert.equal(ma.cum.sysCalls, 45 + 10, 'forked child sysCalls must subtract parent baseline');

  // Cumulative per-process counters do NOT reset on execve (execGen 0 -> 1):
  // moving from 650 -> 700 across execGen advance must stay delta 150 (NOT double-count!).
  w2.emit('message', {
    kind: 'mem-audit',
    stats: makeStats({
      compiles: 8,
      execGen: 1,
      xlate: [700, 16000, 27, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      sysUs: 7000,
      sysCalls: 60,
    }),
  });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.xlate[0], 550 + 150, 'cumulative xlate across execGen advance must not double-count');

  // Stale delayed report with lower counter from earlier execGen (gen 0) must not inflate!
  w2.emit('message', {
    kind: 'mem-audit',
    stats: makeStats({
      tid: 2,
      compiles: 8,
      execGen: 0,
      xlate: [640, 14500, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      sysUs: 6400,
      sysCalls: 54,
    }),
  });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.xlate[0], 550 + 150, 'stale lower report must not inflate cumulative xlate');

  // Out-of-order sibling reports within the same execGen must not inflate counters:
  // PID 1 currently at 550 -> 650 -> delayed 600 -> 700 must yield 700, not 1350!
  w1.emit('message', { kind: 'mem-audit', stats: makeStats({ tid: 0, compiles: 10, execGen: 0, xlate: [650, 14000, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 6500, sysCalls: 65 }) });
  w1t2.emit('message', { kind: 'mem-audit', stats: makeStats({ tid: 2, compiles: 4, execGen: 0, xlate: [600, 13000, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 6000, sysCalls: 60 }) });
  w1.emit('message', { kind: 'mem-audit', stats: makeStats({ tid: 0, compiles: 10, execGen: 0, xlate: [700, 15000, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 7000, sysCalls: 70 }) });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.xlate[0], 700 + 150, 'out-of-order sibling reports within same execGen must stay at high-water 700');
  assert.equal(ma.cum.sysUs, 7000 + 1500, 'out-of-order sibling sysUs must not inflate');
  assert.equal(ma.cum.sysCalls, 70 + 15, 'out-of-order sibling sysCalls must not inflate');

  // Delayed procBase with NONZERO inherited execGen (e.g. fork of an exec'd parent):
  // sibling reports first at execGen=2 without procBase, then main Worker reports with procBase.
  w1.emit('message', { kind: 'fork', child: { pid: 3, exec: false } });
  const w3 = workers[3];
  w3.emit('message', { kind: 'ready' });
  w3.emit('message', { kind: 'thread', thread: { tid: 4, ctx: 0, pc: 0, execGen: 2 } });
  const w3t4 = workers[4];
  w3t4.emit('message', { kind: 'ready' });
  // Sibling reports first (no procBase yet): inherited 700 + 30 new = 730.
  w3t4.emit('message', { kind: 'mem-audit', stats: makeStats({ tid: 4, compiles: 1, execGen: 2, xlate: [730, 15500, 29, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 7300, sysCalls: 73, procBase: null }) });
  // Main Worker then reports with procBase = 700 and current = 750 -> PID 3 delta must be 50, NOT 750!
  w3.emit('message', {
    kind: 'mem-audit',
    stats: makeStats({
      tid: 0,
      compiles: 2,
      execGen: 2,
      xlate: [750, 16000, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      sysUs: 7500,
      sysCalls: 75,
      procBase: {
        xlate: [700, 15000, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        sysUs: 7000,
        sysCalls: 70,
      },
    }),
  });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.xlate[0], 700 + 150 + 50, 'delayed procBase must retroactively initialize fork baseline even at nonzero execGen');
  assert.equal(ma.cum.sysUs, 7000 + 1500 + 500, 'delayed procBase sysUs must subtract inherited baseline');
  assert.equal(ma.cum.sysCalls, 70 + 15 + 5, 'delayed procBase sysCalls must subtract inherited baseline');
  w3t4.emit('message', { kind: 'exit', status: 0, threadGone: true, memAudit: makeStats({ tid: 4, compiles: 1, execGen: 2, xlate: [750, 16000, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 7500, sysCalls: 75 }) });
  w3.emit('message', { kind: 'exit', status: 0, memAudit: makeStats({ tid: 0, compiles: 2, execGen: 2, xlate: [750, 16000, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0], sysUs: 7500, sysCalls: 75 }) });

  // Unit cache offers, reoffers, and droppedModules deletes.
  w1.emit('message', { kind: 'compiledModule', key: 'u:300000:1:2', mod: {} });
  w1.emit('message', { kind: 'compiledModule', key: 'u:300000:1:2', mod: {} }); // reoffer
  w1.emit('message', { kind: 'droppedModules', keys: ['u:300000:1:2'] });
  ma = host.memAuditSummary;
  assert.equal(ma.unit.adds, 1);
  assert.equal(ma.unit.reoffers, 1);
  assert.equal(ma.unit.dropDeletes, 1);
  assert.equal(ma.unit.capEvictions, 0);

  // PID 2 exits with final memAudit stats; subsequent late mem-audit from w2 MUST be ignored!
  w2.emit('message', {
    kind: 'exit',
    status: 0,
    memAudit: makeStats({
      compiles: 9,
      execGen: 1,
      xlate: [730, 16500, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      sysUs: 7300,
      sysCalls: 63,
    }),
  });
  // Late message after exit must not recreate entry or inflate counters.
  w2.emit('message', { kind: 'mem-audit', stats: makeStats({ compiles: 999, execGen: 1, xlate: [99999, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] }) });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.departedWorkers, 3);
  assert.equal(ma.cum.departedProcs, 2);
  assert.equal(ma.cum.compiles, 10 + 4 + 9 + 1 + 2, 'late mem-audit after exit must be ignored');
  assert.equal(ma.cum.xlate[0], 700 + 180 + 50, 'late xlate after exit must be ignored');

  // Sibling thread parks (kept alive as spare, must NOT fold or double-count) then takes new thread!
  w1t2.emit('message', { kind: 'park', gen: 0 });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.departedWorkers, 3, 'parking a Worker must NOT count as departed');
  assert.equal(ma.cum.compiles, 10 + 4 + 9 + 1 + 2, 'parking must NOT double-count per-Worker compiles');

  // Reuse parked spare for tid 3 and report incremented compiles (4 -> 6).
  w1.emit('message', { kind: 'thread', thread: { tid: 3, ctx: 0, pc: 0, execGen: 0 } });
  w1t2.emit('message', { kind: 'mem-audit', stats: makeStats({ tid: 3, compiles: 6, execGen: 0, xlate: [720, 15200, 29, 0, 0, 0, 0, 0, 0, 0, 0, 0] }) });
  ma = host.memAuditSummary;
  assert.equal(ma.cum.compiles, 10 + 6 + 9 + 1 + 2, 'reused parked Worker must replace live entry without double-counting');
  assert.equal(ma.cum.xlate[0], 720 + 180 + 50, 'process xlate reflects updated max');

  // End tid 3 and PID 1 cleanly.
  w1t2.emit('message', { kind: 'exit', status: 0, threadGone: true, memAudit: makeStats({ tid: 3, compiles: 7, execGen: 0, xlate: [720, 15200, 29, 0, 0, 0, 0, 0, 0, 0, 0, 0] }) });
  w1.emit('message', { kind: 'exit', status: 0, memAudit: makeStats({ tid: 0, compiles: 12, execGen: 0, xlate: [740, 16000, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0] }) });
  await p1;

  ma = host.memAuditSummary;
  assert.equal(ma.cum.departedWorkers, 5);
  assert.equal(ma.cum.departedProcs, 3);
  assert.equal(ma.cum.compiles, 12 + 7 + 9 + 1 + 2);
  assert.equal(ma.cum.xlate[0], 740 + 180 + 50);
  await host.stop();
});

const movz = (rd, imm16, hw = 0) => (0xd2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0;
const svc0 = () => 0xd4000001 >>> 0;
const cbnz = (rt, offInsns) => (0xb5000000 | (((offInsns & 0x7ffff) << 5) >>> 0) | (rt & 31)) >>> 0;
const SYS_CLONE = 220;
const SYS_WAIT4 = 260;
const SYS_EXIT_GROUP = 94;

function buildForkExitElf() {
  const insns = [
    // clone(SIGCHLD=17, 0, 0, 0, 0)
    movz(0, 17), movz(1, 0), movz(2, 0), movz(3, 0), movz(4, 0), movz(8, SYS_CLONE), svc0(),
    // if child (x0 == 0): exit_group(0)
    cbnz(0, 3),
    movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0(),
    // parent: wait4(child, 0, 0, 0) -> exit_group(0)
    movz(1, 0), movz(2, 0), movz(3, 0), movz(8, SYS_WAIT4), svc0(),
    movz(0, 0), movz(8, SYS_EXIT_GROUP), svc0(),
  ];
  const elf = Buffer.alloc(0x2000);
  elf.write('\x7fELF', 0, 'latin1');
  elf[4] = 2; elf[5] = 1; elf[6] = 1;
  elf.writeUInt16LE(2, 16);
  elf.writeUInt16LE(183, 18); // EM_AARCH64
  elf.writeUInt32LE(1, 20);
  elf.writeBigUInt64LE(0x01001000n, 24);
  elf.writeBigUInt64LE(64n, 32);
  elf.writeUInt16LE(64, 52);
  elf.writeUInt16LE(56, 54);
  elf.writeUInt16LE(1, 56);
  // PT_LOAD
  elf.writeUInt32LE(1, 64);
  elf.writeUInt32LE(5, 68); // PF_R|PF_X
  elf.writeBigUInt64LE(0x1000n, 72);
  elf.writeBigUInt64LE(0x01001000n, 80);
  elf.writeBigUInt64LE(0x01001000n, 88);
  elf.writeBigUInt64LE(0x1000n, 96);
  elf.writeBigUInt64LE(0x1000n, 104);
  elf.writeBigUInt64LE(0x1000n, 112);
  for (let i = 0; i < insns.length; i++) elf.writeUInt32LE(insns[i], 0x1000 + i * 4);
  return new Uint8Array(elf);
}

test('2. Real AArch64 fork+exit end-to-end GEX_MEM_AUDIT=1 collects final stats & unit histogram', { skip: !HAVE_M64 }, async () => {
  const prevAudit = process.env.GEX_MEM_AUDIT;
  process.env.GEX_MEM_AUDIT = '1';
  const workerUrl = new URL('../../hosts/browser/js/worker.mjs', import.meta.url);
  const kernelMod = await WebAssembly.compile(readFileSync(KERNEL64));
  const host = new ProcessHost({
    makeWorker: () => new Worker(workerUrl),
    shim: readFileSync(SHIM64),
    guest: readFileSync(SEED64),
    kernel: {
      module: kernelMod,
      memory: new WebAssembly.Memory({ initial: 2048, maximum: 65536, shared: true }),
      spare: spareMemories(),
    },
    extra: {
      shared: true,
      mem64: true,
      unitCache: 1,
      opts: { dense: 1 },
    },
  });
  try {
    const rc = await host.start({ elf: buildForkExitElf(), args: ['/fork-audit'] });
    assert.equal(rc, 0);
    const ma = host.memAuditSummary;
    assert.ok(ma.cum.departedWorkers >= 2, `expected >= 2 departed workers, got ${ma.cum.departedWorkers}`);
    assert.ok(ma.cum.departedProcs >= 2, `expected >= 2 departed procs, got ${ma.cum.departedProcs}`);
    assert.ok(ma.cum.compiles > 0, `expected cum.compiles > 0, got ${ma.cum.compiles}`);
    assert.ok(ma.cum.xlate[0] > 0, `expected cum.xlate[0] (insns) > 0, got ${ma.cum.xlate[0]}`);
    const histTotal = ma.unit.histC.reduce((a, b) => a + b, 0);
    assert.ok(histTotal > 0, `expected unit histogram attempts > 0, got ${JSON.stringify(ma.unit.histC)}`);
  } finally {
    await host.stop();
    if (prevAudit === undefined) delete process.env.GEX_MEM_AUDIT;
    else process.env.GEX_MEM_AUDIT = prevAudit;
  }
});
