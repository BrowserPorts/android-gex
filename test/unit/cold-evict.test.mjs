import test from 'node:test';
import assert from 'node:assert/strict';

process.env.GEX_TEST_COLD_EVICT = '1';
process.env.GEX_COLD_EVICT_MS = '300';
process.env.GEX_FORK_QUIET_MS = '300';
delete process.env.GEX_COLD_MARK_MS;
delete process.env.GEX_COLD_EVICT;

const { Gex } = await import('../../hosts/browser/js/gex.mjs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('1. O(log N) #findStashed: first/last of span, gaps, delete, re-mark, and reap', async () => {
  const h = Gex.testColdEvictHarness(64);
  h.installColdLocal(4, 3);  // slots 4,5,6
  h.installColdLocal(10, 4); // slots 10,11,12,13
  h.installColdLocal(20, 2); // slots 20,21

  h.evict(true);
  assert.equal(h.stats().stashed, 3);
  assert.equal(h.findStashed(3), 0);
  assert.equal(h.findStashed(4), 4);
  assert.equal(h.findStashed(6), 4);
  assert.equal(h.findStashed(7), 0);
  assert.equal(h.findStashed(9), 0);
  assert.equal(h.findStashed(10), 10);
  assert.equal(h.findStashed(13), 10);
  assert.equal(h.findStashed(14), 0);
  assert.equal(h.findStashed(20), 20);
  assert.equal(h.findStashed(21), 20);
  assert.equal(h.findStashed(22), 0);

  // Restore middle entry (delete from stash without clearing index)
  h.restoreSlot(12);
  assert.equal(h.findStashed(10), 0);
  assert.equal(h.findStashed(12), 0);
  assert.equal(h.findStashed(4), 4);
  assert.equal(h.findStashed(20), 20);

  // Wait past cooldown (75ms), clear #lastWant, re-mark, verify restored entry is back in index
  h.clearLastWant();
  await sleep(90);
  h.evict(true);
  assert.equal(h.findStashed(10), 10);
  assert.equal(h.findStashed(13), 10);

  // Reap entry 20: must disappear from lookup while 4 and 10 stay intact
  h.reap(20, 2);
  assert.equal(h.findStashed(20), 0);
  assert.equal(h.findStashed(21), 0);
  assert.equal(h.findStashed(4), 4);
  assert.equal(h.findStashed(10), 10);
});

test('2. Swept modules and functions are not retained by populated #stashBases (WeakRef clears after gc)', async (t) => {
  if (typeof globalThis.gc !== 'function') {
    t.skip('requires --expose-gc');
    return;
  }
  const h = Gex.testColdEvictHarness(32);
  const makeWeak = () => {
    const { mod, fn } = h.installColdLocal(4, 2, 'weak:4');
    return { modRef: new WeakRef(mod), fnRef: new WeakRef(fn) };
  };
  const { modRef, fnRef } = makeWeak();
  h.installColdLocal(10, 2, 'keep:10');
  h.evict(true);
  // Restore slot 10 so only 4 is due at t=300ms, then clear #lastWant and re-mark 10 at t=160ms
  h.restoreSlot(10);
  h.clearLastWant();
  await sleep(160);
  h.evict(true); // marks 10 with dueAt = t+460ms while 4 has dueAt = t+300ms (nulls #stashBases)
  // Build #stashBases AFTER the second mark and BEFORE the partial sweep so the index is populated across the sweep
  assert.equal(h.findStashed(4), 4);
  assert.equal(h.findStashed(10), 10);
  await sleep(180); // t=340ms: 4 is due, 10 still has ~120ms -> partial sweep leaves #stashBases populated
  const swept = h.evict(false);
  assert.equal(swept, 1);
  assert.equal(h.stats().stashed, 1);
  assert.equal(h.findStashed(4), 0);
  assert.equal(h.findStashed(10), 10);

  // Run GC in fresh turns BEFORE calling deref() (WeakRef KeepDuringJob pins deref() for its turn)
  let collected = false;
  for (let i = 0; i < 8; i++) {
    await sleep(10);
    globalThis.gc();
    await sleep(10);
    if (modRef.deref() === undefined && fnRef.deref() === undefined) { collected = true; break; }
  }
  assert.equal(collected, true, 'swept WebAssembly.Module and exported fn must be GC-able while #stashBases remains populated');
  assert.equal(h.stats().stashed, 1, 'surviving entry must remain stashed across GC');
  assert.equal(h.findStashed(10), 10);
});

test('3. Cooldown-skipped mark sets #markOwed and schedules wake cleanly via nextSweepMs', async () => {
  const h = Gex.testColdEvictHarness(32);
  h.installColdLocal(4, 2);
  h.evict(true); // stashes 4, starts 75ms cooldown
  assert.equal(h.stats().stashed, 1);

  // Immediately install a new module and attempt a mark inside cooldown
  h.installColdLocal(10, 2);
  h.evict(true);
  assert.equal(h.stats().stashed, 1, 'must not mark during cooldown');
  assert.equal(h.stats().markOwed, true, 'skipped mark must set #markOwed');

  // With allowMark=false (fresh non-idle wait), owed mark must NOT cause premature 100ms wake
  const wakeNoMark = h.nextSweepMs(false);
  assert.ok(wakeNoMark > 150, `expected sweep wake > 150ms when allowMark=false, got ${wakeNoMark}`);

  // With allowMark=true (still idle), wake should be scheduled for remaining cooldown (~75ms)
  const wakeWithMark = h.nextSweepMs(true);
  assert.ok(wakeWithMark > 0 && wakeWithMark <= 100, `expected cooldown wake <= 100ms, got ${wakeWithMark}`);

  await sleep(90);
  // Wake from cooldown with no further guest activity
  h.evict(true);
  assert.equal(h.stats().stashed, 2, 'owed mark must complete once cooldown expires');
  assert.equal(h.stats().markOwed, false);
});

test('4. Returning-module 4x backoff: survives past 1x, sweeps at ~4x, does not compound, and clears on reap', async () => {
  const h = Gex.testColdEvictHarness(32);
  h.installColdLocal(4, 2, 'oneoff:4');
  h.installColdLocal(10, 2, 'hot:10');
  h.evict(true);

  await sleep(340);
  const s1 = h.evict(false);
  assert.equal(s1, 2);
  assert.equal(h.stats().compiled, 0);
  assert.equal(h.stats().sweptOnce, 2);

  // Module 10 returns (simulating refill after first sweep)
  h.installColdLocal(10, 2, 'hot:10');
  h.evict(true);
  assert.equal(h.stats().stashed, 1);

  // #nextEvictSweepMs must schedule ~1200ms (4x) rather than clamping to 1000ms
  const nextAt0 = h.nextSweepMs(true);
  assert.ok(nextAt0 > 1000 && nextAt0 <= 1260, `expected ~1200ms dueAt for 4x returning module, got ${nextAt0}`);

  // At 550ms (~1.8x base sweepMs), returning module must STILL be stashed (NOT swept)
  await sleep(550);
  assert.equal(h.evict(false), 0, '4x returning module must not be swept at 550ms');
  assert.equal(h.stats().stashed, 1);
  const nextAt550 = h.nextSweepMs(true);
  assert.ok(nextAt550 > 400 && nextAt550 <= 750, `expected ~650ms remaining at t=550ms, got ${nextAt550}`);

  // Restore it once, then re-mark past cooldown and verify it actually sweeps at the 4x deadline
  h.restoreSlot(10);
  assert.equal(h.stats().stashed, 0);
  assert.equal(h.stats().compiled, 1);
  h.clearLastWant();
  await sleep(90);
  h.evict(true);
  const nextBefore4xSweep = h.nextSweepMs(true);
  assert.ok(nextBefore4xSweep > 1000 && nextBefore4xSweep <= 1260, `expected ~1200ms before 4x sweep, got ${nextBefore4xSweep}`);

  await sleep(1260);
  assert.equal(h.evict(false), 1, '4x returning module must eventually sweep past 1200ms');
  assert.equal(h.stats().stashed, 0);
  assert.equal(h.stats().compiled, 0);

  // Second return after 2nd sweep stays at 4x (does not compound to 16x), and reap removes #sweptOnce entry
  h.installColdLocal(10, 2, 'hot:10');
  h.evict(true);
  const nextSecondReturn = h.nextSweepMs(true);
  assert.ok(nextSecondReturn > 1000 && nextSecondReturn <= 1260, `expected non-compounding ~1200ms on 2nd return, got ${nextSecondReturn}`);
  h.reap(10, 2);
  assert.equal(h.stats().sweptOnce, 1, 'reap must remove reaped base from #sweptOnce');
});

test('5. Fork while stashed, exec while stashed, fork-quiet with owed mark, and GEX_COLD_EVICT=0', async () => {
  // Fork while stashed runs production #prepareForkEvict to restore stashed slots and clear stash
  const h = Gex.testColdEvictHarness(32);
  const { fn } = h.installColdLocal(4, 2);
  h.evict(true);
  assert.equal(h.blocks.get(4), h.stub);
  h.simulateForkStart();
  assert.equal(h.blocks.get(4), fn);
  assert.equal(h.stats().stashed, 0);

  // Fork-quiet defers mark with #markOwed and schedules wake for remaining quiet window
  h.evict(true);
  assert.equal(h.stats().stashed, 0, 'must not mark during fork-quiet');
  assert.equal(h.stats().markOwed, true);
  const qWake = h.nextSweepMs(true);
  assert.ok(qWake > 100 && qWake <= 320, `expected fork-quiet wake, got ${qWake}`);
  await sleep(330);
  h.evict(true);
  assert.equal(h.stats().stashed, 1);
  assert.equal(h.stats().markOwed, false);

  // Exec while stashed clears stash, sweptOnce, and resets #lastEvictMarkAt cooldown
  await sleep(330);
  h.evict(false);
  assert.equal(h.stats().sweptOnce, 1);
  h.installColdLocal(8, 2);
  h.evict(true); // starts 75ms cooldown
  assert.equal(h.stats().stashed, 1);
  h.simulateExec();
  assert.equal(h.stats().stashed, 0);
  assert.equal(h.stats().sweptOnce, 0);
  assert.equal(h.stats().compiled, 0);

  // Immediate mark right after exec (inside the 75ms cooldown) must succeed, proving cooldown reset
  h.installColdLocal(12, 2);
  h.evict(true);
  assert.equal(h.stats().stashed, 1, 'exec must reset #lastEvictMarkAt cooldown');

  // GEX_COLD_EVICT=0 returns 0 from nextSweepMs even while stash is non-empty, and blocks new marks
  process.env.GEX_COLD_EVICT = '0';
  try {
    assert.equal(h.nextSweepMs(true), 0, 'GEX_COLD_EVICT=0 must return 0 even with non-empty stash');
    h.installColdLocal(16, 2);
    h.evict(true);
    assert.equal(h.stats().stashed, 1, 'GEX_COLD_EVICT=0 must not stash newly installed modules');
  } finally {
    delete process.env.GEX_COLD_EVICT;
  }
});

test('6. Post-sweep GC does not schedule recurring 50ms wakes when GEX_WORKER_GC=0 or gc is absent', async () => {
  const prevGcEnv = process.env.GEX_WORKER_GC;
  process.env.GEX_WORKER_GC = '0';
  try {
    const h = Gex.testColdEvictHarness(32);
    h.installColdLocal(4, 2);
    h.evict(true);
    await sleep(340);
    assert.equal(h.evict(false), 1);
    assert.equal(h.stats().sweepGcOwed, false, 'sweep must not owe GC when GEX_WORKER_GC=0');
    assert.equal(h.nextSweepMs(true), 0, 'must not schedule 50ms GC wake when GEX_WORKER_GC=0');
    assert.equal(h.nextSweepMs(false), 0);
  } finally {
    if (prevGcEnv === undefined) delete process.env.GEX_WORKER_GC;
    else process.env.GEX_WORKER_GC = prevGcEnv;
  }

  // Also verify runtime toggle: if globalThis.gc is available and an owed GC is pending
  // within the 5s throttle window, disabling GEX_WORKER_GC=0 stops wakes immediately and
  // the next evict() clears #sweepGcOwed.
  if (typeof globalThis.gc === 'function') {
    const h = Gex.testColdEvictHarness(32);
    h.installColdLocal(4, 2);
    h.evict(true);
    await sleep(340);
    assert.equal(h.evict(false), 1);
    // If performance.now() >= 5000ms, the first sweep ran GC immediately; do a second sweep inside the 5s window.
    if (!h.stats().sweepGcOwed) {
      h.installColdLocal(8, 2);
      h.evict(true);
      await sleep(340);
      assert.equal(h.evict(false), 1);
    }
    assert.equal(h.stats().sweepGcOwed, true);
    assert.ok(h.nextSweepMs(false) > 0, 'owed GC should schedule wake when GC is enabled');

    process.env.GEX_WORKER_GC = '0';
    try {
      assert.equal(h.nextSweepMs(false), 0, 'disabling GEX_WORKER_GC must suppress GC wake immediately');
      h.evict(false);
      assert.equal(h.stats().sweepGcOwed, false, 'evict() must clear stale #sweepGcOwed when GC is disabled');
    } finally {
      if (prevGcEnv === undefined) delete process.env.GEX_WORKER_GC;
      else process.env.GEX_WORKER_GC = prevGcEnv;
    }
  } else {
    const h = Gex.testColdEvictHarness(32);
    h.installColdLocal(4, 2);
    h.evict(true);
    await sleep(340);
    assert.equal(h.evict(false), 1);
    assert.equal(h.stats().sweepGcOwed, false, 'sweep must not owe GC when globalThis.gc is absent');
    assert.equal(h.nextSweepMs(true), 0, 'must not schedule 50ms GC wake when globalThis.gc is absent');
  }
});
