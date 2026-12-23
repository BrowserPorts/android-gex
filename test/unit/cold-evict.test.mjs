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

test('2. Swept modules are not retained by #stashBases index (WeakRef clears after gc)', async () => {
  assert.equal(typeof globalThis.gc, 'function', 'run test with --expose-gc');
  const h = Gex.testColdEvictHarness(32);
  const makeWeak = () => {
    const { mod } = h.installColdLocal(4, 2, 'weak:4');
    return new WeakRef(mod);
  };
  const ref = makeWeak();
  h.installColdLocal(10, 2, 'keep:10');
  h.evict(true);
  // Build #stashBases index explicitly before sweep
  assert.equal(h.findStashed(4), 4);
  assert.equal(h.findStashed(10), 10);
  // Restore slot 10 so only 4 is due at 300ms, then clear #lastWant and re-mark 10 at t=100ms
  h.restoreSlot(10);
  h.clearLastWant();
  await sleep(100);
  h.evict(true); // marks 10 with dueAt = t+400ms while 4 has dueAt = t+300ms
  await sleep(230); // t=330ms: 4 is due, 10 is NOT due -> #evictStash stays non-empty and #stashBases is NOT cleared!
  const swept = h.evict(false);
  assert.equal(swept, 1);
  assert.equal(h.stats().stashed, 1);
  assert.equal(h.findStashed(4), 0);
  assert.equal(h.findStashed(10), 10);

  // Run GC in fresh turns BEFORE calling ref.deref() (WeakRef KeepDuringJob pins deref() for its turn)
  let collected = false;
  for (let i = 0; i < 8; i++) {
    await sleep(10);
    globalThis.gc();
    await sleep(10);
    if (ref.deref() === undefined) { collected = true; break; }
  }
  assert.equal(collected, true, 'swept WebAssembly.Module must be GC-able while #stashBases remains populated');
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

test('4. Returning-module 4x backoff: one-off swept at ~300ms, returning module stays at 600ms and sweeps at ~1200ms', async () => {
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

  // 5. #nextEvictSweepMs must NOT return 1000ms repeatedly while only 4x entry (1200ms) remains
  const nextAt0 = h.nextSweepMs(true);
  assert.ok(nextAt0 > 1050 && nextAt0 <= 1250, `expected ~1200ms dueAt for 4x returning module, got ${nextAt0}`);

  // At 600ms (2x base sweepMs), returning module must STILL be stashed (NOT swept!)
  await sleep(600);
  assert.equal(h.evict(false), 0, '4x returning module must not be swept at 600ms');
  assert.equal(h.stats().stashed, 1);
  const nextAt600 = h.nextSweepMs(true);
  assert.ok(nextAt600 > 450 && nextAt600 <= 700, `expected ~600ms remaining at t=600ms, got ${nextAt600}`);

  // Restore it at 600ms: proves a module used every 600ms survives indefinitely after 1st sweep!
  h.restoreSlot(10);
  assert.equal(h.stats().stashed, 0);
  assert.equal(h.stats().compiled, 1);
});

test('6. Fork while stashed, exec while stashed, fork-quiet with owed mark, and GEX_COLD_EVICT=0', async () => {
  // Fork while stashed restores all stashed slots and clears stash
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

  // Exec while stashed clears stash, sweptOnce, and resets cooldown
  await sleep(330);
  h.evict(false);
  assert.equal(h.stats().sweptOnce, 1);
  h.installColdLocal(8, 2);
  h.evict(true);
  assert.equal(h.stats().stashed, 1);
  h.simulateExec();
  assert.equal(h.stats().stashed, 0);
  assert.equal(h.stats().sweptOnce, 0);
  assert.equal(h.stats().compiled, 0);

  // GEX_COLD_EVICT=0 disables marking and nextSweepMs returns 0
  process.env.GEX_COLD_EVICT = '0';
  try {
    h.installColdLocal(4, 2);
    assert.equal(h.evict(true), 0);
    assert.equal(h.stats().stashed, 0);
    assert.equal(h.nextSweepMs(true), 0);
  } finally {
    delete process.env.GEX_COLD_EVICT;
  }
});
