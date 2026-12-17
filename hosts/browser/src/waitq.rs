//! Waiting, the Linux way.
//!
//! A Worker runs one guest thread, and the thread owns one *wait slot*: a
//! word in the global kernel's memory (`k_ws_*`), found from the Worker's
//! kernel stack. When the thread blocks, this registers the slot on the wait
//! queue of every object the thread waits for -- the pipe, the socket, each
//! descriptor of a `poll`, the epoll set (whose queue is chained onto its
//! descriptors'), the futex's bucket -- and on its process's queue, which a
//! signal, a child's exit or the process ending notifies. Then it checks
//! readiness, and parks on the slot until a notify or its own deadline. A
//! write to a pipe wakes the threads registered on that pipe and nobody
//! else: there is no global wake word any more, and no syscall wakes every
//! parked Worker of every process.
//!
//! The scheduler's idle turn asks only its own thread, from the snapshot
//! taken when the wait began ([`MyWait`]), with no lock: finishing the
//! syscall once the wait is over and delivering a signal that arrived are
//! the free path's (`sigs::finish`), and the page's only lock left, the exec
//! lock (`ExecLock`), is the process calls' alone.

use super::*;

thread_local! {
    /// This Worker's wait slot, -1 until first asked.
    static SLOT: Cell<i32> = const { Cell::new(-1) };
    /// What the slot read at the start of this scheduler turn: the park that
    /// ends the turn sleeps only while it still reads this, so a notify that
    /// lands between the readiness check and the park is not slept through.
    static SEQ: Cell<i32> = const { Cell::new(0) };
    /// The wait this Worker's thread is in, as it was when it began.
    static WAIT: RefCell<Option<MyWait>> = const { RefCell::new(None) };
    /// The queue list of the last wait that ended, kept for the next one:
    /// a thread that waits over and over (a message loop, a pipe ping-pong)
    /// makes its list once.
    static SPARE: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

/// This process's wait queue (`k_proc_queue`), with the pid it is for.
static PROC_Q: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// When this process's next interval timer fires, on `now_ns`'s clock;
/// `u64::MAX` for none. Published after every syscall and every locked idle
/// turn, for a parked thread's deadline (a timer's signal is what ends a
/// `sigsuspend` or interrupts a wait).
pub(crate) static TIMER_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);

/// A wait, as the scheduler turn that found it saw it under the lock.
pub(crate) struct MyWait {
    /// The thread (`cur()`), and what it waits for.
    thread: usize,
    waiting: Waiting,
    blocked_on: Option<gex_kernel::BlockOp>,
    /// The queues its slot is on.
    queues: Vec<u32>,
    /// The idle turn's verdict, which a lock-free turn repeats.
    pub why: u8,
    pub all_blocked: bool,
    pub ends_by_itself: bool,
    /// The thread's own deadline, and what its descriptors become ready at
    /// by the clock alone (a timerfd).
    soonest: Option<u64>,
    /// When it began, and how long it must have lasted before the next
    /// `?parkreport` line about it (doubling).
    since: u64,
    next_say: u64,
}

/// `?parkreport=S` (`gex_set_park_report`): a parked thread looks again at
/// least every S seconds and says, when its wait has lasted S, 2S, 4S...,
/// what it waits on: which threads a hung page is stuck in, though their
/// Workers cannot answer while parked. 0 (the default): never.
pub(crate) static PARK_REPORT_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[no_mangle]
pub extern "C" fn gex_set_park_report(secs: u32) {
    PARK_REPORT_NS.store(secs as u64 * 1_000_000_000, std::sync::atomic::Ordering::Relaxed);
}

/// Optional idle give-back period (`gex_set_idle_giveback_ms`): caps
/// `park_until_ready()` so threads parked inside a wasm syscall yield back to
/// JS `waitPaused` after `ms` milliseconds, letting parked-Worker GC, cold
/// dense eviction, and thread hibernation run. 0 (the default): off.
static IDLE_GIVEBACK_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

thread_local! {
    /// Set to the elapsed milliseconds (`> 0`) when `park_until_ready()` timed
    /// out on `IDLE_GIVEBACK_NS` (and the cap was the binding limit); cleared
    /// if the subsequent `schedule()` resumes the thread, or when JS reads it
    /// via `gex_idle_gave_back()`.
    static IDLE_GAVE_BACK_MS: Cell<i32> = const { Cell::new(0) };
}

#[no_mangle]
pub extern "C" fn gex_set_idle_giveback_ms(ms: u32) {
    IDLE_GIVEBACK_NS.store(ms as u64 * 1_000_000, std::sync::atomic::Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn gex_idle_gave_back() -> i32 {
    IDLE_GAVE_BACK_MS.with(|f| f.replace(0))
}

pub(crate) fn idle_giveback_ns() -> u64 {
    IDLE_GIVEBACK_NS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn set_idle_gave_back_ms(ms: i32) {
    IDLE_GAVE_BACK_MS.with(|f| f.set(ms));
}

/// This Worker's slot. The slot is the Worker's kernel stack's number, so
/// it lives exactly as long as the Worker and needs no freeing.
pub(crate) fn slot() -> i32 {
    SLOT.with(|s| {
        if s.get() < 0 {
            s.set(unsafe { k_ws_self() });
        }
        s.get()
    })
}

/// This process's wait queue.
pub(crate) fn proc_queue() -> u32 {
    use std::sync::atomic::Ordering::Relaxed;
    let pid = my_pid();
    let v = PROC_Q.load(Relaxed);
    if pid != 0 && (v >> 32) as i32 == pid {
        return v as u32;
    }
    let q = unsafe { k_proc_queue(pid) };
    PROC_Q.store(((pid as u32 as u64) << 32) | q as u64, Relaxed);
    q
}

/// Wake every waiting thread of this process: it is ending, or one of its
/// own threads raised a signal for another (`tgkill`), which only this
/// process's kernel knows about.
pub(crate) fn wake_process() {
    if unsafe { k_present() } != 0 {
        unsafe { k_wq_notify(proc_queue()) };
    }
}

/// Sample the slot at the start of a scheduler turn.
pub(crate) fn begin_turn() {
    if unsafe { k_present() } != 0 {
        SEQ.with(|q| q.set(unsafe { k_ws_seq(slot()) }));
    }
}

/// Publish when this process's next timer fires, from its signal state
/// (`sigs::timer_in_ns`): no kernel lock.
pub(crate) fn publish_timer() {
    use std::sync::atomic::Ordering::Relaxed;
    // No timer armed (almost always): no clock to read.
    let scale = gex_kernel::syscalls::time_scale() as u64;
    let at = crate::sigs::timer_in_ns().map_or(u64::MAX, |d| turn_now().saturating_add(d.saturating_mul(scale)));
    if at == u64::MAX {
        TIMER_AT.store(u64::MAX, Relaxed);
        return;
    }
    // Sooner than the threads parked in other Workers sleep to: they look
    // again (`park_ns` reads it when they park). Allow 2ms hysteresis against
    // the last value we actually published/woke for (do not lower `TIMER_AT`
    // while suppressing a wake, so repeated <2ms earlier re-arms still wake
    // once cumulative shift exceeds 2ms).
    let mut was = TIMER_AT.load(Relaxed);
    loop {
        if was != u64::MAX && at <= was && at.saturating_add(2_000_000) >= was {
            return;
        }
        match TIMER_AT.compare_exchange_weak(was, at, Relaxed, Relaxed) {
            Ok(_) => {
                if was == u64::MAX || at.saturating_add(2_000_000) < was {
                    wake_process();
                }
                return;
            }
            Err(cur) => was = cur,
        }
    }
}

/// The queues a wait registers on, and when it becomes ready by the clock.
fn queues_of(mut qs: Vec<u32>, waiting: &Waiting, blocked_on: &Option<gex_kernel::BlockOp>, now: u64, page: bool) -> (Vec<u32>, Option<u64>) {
    qs.clear();
    qs.push(proc_queue());
    let mut handle = |h: &Arc<dyn gex_kernel::vfs::FileHandle>, qs: &mut Vec<u32>| {
        let q = h.wait_queue();
        if q == 0 && !page && h.ready_in_ns().is_none() {
            unqueued(h);
        }
        qs.push(q);
    };
    match waiting {
        Waiting::Futex { parked, .. } => qs.push(unsafe {
            k_futex_queue(crate::futex_host_key(parked.addr(), parked.is_shared()))
        }),
        Waiting::Pi { addr, .. } => qs.push(unsafe {
            k_futex_queue(crate::futex_host_key(*addr, false))
        }),
        Waiting::Read(h) | Waiting::Write(h) | Waiting::Accept(h) => handle(h, &mut qs),
        Waiting::Lock => {
            if let Some(gex_kernel::BlockOp::FileLock { locks, .. }) = blocked_on {
                qs.push(locks.queue_id());
            }
        }
        Waiting::Net(_) => {
            if let Some(gex_kernel::BlockOp::Poll { fds, report, .. }) = blocked_on {
                match report {
                    // The set's own queue, chained onto every descriptor it
                    // watches.
                    gex_kernel::syscalls::PollReport::Epoll { set, .. } => qs.push(set.queue_id()),
                    _ => {
                        for p in fds {
                            if let Some(h) = &p.handle {
                                handle(h, &mut qs);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    qs.retain(|&q| q != 0);
    qs.sort_unstable();
    qs.dedup();
    (qs, soonest_of(waiting, blocked_on, now))
}

/// When a wait becomes ready by the clock alone: its own deadline, or the
/// soonest a descriptor it waits on says it may be (a timerfd's expiry, a
/// device that drains by the clock or a player); a timerfd in an epoll set
/// still bounds the wait. A descriptor's answer holds only from `now`: one
/// that is not ready when it said it might be is asked again.
fn soonest_of(waiting: &Waiting, blocked_on: &Option<gex_kernel::BlockOp>, now: u64) -> Option<u64> {
    let mut soonest = match waiting {
        Waiting::Sleep(at) => Some(*at),
        Waiting::Futex { deadline, .. } | Waiting::Net(deadline) | Waiting::Pi { deadline, .. } | Waiting::SigWait(deadline) => *deadline,
        _ => None,
    };
    let scale = gex_kernel::syscalls::time_scale() as u64;
    let mut clock = |h: &Arc<dyn gex_kernel::vfs::FileHandle>| {
        if let Some(d) = h.ready_in_ns() {
            let at = now.saturating_add(d.saturating_mul(scale));
            soonest = Some(soonest.map_or(at, |s| s.min(at)));
        }
    };
    match waiting {
        Waiting::Read(h) | Waiting::Write(h) | Waiting::Accept(h) => clock(h),
        Waiting::Net(_) => {
            if let Some(gex_kernel::BlockOp::Poll { fds, .. }) = blocked_on {
                for p in fds {
                    if let Some(h) = &p.handle {
                        clock(h);
                    }
                }
            }
        }
        _ => {}
    }
    soonest
}

/// A wait on a descriptor with no queue and no clock: nothing will notify
/// it, so a thread that parks on it sleeps until its deadline. Said once per
/// process, by type, so a kind of descriptor that should have a queue is
/// found rather than hung on. (A wait the page ends -- a Wisp socket, a
/// socket the page serves -- never parks, and says nothing.)
fn unqueued(h: &Arc<dyn gex_kernel::vfs::FileHandle>) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        warn_line(&format!("[gex] pid {}: a wait on a descriptor with no wait queue: {h:?}\n", my_pid()));
    }
}

/// An idle turn found this Worker's thread `i`, whose run state is `t`,
/// waiting and not ready. Register its slot for the wait if this is a new
/// one (and say so: the caller checks readiness again, now that a change
/// will notify). Needs no kernel lock: the run state is the thread's own.
pub(crate) fn enter(i: usize, t: &Run, why: u8, all_blocked: bool, ends_by_itself: bool) -> bool {
    if unsafe { k_present() } == 0 {
        return false;
    }
    let now = turn_now();
    publish_timer();
    let fresh = WAIT.with(|w| {
        let mut w = w.borrow_mut();
        if let Some(m) = w.as_mut().filter(|m| m.thread == i && same_wait(&m.waiting, &t.waiting)) {
            m.why = why;
            m.all_blocked = all_blocked;
            m.ends_by_itself = ends_by_itself;
            return false;
        }
        if let Some(old) = w.take() {
            unregister(&old);
            spare(old);
        }
        let (queues, soonest) = queues_of(SPARE.with(|s| std::mem::take(&mut *s.borrow_mut())), &t.waiting, &t.blocked_on, now, why & 4 != 0);
        let slot = slot() as u32;
        for &q in &queues {
            unsafe { k_wq_add(q, slot) };
        }
        *w = Some(MyWait {
            thread: i,
            waiting: t.waiting.clone(),
            blocked_on: t.blocked_on.clone(),
            queues,
            why,
            all_blocked,
            ends_by_itself,
            soonest,
            since: now,
            next_say: PARK_REPORT_NS.load(std::sync::atomic::Ordering::Relaxed),
        });
        true
    });
    fresh
}

/// Whether two waits are the same wait (a thread that blocked again on
/// something else must register afresh).
fn same_wait(a: &Waiting, b: &Waiting) -> bool {
    match (a, b) {
        (Waiting::Futex { parked: p, wake_gen: g, .. }, Waiting::Futex { parked: q, wake_gen: k, .. }) => {
            p.addr() == q.addr() && g == k
        }
        (Waiting::Sleep(x), Waiting::Sleep(y)) => x == y,
        (Waiting::Read(x), Waiting::Read(y))
        | (Waiting::Write(x), Waiting::Write(y))
        | (Waiting::Accept(x), Waiting::Accept(y)) => Arc::ptr_eq(x, y),
        (Waiting::Net(x), Waiting::Net(y)) => x == y,
        (Waiting::Pi { addr: a, gen: g, .. }, Waiting::Pi { addr: b, gen: k, .. }) => a == b && g == k,
        (Waiting::Child, Waiting::Child) | (Waiting::Signal, Waiting::Signal) | (Waiting::Lock, Waiting::Lock) => true,
        (Waiting::SigWait(x), Waiting::SigWait(y)) => x == y,
        _ => false,
    }
}

/// Keep an ended wait's queue list for the next one.
fn spare(m: MyWait) {
    SPARE.with(|s| *s.borrow_mut() = m.queues);
}

fn unregister(m: &MyWait) {
    let slot = slot() as u32;
    for &q in &m.queues {
        unsafe { k_wq_del(q, slot) };
    }
}

/// The wait is over (the thread was picked, or the process is ending).
pub(crate) fn leave() {
    WAIT.with(|w| {
        if let Some(old) = w.borrow_mut().take() {
            unregister(&old);
            spare(old);
        }
    });
}

/// An idle turn without the kernel lock: `Some((why, ends_by_itself))` when this Worker's
/// thread is still in the wait its last locked turn registered and is not
/// ready -- `why` the `paused()` bits to set. `None` when the turn must take
/// the lock: the wait may be over, a signal may have arrived, the
/// compositor has work, or there is no wait in hand.
pub(crate) fn idle_turn() -> Turn {
    if unsafe { k_present() } == 0 || crate::exited() {
        return Turn::Full;
    }
    WAIT.with(|w| {
        let w = w.borrow();
        let Some(m) = w.as_ref() else { return Turn::Full };
        if m.thread != cur() {
            return Turn::Full;
        }
        if crate::wl::pump_wanted() {
            return Turn::Full;
        }
        // A signal for this thread, from another process (`kill`), from
        // one of its own threads (`tgkill`), or from its timer, that would
        // do something: asked of the signal state itself (`sigs`). It ends
        // the wait.
        // (A thread that has exited takes none: it waits only for its
        // process to end, `leader_waits`.)
        if !matches!(m.waiting, Waiting::Exited) && crate::sigs::ready() {
            return Turn::Ready(true);
        }
        if wait_ready(&m.waiting, &m.blocked_on, turn_now(), false) {
            return Turn::Ready(false);
        }
        // Every thread of the process parked on a futex when this one
        // parked: still so, asked of each thread's own run state, is a
        // deadlock to confirm (`schedule`); no longer, an ordinary wait.
        if m.all_blocked && crate::all_futex_blocked() {
            return Turn::Stuck;
        }
        let idle = Turn::Idle(m.why, m.ends_by_itself);
        if PARK_REPORT_NS.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            drop(w);
            say_long_park();
        }
        idle
    })
}

/// `?parkreport`: this Worker's wait, if it has lasted to its next line.
fn say_long_park() {
    let now = turn_now();
    let line = WAIT.with(|w| {
        let mut w = w.borrow_mut();
        let m = w.as_mut()?;
        let held = now.saturating_sub(m.since);
        if m.next_say == 0 || held < m.next_say {
            return None;
        }
        m.next_say = m.next_say.saturating_mul(2);
        let what = match &m.blocked_on {
            Some(gex_kernel::BlockOp::ReadStream { handle, .. }) => format!(" ({})", handle.debug_state()),
            Some(gex_kernel::BlockOp::FutexWait { uaddr, .. }) => format!(" (futex {uaddr:#x})"),
            Some(op) => match block_op_name(op) {
                n if n == "other" || n == crate::waiting_name(&m.waiting) => String::new(),
                n => format!(" ({n})"),
            },
            None => String::new(),
        };
        Some(format!(
            "[park] pid {} t{} {}{what} for {} s (why {:#x}{})\n",
            crate::my_pid(),
            m.thread,
            crate::waiting_name(&m.waiting),
            held / 1_000_000_000,
            m.why,
            if m.all_blocked { ", all threads on futexes" } else { "" },
        ))
    });
    if let Some(l) = line {
        crate::warn_line(&l);
    }
}

fn block_op_name(op: &gex_kernel::BlockOp) -> &'static str {
    use gex_kernel::BlockOp as B;
    match op {
        B::ReadStream { .. } => "read",
        B::WriteStream { .. } => "write",
        B::Poll { .. } => "poll",
        B::FutexWait { .. } => "futex",
        B::FutexLockPi { .. } => "pi-lock",
        B::Sleep(_) => "sleep",
        B::AcceptWait { .. } => "accept",
        B::FileLock { .. } => "file lock",
        B::Connect { .. } => "connect",
        _ => "other",
    }
}

/// This Worker's registered wait was the last of its process's threads to
/// park on a futex (`crate::all_futex_blocked`): its idle turns ask again,
/// and its parks are bounded so they do (`park_ns`).
pub(crate) fn note_all_blocked() {
    WAIT.with(|w| {
        if let Some(m) = w.borrow_mut().as_mut() {
            m.all_blocked = true;
        }
    });
}

/// What an idle turn without the kernel lock found ([`idle_turn`]).
pub(crate) enum Turn {
    /// Still waiting: the `paused()` bits to set, and whether the wait
    /// ends by itself.
    Idle(u8, bool),
    /// The wait is over (`true`: a signal that would do something ended
    /// it): the thread's own Worker finishes its call (`finish_mine`).
    Ready(bool),
    /// A full turn (`schedule`'s: the compositor's pump, then `pick_mine`):
    /// the compositor has work, or there is no wait in hand.
    Full,
    /// Every thread of the process is parked on a futex nothing has woken:
    /// a deadlock, once it has lasted (`schedule`'s `DEADLOCK_WATCH`).
    Stuck,
}

/// How long this Worker's thread may sleep: until its own deadline, a
/// descriptor's clock, or its process's timer; `None` for as long as it
/// takes. A deadlock candidate is looked at again (`DEADLOCK_CONFIRM`).
pub(crate) fn park_ns(now: u64) -> Option<u64> {
    let (soonest, all_blocked) = WAIT.with(|w| {
        let mut w = w.borrow_mut();
        let Some(m) = w.as_mut().filter(|m| m.thread == cur()) else { return (None, false) };
        // Recompute the soonest descriptor/wait deadline on every park:
        // another thread may arm a previously disarmed timerfd (soonest was
        // None) or move an armed timer earlier and wake this waiter so it
        // adopts the new expiry.
        m.soonest = soonest_of(&m.waiting, &m.blocked_on, now);
        (m.soonest, m.all_blocked)
    });
    let timer = TIMER_AT.load(std::sync::atomic::Ordering::Relaxed);
    let timer = (timer != u64::MAX).then_some(timer);
    let at = match (soonest, timer) {
        (Some(s), Some(t)) => Some(s.min(t)),
        (s, t) => s.or(t),
    };
    let mut ns = at.map(|at| at.saturating_sub(now).max(50_000));
    if all_blocked {
        ns = Some(ns.map_or(DEADLOCK_LOOK_NS, |n| n.min(DEADLOCK_LOOK_NS)));
    }
    let every = PARK_REPORT_NS.load(std::sync::atomic::Ordering::Relaxed);
    if every != 0 {
        ns = Some(ns.map_or(every, |n| n.min(every)));
    }
    ns
}

/// How often a process whose every thread is parked on a futex nothing in
/// it can wake is looked at again, to confirm the deadlock it reports.
const DEADLOCK_LOOK_NS: u64 = 20_000_000;

/// Park this Worker on `freeze_q` and `proc_q` while its cgroup is frozen.
pub(crate) fn park_frozen(freeze_q: u32, proc_q: u32) {
    let s = slot();
    let su = s as u32;
    let seq = unsafe { k_ws_seq(s) };
    if freeze_q != 0 {
        unsafe { k_wq_add(freeze_q, su) };
    }
    if proc_q != 0 {
        unsafe { k_wq_add(proc_q, su) };
    }
    let _ = crate::usage::parked(|| unsafe { k_ws_park(s, seq, 20_000_000) });
    if freeze_q != 0 {
        unsafe { k_wq_del(freeze_q, su) };
    }
    if proc_q != 0 {
        unsafe { k_wq_del(proc_q, su) };
    }
    stale_now();
}

/// Park this Worker on its slot: until a notify, or `park_ns`. Returns the
/// wait instruction's answer (0 woken, 1 moved already, 2 timed out).
pub(crate) fn park() -> i32 {
    park_capped(0).0
}

/// Like [`park`], but when `cap_ns > 0` caps the wait at `cap_ns` (used only
/// by `park_until_ready` for idle give-back and `gex_park_capped_ms`;
/// `gex_park` stays open-ended). Returns `(result, cap_bound, elapsed_ms)`
/// where `cap_bound` is true only when `cap_ns` was actually the binding limit.
pub(crate) fn park_capped(cap_ns: u64) -> (i32, bool, i32) {
    if unsafe { crate::k_present() != 0 && crate::k_snap_pending() != 0 } {
        return (1, false, 0);
    }
    let now = turn_now();
    let raw = park_ns(now);
    let cap_bound = cap_ns > 0 && raw.is_none_or(|n| n >= cap_ns);
    let ns = if cap_bound {
        cap_ns as i64
    } else {
        raw.map_or(-1, |n| n as i64)
    };
    let seq = SEQ.with(|q| q.get());
    let t = split_begin();
    let freezing = crate::cgroup_self_freezing();
    if freezing {
        crate::cgroup_set_quiescent(true);
    }
    let r = crate::usage::parked(|| unsafe { k_ws_park(slot(), seq, ns) });
    if freezing {
        crate::cgroup_set_quiescent(false);
    }
    split_end(t, r);
    stale_now();
    let elapsed_ms = if cap_bound && r == 2 {
        let dt_ns = turn_now().saturating_sub(now);
        ((dt_ns / 1_000_000).clamp(1, i32::MAX as u64)) as i32
    } else {
        0
    };
    crate::check_cgroup_freeze();
    (r, cap_bound, elapsed_ms)
}

/// The wait split (`GEX_LOG=waits`, gex.mjs `#wsSay`): whether it is on,
/// and this Worker's parks since its thread started by what the thread
/// waited on ([`wait_code`]; past its codes, a stream read by what it reads,
/// and last: no code), in ns and counts; and its futex waits by the thread
/// whose wake ended them (0: none did, the wait timed out).
static SPLIT_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// [`wait_code`]'s 16, then a read of a pipe, of a socket, of anything else; no code.
const SPLIT_KINDS: usize = 20;
const READ_PIPE: usize = 16;
thread_local! {
    static SPLIT: RefCell<([u64; SPLIT_KINDS], [u32; SPLIT_KINDS])> = const { RefCell::new(([0; SPLIT_KINDS], [0; SPLIT_KINDS])) };
    static WAKERS: RefCell<Vec<(i32, u64, u32)>> = const { RefCell::new(Vec::new()) };
}
/// The thread that last woke a futex address of this process, by a hash of
/// the address (a collision names the wrong waker now and then: debug output).
static LAST_WAKER: [std::sync::atomic::AtomicI32; 1024] = [const { std::sync::atomic::AtomicI32::new(0) }; 1024];
fn waker_slot(addr: u64) -> usize {
    ((addr >> 2).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 54) as usize & 1023
}

/// This thread wakes the futex at `addr` (before the relay to other Workers).
pub(crate) fn split_woke(addr: u64) {
    if SPLIT_ON.load(std::sync::atomic::Ordering::Relaxed) {
        LAST_WAKER[waker_slot(addr)].store(my_tid(), std::sync::atomic::Ordering::Relaxed);
    }
}

/// A park starts: what this Worker's thread waits on (and a futex's
/// address) and when, with the split on.
fn split_begin() -> Option<(usize, u64, u64)> {
    if !SPLIT_ON.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let (k, addr) = MY_RUN
        .with(|c| {
            c.borrow().as_ref().map(|t| {
                let r = t.run.lock().unwrap_or_else(|e| e.into_inner());
                match &r.waiting {
                    Waiting::Read(h) => {
                        let k = match h.metadata().map(|m| m.file_type) {
                            Ok(gex_kernel::vfs::FileType::Fifo) => READ_PIPE,
                            Ok(gex_kernel::vfs::FileType::Socket) => READ_PIPE + 1,
                            _ => READ_PIPE + 2,
                        };
                        (k, 0)
                    }
                    Waiting::Futex { parked, .. } => (wait_code(&r.waiting) as usize, parked.addr()),
                    w => (wait_code(w).clamp(0, 15) as usize, 0),
                }
            })
        })
        .unwrap_or((SPLIT_KINDS - 1, 0));
    Some((k, addr, now_ns()))
}

/// A park ends with the wait instruction's answer `r` (2: timed out).
fn split_end(t: Option<(usize, u64, u64)>, r: i32) {
    let Some((k, addr, t0)) = t else { return };
    let d = now_ns().saturating_sub(t0);
    SPLIT.with(|s| {
        let mut s = s.borrow_mut();
        s.0[k] += d;
        s.1[k] += 1;
    });
    if addr != 0 {
        let by = if r == 2 { 0 } else { LAST_WAKER[waker_slot(addr)].load(std::sync::atomic::Ordering::Relaxed) };
        WAKERS.with(|w| {
            let mut w = w.borrow_mut();
            match w.iter_mut().find(|e| e.0 == by) {
                Some(e) => {
                    e.1 += d;
                    e.2 += 1;
                }
                None => w.push((by, d, 1)),
            }
        });
    }
}

/// Turn the wait split on (for every Worker of this memory; GEX_LOG=waits)
/// and start this Worker's from nothing (its thread starts).
#[no_mangle]
pub extern "C" fn gex_wait_split_on() {
    SPLIT_ON.store(true, std::sync::atomic::Ordering::Relaxed);
    SPLIT.with(|s| *s.borrow_mut() = ([0; SPLIT_KINDS], [0; SPLIT_KINDS]));
    WAKERS.with(|w| w.borrow_mut().clear());
}

/// This Worker's parks of kind `k` so far: ms.
#[no_mangle]
pub extern "C" fn gex_wait_split_ms(k: u32) -> f64 {
    SPLIT.with(|s| s.borrow().0.get(k as usize).map_or(0.0, |&n| n as f64 / 1e6))
}

/// And how many.
#[no_mangle]
pub extern "C" fn gex_wait_split_n(k: u32) -> u32 {
    SPLIT.with(|s| s.borrow().1.get(k as usize).copied().unwrap_or(0))
}

/// How many wakers this Worker's futex waits have; entry `i`'s tid, ms and count.
#[no_mangle]
pub extern "C" fn gex_wait_wakers() -> u32 {
    WAKERS.with(|w| w.borrow().len() as u32)
}
#[no_mangle]
pub extern "C" fn gex_wait_waker_tid(i: u32) -> i32 {
    WAKERS.with(|w| w.borrow().get(i as usize).map_or(-1, |e| e.0))
}
#[no_mangle]
pub extern "C" fn gex_wait_waker_ms(i: u32) -> f64 {
    WAKERS.with(|w| w.borrow().get(i as usize).map_or(0.0, |e| e.1 as f64 / 1e6))
}
#[no_mangle]
pub extern "C" fn gex_wait_waker_n(i: u32) -> u32 {
    WAKERS.with(|w| w.borrow().get(i as usize).map_or(0, |e| e.2))
}

/// Park on the slot for at most `ns`: a wait on the page, from a Worker
/// whose frames keep it from turning its event loop (`wasm32_wait`).
pub(crate) fn park_bounded(ns: u64) -> i32 {
    let ns = park_ns(turn_now()).map_or(ns, |n| n.min(ns));
    let seq = SEQ.with(|q| q.get());
    let t = split_begin();
    let r = crate::usage::parked(|| unsafe { k_ws_park(slot(), seq, ns as i64) });
    split_end(t, r);
    stale_now();
    r
}

/// The slot word's address and the value this turn sampled, for a wait the
/// page's event loop must keep turning through (`gex.mjs` `#netWait`).
#[no_mangle]
pub extern "C" fn gex_wait_word() -> u32 {
    if unsafe { k_present() } == 0 {
        return 0;
    }
    unsafe { k_ws_addr(slot()) }
}

#[no_mangle]
pub extern "C" fn gex_wait_seq() -> i32 {
    SEQ.with(|q| q.get())
}

/// Whether the live kernel wait-slot sequence word still equals the `SEQ`
/// sampled at the last `begin_turn()` (no notify has raced in since).
pub(crate) fn seq_is_current() -> bool {
    if unsafe { k_present() } == 0 {
        return false;
    }
    unsafe { k_ws_seq(slot()) == SEQ.with(|q| q.get()) }
}

/// Where this process's wait queue is in the global kernel's memory, and
/// where the slot words start: the page's compositor, which has no kernel
/// instance of its own, wakes the process's parked threads after putting an
/// input event in its ring by walking the queue's bitmap (`wl-bridge.mjs`
/// `sendEvent`). 0 with no global kernel.
#[no_mangle]
pub extern "C" fn gex_proc_queue_addr() -> u32 {
    if unsafe { k_present() } == 0 {
        return 0;
    }
    unsafe { k_wq_addr(proc_queue()) }
}

#[no_mangle]
pub extern "C" fn gex_slots_addr() -> u32 {
    if unsafe { k_present() } == 0 {
        return 0;
    }
    unsafe { k_ws_addr(0) }
}

/// Whether this Worker's thread is in a registered wait, for `wasm32_wait`.
pub(crate) fn waiting_here() -> bool {
    WAIT.with(|w| w.borrow().as_ref().is_some_and(|m| m.thread == cur()))
}

/// Whether the registered wait wants the page (`paused()` bit 4).
pub(crate) fn wants_page() -> Option<bool> {
    WAIT.with(|w| w.borrow().as_ref().filter(|m| m.thread == cur()).map(|m| m.why & 4 != 0))
}

/// This Worker's wait slot index in the global kernel (`-1` if no global kernel).
#[no_mangle]
pub extern "C" fn gex_wait_slot() -> i32 {
    if unsafe { k_present() } == 0 {
        return -1;
    }
    slot()
}

/// Number of kernel wait queues this Worker's active wait is registered on.
#[no_mangle]
pub extern "C" fn gex_wait_queue_count() -> u32 {
    WAIT.with(|w| w.borrow().as_ref().filter(|m| m.thread == cur()).map_or(0, |m| m.queues.len() as u32))
}

/// Queue id `i` of this Worker's active wait, or `0` if out of range.
#[no_mangle]
pub extern "C" fn gex_wait_queue_at(i: u32) -> u32 {
    WAIT.with(|w| {
        w.borrow()
            .as_ref()
            .filter(|m| m.thread == cur())
            .and_then(|m| m.queues.get(i as usize).copied())
            .unwrap_or(0)
    })
}

/// Delete a stale wait-queue registration for `slot` (used when respawning a
/// hibernated thread Worker before calling `gex_wake`).
#[no_mangle]
pub extern "C" fn gex_wait_clear_queue(q: u32, s: u32) {
    if unsafe { k_present() } != 0 && q != 0 {
        unsafe { k_wq_del(q, s) };
    }
}

/// Drop this Worker's local `WAIT` and `SPARE` records (releasing any cloned
/// `Arc<FileHandle>`s) WITHOUT unregistering its slot from kernel wait queues.
/// Used right before a thread Worker hibernates so its slot stays registered
/// for the host's `Atomics.waitAsync` waker while no file handles are pinned.
pub(crate) fn detach_for_hibernate() {
    WAIT.with(|w| {
        let _ = w.borrow_mut().take();
    });
    SPARE.with(|s| {
        s.borrow_mut().clear();
    });
    IDLE_GAVE_BACK_MS.with(|f| f.set(0));
}

/// Whether a timed `poll`/`epoll_wait`/`select` wait (`Waiting::Net(Some(_))`,
/// which sets page bit 4 only because of its deadline) can safely hibernate:
/// no host stdin/terminal bit, no Wisp network on this process, and every
/// watched handle is local with a kernel wait queue or clock (and for epoll,
/// the set itself has a valid queue).
fn timed_poll_hibernatable(m: &MyWait) -> bool {
    if m.why & 1 != 0 || crate::have_net() {
        return false;
    }
    if !matches!(m.waiting, Waiting::Net(Some(_))) {
        return false;
    }
    match &m.blocked_on {
        Some(gex_kernel::BlockOp::Poll { fds, report, .. }) => {
            if let gex_kernel::syscalls::PollReport::Epoll { set, .. } = report {
                if set.queue_id() == 0 {
                    return false;
                }
            }
            fds.iter().all(|p| {
                p.handle.as_ref().is_none_or(|h| {
                    !h.is_global_socket() && (h.wait_queue() != 0 || h.ready_in_ns().is_some())
                })
            })
        }
        None => false,
        _ => false,
    }
}

/// Check whether this Worker's parked thread is eligible for host-side
/// hibernation and return its remaining deadline in ms:
/// - `< 0.0`: not eligible (no kernel, snapshot pending, park-report active,
///   vfork/callout/single/freeze, non-hibernatable page/input wait,
///   deadlock-watch candidate, or not waiting);
/// - `0.0`: eligible with an open-ended wait (no clock deadline);
/// - `> 0.0`: eligible with a finite clock deadline (`>= 1.0` ms).
#[no_mangle]
pub extern "C" fn gex_hibernate_deadline_ms() -> f64 {
    if unsafe { k_present() == 0 || crate::k_snap_pending() != 0 } {
        return -1.0;
    }
    if PARK_REPORT_NS.load(std::sync::atomic::Ordering::Relaxed) != 0 {
        return -1.0;
    }
    if crate::frames_stay() || crate::vfork::active() || crate::cgen::provider_callout_open() || crate::cgroup_self_freezing() {
        return -1.0;
    }
    let ok = WAIT.with(|w| {
        w.borrow()
            .as_ref()
            .filter(|m| m.thread == cur())
            .is_some_and(|m| {
                !m.all_blocked
                    && !matches!(m.waiting, Waiting::Exited)
                    && (m.why & 5 == 0 || timed_poll_hibernatable(m))
            })
    });
    if !ok {
        return -1.0;
    }
    match park_ns(turn_now()) {
        None => 0.0,
        Some(ns) => ((ns as f64) / 1_000_000.0).max(1.0),
    }
}
