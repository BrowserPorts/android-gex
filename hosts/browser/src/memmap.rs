//! Who owns each part of the shared memory, written down and checked.
//!
//! The guest, the shim and every Worker live in one linear memory with no
//! protection between them, so a range handed to two owners is silent
//! corruption: a Worker's first call running on wasm-ld's default stack wrote
//! into a game's .text for months. Every region is registered here with
//! its owner as it is created -- the fixed layout once, then each heap span,
//! each Worker's stack and thread-local block, each arena span the guest's
//! mappings take, the Windows address space at NT boot -- and a region that
//! overlaps another owner's stops the run, naming both. Guest regions may
//! overlap each other (the guest remaps its own memory); nothing else may
//! overlap anything.
//!
//! No allocation anywhere here: the heap's refill path registers its spans.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    /// The guest's: image, stack, mappings, the Windows address space.
    Guest = 1,
    /// The runtime's fixed low region: contexts, scratch words, directory.
    Reserved = 2,
    /// The shim's data and bss (and the first instance's thread-locals).
    ShimData = 3,
    /// Bootstrap stacks for `gex_worker_init` (hosts/browser/js/gex.mjs).
    BootStacks = 4,
    /// A span of the shim's heap (talc).
    Heap = 5,
    /// A Worker's shim stack (owner: its slot).
    Stack = 6,
    /// A Worker's thread-local block (owner: its slot).
    Tls = 7,
    /// Memory grown by someone other than the arena (std's `System`
    /// allocator): the arena steps over it.
    Foreign = 8,
    /// The guest's, above the arena's cursor: a mapping placed at a fixed
    /// address there (32-bit Wine's compact space: KUSER_SHARED_DATA, an image at its
    /// base), or one a forked child inherited. The guest's like `Guest`,
    /// and the arena steps over it as over `Foreign`, rather than the cursor
    /// jumping past it and everything between staying unused.
    Island = 9,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Guest => "guest",
            Kind::Reserved => "reserved",
            Kind::ShimData => "shim data",
            Kind::BootStacks => "bootstrap stacks",
            Kind::Heap => "shim heap",
            Kind::Stack => "worker stack",
            Kind::Tls => "worker tls",
            Kind::Foreign => "foreign",
            Kind::Island => "guest island",
        }
    }
    fn from(v: u64) -> Kind {
        match v {
            1 => Kind::Guest,
            2 => Kind::Reserved,
            3 => Kind::ShimData,
            4 => Kind::BootStacks,
            5 => Kind::Heap,
            6 => Kind::Stack,
            7 => Kind::Tls,
            9 => Kind::Island,
            _ => Kind::Foreign,
        }
    }
}

const N: usize = 4096;

/// `[start, end)` and `kind << 32 | owner` per entry; `len` entries used.
struct Table {
    start: [AtomicU64; N],
    end: [AtomicU64; N],
    tag: [AtomicU64; N],
    /// What each entry is, a static string's address and length.
    what: [AtomicU64; N],
    len: AtomicU32,
    lock: AtomicU32,
    full_said: AtomicU32,
}

static T: Table = Table {
    start: [const { AtomicU64::new(0) }; N],
    end: [const { AtomicU64::new(0) }; N],
    tag: [const { AtomicU64::new(0) }; N],
    what: [const { AtomicU64::new(0) }; N],
    len: AtomicU32::new(0),
    lock: AtomicU32::new(0),
    full_said: AtomicU32::new(0),
};

struct Held;
impl Held {
    fn take() -> Held {
        while T.lock.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
            std::hint::spin_loop();
        }
        Held
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        T.lock.store(0, Ordering::Release);
    }
}

fn what_of(i: usize) -> &'static str {
    let v = T.what[i].load(Ordering::Relaxed);
    let (p, l) = ((v >> 32) as usize, (v & 0xffff_ffff) as usize);
    if l == 0 {
        return "";
    }
    // SAFETY: stored from a `&'static str` in `claim`.
    unsafe { std::str::from_utf8_unchecked(std::slice::from_raw_parts(p as *const u8, l)) }
}

/// A line into a stack buffer and out through `warn`, allocating nothing.
struct Line([u8; 600], usize);
impl std::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let n = s.len().min(self.0.len() - self.1);
        self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
        self.1 += n;
        Ok(())
    }
}
fn say(args: std::fmt::Arguments<'_>) {
    use std::fmt::Write as _;
    let mut l = Line([0; 600], 0);
    let _ = l.write_fmt(args);
    let _ = l.write_str("\n");
    // SAFETY: the import reads the bytes and keeps none.
    unsafe { crate::warn(l.0.as_ptr() as u32, l.1 as u32) };
}

/// Register `[start, end)` for `kind` (`owner`: a Worker slot, or 0), as
/// `what`. Overlapping another owner's region stops the run.
pub fn claim(kind: Kind, owner: u32, start: u64, end: u64, what: &'static str) {
    if end <= start {
        return;
    }
    let _h = Held::take();
    claim_locked(kind, owner, start, end, what);
}

impl Kind {
    fn guests(self) -> bool {
        matches!(self, Kind::Guest | Kind::Island)
    }
}

fn claim_locked(kind: Kind, owner: u32, start: u64, end: u64, what: &'static str) {
    let tag = (kind as u64) << 32 | owner as u64;
    let n = T.len.load(Ordering::Relaxed) as usize;
    for i in 0..n {
        let (s, e) = (T.start[i].load(Ordering::Relaxed), T.end[i].load(Ordering::Relaxed));
        if s < end && start < e {
            let other = T.tag[i].load(Ordering::Relaxed);
            let ok = kind.guests() && Kind::from(other >> 32).guests();
            if !ok {
                say(format_args!(
                    "[gex] BUG: memory map overlap: {} {:#x}..{:#x} ({} of {}) overlaps {} {:#x}..{:#x} ({} of {})",
                    kind.name(),
                    start,
                    end,
                    what,
                    owner,
                    Kind::from(other >> 32).name(),
                    s,
                    e,
                    what_of(i),
                    other & 0xffff_ffff
                ));
                print_locked(n);
                crate::warch::unreachable();
            }
        }
    }
    // Extend the last entry when this one continues it.
    if n > 0
        && T.tag[n - 1].load(Ordering::Relaxed) == tag
        && T.end[n - 1].load(Ordering::Relaxed) == start
        && what_of(n - 1) == what
    {
        T.end[n - 1].store(end, Ordering::Relaxed);
        return;
    }
    if n == N {
        if T.full_said.swap(1, Ordering::Relaxed) == 0 {
            say(format_args!("[gex] memory map: table full at {N} regions; later ones are not checked"));
        }
        return;
    }
    T.start[n].store(start, Ordering::Relaxed);
    T.end[n].store(end, Ordering::Relaxed);
    T.tag[n].store(tag, Ordering::Relaxed);
    T.what[n].store((what.as_ptr() as u64) << 32 | what.len() as u64, Ordering::Relaxed);
    T.len.store(n as u32 + 1, Ordering::Relaxed);
}

fn print_locked(n: usize) {
    say(format_args!("[gex] memory map, {n} regions:"));
    for i in 0..n {
        let t = T.tag[i].load(Ordering::Relaxed);
        say(format_args!(
            "[gex]   {:#010x}..{:#010x} {:<16} {:>3} {}",
            T.start[i].load(Ordering::Relaxed),
            T.end[i].load(Ordering::Relaxed),
            Kind::from(t >> 32).name(),
            t & 0xffff_ffff,
            what_of(i)
        ));
    }
}

/// Whether `[start, end)` has no overlap with any non-guest region (shim heap,
/// stack, thread-local block, foreign growth, or fixed runtime region).
/// Allocates nothing while holding the memmap spinlock so it can never deadlock
/// against the heap allocator's refill path (`memmap::claim`).
/// Returns `None` when the table has overflowed and so cannot say.
pub fn guest_owns(start: u64, end: u64) -> Option<bool> {
    let _h = Held::take();
    if T.full_said.load(Ordering::Relaxed) != 0 {
        return None;
    }
    let n = T.len.load(Ordering::Relaxed) as usize;
    for i in 0..n {
        if Kind::from(T.tag[i].load(Ordering::Relaxed) >> 32).guests() {
            continue;
        }
        let s = T.start[i].load(Ordering::Relaxed);
        let e = T.end[i].load(Ordering::Relaxed);
        if s < end && start < e {
            return Some(false);
        }
    }
    Some(true)
}

/// Snapshot all non-guest `(start, end)` entries with the output `Vec`
/// allocated outside the memmap spinlock so a heap refill (`memmap::claim`)
/// can never re-enter `Held::take`. Returns `None` when the table overflowed.
fn non_guest_regions() -> Option<Vec<(u64, u64)>> {
    let mut cap = (T.len.load(Ordering::Acquire) as usize).max(16);
    loop {
        let mut out = Vec::with_capacity(cap);
        let h = Held::take();
        if T.full_said.load(Ordering::Relaxed) != 0 {
            return None;
        }
        let n = T.len.load(Ordering::Relaxed) as usize;
        if n > cap {
            drop(h);
            cap = n;
            continue;
        }
        for i in 0..n {
            if !Kind::from(T.tag[i].load(Ordering::Relaxed) >> 32).guests() {
                out.push((T.start[i].load(Ordering::Relaxed), T.end[i].load(Ordering::Relaxed)));
            }
        }
        return Some(out);
    }
}

/// The parts of `[start, end)` that only the guest owns (no shim heap,
/// stack, thread-local block, foreign growth or fixed runtime region overlaps
/// them), in order. `None` when the table has overflowed and so cannot say.
pub fn guest_only(start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
    let non_guest = non_guest_regions()?;
    let mut out = vec![(start, end)];
    for (s, e) in non_guest {
        let mut next = Vec::with_capacity(out.len() + 1);
        for (a, b) in out {
            if e <= a || s >= b {
                next.push((a, b));
                continue;
            }
            if a < s {
                next.push((a, s));
            }
            if e < b {
                next.push((e, b));
            }
        }
        out = next;
    }
    Some(out)
}

static FIXED: AtomicU32 = AtomicU32::new(0);

/// The fixed layout, once per process (every Worker calls it).
pub fn claim_fixed(heap_base: u64) {
    if FIXED.swap(1, Ordering::AcqRel) != 0 {
        return;
    }
    claim(Kind::Reserved, 0, 0, gex_abi::RESERVED_END, "page zero, contexts, runtime words");
    claim(Kind::Reserved, 0, gex_abi::DISPATCH_DIR, gex_abi::DISPATCH_DIR_END, "dispatch directory");
    if gex_abi::mem64() {
        claim(Kind::Reserved, 0, gex_abi::DISPATCH_DIR64, gex_abi::HIGH_TABLES_END, "M64 dispatch directory, patched pages");
        claim(Kind::Guest, 0, gex_abi::HIGH_ARENA_FLOOR64, gex_abi::DISPATCH_DIR64, "M64 high arena below the tables");
    }
    claim(Kind::Guest, 0, gex_abi::DISPATCH_DIR_END, 0x0580_0000, "low layout: image, interpreter, break, stack");
    claim(Kind::BootStacks, 0, 0x0580_0000, 0x0600_0000, "gex_worker_init's bootstrap slices");
    claim(Kind::ShimData, 0, 0x0600_0000, heap_base, "shim data and bss");
    if !gex_kernel::mem::place_window() {
        return;
    }
    claim(Kind::Guest, 0, gex_abi::PLACE_BOTTOM, gex_abi::PLACE_TOP, "placement window (shared objects)");
    if gex_abi::pin_region_top() > gex_abi::PLACE_TOP {
        claim(Kind::Guest, 0, gex_abi::PLACE_TOP, gex_abi::pin_region_top(), "pin region (a project's libraries)");
    }
}

/// The first `at' >= at` where `[at', at'+len)` overlaps no foreign region
/// and no island.
pub fn skip_foreign(at: u64, len: u64) -> u64 {
    let _h = Held::take();
    skip_locked(at, len)
}

/// Register `[start, end)` as an island, unless the arena's `cursor` has
/// passed `start` (then the span below it may be the heap's, and the caller
/// moves the cursor instead). Under the table's lock, as [`take_span`] is:
/// a span is never handed out over an island registered while it was
/// being chosen.
pub fn claim_island(start: u64, end: u64, cursor: &AtomicU64, what: &'static str) -> bool {
    if end <= start {
        return true;
    }
    let _h = Held::take();
    if cursor.load(Ordering::Acquire) > start {
        return false;
    }
    let n = T.len.load(Ordering::Relaxed) as usize;
    // Skip ranges already covered by an island (e.g. page runs inside a VMA)
    // and coalesce touching/overlapping islands with the same label so large
    // fork parents do not fill the table. Only merge when no non-guest entry
    // overlaps `[start, end)`, preserving overlap detection.
    let mut non_guest_overlap = false;
    for i in 0..n {
        if !Kind::from(T.tag[i].load(Ordering::Relaxed) >> 32).guests() {
            let (s, e) = (T.start[i].load(Ordering::Relaxed), T.end[i].load(Ordering::Relaxed));
            if s < end && start < e {
                non_guest_overlap = true;
                break;
            }
        }
    }
    if !non_guest_overlap {
        for i in 0..n {
            if Kind::from(T.tag[i].load(Ordering::Relaxed) >> 32) != Kind::Island {
                continue;
            }
            let (s, e) = (T.start[i].load(Ordering::Relaxed), T.end[i].load(Ordering::Relaxed));
            if s <= start && end <= e {
                return true;
            }
            if what_of(i) == what && s <= end && start <= e {
                T.start[i].store(s.min(start), Ordering::Relaxed);
                T.end[i].store(e.max(end), Ordering::Relaxed);
                return true;
            }
        }
    }
    // Keep half the table free for fixed/heap/stack/tls/foreign claims: if
    // islands filled it, later claims would be dropped and `skip_foreign`
    // would miss outside growth.
    if n >= N / 2 {
        return false;
    }
    claim_locked(Kind::Island, 0, start, end, what);
    true
}

/// Collect all `Kind::Island` `(start, end)` ranges carrying `what`, allocating
/// the output vector before taking the table lock so no heap refill can
/// re-enter `Held::take`. Retries if the table grew before the lock was acquired.
pub fn islands(what: &'static str) -> Vec<(u64, u64)> {
    let mut cap = (T.len.load(Ordering::Acquire) as usize).max(16);
    loop {
        let mut out = Vec::with_capacity(cap);
        let h = Held::take();
        let n = T.len.load(Ordering::Relaxed) as usize;
        if n > cap {
            drop(h);
            cap = n;
            continue;
        }
        for r in 0..n {
            if Kind::from(T.tag[r].load(Ordering::Relaxed) >> 32) == Kind::Island && what_of(r) == what {
                out.push((T.start[r].load(Ordering::Relaxed), T.end[r].load(Ordering::Relaxed)));
            }
        }
        return out;
    }
}

/// Remove all `Kind::Island` entries carrying `what` (used on `exec` to release
/// a forked child's inherited islands so the new program's arena can reuse them
/// and reclaim their table slots). Performs no heap allocations.
pub fn drop_islands(what: &'static str) {
    let _h = Held::take();
    let n = T.len.load(Ordering::Relaxed) as usize;
    let mut w = 0;
    for r in 0..n {
        if Kind::from(T.tag[r].load(Ordering::Relaxed) >> 32) == Kind::Island && what_of(r) == what {
            continue;
        }
        if w != r {
            T.start[w].store(T.start[r].load(Ordering::Relaxed), Ordering::Relaxed);
            T.end[w].store(T.end[r].load(Ordering::Relaxed), Ordering::Relaxed);
            T.tag[w].store(T.tag[r].load(Ordering::Relaxed), Ordering::Relaxed);
            T.what[w].store(T.what[r].load(Ordering::Relaxed), Ordering::Relaxed);
        }
        w += 1;
    }
    T.len.store(w as u32, Ordering::Release);
}

/// Whether `[start, end)` lies inside one island: the guest's already, a
/// fixed mapping there needs nothing moved.
pub fn within_island(start: u64, end: u64) -> bool {
    let _h = Held::take();
    let n = T.len.load(Ordering::Relaxed) as usize;
    (0..n).any(|i| {
        Kind::from(T.tag[i].load(Ordering::Relaxed) >> 32) == Kind::Island
            && T.start[i].load(Ordering::Relaxed) <= start
            && end <= T.end[i].load(Ordering::Relaxed)
    })
}

/// Move the arena's `cursor` from `cur` to `at + len`, if `[at, at + len)`
/// overlaps no foreign region or island and nobody moved it meanwhile.
pub fn take_span(cursor: &AtomicU64, cur: u64, at: u64, len: u64) -> bool {
    let _h = Held::take();
    skip_locked(at, len) == at
        && cursor.compare_exchange(cur, at + len, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

fn skip_locked(mut at: u64, len: u64) -> u64 {
    let n = T.len.load(Ordering::Relaxed) as usize;
    loop {
        let mut moved = false;
        for i in 0..n {
            if !matches!(Kind::from(T.tag[i].load(Ordering::Relaxed) >> 32), Kind::Foreign | Kind::Island) {
                continue;
            }
            let (s, e) = (T.start[i].load(Ordering::Relaxed), T.end[i].load(Ordering::Relaxed));
            if s < at + len && at < e {
                at = e;
                moved = true;
            }
        }
        if !moved {
            return at;
        }
    }
}

/// The regions gex's own memory holds (everything but the guest's: its
/// fixed regions, the shim's data and heap, Workers' stacks and
/// thread-local blocks, foreign growth), for the exit line's resident count.
/// `None` when the table overflowed, and so cannot say.
pub fn runtime_regions() -> Option<Vec<(u64, u64)>> {
    non_guest_regions()
}
