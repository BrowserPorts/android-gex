//! A diagnostic allocator: which part of the host each live heap byte was
//! allocated by. A thread says what it is doing ([`enter`]); every block
//! carries the tag it was allocated under in a header before it, and its
//! bytes count against that tag until it is freed, whatever frees it.
//! [`live`] is what each tag holds now.
//!
//! Installed only by a gexc built with the `alloc-tags` feature
//! (`#[global_allocator]` there, with this crate's `alloc-tags`), since
//! every block then costs a header of at least 16 bytes. Elsewhere
//! [`enter`] is nothing and nothing counts.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicI64, Ordering};

/// The tags, by number.
pub const NAMES: [&str; N] = ["other", "kernel", "translate", "thread", "load", "install", "replay", "fork", "run", "fill", "store", "image", "tables", "blocks"];

const N: usize = 14;

pub const OTHER: u8 = 0;
pub const KERNEL: u8 = 1;
pub const TRANSLATE: u8 = 2;
/// A thread's or process's store and image instance being made.
pub const THREAD: u8 = 3;
pub const LOAD: u8 = 4;
pub const INSTALL: u8 = 5;
pub const REPLAY: u8 = 6;
pub const FORK: u8 = 7;
/// Guest code running, and what it calls that nothing above names.
pub const RUN: u8 = 8;
/// A dispatch's empty slot or stale table being answered.
pub const FILL: u8 = 9;
/// A new thread's parts, apart: its store, its instance of the image
/// module, its dispatch tables, and its dense dispatch's `blocks` table.
pub const STORE: u8 = 10;
pub const IMAGE: u8 = 11;
pub const TABLES: u8 = 12;
pub const BLOCKS: u8 = 13;

static LIVE: [AtomicI64; N] = [const { AtomicI64::new(0) }; N];

thread_local! {
    static TAG: Cell<u8> = const { Cell::new(0) };
}

/// This thread is doing `tag`'s work until the guard goes (and then what it
/// was doing before). Nothing without the `alloc-tags` feature, which a
/// gexc that installs [`Tagged`] turns on: it is on every system call.
#[cfg(feature = "alloc-tags")]
pub struct Enter(u8);

#[cfg(feature = "alloc-tags")]
pub fn enter(tag: u8) -> Enter {
    Enter(TAG.try_with(|c| c.replace(tag)).unwrap_or(0))
}

#[cfg(feature = "alloc-tags")]
impl Drop for Enter {
    fn drop(&mut self) {
        let _ = TAG.try_with(|c| c.set(self.0));
    }
}

#[cfg(not(feature = "alloc-tags"))]
pub struct Enter;

#[cfg(not(feature = "alloc-tags"))]
#[inline(always)]
pub fn enter(_tag: u8) -> Enter {
    Enter
}

/// The bytes each tag's blocks hold now (0 without the allocator).
pub fn live() -> [i64; N] {
    std::array::from_fn(|i| LIVE[i].load(Ordering::Relaxed))
}

/// The allocator: the system's, each block with a header.
pub struct Tagged;

/// The header: the block's size and tag, in the 8 bytes just before it.
const HDR: usize = 16;

fn full(l: Layout) -> Option<(Layout, usize)> {
    let align = l.align().max(HDR);
    Some((Layout::from_size_align(l.size().checked_add(align)?, align).ok()?, align))
}

// SAFETY: every block is the system allocator's, `align` bytes bigger and
// returned `align` bytes in, so the header before it is inside the block;
// `dealloc` finds the same layout from the caller's.
unsafe impl GlobalAlloc for Tagged {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let Some((f, align)) = full(l) else { return std::ptr::null_mut() };
        unsafe { finish(System.alloc(f), align, l.size()) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let Some((f, align)) = full(l) else { return std::ptr::null_mut() };
        unsafe { finish(System.alloc_zeroed(f), align, l.size()) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let (f, align) = full(l).expect("a layout that was allocated");
        if l.size() >= LARGE {
            large_forget(p as usize);
        }
        unsafe {
            let h = (p.sub(8) as *const u64).read();
            LIVE[(h & 0xff) as usize % N].fetch_sub((h >> 8) as i64, Ordering::Relaxed);
            System.dealloc(p.sub(align), f);
        }
    }
}

unsafe fn finish(base: *mut u8, align: usize, size: usize) -> *mut u8 {
    if base.is_null() {
        return base;
    }
    let tag = TAG.try_with(|c| c.get()).unwrap_or(0);
    unsafe {
        let p = base.add(align);
        (p.sub(8) as *mut u64).write(((size as u64) << 8) | tag as u64);
        LIVE[tag as usize % N].fetch_add(size as i64, Ordering::Relaxed);
        if size >= LARGE {
            large_note(p as usize, size, tag);
        }
        p
    }
}

/// Blocks this large are recorded with their tag ([`resident_large`]): most
/// of a booted system's are dispatch-table reservations of which only what
/// was written is the host's, so their size says little.
const LARGE: usize = 1 << 20;

/// The large blocks now: start, length, tag.
static LARGE_BLOCKS: std::sync::Mutex<std::collections::BTreeMap<usize, (usize, u8)>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

thread_local! {
    /// Set while this thread changes [`LARGE_BLOCKS`], whose own nodes are
    /// allocated here too (small ones; this keeps it so).
    static IN_LARGE: Cell<bool> = const { Cell::new(false) };
}

fn large_note(at: usize, len: usize, tag: u8) {
    if IN_LARGE.try_with(|c| c.replace(true)).unwrap_or(true) {
        return;
    }
    LARGE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).insert(at, (len, tag));
    let _ = IN_LARGE.try_with(|c| c.set(false));
}

fn large_forget(at: usize) {
    if IN_LARGE.try_with(|c| c.replace(true)).unwrap_or(true) {
        return;
    }
    LARGE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&at);
    let _ = IN_LARGE.try_with(|c| c.set(false));
}

/// What of each tag's large blocks the host holds now (bytes, by `mincore`;
/// all zero where it cannot say), and how many blocks each has.
pub fn resident_large() -> ([u64; N], [u64; N]) {
    let blocks: Vec<(usize, usize, u8)> = {
        let _ = IN_LARGE.try_with(|c| c.set(true));
        let v = LARGE_BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(&a, &(l, t))| (a, l, t)).collect();
        let _ = IN_LARGE.try_with(|c| c.set(false));
        v
    };
    let mut res = [0u64; N];
    let mut cnt = [0u64; N];
    for &(at, len, tag) in &blocks {
        cnt[tag as usize % N] += 1;
        res[tag as usize % N] += resident(at, len);
    }
    // The commonest sizes of the tags holding the most, to say what they are.
    let mut by: std::collections::HashMap<(u8, usize), u32> = std::collections::HashMap::new();
    for &(_, len, tag) in &blocks {
        *by.entry((tag, len >> 20)).or_default() += 1;
    }
    let mut v: Vec<((u8, usize), u32)> = by.into_iter().collect();
    v.sort_by_key(|&((_, mib), n)| std::cmp::Reverse(mib as u64 * n as u64));
    let top: Vec<String> = v.iter().take(8).map(|&((t, mib), n)| format!("{} {n}x{mib}M", NAMES.get(t as usize).unwrap_or(&"?"))).collect();
    eprintln!("gex: largest block sizes by tag: {}", top.join(", "));
    (res, cnt)
}

/// The bytes of `[at, at + len)` in memory now (`mincore`'s low bit: not
/// what is swapped out, which is why this is only a report's).
fn resident(at: usize, len: usize) -> u64 {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        extern "C" {
            fn mincore(addr: *mut std::ffi::c_void, len: usize, vec: *mut u8) -> i32;
            fn sysconf(name: i32) -> i64;
        }
        #[cfg(target_os = "linux")]
        const SC_PAGESIZE: i32 = 30;
        #[cfg(target_os = "macos")]
        const SC_PAGESIZE: i32 = 29;
        // SAFETY: a read of a constant of the system's.
        let page = unsafe { sysconf(SC_PAGESIZE) };
        if page <= 0 {
            return 0;
        }
        let page = page as usize;
        let lo = at & !(page - 1);
        let hi = (at + len).div_ceil(page) * page;
        let mut v = vec![0u8; (hi - lo) / page];
        // SAFETY: the range is a live block of this process's heap (the
        // record is taken under its lock and a block freed meanwhile is
        // still mapped or reports an error); `v` has a byte a page.
        if unsafe { mincore(lo as *mut std::ffi::c_void, hi - lo, v.as_mut_ptr()) } != 0 {
            return 0;
        }
        v.iter().filter(|&&b| b & 1 != 0).count() as u64 * page as u64
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (at, len);
        0
    }
}
