//! Access to the guest's linear memory.
//!
//! The guest's memory is a wasm *shared* memory, because each guest thread runs
//! in its own wasmtime store and a store-owned memory would be private to one.
//! wasmtime's only accessor is `SharedMemory::data`, returning
//! `&[UnsafeCell<u8>]`: another thread may be writing any byte right now.
//!
//! # Why this crate exists
//!
//! Guest memory is shared mutable state by construction; no Rust type describes
//! it faithfully, and wrapping every access in an atomic would be both wrong
//! (the guest's own atomics decide ordering) and ruinous. A data race in the
//! guest stays one, observed as whatever the hardware does. So the
//! host reads these bytes as an ordinary slice, isolated here so the host itself
//! keeps `#![forbid(unsafe_code)]`.
//!
//! What the host must not assume: that a value read twice is unchanged (every
//! kernel path reads a guest word once and works from the copy); that a slice
//! stays valid across a guest instruction (the borrow lives one host call).

use std::sync::Arc;
use wasmtime::SharedMemory;

struct FileBackedRangeGuard {
    base: usize,
    len: usize,
}

impl Drop for FileBackedRangeGuard {
    fn drop(&mut self) {
        if self.len > 0 {
            forget_file_backed(self.base, self.len);
        }
    }
}

/// The guest's linear memory, viewable as bytes.
#[derive(Clone)]
pub struct GuestMemory {
    // Dropped before `inner` so `FILE_BACKED` is cleared while the mapping
    // is still held and cannot be reused by a concurrent allocation.
    _file_backed_guard: Arc<FileBackedRangeGuard>,
    inner: SharedMemory,
    /// What this memory's own ranges have been made (shared, or a fork's
    /// snapshot), kept with the memory so that it goes with it: kept by
    /// host address in one table, a dead process's records outlived its
    /// memory and were taken for a new memory's at the same addresses (a
    /// zygote's two views of its JIT memory stopped being one).
    rec: Arc<Records>,
}

/// See [`GuestMemory::rec`].
#[derive(Default)]
struct Records {
    /// Ranges [`GuestMemory::alias`] made shared anonymous memory on Linux,
    /// start to end, each one mapping of one shared object (never merged:
    /// `mremap` maps pages again only from within one).
    shared_anon: std::sync::Mutex<std::collections::BTreeMap<usize, usize>>,
    /// Ranges a fork made private mappings of a snapshot file on Linux
    /// ([`GuestMemory::cow_from`]).
    snapshots: std::sync::Mutex<Snapshots>,
}

impl GuestMemory {
    pub fn new(inner: SharedMemory) -> GuestMemory {
        let cells = inner.data();
        let _file_backed_guard = Arc::new(FileBackedRangeGuard {
            base: cells.as_ptr() as usize,
            len: cells.len(),
        });
        GuestMemory { inner, _file_backed_guard, rec: Arc::default() }
    }

    /// Total size in bytes. Fixed for the life of the process: gex sizes the
    /// address space up front and never grows it.
    pub fn len(&self) -> usize {
        self.inner.data_size()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The whole address space as a mutable slice. See the module comment for
    /// why this is not `unsafe`. The lifetime is tied to the borrow of `self`,
    /// in practice one host call.
    #[allow(clippy::mut_from_ref)]
    pub fn bytes(&self) -> &mut [u8] {
        let cells = self.inner.data();
        // SAFETY: `cells` is the guest's address space, which the guest may be
        // writing to from another thread. That is the point: see above. The
        // pointer is valid and the length correct for as long as the
        // `SharedMemory` lives, and this borrow cannot outlive `self`.
        unsafe { std::slice::from_raw_parts_mut(cells.as_ptr() as *mut u8, cells.len()) }
    }

    /// How many bytes of `[start, end)` the host has in memory now (its
    /// `mincore`): what a guest's resident size is made of, since a page
    /// the guest never touched is one the host never gave it. Counted by
    /// the host's pages, each clipped to the range. `None` where the host
    /// cannot say.
    pub fn resident(&self, start: u64, end: u64) -> Option<u64> {
        #[cfg(target_os = "macos")]
        {
            use std::ffi::c_void;
            extern "C" {
                fn mincore(addr: *mut c_void, len: usize, vec: *mut u8) -> i32;
                fn sysconf(name: i32) -> i64;
            }
            const SC_PAGESIZE: i32 = 29;
            // From macOS <sys/mman.h>: count both in-core (`MINCORE_INCORE`)
            // and compressed/paged-out (`MINCORE_PAGED_OUT`) pages so callers
            // that treat non-resident as zero (`mremap` / `holds_any`) never
            // drop compressed or swapped data.
            const MINCORE_HAS_DATA: u8 = 0x1 | 0x20;
            // SAFETY: a read of a constant of the system's.
            let page = unsafe { sysconf(SC_PAGESIZE) };
            if page <= 0 || !(page as u64).is_power_of_two() {
                return None;
            }
            let page = page as u64;
            let cells = self.inner.data();
            let base = cells.as_ptr() as u64;
            let len = cells.len() as u64;
            let (start, end) = (start.min(len), end.min(len));
            if start >= end {
                return Some(0);
            }
            // At most this many host pages a call, for a bounded vector.
            const CHUNK: u64 = 1 << 16;
            let (lo, hi) = ((base + start) & !(page - 1), base + end);
            let mut vec = vec![0u8; CHUNK.min((hi - lo).div_ceil(page)) as usize];
            let mut n = 0;
            let mut at = lo;
            while at < hi {
                let to = hi.min(at + CHUNK * page);
                let pages = (to - at).div_ceil(page) as usize;
                // SAFETY: `[at, to)` is within the memory's own mapping (its
                // start rounded down to a host page, which holds the
                // mapping's page-aligned base), `mincore` only reads the
                // host's page tables, and `vec` has a byte for each page.
                let r = unsafe { mincore(at as *mut c_void, (to - at) as usize, vec.as_mut_ptr()) };
                if r != 0 {
                    return None;
                }
                for (i, v) in vec[..pages].iter().enumerate() {
                    if (v & MINCORE_HAS_DATA) != 0 {
                        let a = (at + i as u64 * page).max(base + start);
                        let b = (at + (i as u64 + 1) * page).min(hi);
                        n += b - a;
                    }
                }
                at = to;
            }
            Some(n)
        }
        #[cfg(not(target_os = "macos"))]
        {
            // On Linux, `mincore` reports 0 for swapped/zram anonymous pages
            // outside the swap cache, which would cause `mremap` to zero
            // live swapped data; return `None` so callers fall back to an exact
            // scan (shared zero page adds no RSS for untouched pages).
            let _ = (start, end);
            None
        }
    }

    pub fn shared(&self) -> &SharedMemory {
        &self.inner
    }

    /// The host's page size where [`Self::alias`] can make two ranges of
    /// this memory one, else `None`.
    pub fn alias_page() -> Option<u64> {
        Self::discard_page()
    }

    /// Make `[dst, dst + len)` the same memory as `[src, src + len)`: the
    /// host's pages of `src` mapped at `dst` too, so a write through either
    /// is in both at once (`mach_vm_remap`, sharing, not copying). What
    /// `dst` held is gone. Both host-page aligned, within the memory, and
    /// apart. False where it cannot be done, and nothing changed.
    ///
    /// How two `MAP_SHARED` mappings of one file in one process are one
    /// memory, as a page cache makes them on Linux (ART's JIT keeps its
    /// cache at two addresses, one writable and one not).
    pub fn alias(&self, dst: u64, src: u64, len: u64) -> bool {
        let Some(page) = Self::alias_page() else { return false };
        let size = self.len() as u64;
        let fits = |a: u64| a.is_multiple_of(page) && a.checked_add(len).is_some_and(|e| e <= size);
        if len == 0 || !len.is_multiple_of(page) || !fits(dst) || !fits(src) || (dst < src + len && src < dst + len) {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            #[allow(non_upper_case_globals)]
            extern "C" {
                static mach_task_self_: u32;
                fn mach_vm_remap(
                    target: u32,
                    address: *mut u64,
                    size: u64,
                    mask: u64,
                    flags: i32,
                    src_task: u32,
                    src_address: u64,
                    copy: i32,
                    cur: *mut i32,
                    max: *mut i32,
                    inherit: u32,
                ) -> i32;
            }
            const VM_FLAGS_FIXED: i32 = 0;
            const VM_FLAGS_OVERWRITE: i32 = 0x4000;
            const VM_INHERIT_COPY: u32 = 1;
            const RW: i32 = 3;
            let base = self.inner.data().as_ptr() as u64;
            let mut at = base + dst;
            let (mut cur, mut max) = (0i32, 0i32);
            // SAFETY: the task's own port, a constant of the process.
            let task = unsafe { mach_task_self_ };
            // SAFETY: both ranges are inside this memory's own mapping
            // (checked above) and apart; the remap replaces `dst`'s pages
            // with `src`'s in place, read and write as before (`cur`
            // checked below), and moves nothing else. The guest may be
            // using `dst` meanwhile, as it may any memory it maps over.
            let kr = unsafe { mach_vm_remap(task, &mut at, len, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, task, base + src, 0, &mut cur, &mut max, VM_INHERIT_COPY) };
            if kr != 0 || at != base + dst || cur & RW != RW {
                eprintln!("gex: mach_vm_remap of {len:#x} bytes from {src:#x} to {dst:#x}: {kr} at {:#x}, protection {cur}", at.wrapping_sub(base));
                return false;
            }
            true
        }
        #[cfg(target_os = "linux")]
        {
            // Linux maps one memory twice only where it is shared: `src`
            // becomes shared anonymous memory with the bytes it held (unless
            // an earlier alias made it so), and `mremap` with an old size of
            // 0 maps the same pages again at `dst`.
            use std::ffi::c_void;
            extern "C" {
                fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
                fn mremap(old: *mut c_void, old_len: usize, new_len: usize, flags: i32, new: *mut c_void) -> *mut c_void;
            }
            const PROT_RW: i32 = 1 | 2;
            const MAP_SHARED: i32 = 1;
            const MAP_FIXED: i32 = 0x10;
            const MAP_ANON: i32 = 0x20;
            const MREMAP_MAYMOVE: i32 = 1;
            const MREMAP_FIXED: i32 = 2;
            let base = self.inner.data().as_ptr() as usize;
            let (from, to, n) = (base + src as usize, base + dst as usize, len as usize);
            let mut shared = self.rec.shared_anon.lock().unwrap_or_else(|e| e.into_inner());
            match shared_anon_at(&shared, from, n) {
                Some(true) => {}
                // Partly shared already: not a range made one piece here.
                None => return false,
                Some(false) => {
                    let keep = self.bytes()[src as usize..(src + len) as usize].to_vec();
                    // SAFETY: `[from, from + n)` is inside this memory's own
                    // mapping (checked above); fresh shared pages replace it,
                    // read and write as before, and its bytes are put back
                    // below. A write by another thread meanwhile may be lost,
                    // as for `unalias`.
                    let r = unsafe { mmap(from as *mut c_void, n, PROT_RW, MAP_SHARED | MAP_FIXED | MAP_ANON, -1, 0) };
                    if r as usize != from {
                        eprintln!("gex: making {len:#x} bytes at {src:#x} shared failed");
                        return false;
                    }
                    forget_file_backed(from, n);
                    forget_snapshots(&self.rec, from, n);
                    let bytes = self.bytes();
                    for (i, chunk) in keep.chunks(page as usize).enumerate() {
                        if chunk.iter().any(|&b| b != 0) {
                            let at = src as usize + i * page as usize;
                            bytes[at..at + chunk.len()].copy_from_slice(chunk);
                        }
                    }
                    shared.insert(from, from + n);
                }
            }
            // SAFETY: `from` is the start of shared pages at least `n` long
            // (just made, or found in the record); the new mapping of them
            // replaces `[to, to + n)`, inside this memory and apart from
            // `from` (checked above).
            let r = unsafe { mremap(from as *mut c_void, 0, n, MREMAP_MAYMOVE | MREMAP_FIXED, to as *mut c_void) };
            if r as usize != to {
                eprintln!("gex: mapping {len:#x} bytes of {src:#x} again at {dst:#x} failed");
                return false;
            }
            forget_file_backed(to, n);
            forget_snapshots(&self.rec, to, n);
            forget_shared_anon_locked(&mut shared, to, n);
            shared.insert(to, to + n);
            true
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Make `[at, at + len)` of this memory a copy of the same range of
    /// `src`, copy-on-write (`mach_vm_remap` with copy): the same host pages
    /// until either side writes one, which then gets its own. What this
    /// memory held there is gone. Host-page aligned and within both. False
    /// where it cannot be done, and nothing changed.
    ///
    /// How a fork's child takes its parent's memory without copying it
    /// (`dup_mmap`'s copy-on-write, which wasm memories cannot have): a
    /// zygote's children share its preloaded heap and boot image until they
    /// write, where each one had a whole copy.
    pub fn cow_from(&self, src: &GuestMemory, at: u64, len: u64) -> bool {
        let Some(page) = Self::alias_page() else { return false };
        let fits = |m: &GuestMemory| at.checked_add(len).is_some_and(|e| e <= m.len() as u64);
        if len == 0 || !at.is_multiple_of(page) || !len.is_multiple_of(page) || !fits(self) || !fits(src) {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            #[allow(non_upper_case_globals)]
            extern "C" {
                static mach_task_self_: u32;
                fn mach_vm_remap(
                    target: u32,
                    address: *mut u64,
                    size: u64,
                    mask: u64,
                    flags: i32,
                    src_task: u32,
                    src_address: u64,
                    copy: i32,
                    cur: *mut i32,
                    max: *mut i32,
                    inherit: u32,
                ) -> i32;
            }
            const VM_FLAGS_FIXED: i32 = 0;
            const VM_FLAGS_OVERWRITE: i32 = 0x4000;
            const VM_INHERIT_COPY: u32 = 1;
            const RW: i32 = 3;
            let base = self.inner.data().as_ptr() as u64;
            let src_base = src.inner.data().as_ptr() as u64;
            let mut to = base + at;
            let (mut cur, mut max) = (0i32, 0i32);
            // SAFETY: the task's own port, a constant of the process.
            let task = unsafe { mach_task_self_ };
            // SAFETY: both ranges are inside their memories' own mappings
            // (checked above), two memories that are apart; the remap
            // replaces this memory's pages there with a copy-on-write copy
            // of `src`'s, read and write as before (`cur` checked below),
            // and moves nothing else. Nothing runs in this memory yet (a
            // fork's child, before its first thread).
            let kr = unsafe { mach_vm_remap(task, &mut to, len, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, task, src_base + at, 1, &mut cur, &mut max, VM_INHERIT_COPY) };
            if kr != 0 || to != base + at || cur & RW != RW {
                eprintln!("gex: copy-on-write mach_vm_remap of {len:#x} bytes at {at:#x}: {kr}, protection {cur}");
                return false;
            }
            // What was a file's there is the file's in the copy too, until
            // written.
            inherit_file_backed((src_base + at) as usize, (base + at) as usize, len as usize);
            true
        }
        #[cfg(target_os = "linux")]
        {
            linux_cow::cow_from(self, src, at, len, page)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = src;
            false
        }
    }

    /// Map `len` bytes of host file `fd` from `offset` at `[start, start +
    /// len)` of this memory, private and copy-on-write (`mmap` with
    /// `MAP_PRIVATE | MAP_FIXED`): the file's pages, clean and shared with
    /// every other mapping of the file until written, where a copy of the
    /// file read in was every process's own dirty memory (a booting
    /// Android's daemons each held their libraries so). Host-page aligned,
    /// inside the memory, and inside the file (a host page past its end
    /// would fault). The range is noted as file-backed ([`file_backed`]): a
    /// page there not yet read is the file's, not zero. False where it
    /// cannot be done, and nothing changed.
    pub fn map_file(&self, start: u64, len: u64, fd: i32, offset: u64) -> bool {
        let Some(page) = Self::discard_page() else { return false };
        if len == 0 || fd < 0 || !start.is_multiple_of(page) || !len.is_multiple_of(page) || !offset.is_multiple_of(page) || start.checked_add(len).is_none_or(|e| e > self.len() as u64) {
            return false;
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::ffi::c_void;
            extern "C" {
                fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
            }
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            let Ok(off) = i64::try_from(offset) else { return false };
            let at = self.bytes()[start as usize..].as_mut_ptr() as *mut c_void;
            // SAFETY: `[start, start + len)` is inside this memory's own
            // mapping (checked above); the file's pages replace it, private
            // (a write copies the page and never reaches the file), read and
            // write as the memory's accessible part is. The caller has said
            // the range is the file's from `offset` and all inside it.
            let r = unsafe { mmap(at, len as usize, PROT_RW, MAP_PRIVATE | MAP_FIXED, fd, off) };
            if r != at {
                return false;
            }
            note_file_backed(at as usize, len as usize);
            forget_shared_anon(&self.rec, at as usize, len as usize);
            forget_snapshots(&self.rec, at as usize, len as usize);
            true
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (start, len, fd, offset);
            false
        }
    }

    /// The host's page size where [`Self::discard`] can give pages back,
    /// else `None`.
    pub fn discard_page() -> Option<u64> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            extern "C" {
                fn sysconf(name: i32) -> i64;
            }
            #[cfg(target_os = "macos")]
            const SC_PAGESIZE: i32 = 29;
            #[cfg(target_os = "linux")]
            const SC_PAGESIZE: i32 = 30;
            // SAFETY: a read of a constant of the system's.
            let page = unsafe { sysconf(SC_PAGESIZE) };
            (page > 0 && (page as u64).is_power_of_two()).then_some(page as u64)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            None
        }
    }

    /// Give the host back `[start, start + len)` (host-page aligned, inside
    /// the memory): fresh pages of zeros in its place, which cost nothing
    /// until written. What the guest's `madvise(MADV_DONTNEED)` asks of an
    /// anonymous private range; writing zeros over it instead keeps every
    /// page the host's (and on macOS, reading a page to see whether it is
    /// zero makes the host give it). Not for a range made one with another
    /// ([`Self::alias`]): it would no longer be. False where it cannot be
    /// done, and nothing changed.
    pub fn discard(&self, start: u64, len: u64) -> bool {
        let Some(page) = Self::discard_page() else { return false };
        if len == 0 || !start.is_multiple_of(page) || !len.is_multiple_of(page) || start.checked_add(len).is_none_or(|e| e > self.len() as u64) {
            return false;
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::ffi::c_void;
            extern "C" {
                fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
            }
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            #[cfg(target_os = "macos")]
            const MAP_ANON: i32 = 0x1000;
            #[cfg(target_os = "linux")]
            const MAP_ANON: i32 = 0x20;
            let at = self.bytes()[start as usize..].as_mut_ptr() as *mut c_void;
            // SAFETY: `[start, start + len)` is inside this memory's own
            // mapping (checked above); fresh private pages of zeros replace
            // it, read and write as the memory's accessible part is. The
            // guest asked for its bytes to be gone, so nothing is kept.
            let r = unsafe { mmap(at, len as usize, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0) };
            if r != at {
                eprintln!("gex: giving back {len:#x} bytes at {start:#x} failed");
                return false;
            }
            forget_file_backed(at as usize, len as usize);
            forget_shared_anon(&self.rec, at as usize, len as usize);
            forget_snapshots(&self.rec, at as usize, len as usize);
            true
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Move the host's pages of `[src, src + len)` to `[dst, dst + len)`
    /// (host-page aligned, inside the memory, apart), and leave fresh zero
    /// pages at `src`: what `mremap` does with an anonymous private range,
    /// without reading or writing a byte, so pages never touched stay
    /// untouched at `dst`. What `dst` held is gone. False where it cannot be
    /// done, and nothing changed.
    pub fn move_pages(&self, dst: u64, src: u64, len: u64) -> bool {
        let Some(page) = Self::discard_page() else { return false };
        let size = self.len() as u64;
        let fits = |a: u64| a.is_multiple_of(page) && a.checked_add(len).is_some_and(|e| e <= size);
        if len == 0 || !len.is_multiple_of(page) || !fits(dst) || !fits(src) || (dst < src + len && src < dst + len) {
            return false;
        }
        {
            // A range a fork's snapshot backs is a private mapping of that
            // file: moved on Linux, it would leave the file's bytes at
            // `src`, not zeros. The caller copies instead.
            let base = self.inner.data().as_ptr() as usize;
            if has_snapshot(&self.rec, base + src as usize, len as usize) || has_snapshot(&self.rec, base + dst as usize, len as usize) {
                return false;
            }
        }
        #[cfg(target_os = "macos")]
        {
            #[allow(non_upper_case_globals)]
            extern "C" {
                static mach_task_self_: u32;
                fn mach_vm_remap(
                    target: u32,
                    address: *mut u64,
                    size: u64,
                    mask: u64,
                    flags: i32,
                    src_task: u32,
                    src_address: u64,
                    copy: i32,
                    cur: *mut i32,
                    max: *mut i32,
                    inherit: u32,
                ) -> i32;
            }
            const VM_FLAGS_FIXED: i32 = 0;
            const VM_FLAGS_OVERWRITE: i32 = 0x4000;
            const VM_INHERIT_COPY: u32 = 1;
            const RW: i32 = 3;
            let base = self.inner.data().as_ptr() as u64;
            let mut at = base + dst;
            let (mut cur, mut max) = (0i32, 0i32);
            // SAFETY: the task's own port, a constant of the process.
            let task = unsafe { mach_task_self_ };
            // SAFETY: both ranges are inside this memory's own mapping and
            // apart (checked above); `dst`'s pages are replaced by `src`'s
            // in place, and `src` is given fresh pages next, so the two
            // are not one memory after.
            let kr = unsafe { mach_vm_remap(task, &mut at, len, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, task, base + src, 0, &mut cur, &mut max, VM_INHERIT_COPY) };
            if kr != 0 || at != base + dst || cur & RW != RW {
                eprintln!("gex: moving {len:#x} bytes from {src:#x} to {dst:#x}: {kr} at {:#x}, protection {cur}", at.wrapping_sub(base));
                return false;
            }
            move_file_backed((base + src) as usize, (base + dst) as usize, len as usize);
            if !self.discard(src, len) {
                // Both name the same pages now: give `dst` its own, keeping
                // what it holds, so a write to one is not in the other.
                eprintln!("gex: the pages moved from {src:#x} are still there");
                let _ = self.unalias(dst, len);
                return false;
            }
            true
        }
        #[cfg(target_os = "linux")]
        {
            use std::ffi::c_void;
            extern "C" {
                fn mremap(old: *mut c_void, old_len: usize, new_len: usize, flags: i32, new: *mut c_void) -> *mut c_void;
            }
            const MREMAP_MAYMOVE: i32 = 1;
            const MREMAP_FIXED: i32 = 2;
            const MREMAP_DONTUNMAP: i32 = 4;
            let from = self.bytes()[src as usize..].as_mut_ptr() as *mut c_void;
            let to = self.bytes()[dst as usize..].as_mut_ptr() as *mut c_void;
            // SAFETY: both ranges are inside this memory's own mapping and
            // apart (checked above); the host moves `src`'s pages over
            // `dst` and leaves `src` mapped and empty (it reads as zero, a
            // private anonymous mapping). Refused (and nothing moved) where
            // the memory is not one the host can so move.
            let r = unsafe { mremap(from, len as usize, len as usize, MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, to) };
            if r == to {
                move_file_backed(from as usize, to as usize, len as usize);
                true
            } else {
                false
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }

    /// Make `[start, start + len)` (host-page aligned) memory of its own
    /// again, keeping what it holds: a range [`Self::alias`] made one with
    /// another is copied out, mapped anew, and copied back. What another
    /// thread writes into the range meanwhile may be lost; the kernel does
    /// this to memory being unmapped or mapped over, or to the host page
    /// around such memory.
    pub fn unalias(&self, start: u64, len: u64) -> bool {
        let Some(page) = Self::alias_page() else { return false };
        if len == 0 || !start.is_multiple_of(page) || !len.is_multiple_of(page) || start.checked_add(len).is_none_or(|e| e > self.len() as u64) {
            return false;
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::ffi::c_void;
            extern "C" {
                fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
            }
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            #[cfg(target_os = "macos")]
            const MAP_ANON: i32 = 0x1000;
            #[cfg(target_os = "linux")]
            const MAP_ANON: i32 = 0x20;
            let (s, e) = (start as usize, (start + len) as usize);
            let keep = self.bytes()[s..e].to_vec();
            let at = self.bytes()[s..].as_mut_ptr() as *mut c_void;
            // SAFETY: `[start, start + len)` is inside this memory's own
            // mapping (checked above); fresh private pages replace it, read
            // and write as the memory's accessible part is, and the bytes
            // are put back below.
            let r = unsafe { mmap(at, len as usize, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0) };
            if r != at {
                eprintln!("gex: mapping {len:#x} bytes at {start:#x} anew failed");
                return false;
            }
            forget_file_backed(at as usize, len as usize);
            forget_shared_anon(&self.rec, at as usize, len as usize);
            forget_snapshots(&self.rec, at as usize, len as usize);
            let bytes = self.bytes();
            for (i, chunk) in keep.chunks(page as usize).enumerate() {
                // A page of zeros stays untouched, and costs nothing.
                if chunk.iter().any(|&b| b != 0) {
                    let at = s + i * page as usize;
                    bytes[at..at + chunk.len()].copy_from_slice(chunk);
                }
            }
            true
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            false
        }
    }
}

pub mod alloc_tag;
pub mod hostthread;

/// Host address ranges where a guest memory holds a host file's pages
/// ([`GuestMemory::map_file`]), start to end, disjoint: a page there that
/// the host never gave (not read yet, or dropped as clean) is the file's
/// bytes, not zero, so a copy that skips untouched pages
/// ([`host_pages_touched`]) must not skip it.
static FILE_BACKED: std::sync::Mutex<std::collections::BTreeMap<usize, usize>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// A memory's ranges a fork made private mappings of a snapshot file on
/// Linux ([`GuestMemory::cow_from`]), by host address: start to (end,
/// file, the file's offset at the start). What is mapped over is cut out,
/// the rest kept.
type Snapshots = std::collections::BTreeMap<usize, (usize, Arc<std::fs::File>, u64)>;

fn forget_snapshots(rec: &Records, addr: usize, len: usize) {
    let hi = addr.saturating_add(len);
    let mut m = rec.snapshots.lock().unwrap_or_else(|e| e.into_inner());
    let hits: Vec<usize> = m.range(..hi).rev().take_while(|(_, (e, _, _))| *e > addr).map(|(&s, _)| s).collect();
    for s in hits {
        let (e, f, off) = m.remove(&s).expect("listed");
        if s < addr {
            m.insert(s, (addr, Arc::clone(&f), off));
        }
        if e > hi {
            m.insert(hi, (e, f, off + (hi - s) as u64));
        }
    }
}

fn has_snapshot_locked(m: &Snapshots, addr: usize, len: usize) -> bool {
    m.range(..addr.saturating_add(len)).next_back().is_some_and(|(_, (e, _, _))| *e > addr)
}

fn has_snapshot(rec: &Records, addr: usize, len: usize) -> bool {
    has_snapshot_locked(&rec.snapshots.lock().unwrap_or_else(|e| e.into_inner()), addr, len)
}

/// Copy-on-write for a fork's child on Linux, which has no way to share a
/// private anonymous page between two ranges: a range's pages go into a
/// file once, and parent and child both map it privately, sharing every
/// page until one of them writes it. A later fork of the same range maps
/// the same file and is given only the pages the parent wrote since
/// (`/proc/self/pagemap`: a private file mapping's written pages are
/// anonymous). A zygote that forks every app writes little after it
/// preloads, so its children share nearly all of it.
#[cfg(target_os = "linux")]
mod linux_cow {
    use super::GuestMemory;
    use std::ffi::c_void;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::FileExt;
    use std::sync::Arc;

    extern "C" {
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
        fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
    }
    const PROT_RW: i32 = 1 | 2;
    const MAP_PRIVATE: i32 = 2;
    const MAP_FIXED: i32 = 0x10;
    const MFD_CLOEXEC: u32 = 1;

    fn map_private(at: usize, len: usize, file: &std::fs::File, offset: u64) -> bool {
        // SAFETY: `[at, at + len)` is inside a guest memory's own mapping
        // (the caller checked); the file's pages replace it, read and write
        // as before, private, so a write is the writer's alone.
        let r = unsafe { mmap(at as *mut c_void, len, PROT_RW, MAP_PRIVATE | MAP_FIXED, file.as_raw_fd(), offset as i64) };
        r as usize == at
    }

    /// The host pages of `[at, at + len)` (offsets from `at`) this process
    /// wrote since they were mapped from a file: present or swapped, and
    /// not the file's. None where the host will not say.
    fn written_pages(at: usize, len: usize, page: usize) -> Option<Vec<usize>> {
        let mut f = std::fs::File::open("/proc/self/pagemap").ok()?;
        f.seek(SeekFrom::Start((at / page * 8) as u64)).ok()?;
        let mut raw = vec![0u8; len / page * 8];
        f.read_exact(&mut raw).ok()?;
        let mut out = Vec::new();
        for (i, c) in raw.chunks_exact(8).enumerate() {
            let v = u64::from_le_bytes(c.try_into().unwrap());
            let (present, swapped, file) = (v >> 63 & 1 != 0, v >> 62 & 1 != 0, v >> 61 & 1 != 0);
            if (present || swapped) && !file {
                out.push(i * page);
            }
        }
        Some(out)
    }

    pub(super) fn cow_from(child: &GuestMemory, parent: &GuestMemory, at: u64, len: u64, page: u64) -> bool {
        if Arc::ptr_eq(&child.rec, &parent.rec) {
            return false;
        }
        let (pbase, cbase) = (parent.inner.data().as_ptr() as usize, child.inner.data().as_ptr() as usize);
        let (pa, ca, n, page) = (pbase + at as usize, cbase + at as usize, len as usize, page as usize);
        // Never replace a dual-view aliased range (e.g. RW/RX JIT code) with a
        // private memfd mapping: that would split the parent's two views.
        if super::has_shared_anon(&parent.rec, pa, n) || super::has_shared_anon(&child.rec, ca, n) {
            return false;
        }
        if super::has_snapshot(&child.rec, ca, n) {
            return false;
        }
        let mut snaps = parent.rec.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        if super::has_snapshot_locked(&snaps, pa, n) {
            // The parent forked this range before: the child maps what of
            // it is still the file's (the rest, mapped over since, is the
            // parent's own pages), then takes every page the parent wrote
            // since, the file's or not. The child's memory is new, so what
            // neither gives it is zero, as the parent's untouched pages are.
            let hi = pa + n;
            let mut parts: Vec<(usize, usize, Arc<std::fs::File>, u64)> = snaps
                .range(..hi)
                .rev()
                .take_while(|(_, (e, _, _))| *e > pa)
                .map(|(&s, (e, f, off))| {
                    let (a, b) = (s.max(pa), (*e).min(hi));
                    (a, b, Arc::clone(f), off + (a - s) as u64)
                })
                .collect();
            parts.reverse();
            // If any uncovered gap was replaced by a host file mapping
            // (`map_file`), `written_pages` would skip its clean file pages
            // (`PM_FILE == 1`). Fall back to the caller's copy path instead.
            let mut cur = pa;
            for (a, b, _, _) in &parts {
                let (a, b) = (*a, *b);
                if a > cur && super::file_backed(cur, a - cur) {
                    return false;
                }
                cur = b;
            }
            if cur < hi && super::file_backed(cur, hi - cur) {
                return false;
            }
            let Some(written) = written_pages(pa, n, page) else { return false };
            let mut csnaps = child.rec.snapshots.lock().unwrap_or_else(|e| e.into_inner());
            for (a, b, f, off) in parts {
                let dst = ca + (a - pa);
                let sz = b - a;
                if !map_private(dst, sz, &f, off) {
                    drop(csnaps);
                    let _ = child.discard(at, len);
                    return false;
                }
                // A page there not yet read is the file's, not zero: what a
                // copy or a snapshot that skips untouched pages must know.
                super::note_file_backed(dst, sz);
                csnaps.insert(dst, (dst + sz, f, off));
            }
            drop(csnaps);
            let (src, dst) = (parent.bytes(), child.bytes());
            for off in written {
                let at = at as usize + off;
                dst[at..at + page].copy_from_slice(&src[at..at + page]);
            }
            return true;
        }
        // Do not copy host file-backed ranges into a memfd: `written_pages`
        // relies on `PM_FILE` distinguishing snapshot pages from writes.
        if super::file_backed(pa, n) {
            return false;
        }
        // SAFETY: a name and flags; the descriptor is owned below.
        let fd = unsafe { memfd_create(c"gex-fork".as_ptr(), MFD_CLOEXEC) };
        if fd < 0 {
            return false;
        }
        // SAFETY: `fd` was just made and nothing else owns it.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        if file.set_len(n as u64).is_err() {
            return false;
        }
        // The parent's pages that are not zero, into the file (a zero page
        // is the file's already). The parent's other threads are held for
        // the fork, so what is copied is what it has.
        let src = &parent.bytes()[at as usize..at as usize + n];
        for (i, chunk) in src.chunks(page).enumerate() {
            if chunk.iter().any(|&b| b != 0) && file.write_all_at(chunk, (i * page) as u64).is_err() {
                return false;
            }
        }
        // The parent's own pages become the file's (the same bytes), then
        // the child's.
        if !map_private(pa, n, &file, 0) {
            eprintln!("gex: a fork's copy-on-write of {n:#x} bytes at {at:#x}: the parent's range was not remapped");
            return false;
        }
        // A page of either not yet read is the file's, not zero: what a
        // copy or a snapshot that skips untouched pages must know.
        super::note_file_backed(pa, n);
        let file = Arc::new(file);
        snaps.insert(pa, (pa + n, Arc::clone(&file), 0));
        if !map_private(ca, n, &file, 0) {
            let _ = child.discard(at, len);
            return false;
        }
        super::note_file_backed(ca, n);
        child.rec.snapshots.lock().unwrap_or_else(|e| e.into_inner()).insert(ca, (ca + n, file, 0));
        true
    }
}

/// Whether `[addr, addr + len)` lies inside one recorded shared range
/// (`Some(true)`), touches none (`Some(false)`), or only some (`None`).
#[cfg(target_os = "linux")]
fn shared_anon_at(m: &std::collections::BTreeMap<usize, usize>, addr: usize, len: usize) -> Option<bool> {
    let hi = addr.saturating_add(len);
    let hits: Vec<(usize, usize)> = m.range(..hi).rev().take_while(|(_, &e)| e > addr).map(|(&s, &e)| (s, e)).collect();
    match hits.as_slice() {
        [] => Some(false),
        [(s, e)] if *s <= addr && *e >= hi => Some(true),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn has_shared_anon(rec: &Records, addr: usize, len: usize) -> bool {
    let m = rec.shared_anon.lock().unwrap_or_else(|e| e.into_inner());
    m.range(..addr.saturating_add(len)).next_back().is_some_and(|(_, &e)| e > addr)
}

fn forget_shared_anon_locked(m: &mut std::collections::BTreeMap<usize, usize>, addr: usize, len: usize) {
    forget_file_backed_locked(m, addr, len);
}

fn forget_shared_anon(rec: &Records, addr: usize, len: usize) {
    let mut m = rec.shared_anon.lock().unwrap_or_else(|e| e.into_inner());
    forget_shared_anon_locked(&mut m, addr, len);
}

fn note_file_backed_locked(m: &mut std::collections::BTreeMap<usize, usize>, addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let (mut lo, mut hi) = (addr, addr.saturating_add(len));
    // Merged with every range it touches.
    let touching: Vec<(usize, usize)> = m.range(..=hi).rev().take_while(|(_, &e)| e >= lo).map(|(&s, &e)| (s, e)).collect();
    for (s, e) in touching {
        m.remove(&s);
        lo = lo.min(s);
        hi = hi.max(e);
    }
    m.insert(lo, hi);
}

fn note_file_backed(addr: usize, len: usize) {
    let mut m = FILE_BACKED.lock().unwrap_or_else(|e| e.into_inner());
    note_file_backed_locked(&mut m, addr, len);
}

fn forget_file_backed_locked(m: &mut std::collections::BTreeMap<usize, usize>, addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let hi = addr.saturating_add(len);
    let hits: Vec<(usize, usize)> = m.range(..hi).rev().take_while(|(_, &e)| e > addr).map(|(&s, &e)| (s, e)).collect();
    for (s, e) in hits {
        m.remove(&s);
        if s < addr {
            m.insert(s, addr);
        }
        if e > hi {
            m.insert(hi, e);
        }
    }
}

fn forget_file_backed(addr: usize, len: usize) {
    let mut m = FILE_BACKED.lock().unwrap_or_else(|e| e.into_inner());
    forget_file_backed_locked(&mut m, addr, len);
}

/// Whether any of `[addr, addr + len)` is file-backed ([`FILE_BACKED`]).
pub fn file_backed(addr: usize, len: usize) -> bool {
    let m = FILE_BACKED.lock().unwrap_or_else(|e| e.into_inner());
    m.range(..addr.saturating_add(len)).next_back().is_some_and(|(_, &e)| e > addr)
}

/// A copy-on-write copy of `[from, from + len)` made at `to`: the parts of
/// the source that were a file's are noted at the copy too (macOS's fork).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn inherit_file_backed(from: usize, to: usize, len: usize) {
    let mut m = FILE_BACKED.lock().unwrap_or_else(|e| e.into_inner());
    let parts: Vec<(usize, usize)> = m.range(..from.saturating_add(len)).rev().take_while(|(_, &e)| e > from).map(|(&s, &e)| (s.max(from), e.min(from.saturating_add(len)))).collect();
    for (s, e) in parts {
        if s < e {
            note_file_backed_locked(&mut m, to + (s - from), e - s);
        }
    }
}

/// Pages moved from `[from, from + len)` to `[to, to + len)`: replace `to`'s
/// record with what `from` had, and forget `from`.
fn move_file_backed(from: usize, to: usize, len: usize) {
    let mut m = FILE_BACKED.lock().unwrap_or_else(|e| e.into_inner());
    let parts: Vec<(usize, usize)> = m.range(..from.saturating_add(len)).rev().take_while(|(_, &e)| e > from).map(|(&s, &e)| (s.max(from), e.min(from.saturating_add(len)))).collect();
    forget_file_backed_locked(&mut m, to, len);
    forget_file_backed_locked(&mut m, from, len);
    for (s, e) in parts {
        if s < e {
            note_file_backed_locked(&mut m, to + (s - from), e - s);
        }
    }
}

/// Which host pages of `[addr, addr + len)` the host has ever given this
/// process (in memory, or swapped or compressed out of it), one byte each
/// in `out` (non-zero for touched), by the host's `mincore`; and the host's
/// page size. `None` where the host cannot say: the caller then takes every
/// page as touched. For a range of the process's own memory: on macOS,
/// reading a page the host never gave makes the host give it, so a fork's
/// copy that reads every page to find the non-zero ones costs all of them.
pub fn host_pages_touched(addr: usize, len: usize, out: &mut Vec<u8>) -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn mincore(addr: *const std::ffi::c_void, len: usize, vec: *mut u8) -> i32;
            fn sysconf(name: i32) -> i64;
        }
        const SC_PAGESIZE: i32 = 29;
        // In memory, paged out (swapped or compressed), or written.
        const TOUCHED: u8 = 0x1 | 0x4 | 0x20;
        // SAFETY: a read of a constant of the system's.
        let page = unsafe { sysconf(SC_PAGESIZE) };
        if page <= 0 {
            return None;
        }
        let page = page as usize;
        let lo = addr & !(page - 1);
        let hi = (addr + len).div_ceil(page) * page;
        let n = (hi - lo) / page;
        out.clear();
        out.resize(n, 0);
        // SAFETY: `mincore` reads the host's page tables for the range, which
        // is the caller's own mapped memory, and writes one byte a page into
        // `out`, which has room for each.
        if unsafe { mincore(lo as *const std::ffi::c_void, hi - lo, out.as_mut_ptr()) } != 0 {
            return None;
        }
        for b in out.iter_mut() {
            *b &= TOUCHED;
        }
        Some(page)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (addr, len, out);
        None
    }
}

/// Give the host back what its allocator keeps of memory the program has
/// freed (glibc's `malloc_trim`; nothing on a host with another
/// allocator). Here with the other thing the host cannot say safely: glibc
/// keeps what a thread frees in that thread's own arena, and a guest
/// process's threads each free tens of megabytes when it ends
/// (`gex_native`'s `trim_heap`).
pub fn trim_heap() {
    // macOS's allocator keeps what is freed too, and gives it back when
    // asked (`malloc_zone_pressure_relief`, every zone, as much as it can).
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: the system allocator's own call, which takes each zone's
        // lock, made from any thread at any time.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: usize) -> i32;
        }
        // SAFETY: glibc's own call, which takes each arena's lock itself and
        // may be made from any thread at any time.
        unsafe {
            malloc_trim(0);
        }
    }
}

/// Hold the host's allocator to what the program uses. A run's host
/// threads compile and translate in bursts, each in its own glibc arena,
/// and glibc keeps what they free: a booting Android's arenas held 3.3 GiB
/// from the system with 0.3 to 0.6 GiB in use, and the host killed the run
/// for it. Two things: blocks of a megabyte or more are mapped of their own
/// and given back when freed (glibc raises that threshold to 32 MiB as
/// large blocks are freed, which puts the next ones in the arenas for
/// good; a fixed value stops it), and every `GEX_HEAP_TRIM` seconds (10
/// unless set; 0 for never) the arenas' free pages are given back when
/// they come to 64 MiB or more. Nothing on a host with another allocator.
pub fn tune_heap() {
    // macOS: no threshold to fix, but the same periodic giving back, when
    // a megabyte or more is free in the zones.
    #[cfg(target_os = "macos")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let secs = std::env::var("GEX_HEAP_TRIM").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(10);
            if secs == 0 {
                return;
            }
            let _ = std::thread::Builder::new().name("gex-heap-trim".into()).spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                let z = zone_stats();
                if z.size_allocated.saturating_sub(z.size_in_use) >= 64 << 20 {
                    trim_heap();
                }
            });
        });
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            extern "C" {
                fn mallopt(param: i32, value: i32) -> i32;
            }
            const M_MMAP_THRESHOLD: i32 = -3;
            // SAFETY: glibc's own call, made before the run's threads.
            unsafe {
                mallopt(M_MMAP_THRESHOLD, 1 << 20);
            }
            let secs = std::env::var("GEX_HEAP_TRIM").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(10);
            if secs == 0 {
                return;
            }
            let _ = std::thread::Builder::new().name("gex-heap-trim".into()).spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                if mallinfo().fordblks >= 64 << 20 {
                    trim_heap();
                }
            });
        });
    }
}

/// macOS's `malloc_statistics_t`, over every zone.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Default)]
struct ZoneStats {
    blocks_in_use: u32,
    size_in_use: usize,
    max_size_in_use: usize,
    size_allocated: usize,
}

#[cfg(target_os = "macos")]
fn zone_stats() -> ZoneStats {
    extern "C" {
        fn malloc_zone_statistics(zone: *mut std::ffi::c_void, stats: *mut ZoneStats);
    }
    let mut z = ZoneStats::default();
    // SAFETY: the system allocator's own call, a null zone being all of
    // them; it writes the one structure given.
    unsafe { malloc_zone_statistics(std::ptr::null_mut(), &mut z) };
    z
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[repr(C)]
struct Mallinfo2 {
    arena: usize,
    ordblks: usize,
    smblks: usize,
    hblks: usize,
    hblkhd: usize,
    usmblks: usize,
    fsmblks: usize,
    uordblks: usize,
    fordblks: usize,
    keepcost: usize,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn mallinfo() -> Mallinfo2 {
    extern "C" {
        fn mallinfo2() -> Mallinfo2;
    }
    // SAFETY: glibc's own call, which takes each arena's lock.
    unsafe { mallinfo2() }
}

/// `GEX_HEAP_STATS=<seconds>`: every so many seconds, what the host's
/// allocator holds from the system against what is in use in it (glibc's
/// `mallinfo2`), one line on standard error: to tell memory the program
/// holds from memory the allocator keeps after it was freed. Nothing on a
/// host with another allocator, or unless asked.
pub fn heap_stats_every() {
    #[cfg(target_os = "macos")]
    {
        let Some(secs) = std::env::var("GEX_HEAP_STATS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|&s| s > 0) else {
            return;
        };
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let start = std::time::Instant::now();
            let _ = std::thread::Builder::new().name("gex-heap-stats".into()).spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                let z = zone_stats();
                eprintln!(
                    "gex: heap at {}s: {} MiB from the system in the zones, {} MiB in use, {} MiB in use at most, {} blocks",
                    start.elapsed().as_secs(),
                    z.size_allocated >> 20,
                    z.size_in_use >> 20,
                    z.max_size_in_use >> 20,
                    z.blocks_in_use
                );
                let live = alloc_tag::live();
                if live.iter().any(|&b| b != 0) {
                    let parts: Vec<String> = alloc_tag::NAMES.iter().zip(live).map(|(n, b)| format!("{n} {}", b >> 20)).collect();
                    eprintln!("gex: heap by tag at {}s (MiB): {}", start.elapsed().as_secs(), parts.join(", "));
                    let (res, cnt) = alloc_tag::resident_large();
                    let parts: Vec<String> = alloc_tag::NAMES.iter().zip(res.iter().zip(cnt)).filter(|(_, (_, c))| *c > 0).map(|(n, (r, c))| format!("{n} {} in {c}", r >> 20)).collect();
                    eprintln!("gex: large blocks resident by tag at {}s (MiB in blocks): {}", start.elapsed().as_secs(), parts.join(", "));
                }
            });
        });
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let Some(secs) = std::env::var("GEX_HEAP_STATS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|&s| s > 0) else {
            return;
        };
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let start = std::time::Instant::now();
            let _ = std::thread::Builder::new().name("gex-heap-stats".into()).spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                let m = mallinfo();
                eprintln!(
                    "gex: heap at {}s: {} MiB from the system in arenas, {} MiB in use, {} MiB free in them; {} MiB in {} mapped blocks",
                    start.elapsed().as_secs(),
                    m.arena >> 20,
                    m.uordblks >> 20,
                    m.fordblks >> 20,
                    m.hblkhd >> 20,
                    m.hblks
                );
                let live = alloc_tag::live();
                if live.iter().any(|&b| b != 0) {
                    let parts: Vec<String> = alloc_tag::NAMES.iter().zip(live).map(|(n, b)| format!("{n} {}", b >> 20)).collect();
                    eprintln!("gex: heap by tag at {}s (MiB): {}", start.elapsed().as_secs(), parts.join(", "));
                    let (res, cnt) = alloc_tag::resident_large();
                    let parts: Vec<String> = alloc_tag::NAMES.iter().zip(res.iter().zip(cnt)).filter(|(_, (_, c))| *c > 0).map(|(n, (r, c))| format!("{n} {} in {c}", r >> 20)).collect();
                    eprintln!("gex: large blocks resident by tag at {}s (MiB in blocks): {}", start.elapsed().as_secs(), parts.join(", "));
                }
            });
        });
    }
}

/// Let the host process open as many files as its hard limit allows (the
/// soft limit is 1024 on most Linux hosts). A run's guest processes share
/// the host's descriptors: every file a guest has open on the host's
/// filesystem is one, and so is every translation mapped from the cache,
/// thousands in a process that loads many libraries
/// (`gex_cache`'s `artifact`). Nothing when the host says no; the limit
/// stays what it was.
pub fn raise_open_files() {
    #[cfg(target_os = "macos")]
    fn macos_max_files() -> Option<u64> {
        extern "C" {
            fn sysctlbyname(name: *const u8, oldp: *mut std::ffi::c_void, oldlenp: *mut usize, newp: *const std::ffi::c_void, newlen: usize) -> i32;
        }
        let mut v: i32 = 0;
        let mut len = std::mem::size_of::<i32>();
        // SAFETY: the name is NUL-terminated, and the kernel writes at most
        // `len` bytes into `v`, an i32 (the sysctl's type).
        let r = unsafe { sysctlbyname(b"kern.maxfilesperproc\0".as_ptr(), &mut v as *mut i32 as *mut std::ffi::c_void, &mut len, std::ptr::null(), 0) };
        (r == 0 && v > 0).then_some(v as u64)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        #[repr(C)]
        struct Rlimit {
            cur: u64,
            max: u64,
        }
        extern "C" {
            fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
            fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        }
        #[cfg(target_os = "linux")]
        const RLIMIT_NOFILE: i32 = 7;
        #[cfg(target_os = "macos")]
        const RLIMIT_NOFILE: i32 = 8;
        // macOS's own ceiling is kern.maxfilesperproc (92160 on a current
        // Mac), and it takes a soft limit up to that: OPEN_MAX (10240),
        // which setrlimit(2) names, is only where a program built for strict
        // UNIX03 conformance is held. A whole Android boot (every guest
        // process's host files and every mapped translation) went past
        // 10240, and its guests' opens failed with the host's EMFILE.
        #[cfg(target_os = "linux")]
        let most: u64 = u64::MAX;
        #[cfg(target_os = "macos")]
        let most: u64 = macos_max_files().unwrap_or(10240);
        let mut l = Rlimit { cur: 0, max: 0 };
        // SAFETY: both calls read or write the one struct given, which is
        // the layout of `struct rlimit` on these hosts (two 64-bit limits).
        unsafe {
            if getrlimit(RLIMIT_NOFILE, &mut l) != 0 {
                return;
            }
            let want = l.max.min(most);
            if want > l.cur {
                let old = l.cur;
                l.cur = want;
                if setrlimit(RLIMIT_NOFILE, &l) != 0 && want > 10240 && old < 10240 {
                    // A host that does hold the soft limit to OPEN_MAX.
                    l.cur = 10240;
                    setrlimit(RLIMIT_NOFILE, &l);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn file_backed_note_forget_and_move() {
        // Disjoint base addresses far from any real allocation in tests.
        let base = 0x7000_0000_0000usize;
        let mut map = BTreeMap::new();
        note_file_backed_locked(&mut map, base + 0x1000, 0x4000);
        note_file_backed_locked(&mut map, base + 0x5000, 0x2000);
        assert_eq!(map.get(&(base + 0x1000)), Some(&(base + 0x7000)));

        // Punch a hole in the middle: splits into two disjoint segments.
        forget_file_backed_locked(&mut map, base + 0x2000, 0x2000);
        assert_eq!(map.get(&(base + 0x1000)), Some(&(base + 0x2000)));
        assert_eq!(map.get(&(base + 0x4000)), Some(&(base + 0x7000)));

        // Global map forget + move preserves non-overlapping slices and
        // clears source + destination stale state.
        let dst = base + 0x2_0000;
        note_file_backed(base + 0x1_0000, 0x4000);
        note_file_backed(dst, 0x4000);
        assert!(file_backed(base + 0x1_0000, 0x1000));
        forget_file_backed(base + 0x1_2000, 0x2000);
        assert!(!file_backed(base + 0x1_2000, 0x2000));
        assert!(file_backed(base + 0x1_0000, 0x2000));
        move_file_backed(base + 0x1_0000, dst, 0x4000);
        assert!(!file_backed(base + 0x1_0000, 0x4000));
        assert!(file_backed(dst, 0x2000));
        assert!(!file_backed(dst + 0x2000, 0x2000));
        forget_file_backed(dst, 0x4000);
        assert!(!file_backed(dst, 0x4000));
    }
}
