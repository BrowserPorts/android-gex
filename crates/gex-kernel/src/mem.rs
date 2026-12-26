//! The guest's virtual memory bookkeeping.
//!
//! gex *is* the allocator for the guest address space, so `mmap`,
//! `brk` and `munmap` are ordinary data-structure operations over a list of
//! mappings — there is no host `mmap` involved and no page table to program.
//!
//! Protection bits are recorded, not enforced: wasm has no way to fault on a
//! stray load or store. They still matter, because `/proc/self/maps`
//! reports them, translation invalidation keys off `PROT_EXEC`, and any access
//! the *kernel* performs on the guest's behalf does check them.

use crate::errno::{Errno, SysResult};
use gex_abi::{GUEST_LIMIT, MMAP_BOTTOM, MMAP_TOP};

pub const PAGE_SIZE: u64 = 4096;

/// `mmap` protection bits.
pub mod prot {
    pub const NONE: u32 = 0;
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
    pub const EXEC: u32 = 4;
}

/// `mmap` flag bits.
pub mod flags {
    pub const SHARED: u64 = 0x01;
    pub const PRIVATE: u64 = 0x02;
    pub const FIXED: u64 = 0x10;
    /// `MAP_FIXED_NOREPLACE`: at exactly this address, but fail with `EEXIST`
    /// rather than replace anything already mapped there.
    pub const FIXED_NOREPLACE: u64 = 0x100000;
    pub const ANONYMOUS: u64 = 0x20;
    pub const NORESERVE: u64 = 0x4000;
    /// x86-64's `MAP_32BIT`: below 2 GiB. In an M64 process it keeps an
    /// anonymous mapping out of the high arena (the guest GL library's command
    /// ring, whose address the browser host takes as 32 bits).
    pub const MAP_32BIT: u64 = 0x40;
    pub const STACK: u64 = 0x20000;
}

/// The prefix of a code identity named by the bytes rather than a file
/// ([`MemoryMap::name_by_content`]).
pub const CONTENT_ID: &str = "content:";

/// How many times one address's code is named by its bytes: a loader makes a
/// section executable once or twice (after reading it, after relocating it);
/// a code generator flips its buffers between writable and executable without
/// end, and hashing them on every flip would be its cost alone.
pub const CONTENT_NAMINGS: u32 = 4;

/// Whether code is named by its bytes at all: only something that keeps
/// translations by name (a translation cache across loads, a system-wide
/// numbering of pages by identity) needs it, so with none it costs nothing.
/// The host sets it; off until it does.
/// Set when this process places no shared objects: it runs no translated
/// code (a native wasm program), so it has no placement window and its arena
/// starts at `MMAP_BOTTOM`. Set once per process before anything is taken
/// from the arena; never cleared, since the arena may by then be in the
/// window. Kept out of gex-abi, whose sources are in every unit's key.
static NO_PLACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Give up the placement window (and the pin region) for this process. See
/// [`NO_PLACE`].
pub fn set_no_place_window() {
    NO_PLACE.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this process keeps the placement window: false once
/// [`set_no_place_window`] has run, and then nothing may be placed in it.
pub fn place_window() -> bool {
    !NO_PLACE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Lowest address the growing arena hands out: above the placement window
/// and the pin region (`gex_abi::arena_bottom`), or `MMAP_BOTTOM` for a
/// process without them.
pub fn arena_bottom() -> u64 {
    if place_window() {
        gex_abi::arena_bottom()
    } else {
        MMAP_BOTTOM
    }
}

static CONTENT_NAMES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Code named by its bytes so far in this process: how many mappings, and
/// how many bytes were hashed for them (`GEX_TIME_JIT`'s `named`).
pub static CONTENT_HASHED: [std::sync::atomic::AtomicU64; 2] = [const { std::sync::atomic::AtomicU64::new(0) }; 2];

/// Name code by its bytes from now on ([`MemoryMap::name_by_content`]).
pub fn set_content_names(on: bool) {
    CONTENT_NAMES.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether code is named by its bytes ([`set_content_names`]).
pub fn content_names() -> bool {
    CONTENT_NAMES.load(std::sync::atomic::Ordering::Relaxed)
}

/// One contiguous mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    /// A short label for `/proc/self/maps`.
    pub name: String,
    /// Where these bytes can be *rebuilt* from: the file, and the offset
    /// within it that `start` corresponds to. Only a mapping that has never
    /// been writable has one, because only that one can be reconstructed by
    /// re-reading.
    pub origin: Option<(String, u64)>,
    /// Where these bytes were *loaded* from, whatever happened afterwards.
    ///
    /// Lets two processes that map the same library at the same address agree
    /// the code is the same and share the translations for it. Separate from
    /// `origin`: `origin` asks "can this be rebuilt by re-reading the file"
    /// (no, for an image segment with a zeroed tail, and no once `mprotect`
    /// has touched it), which is a different question from whether the code is
    /// the same code.
    pub code: Option<(String, u64)>,
    /// How many times this mapping's code has been named by its bytes
    /// ([`MemoryMap::name_by_content`]); a new mapping starts from none.
    pub namings: u32,
    /// Made writable and executable at once since it was mapped (`mprotect`:
    /// a loader patching its own `.text` one write at a time). Its code
    /// may change again with no more than another such `mprotect`, so it
    /// stays [`MemoryMap::volatile_code`] once made executable only.
    pub patched: bool,
    /// The name `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)` gave an anonymous
    /// mapping, which `/proc/<pid>/maps` shows as `[anon:name]`.
    pub anon_name: Option<std::sync::Arc<str>>,
    /// For a mapping of a file (`mmap` of a descriptor): the offset in the
    /// file its start is at, which `/proc/<pid>/maps` shows and an unwinder
    /// finds an object's headers by. Kept whatever is written there since.
    pub file_off: Option<u64>,
    /// The file `/proc/<pid>/maps` names for a mapping a loader placed
    /// (the program's own segments and its interpreter's, whose `name` is
    /// `[image]`), with `file_off` its offset there
    /// ([`MemoryMap::show_file`]).
    pub shown: Option<std::sync::Arc<str>>,
    /// May never be made writable (Linux's `VM_MAYWRITE` clear): a shared
    /// mapping of a file not open for writing, or one its file keeps
    /// read-only (a BPF map's, selinuxfs's status page).
    pub never_write: bool,
    /// Anonymous and `MAP_SHARED`: its bytes are the shared memory behind
    /// it, which `madvise(MADV_DONTNEED)` does not empty (the pages come
    /// back with what they held), as it empties a private one.
    pub shared_anon: bool,
    /// True only for executable read-only segments placed into the interpreter
    /// region by the kernel's own loader (`insert_loaded`). Never set by guest
    /// `mmap` or `mprotect`.
    pub interp: bool,
}

impl Vma {
    /// Whether `next`, which starts where this ends, is the same mapping
    /// continued: the same protection and name, and its file offsets (if
    /// any) carrying on from this one's.
    fn joins(&self, next: &Vma) -> bool {
        let continues = |a: &Option<(String, u64)>, b: &Option<(String, u64)>| match (a, b) {
            (None, None) => true,
            (Some((x, o)), Some((y, p))) => x == y && o + (self.end - self.start) == *p,
            _ => false,
        };
        self.prot == next.prot
            && self.name == next.name
            && self.anon_name == next.anon_name
            && self.shown == next.shown
            && match (self.file_off, next.file_off) {
                (None, None) => true,
                (Some(a), Some(b)) => a + (self.end - self.start) == b,
                _ => false,
            }
            && self.patched == next.patched
            && self.never_write == next.never_write
            && self.shared_anon == next.shared_anon
            && self.interp == next.interp
            && continues(&self.origin, &next.origin)
            && continues(&self.code, &next.code)
    }

    /// A piece of this mapping, with the origin offset moved to match.
    fn slice(&self, start: u64, end: u64, prot: u32) -> Vma {
        Vma {
            start,
            end,
            prot,
            name: self.name.clone(),
            origin: self
                .origin
                .as_ref()
                .map(|(id, off)| (id.clone(), off + (start - self.start))),
            code: self
                .code
                .as_ref()
                .map(|(id, off)| (id.clone(), off + (start - self.start))),
            namings: self.namings,
            patched: self.patched,
            anon_name: self.anon_name.clone(),
            file_off: self.file_off.map(|o| o + (start - self.start)),
            shown: self.shown.clone(),
            never_write: self.never_write,
            shared_anon: self.shared_anon,
            interp: self.interp && (prot & prot::WRITE) == 0,
        }
    }
}

/// What a reader that does not own the map sees of it: each mapping's
/// range and protection, published after every change. A futex's "is the word mapped" asks this,
/// from any thread, with no lock shared with the map's writers.
///
/// A reader on a view one change old can see a mapping a concurrent
/// `munmap` has just removed, or miss one a concurrent `mmap` is adding:
/// the window Linux also has between a lookup and the access.
///
/// Not kept in the single-threaded page build (wasm32 without atomics),
/// which has no other reader and must not pay for one: there
/// [`MapView::mapped`] is never asked, and the host reads the map itself.
pub struct MapView {
    cur: gex_atomic::rcu::Published<Vec<(u64, u64, u32)>>,
}

/// Reader slots in a view's epoch array, as the descriptor table's
/// ([`crate::file::FD_READER_SLOTS`]): one per page Worker.
const VIEW_READER_SLOTS: usize = crate::file::FD_READER_SLOTS;

/// Whether this build keeps [`MapView`]s: every build but the
/// single-threaded page's.
pub const KEEPS_VIEWS: bool = !cfg!(all(target_family = "wasm", not(target_feature = "atomics")));

impl MapView {
    fn new(vmas: &[Vma]) -> MapView {
        MapView { cur: gex_atomic::rcu::Published::new(Self::ranges(vmas), VIEW_READER_SLOTS) }
    }

    fn ranges(vmas: &[Vma]) -> Vec<(u64, u64, u32)> {
        if !KEEPS_VIEWS {
            return Vec::new();
        }
        vmas.iter().map(|v| (v.start, v.end, v.prot)).collect()
    }

    /// Whether `[addr, addr + len)` lies inside one mapping, of any
    /// protection, as [`MemoryMap::vmas`] would say.
    pub fn mapped(&self, addr: u64, len: u64) -> bool {
        let end = addr.saturating_add(len);
        self.cur.read(crate::sync::me() as usize, |r| {
            let i = r.partition_point(|&(s, _, _)| s <= addr);
            r[..i].last().is_some_and(|&(_, e, _)| end <= e)
        })
    }

    /// The protection of the mapping holding `addr`, as
    /// [`MemoryMap::vma_at`] would say; `None` where nothing is mapped.
    pub fn prot_at(&self, addr: u64) -> Option<u32> {
        self.cur.read(crate::sync::me() as usize, |r| {
            let i = r.partition_point(|&(s, _, _)| s <= addr);
            r[..i].last().filter(|&&(_, e, _)| addr < e).map(|&(_, _, p)| p)
        })
    }
}

/// A map's view, which a copy of the map does not share: a forked child's
/// changes are its own.
struct ViewCell(std::sync::Arc<MapView>);

impl Clone for ViewCell {
    fn clone(&self) -> ViewCell {
        ViewCell(std::sync::Arc::new(MapView {
            cur: gex_atomic::rcu::Published::new(self.0.cur.read(crate::sync::me() as usize, |r| r.clone()), VIEW_READER_SLOTS),
        }))
    }
}

impl std::fmt::Debug for ViewCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MapView")
    }
}

/// A process's memory map behind its own lock, the process's mm lock: what a
/// mapping call changes and every
/// reader that needs more than the published view ([`MapView`]) looks at.
/// Held for a leaf computation only, never across a trap back to JS.
///
/// A copy is a copy of the map, as a fork's or a vfork child's is: its own
/// lock and its own view. [`Mm::shared`] is the same map, for a holder of
/// the process's state outside its kernel.
pub struct Mm {
    map: std::sync::Arc<crate::sync::Mutex<MemoryMap>>,
    /// The map's published view, the same one for the map's life (`renew`
    /// keeps it): read without the lock.
    view: std::sync::Arc<MapView>,
    /// The published list of its shared file mappings
    /// (`MapLog::shared_maps`), the same for the map's life: what a `read`
    /// or `write` without the lock looks at to stay coherent with them.
    shared: std::sync::Arc<crate::syscalls::SharedMapView>,
}

impl Mm {
    pub fn new(map: MemoryMap) -> Mm {
        let view = std::sync::Arc::clone(map.view());
        let shared = std::sync::Arc::clone(map.log.shared_maps.view());
        Mm { map: std::sync::Arc::new(crate::sync::Mutex::ranked(map, crate::sync::rank::MM)), view, shared }
    }

    /// The published shared file mappings ([`Mm::shared`]'s too).
    pub fn shared_maps(&self) -> &std::sync::Arc<crate::syscalls::SharedMapView> {
        &self.shared
    }

    pub fn lock(&self) -> crate::sync::MutexGuard<'_, MemoryMap> {
        self.map.lock()
    }

    /// The same map, not a copy.
    /// A handle that does not keep the map alive ([`WeakMm::upgrade`]).
    pub fn downgrade(&self) -> WeakMm {
        WeakMm { map: std::sync::Arc::downgrade(&self.map), view: std::sync::Arc::downgrade(&self.view), shared: std::sync::Arc::downgrade(&self.shared) }
    }

    pub fn shared(&self) -> Mm {
        Mm { map: std::sync::Arc::clone(&self.map), view: std::sync::Arc::clone(&self.view), shared: std::sync::Arc::clone(&self.shared) }
    }

    /// The map's published view.
    pub fn view(&self) -> &std::sync::Arc<MapView> {
        &self.view
    }

    /// An anonymous private mapping the host makes in the guest's space for
    /// itself (a provider's data, stack or code page), placed as a guest's
    /// `mmap(addr, ..)` with `extra` flags would be (`low`: as
    /// [`MemoryMap::mmap_low`]), and reading as zero, as a guest's does.
    /// Placement can hand back addresses an earlier mapping used (a Windows
    /// space's first fit, [`MemoryMap::set_mmap_top`]), whose bytes are
    /// still there.
    pub fn mmap_anon(&self, m: &mut crate::GuestMem<'_>, addr: u64, len: u64, prot_bits: u32, extra: u64, low: bool, name: &str) -> SysResult {
        let fl = flags::PRIVATE | flags::ANONYMOUS | extra;
        let (start, clean_before) = {
            let mut mm = self.lock();
            let mut clean_before = mm.clean_ranges().to_vec();
            let _ = mm.take_fresh();
            let start = if low {
                mm.mmap_low(addr, len, prot_bits, fl, name)?
            } else {
                mm.mmap(addr, len, prot_bits, fl, name)?
            };
            mm.absorb_fresh(start, len, &mut clean_before);
            (start, clean_before)
        };
        self.zero_new(m, start, len, prot_bits, clean_before)?;
        Ok(start)
    }

    /// Make the anonymous mapping just placed at `[start, start+len)` read
    /// as zero. Pages that already are stay untouched (and the host's pages
    /// wholly inside what is not are given back as fresh zeros), so a large
    /// reservation costs no memory, and ranges known to be zero
    /// ([`MemoryMap::clean_ranges`] before the mapping, `clean_before`, with
    /// any newly claimed arena span absorbed under the placement lock) are
    /// not even read.
    pub(crate) fn zero_new(
        &self,
        m: &mut crate::GuestMem<'_>,
        start: u64,
        len: u64,
        prot_bits: u32,
        clean_before: Vec<(u64, u64)>,
    ) -> Result<(), Errno> {
        let end = start + page_align_up(len);
        // What can be is given back to the host as fresh zero pages
        // ([`MemoryMap::discard_pages`]); the rest is zeroed here.
        for (a, b) in dirty_parts(&clean_before, start, end) {
            let (x, y) = self.lock().discard_pages(a, b);
            if x < y {
                m.zero_dirty(a, (x - a) as usize)?;
                m.zero_dirty(y, (b - y) as usize)?;
            } else {
                m.zero_dirty(a, (b - a) as usize)?;
            }
        }
        if prot_bits & prot::WRITE == 0 {
            self.lock().mark_clean(start, end);
        }
        Ok(())
    }

    /// Whether `other` is this same map (one [`Mm::shared`] the other).
    pub fn same(&self, other: &Mm) -> bool {
        std::sync::Arc::ptr_eq(&self.map, &other.map)
    }
}

/// [`Mm::downgrade`]: the same map while it lives.
pub struct WeakMm {
    map: std::sync::Weak<crate::sync::Mutex<MemoryMap>>,
    view: std::sync::Weak<MapView>,
    shared: std::sync::Weak<crate::syscalls::SharedMapView>,
}

impl WeakMm {
    pub fn upgrade(&self) -> Option<Mm> {
        Some(Mm { map: self.map.upgrade()?, view: self.view.upgrade()?, shared: self.shared.upgrade()? })
    }
}

impl Clone for Mm {
    fn clone(&self) -> Mm {
        let map = self.lock().clone();
        Mm::new(map)
    }
}

impl std::fmt::Debug for Mm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mm")
    }
}

/// What a host's `back` hook answers for a range it keeps as an island
/// (see `MemoryMap::grows_on_demand`).
pub const BACKED_ISLAND: u64 = u64::MAX;

/// A process's page protections as its table (`gex_abi::perm_table`) was
/// last written, for a process whose accesses are checked
/// (`gex_abi::access_checks`): what a change to the map has still to write
/// there is how the map differs from this.
#[derive(Debug, Default)]
pub struct Perms {
    /// Each mapped range and its [`gex_abi::perm`] bits as the table has
    /// them, in order, neighbours with the same bits as one.
    shown: Vec<(u64, u64, u8)>,
    /// The map's generation then; `None` when the table may not hold even
    /// that (a new program's memory may be the old one or a new one): every
    /// range it had or now has is to be written.
    at: Option<u64>,
}

impl Clone for Perms {
    /// A copy of the map is another memory's (a fork child's), whose table
    /// holds nothing yet: all of the map is to be written.
    fn clone(&self) -> Perms {
        Perms::default()
    }
}

impl Perms {
    /// The table's bytes for what has changed in `vmas`, the map at
    /// `generation`: each run's first page and its bytes. A page's own bits
    /// are its mapping's ([`gex_abi::perm::of_prot`]) where one covers all
    /// of it, else 0, and 0 below everything a guest maps; its byte is those
    /// with what it and the next page both allow above (so the page before
    /// a change is written too).
    fn writes(&mut self, vmas: &[Vma], holes: &[(u64, u64)], generation: u64) -> Vec<(u64, Vec<u8>)> {
        use gex_abi::{perm, PERM_PAGE, PERM_PAGE_SHIFT};
        if self.at == Some(generation) {
            return Vec::new();
        }
        let known = self.at.replace(generation).is_some();
        let mut now: Vec<(u64, u64, u8)> = Vec::with_capacity(vmas.len());
        let mut push = |s: u64, e: u64, bits: u8| match now.last_mut() {
            Some(last) if last.1 == s && last.2 == bits => last.1 = e,
            _ => now.push((s, e, bits)),
        };
        for v in vmas {
            let bits = perm::of_prot(v.prot);
            // A missing page (`userfaultfd`) is mapped and allows nothing,
            // so the program's touch is a fault the kernel answers.
            let mut at = v.start;
            for &(hs, he) in holes.iter().filter(|h| h.0 < v.end && h.1 > v.start) {
                let (hs, he) = (hs.max(v.start), he.min(v.end));
                if hs > at {
                    push(at, hs, bits);
                }
                push(hs, he, perm::MAPPED);
                at = he;
            }
            if at < v.end {
                push(at, v.end, bits);
            }
        }
        let dirty = if known {
            Self::differ(&self.shown, &now)
        } else {
            let mut all: Vec<(u64, u64)> = self.shown.iter().chain(&now).map(|&(s, e, _)| (s, e)).collect();
            all.sort_unstable();
            all
        };
        self.shown = now;
        let pages = gex_abi::perm_limit() >> PERM_PAGE_SHIFT;
        let floor = gex_abi::guest_floor() >> PERM_PAGE_SHIFT;
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for (s, e) in dirty {
            let (ps, pe) = ((s >> PERM_PAGE_SHIFT).saturating_sub(1), ((e + PERM_PAGE - 1) >> PERM_PAGE_SHIFT).min(pages));
            if ps >= pe {
                continue;
            }
            match runs.last_mut() {
                Some(last) if ps <= last.1 => last.1 = last.1.max(pe),
                _ => runs.push((ps, pe)),
            }
        }
        runs.into_iter()
            .map(|(ps, pe)| {
                // One page more, for the last page's next.
                let n = (pe - ps) as usize + 1;
                let mut own = vec![0u8; n];
                let (lo, hi) = (ps << PERM_PAGE_SHIFT, (pe + 1) << PERM_PAGE_SHIFT);
                let first = self.shown.partition_point(|r| r.1 <= lo);
                for &(s, e, bits) in self.shown[first..].iter().take_while(|r| r.0 < hi) {
                    // The pages the range covers all of.
                    let a = ((s + PERM_PAGE - 1) >> PERM_PAGE_SHIFT).max(ps).max(floor);
                    let b = (e >> PERM_PAGE_SHIFT).min(pe + 1).min(pages);
                    if a < b {
                        own[(a - ps) as usize..(b - ps) as usize].fill(bits);
                    }
                }
                let bytes = (0..n - 1).map(|i| own[i] | (own[i] & own[i + 1]) << perm::BOTH_SHIFT).collect();
                (ps, bytes)
            })
            .collect()
    }

    /// Where two lists of ranges and bits differ, in order. (Most of a map
    /// is the same from one change to the next: what the two lists share at
    /// either end is set aside first.)
    fn differ(old: &[(u64, u64, u8)], new: &[(u64, u64, u8)]) -> Vec<(u64, u64)> {
        let pre = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        let (old, new) = (&old[pre..], &new[pre..]);
        let suf = old.iter().rev().zip(new.iter().rev()).take_while(|(a, b)| a == b).count();
        let (old, new) = (&old[..old.len() - suf], &new[..new.len() - suf]);
        let at = |r: &[(u64, u64, u8)], a: u64| {
            let i = r.partition_point(|&(s, _, _)| s <= a);
            r[..i].last().filter(|&&(_, e, _)| a < e).map_or(0, |&(_, _, bits)| bits)
        };
        let mut pts: Vec<u64> = old.iter().chain(new).flat_map(|&(s, e, _)| [s, e]).collect();
        pts.sort_unstable();
        pts.dedup();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for w in pts.windows(2) {
            if at(old, w[0]) != at(new, w[0]) {
                match out.last_mut() {
                    Some(last) if last.1 == w[0] => last.1 = w[1],
                    _ => out.push((w[0], w[1])),
                }
            }
        }
        out
    }
}

/// The host's answer to how many bytes of `[start, end)` of a process's
/// memory it holds now (`None`: it cannot say), which Linux's resident
/// size counts: the pages touched, not the pages mapped. Without it every
/// accessible page counts, and a program that reserves much and uses
/// little (perfetto's `traced_probes`, which a watchdog of its own ends
/// past 32 MB) reads as large.
#[derive(Clone)]
pub struct Resident(pub std::sync::Arc<dyn Fn(u64, u64) -> Option<u64> + Send + Sync>);

impl std::fmt::Debug for Resident {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resident")
    }
}

/// The host's way to make two ranges of a process's memory one memory, as
/// a page cache makes two shared mappings of one file on Linux: `alias(dst,
/// src, len)` maps `src`'s pages at `dst` too, `unalias(start, len)` gives a
/// range pages of its own again, keeping what it holds. Both in units of
/// `page`, the host's page size, which may be larger than the guest's.
#[derive(Clone)]
pub struct HostAlias {
    pub page: u64,
    pub alias: std::sync::Arc<dyn Fn(u64, u64, u64) -> bool + Send + Sync>,
    pub unalias: std::sync::Arc<dyn Fn(u64, u64) -> bool + Send + Sync>,
}

/// The host's ways with whole pages of a process's memory, in units of
/// `page`, the host's page size: `discard(start, len)` gives a range back
/// as fresh zero pages (what `madvise(MADV_DONTNEED)` asks of an anonymous
/// range), `moves(dst, src, len)` moves a range's pages and leaves fresh
/// zeros behind (what `mremap` does), each without reading or writing a
/// byte. Not a fork's: its memory is another (`Clone` leaves it out, as the
/// host sets it again for each).
#[derive(Default)]
pub struct HostPages(Option<HostPagesFns>);

#[derive(Clone)]
struct HostPagesFns {
    page: u64,
    discard: std::sync::Arc<dyn Fn(u64, u64) -> bool + Send + Sync>,
    moves: std::sync::Arc<dyn Fn(u64, u64, u64) -> bool + Send + Sync>,
    /// A host file's pages at a range (start, length, descriptor, offset):
    /// a private file mapping taken from the file rather than read in.
    map_file: Option<std::sync::Arc<dyn Fn(u64, u64, i32, u64) -> bool + Send + Sync>>,
}

impl HostPages {
    pub fn new(page: u64, discard: std::sync::Arc<dyn Fn(u64, u64) -> bool + Send + Sync>, moves: std::sync::Arc<dyn Fn(u64, u64, u64) -> bool + Send + Sync>) -> HostPages {
        HostPages(Some(HostPagesFns { page, discard, moves, map_file: None }))
    }

    /// And private file mappings from the host file's own pages
    /// ([`MemoryMap::map_file_pages`]).
    pub fn with_map_file(mut self, f: std::sync::Arc<dyn Fn(u64, u64, i32, u64) -> bool + Send + Sync>) -> HostPages {
        if let Some(h) = &mut self.0 {
            h.map_file = Some(f);
        }
        self
    }
}

impl Clone for HostPages {
    fn clone(&self) -> HostPages {
        HostPages(None)
    }
}

impl std::fmt::Debug for HostPages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HostPages({:?})", self.0.as_ref().map(|h| h.page))
    }
}

/// What of a process's memory is one with something else ([`HostAlias`]):
/// both sides of each alias made, in host pages. A fork's copy has none
/// (its memory is a copy), and no hook until its host gives it one.
#[derive(Default)]
struct Aliases {
    host: Option<HostAlias>,
    ranges: Vec<(u64, u64)>,
    /// The same, as pairs: each range made one with another (its start,
    /// the other's, the length), for a snapshot to make them one again.
    pairs: Vec<(u64, u64, u64)>,
    /// Pairs a restore has yet to make one ([`MemoryMap::realias`]).
    pending: Vec<(u64, u64, u64)>,
}

impl Clone for Aliases {
    fn clone(&self) -> Aliases {
        Aliases::default()
    }
}

impl std::fmt::Debug for Aliases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Aliases({})", self.ranges.len())
    }
}

/// The process's address space.
/// The snapshot section of a memory map ([`MemoryMap::snap`]).
const SNAP_MAP: u32 = 0x4d41_5000;
/// The ranges of a map made one with another ([`Aliases::pairs`]).
const SNAP_ALIASES: u32 = 0x414c_4900;

#[derive(Debug, Clone)]
pub struct MemoryMap {
    vmas: Vec<Vma>,
    /// The protection table's state ([`Perms`]), for a process whose
    /// accesses are checked; `None` for any other.
    perms: Option<Perms>,
    /// What `userfaultfd` descriptors have registered, and which of those
    /// pages are missing ([`crate::uffd`]): a missing page is in the
    /// protection table as mapped with no access.
    uffd: crate::uffd::UffdState,
    /// The host's answer to how much of a range it holds in memory
    /// ([`Resident`]); `None` where it has not said, and every accessible
    /// page is counted as resident.
    resident: Option<Resident>,
    /// Ranges the host has made one with others ([`Self::alias_pages`]),
    /// given pages of their own again before they are unmapped or mapped
    /// over ([`Self::break_aliases`]).
    aliases: Aliases,
    /// The host's ways with whole pages ([`HostPages`]).
    pages: HostPages,
    /// Where the program's stack began at `execve` (`mm->start_stack`),
    /// which `/proc/<pid>/stat` gives; 0 until a host says.
    start_stack: u64,
    /// Where the argument and environment strings were put at `execve`
    /// (`mm->arg_start`, `arg_end`, `env_start`, `env_end`), which
    /// `/proc/<pid>/cmdline` reads; all 0 until a host says. Kept by a
    /// fork's copy; not in a snapshot (a restore makes the process as a
    /// fresh run of its program first, which puts them where they were).
    strings: [u64; 4],
    /// What readers that do not own the map see of it ([`MapView`]).
    view: ViewCell,
    brk_start: u64,
    brk_cur: u64,
    /// Next address the top-down allocator will try.
    mmap_next: u64,
    /// Where the top-down allocator starts over when the cursor runs out:
    /// the holes `munmap` left above it (MMAP_TOP, or `set_mmap_top`).
    mmap_ceiling: u64,
    /// Place by address-ordered first fit in two bands instead of the
    /// cursor (a process hosting Windows code, [`Self::set_mmap_top`]):
    /// see [`Self::place_banded`].
    banded: bool,
    /// How far up the arena has been claimed, and who to ask for more.
    ///
    /// A guest in a browser lives in a `WebAssembly.Memory` allocated up to its
    /// highest used address, one per process, so the arena is claimed as needed
    /// and the memory grown to match. `None` is the native case: everything is
    /// available already. `arena` is the spans handed out, in order; addresses
    /// only ever come from inside them, because the same growing region also
    /// feeds the runtime's own heap.
    arena: Vec<(u64, u64)>,
    take: Option<fn(u64) -> u64>,
    /// Make the host's memory reach an address, for a mapping the guest
    /// placed itself rather than one the arena handed out.
    ///
    /// Called with the mapping's `[start, end)`. It answers where the
    /// shared cursor stood before (`None` when the memory would not grow).
    /// The cursor only moves up, atomically, so the bytes between that and
    /// `end` are this map's alone, and are recorded as arena for later
    /// mappings to use. A host may instead leave the cursor where it is and
    /// answer [`BACKED_ISLAND`], keeping the range as an island its cursor
    /// steps over (32-bit Wine in the browser): backed, the guest's for mappings placed
    /// there, and never arena.
    back: Option<fn(u64, u64) -> Option<u64>>,
    /// Bumped by every change to the map. `/proc/self/maps` is derived from the
    /// tree; a counter lets a cached rendering be reused unchanged instead of
    /// reformatting on every read (measured half of an X server's time in
    /// `core::fmt` before this).
    generation: u64,
    /// An M64 process's high arena, `[IMAGE_ZONE64, LIMIT64)` less the M64
    /// tables (64-bit
    /// Wine's: [`Self::set_high_arena_down`]): non-executable mappings
    /// without a fixed address go there. `None` for every M32 process, whose
    /// map behaves exactly as it always has.
    high: Option<(u64, u64)>,
    /// The high arena is filled from its top down, not bottom-up.
    high_down: bool,
    /// The largest mapping an M32 map could not place for want of address
    /// space since [`Self::take_short`] last looked: 0 if none
    /// (`Kernel::note_short`).
    short: u64,
    /// Ranges known to hold only zero bytes, sorted and disjoint: memory that
    /// has not been mapped with contents or writable since it was zeroed (a
    /// fresh process's, a reservation the kernel zeroed). Empty means nothing
    /// is known, which is always safe.
    ///
    /// Lets an anonymous `mmap` skip zeroing what is zero already, and a
    /// `fork` skip copying it. 32-bit Wine reserves ~3 GiB of PROT_NONE
    /// address space at each process start and forks twice per child
    /// process: scanning and copying those reservations would cost seconds
    /// of every Windows process start.
    ///
    /// Trusts the protection: a page that is never writable is never written.
    /// gex does not fault every store to a non-writable page (a wasm32
    /// program's are not checked at all), so a program that writes one
    /// anyway -- which faults on Linux -- may see that page zeroed by a
    /// later `mmap` over it, or not copied into a forked child.
    clean: Vec<(u64, u64)>,
    /// The span the last [`Self::extend_arena`] took, until the caller asks
    /// ([`Self::take_fresh`]): memory nothing has been in, so zero.
    fresh: Option<(u64, u64)>,
    /// Ranges a mapping without a fixed address is never placed in
    /// ([`Self::keep_fixed_only`]), sorted and disjoint.
    fixed_only: Vec<(u64, u64)>,
    /// Writable memory the host mapped for native modules' own use (their
    /// data, heaps, stacks), in the order mapped ([`Self::note_host_data`]):
    /// Wine's ntdll makes a view of each (`gex.host_data`), so a program's
    /// statics are committed memory to it.
    host_data: Vec<(u64, u64)>,
    /// Of those, the ones still mapped: one an `unmap` covers whole is
    /// listed in `host_data` again the other way round, `(end, start)`,
    /// for Wine to drop its view of it.
    host_live: Vec<(u64, u64)>,
    /// The end of the span the cursor last handed this map (`extend_arena`):
    /// where a free tail is looked for. Not simply the highest span, which
    /// may be an island above the cursor (see `back`).
    take_end: u64,
    /// What the mapping calls leave for the host and for each other, under
    /// the same lock as the map they describe ([`MapLog`]).
    pub log: MapLog,
}

/// What a process's mapping calls note beside its map: kept with the map,
/// under the mm lock, so a mapping call needs
/// nothing else of its kernel and is made without the kernel lock.
///
/// A copy (a fork's, a vfork child's) starts empty: the parent's notes are
/// the parent's host's to act on. An exec or a restore keeps it, as it keeps
/// the view ([`MemoryMap::renew`]).
#[derive(Debug, Default)]
pub struct MapLog {
    /// The base the next anonymous reservation should get, and for what.
    ///
    /// `ld.so` does not map an object in one call. It opens the file, reads
    /// the header, reserves the whole span with an *anonymous* `PROT_NONE`
    /// mapping, and only then maps the segments into it with `MAP_FIXED`. The
    /// reservation is the one address gex chooses and the only one worth
    /// pinning -- and being anonymous it carries no file to key on. So the
    /// `openat` immediately before it is the signal, and this is what that
    /// signal sets.
    ///
    /// The predicate has to include `PROT_NONE`: a real trace of glibc's
    /// loader shows a 8 KiB `PROT_READ|WRITE` allocation of its own between
    /// the `fstat` and the reservation, so "the next anonymous mapping" would
    /// pin the wrong one.
    pub armed_pin: Option<(String, u64)>,
    /// Which object the next anonymous reservation is for (`Kernel::place`).
    ///
    /// The same signal [`Self::armed_pin`] uses and for the same reason: the
    /// reservation carries no file, so the `openat` before it is what names
    /// the object. Kept separate because a pin knows its address already and
    /// this one has to ask, and can only ask once the reservation says how
    /// long the object is.
    pub armed_place: Option<String>,
    /// Where each pinned object actually landed, for checking afterwards.
    ///
    /// A pin that silently does not take is the worst outcome available: the
    /// module is built for one address and the code runs at another, and the
    /// guest branches into whatever is there. Recorded so a mismatch can be
    /// reported rather than executed.
    pub pin_landed: Vec<(String, u64, u64)>,
    /// File mappings whose writes are meant to reach the file.
    pub shared_maps: crate::syscalls::SharedMaps,
    /// Executable mappings made since the host last looked.
    pub new_code: Vec<crate::syscalls::CodeMap>,
    /// Executable ranges *unmapped* since the host last looked.
    ///
    /// A translation is only valid while the code it was made from is still
    /// there. `dlclose` unmaps a library and a later `dlopen` maps a
    /// different one over the same addresses, and without this the guest
    /// branches into the previous library's translated code -- the dispatch
    /// slot still answers for the page. Nothing reports an error; the guest
    /// simply runs the wrong function. A long-running X server does exactly
    /// this every time its last client disconnects and it resets.
    pub retired_code: Vec<(u64, u64)>,
    /// Of [`Self::retired_code`], the ranges retired by being made writable
    /// while they stay executable (`mprotect` to read+write+execute: a
    /// loader patching its own `.text`, a hot patch). A host whose
    /// translations of code that is writable and executable check their
    /// bytes may keep those translations there; every other host treats
    /// these as retired, as they are.
    pub writable_code: Vec<(u64, u64)>,
    /// Ranges made executable again by `mprotect` (read+execute, no write):
    /// the function tier compares its units' pages there (a loader that lifted
    /// `.text` to fill an import table and put it back, `cgen::on_retire`).
    /// Unlike [`Self::retired_code`], nothing is forgotten: the write that
    /// could have changed the code was retired when the page became writable,
    /// and forgetting the dispatch pages here would drop the bridges of the
    /// units and native modules on them for good (a native Wine DLL's `ud2`
    /// stub would then run as code: SIGILL).
    pub recheck_code: Vec<(u64, u64)>,
}

impl Clone for MapLog {
    fn clone(&self) -> MapLog {
        // A fork's copy keeps only its shared file mappings: the child's
        // stores to them still belong in the file (its own copy of each
        // page's hash, so each process writes back what it changed).
        MapLog { shared_maps: self.shared_maps.fork_copy(), ..MapLog::default() }
    }
}

/// The parts of `[start, end)` outside `clean` (sorted, disjoint), in order:
/// [`MemoryMap::dirty_parts`], or the same against a copy taken before a
/// change.
pub fn dirty_parts(clean: &[(u64, u64)], start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut at = start;
    let first = clean.partition_point(|&(_, e)| e <= start);
    for &(s, e) in &clean[first..] {
        if s >= end {
            break;
        }
        if s > at {
            out.push((at, s));
        }
        at = at.max(e);
    }
    if at < end {
        out.push((at, end));
    }
    out
}

/// Bytes an M32 process asked for and could not be given for lack of address
/// space (not of memory): the run that sees it records the program for a
/// 64-bit memory next time. Zero until it happens.
/// Where this module's rare diagnostics go: stderr unless the host says
/// otherwise (a browser has none; its shim points this at the console).
static SAY: std::sync::OnceLock<fn(&str)> = std::sync::OnceLock::new();

pub fn set_say(f: fn(&str)) {
    let _ = SAY.set(f);
}

fn say(s: &str) {
    match SAY.get() {
        Some(f) => f(s),
        None => eprint!("{s}"),
    }
}

/// The smallest refused mapping [`MemoryMap::report_short`] explains (Wine
/// probes the top of its x86-64 user space with a 1 MiB one in every process).
const SHORT_REPORT_MIN: u64 = 4 << 20;

/// [`MemoryMap::place_banded`]: mappings from this size up are placed from
/// the top, smaller ones from the bottom.
const BAND_LARGE: u64 = 1 << 20;

/// [`MemoryMap::place_banded`]'s alignment for anonymous mappings of this
/// size or more: Windows' allocation granularity.
const BAND_ALIGN: u64 = 64 << 10;


/// A host's line for an M64 high arena that is full ([`MemoryMap::find_high`]).
static HIGH_ARENA_FULL_HOOK: std::sync::OnceLock<fn(u64, u64, u64)> = std::sync::OnceLock::new();

/// Have `f(lo, hi, len)` hear, once per process, that the high arena
/// `[lo, hi)` had no room for `len` bytes.
pub fn set_high_arena_full_hook(f: fn(u64, u64, u64)) {
    let _ = HIGH_ARENA_FULL_HOOK.set(f);
}

/// Current upper reach of the host's low-4G shim arena (`ARENA_NEXT`), so
/// low-4G hint fallbacks never pick an address already claimed by the shim.
static LOW_ARENA_CURSOR: std::sync::OnceLock<fn() -> u64> = std::sync::OnceLock::new();

pub fn set_low_arena_cursor(f: fn() -> u64) {
    let _ = LOW_ARENA_CURSOR.set(f);
}

fn low_arena_cursor() -> u64 {
    LOW_ARENA_CURSOR.get().map_or(0, |f| f())
}

fn arena_full(lo: u64, hi: u64, len: u64) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        if let Some(f) = HIGH_ARENA_FULL_HOOK.get() {
            f(lo, hi, len);
        }
    }
}

/// Whether `[start, end)` touches guest memory the runtime owns but no VMA
/// records, so `is_free` would call it free:
///
/// - below [`gex_abi::guest_floor`]: the thread contexts and the dispatch
///   directory, and an M32 process's protection table when it has one. A
///   guest mapping there wipes directory entries, and a hot block then
///   misses forever.
/// - `[STACK_TOP, MMAP_BOTTOM)`, the gap between the guest's stack and the
///   arena: in the browser the shim shares the guest's memory and keeps its
///   own stack and data there. Natively it is only unused, and refusing it
///   moves a guest's mapping elsewhere, which is harmless.
/// - in an M64 memory, `[DISPATCH_DIR64, HIGH_TABLES_END)`: its dense
///   directory and patched-page bits.
pub fn hits_runtime(start: u64, end: u64) -> bool {
    start < gex_abi::guest_floor()
        || (start < MMAP_BOTTOM && end > gex_abi::STACK_TOP)
        || (gex_abi::mem64() && start < gex_abi::HIGH_TABLES_END && end > gex_abi::DISPATCH_DIR64)
}

/// Where the runtime's range holding `at` ends ([`hits_runtime`]'s ranges,
/// less page zero, which nothing holds); `None` for an address in none.
fn runtime_end(at: u64) -> Option<u64> {
    if (gex_abi::RESERVED_BASE..gex_abi::guest_floor()).contains(&at) {
        Some(gex_abi::guest_floor())
    } else if (gex_abi::STACK_TOP..MMAP_BOTTOM).contains(&at) {
        Some(MMAP_BOTTOM)
    } else if gex_abi::mem64() && (gex_abi::DISPATCH_DIR64..gex_abi::HIGH_TABLES_END).contains(&at) {
        Some(gex_abi::HIGH_TABLES_END)
    } else {
        None
    }
}

pub fn page_align_up(v: u64) -> u64 {
    (v + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

pub fn page_align_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

/// On an M64 host, a brand-new guest memory starts all-zero across the entire
/// high arena (`[HIGH_ARENA_FLOOR64, DISPATCH_DIR64)` and `[HIGH_ARENA_BASE, LIMIT64)`),
/// excluding the runtime's M64 tables in `[DISPATCH_DIR64, HIGH_ARENA_BASE)`.
/// Recording these ranges clean from the start keeps `zero_new` and `fork`
/// from scanning untouched `PROT_NONE` reservations (e.g. 2 GiB CFI shadow or
/// 16 MiB per-thread shadow call stacks), which otherwise commits physical RAM
/// on macOS and populates gigabytes of kernel page tables on Linux.
fn initial_high_clean() -> Vec<(u64, u64)> {
    if !gex_abi::mem64() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2);
    if gex_abi::HIGH_ARENA_FLOOR64 < gex_abi::DISPATCH_DIR64 {
        out.push((gex_abi::HIGH_ARENA_FLOOR64, gex_abi::DISPATCH_DIR64));
    }
    if gex_abi::HIGH_ARENA_BASE < gex_abi::LIMIT64 {
        out.push((gex_abi::HIGH_ARENA_BASE, gex_abi::LIMIT64));
    }
    out
}

impl MemoryMap {
    pub fn new(brk_start: u64) -> MemoryMap {
        MemoryMap {
            vmas: Vec::new(),
            perms: gex_abi::access_checks().then(Perms::default),
            uffd: crate::uffd::UffdState::default(),
            resident: None,
            aliases: Aliases::default(),
            pages: HostPages::default(),
            start_stack: 0,
            strings: [0; 4],
            view: ViewCell(std::sync::Arc::new(MapView::new(&[]))),
            generation: 0,
            brk_start: page_align_up(brk_start),
            brk_cur: page_align_up(brk_start),
            mmap_next: MMAP_TOP,
            mmap_ceiling: MMAP_TOP,
            banded: false,
            arena: Vec::new(),
            take: None,
            back: None,
            // Every process of a host with a 64-bit guest memory has the
            // high arena. On AArch64 16 GiB (`HIGH_ARENA_DOWN64`), end the
            // arena at `DISPATCH_DIR64` so small mappings never exhaust the
            // 11 MiB slice above the tables needed by `std::alloc::System`.
            high: gex_abi::mem64().then_some((
                gex_abi::HIGH_ARENA_FLOOR64,
                if gex_abi::HIGH_ARENA_DOWN64 { gex_abi::DISPATCH_DIR64 } else { gex_abi::LIMIT64 },
            )),
            high_down: gex_abi::mem64() && gex_abi::HIGH_ARENA_DOWN64,
            short: 0,
            clean: initial_high_clean(),
            fresh: None,
            take_end: 0,
            fixed_only: Vec::new(),
            host_data: Vec::new(),
            host_live: Vec::new(),
            log: MapLog::default(),
        }
    }

    /// The largest mapping this M32 map refused for want of address space
    /// since the last call, cleared: 0 if none.
    pub fn take_short(&mut self) -> u64 {
        std::mem::take(&mut self.short)
    }

    /// The map written for a snapshot ([`crate::snap`]): its mappings and
    /// where its allocators stand. What is the host's (the protection
    /// table's state, the host's pages, the view, the placement hooks) is
    /// not written: a restore makes it again from the mappings. A map with
    /// what snapshots do not carry yet (userfaultfd ranges, two views of
    /// one memory, a host's data views) refuses. Its shared mappings are
    /// written apart, with the descriptions they name
    /// (`SharedMaps::snap`).
    pub fn snap(&self, w: &mut crate::snap::W) -> Result<(), crate::snap::Refused> {
        use crate::snap::Refused;
        if !self.uffd.regs.is_empty() || !self.uffd.missing.all().is_empty() {
            return Err(Refused::new("a memory map with userfaultfd ranges"));
        }
        if !self.host_data.is_empty() || !self.host_live.is_empty() {
            return Err(Refused::new("a memory map with the host's data views"));
        }
        if !self.log.new_code.is_empty() {
            return Err(Refused::new("a memory map with code the host has not taken yet"));
        }
        let ranges = |w: &mut crate::snap::W, rs: &[(u64, u64)]| {
            w.len_of(rs.len());
            for &(a, b) in rs {
                w.u64(a);
                w.u64(b);
            }
        };
        let text = |w: &mut crate::snap::W, s: Option<&str>| w.opt(s, |w, s| w.str(s));
        w.section(SNAP_MAP, 2, |w| {
            w.len_of(self.vmas.len());
            for v in &self.vmas {
                w.u64(v.start);
                w.u64(v.end);
                w.u32(v.prot);
                w.str(&v.name);
                w.opt(v.origin.as_ref(), |w, (p, o)| {
                    w.str(p);
                    w.u64(*o);
                });
                w.opt(v.code.as_ref(), |w, (p, o)| {
                    w.str(p);
                    w.u64(*o);
                });
                w.u32(v.namings);
                w.bool(v.patched);
                text(w, v.anon_name.as_deref());
                w.opt(v.file_off, |w, o| w.u64(o));
                text(w, v.shown.as_deref());
                w.bool(v.never_write);
                w.bool(v.shared_anon);
                w.bool(v.interp);
            }
            w.u64(self.start_stack);
            w.u64(self.brk_start);
            w.u64(self.brk_cur);
            w.u64(self.mmap_next);
            w.u64(self.mmap_ceiling);
            w.bool(self.banded);
            ranges(w, &self.arena);
            w.u64(self.generation);
            w.opt(self.high, |w, (a, b)| {
                w.u64(a);
                w.u64(b);
            });
            w.bool(self.high_down);
            w.u64(self.short);
            ranges(w, &self.clean);
            w.opt(self.fresh, |w, (a, b)| {
                w.u64(a);
                w.u64(b);
            });
            ranges(w, &self.fixed_only);
            w.u64(self.take_end);
            Ok(())
        })?;
        // Two views of one memory: which ranges are one with which, made
        // one again once the memory is back ([`MemoryMap::realias`]).
        w.section(SNAP_ALIASES, 1, |w| {
            w.len_of(self.aliases.pairs.len());
            for &(d, s, n) in &self.aliases.pairs {
                w.u64(d);
                w.u64(s);
                w.u64(n);
            }
            Ok(())
        })
    }

    /// This map as [`MemoryMap::snap`] wrote one: the same mappings and
    /// allocators, in this map's own view and with its own host hooks, and
    /// its protection table to be written again whole.
    pub fn unsnap(&mut self, r: &mut crate::snap::R<'_>) -> Result<(), crate::snap::Refused> {
        let (tag, ver, mut b) = r.section()?;
        if tag != SNAP_MAP {
            return Err(crate::snap::Refused::new(format!(
                "memory map: section {tag:#x} where {SNAP_MAP:#x} was expected"
            )));
        }
        if ver != 1 && ver != 2 {
            return Err(crate::snap::Refused::new(format!(
                "memory map: version {ver}, and this build reads versions 1..=2"
            )));
        }
        let ranges = |b: &mut crate::snap::R<'_>| -> Result<Vec<(u64, u64)>, crate::snap::Refused> {
            let n = b.len_of()?;
            (0..n).map(|_| Ok((b.u64()?, b.u64()?))).collect()
        };
        let text = |b: &mut crate::snap::R<'_>| -> Result<Option<std::sync::Arc<str>>, crate::snap::Refused> { b.opt(|b| b.str().map(std::sync::Arc::from)) };
        let n = b.len_of()?;
        let mut vmas = Vec::with_capacity(n);
        for _ in 0..n {
            let start = b.u64()?;
            let end = b.u64()?;
            let prot = b.u32()?;
            let name = b.str()?.to_string();
            let origin = b.opt(|b| Ok((b.str()?.to_string(), b.u64()?)))?;
            let code = b.opt(|b| Ok((b.str()?.to_string(), b.u64()?)))?;
            let namings = b.u32()?;
            let patched = b.bool()?;
            let anon_name = text(&mut b)?;
            let file_off = b.opt(|b| b.u64())?;
            let shown = text(&mut b)?;
            let never_write = b.bool()?;
            let shared_anon = b.bool()?;
            let interp = if ver >= 2 { b.bool()? } else { false };
            vmas.push(Vma {
                start,
                end,
                prot,
                name,
                origin,
                code,
                namings,
                patched,
                anon_name,
                file_off,
                shown,
                never_write,
                shared_anon,
                interp,
            });
        }
        let start_stack = b.u64()?;
        let brk_start = b.u64()?;
        self.renew(brk_start);
        self.vmas = vmas;
        self.start_stack = start_stack;
        self.brk_cur = b.u64()?;
        self.mmap_next = b.u64()?;
        self.mmap_ceiling = b.u64()?;
        self.banded = b.bool()?;
        self.arena = ranges(&mut b)?;
        // Past the snapshot's: a reader of the old generation sees a change.
        self.generation = b.u64()?.wrapping_add(1);
        self.high = b.opt(|b| Ok((b.u64()?, b.u64()?)))?;
        self.high_down = b.bool()?;
        self.short = b.u64()?;
        self.clean = ranges(&mut b)?;
        self.fresh = b.opt(|b| Ok((b.u64()?, b.u64()?)))?;
        self.fixed_only = ranges(&mut b)?;
        self.take_end = b.u64()?;
        b.end("memory map")?;
        // Which ranges were one, made one again once the memory is back.
        let mut a = r.expect(SNAP_ALIASES, 1, "two views of one memory")?;
        let n = a.len_of()?;
        self.aliases.pending = (0..n).map(|_| Ok((a.u64()?, a.u64()?, a.u64()?))).collect::<Result<_, crate::snap::Refused>>()?;
        self.publish();
        Ok(())
    }

    /// Start again with an empty map (an exec, a snapshot's restore): the
    /// same [`MapView`], which readers without the kernel lock already hold
    /// (a new map would leave them reading the old program's).
    pub fn renew(&mut self, brk_start: u64) {
        let mut fresh = MemoryMap::new(brk_start);
        std::mem::swap(&mut fresh.view, &mut self.view);
        std::mem::swap(&mut fresh.log, &mut self.log);
        // The log goes on (the host has still to retire the old code), but
        // not the old image's shared mappings: exec wrote them back already.
        fresh.log.shared_maps.clear();
        // The protection table goes on too: it holds the old program's
        // mappings, to be cleared.
        fresh.perms = self.perms.take();
        if let Some(p) = &mut fresh.perms {
            p.at = None;
        }
        // The same memory: the host's answer for it holds, and so do its
        // ways of giving pages back and mapping them twice (a restore's
        // map is renewed after the host set them).
        fresh.resident = self.resident.take();
        fresh.pages = std::mem::take(&mut self.pages);
        fresh.aliases.host = self.aliases.host.take();
        // Keep only the high-arena ranges that were ALREADY known clean before
        // exec: `do_exec` does not zero old high-arena mappings, so anything
        // previously dirty stays dirty while untouched reservations stay clean.
        fresh.clean.clear();
        if gex_abi::mem64() {
            for &(lo, hi) in &[
                (gex_abi::HIGH_ARENA_FLOOR64, gex_abi::DISPATCH_DIR64),
                (gex_abi::HIGH_ARENA_BASE, gex_abi::LIMIT64),
            ] {
                for &(a, b) in &self.clean {
                    let s = a.max(lo);
                    let e = b.min(hi);
                    if s < e {
                        fresh.clean.push((s, e));
                    }
                }
            }
        }
        *self = fresh;
        self.publish();
    }

    /// What the protection table (`gex_abi::perm_table`) is to be written
    /// with since it last was: each run's first page and its bytes. Nothing
    /// for a map that keeps none, or that has not changed.
    pub fn take_perm_writes(&mut self) -> Vec<(u64, Vec<u8>)> {
        match &mut self.perms {
            Some(p) => p.writes(&self.vmas, self.uffd.missing.all(), self.generation),
            None => Vec::new(),
        }
    }

    /// The map's `userfaultfd` state.
    pub fn uffd(&self) -> &crate::uffd::UffdState {
        &self.uffd
    }

    pub fn uffd_mut(&mut self) -> &mut crate::uffd::UffdState {
        &mut self.uffd
    }

    /// The `userfaultfd` state changed what the protection table is to say.
    pub fn uffd_changed(&mut self) {
        self.generation += 1;
        self.publish();
    }

    /// Whether the page of `at` is missing: registered with a
    /// `userfaultfd` and nothing in it since it was emptied
    /// ([`crate::uffd`]).
    pub fn uffd_missing(&self, at: u64) -> bool {
        self.uffd.missing.contains(at)
    }

    /// `[start, end)` was emptied (`MADV_DONTNEED`, the source of a
    /// `MREMAP_DONTUNMAP`): its registered pages are missing now.
    pub fn uffd_emptied(&mut self, start: u64, end: u64) {
        if self.uffd.emptied(page_align_down(start), page_align_up(end)) {
            self.uffd_changed();
        }
    }

    /// The parts of `[start, end)` that are mapped, for `UFFDIO_REGISTER`
    /// and `UFFDIO_UNREGISTER`: `EINVAL` when none is, or one is not an
    /// anonymous private mapping (`vma_can_userfault`: missing mode takes
    /// anonymous memory, shmem and hugetlbfs, and gex has the first).
    pub fn anon_parts(&self, start: u64, end: u64) -> Result<Vec<(u64, u64)>, Errno> {
        let mut parts = Vec::new();
        for v in self.vmas.iter().filter(|v| v.start < end && v.end > start) {
            if v.origin.is_some() || v.file_off.is_some() || v.shown.is_some() {
                return Err(Errno::EINVAL);
            }
            parts.push((v.start.max(start), v.end.min(end)));
        }
        if parts.is_empty() {
            return Err(Errno::EINVAL);
        }
        Ok(parts)
    }

    /// Whether this map keeps a protection table.
    pub fn keeps_perms(&self) -> bool {
        self.perms.is_some()
    }

    /// Say which file the mappings in `[start, end)` are of, and that
    /// `start` is `off` into it, for `/proc/<pid>/maps`: a segment a loader
    /// built in place, which no `mmap` of the file made. An unwinder finds
    /// the program and its interpreter there by name and offset, as it
    /// finds a library.
    pub fn show_file(&mut self, start: u64, end: u64, path: &str, off: u64) {
        let (lo, hi) = (page_align_down(start), page_align_up(end));
        let base = off.saturating_sub(start - lo);
        let path: std::sync::Arc<str> = path.into();
        for v in self.vmas.iter_mut().filter(|v| v.start >= lo && v.end <= hi) {
            v.shown = Some(path.clone());
            v.file_off = Some(base + (v.start - lo));
        }
        self.generation += 1;
        self.publish();
    }

    /// Where `execve` put the argument and environment strings
    /// ([`Self::strings`]).
    pub fn set_strings(&mut self, strings: [u64; 4]) {
        self.strings = strings;
    }

    /// `arg_start`, `arg_end`, `env_start`, `env_end`.
    pub fn strings(&self) -> [u64; 4] {
        self.strings
    }

    /// The stack pointer the program started with ([`Self::start_stack`]).
    pub fn set_start_stack(&mut self, sp: u64) {
        self.start_stack = sp;
    }

    /// Where the program's stack began, as `/proc/<pid>/stat`'s
    /// `startstack` has it. bionic finds the main thread's stack by this
    /// address, looked up in `/proc/self/maps`.
    pub fn start_stack(&self) -> u64 {
        self.start_stack
    }

    /// Record that `[start, end)` holds only zeros (the caller just zeroed it,
    /// or the memory is new) and is not writable.
    pub fn mark_clean(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.mark_dirty(start, end);
        let at = self.clean.partition_point(|&(s, _)| s < start);
        self.clean.insert(at, (start, end));
        // Coalesce with touching neighbours.
        if at + 1 < self.clean.len() && self.clean[at + 1].0 == end {
            self.clean[at].1 = self.clean.remove(at + 1).1;
        }
        if at > 0 && self.clean[at - 1].1 == start {
            self.clean[at - 1].1 = self.clean.remove(at).1;
        }
    }

    /// Forget that anything in `[start, end)` is known to be zero: it was
    /// mapped with contents or made writable.
    pub fn mark_dirty(&mut self, start: u64, end: u64) {
        if start >= end || self.clean.is_empty() {
            return;
        }
        let lo = self.clean.partition_point(|&(_, e)| e <= start);
        let hi = self.clean.partition_point(|&(s, _)| s < end);
        if lo >= hi {
            return;
        }
        let mut keep = Vec::with_capacity(2);
        let (first, last) = (self.clean[lo], self.clean[hi - 1]);
        if first.0 < start {
            keep.push((first.0, start));
        }
        if last.1 > end {
            keep.push((end, last.1));
        }
        self.clean.splice(lo..hi, keep);
    }

    /// The parts of `[start, end)` not known to be zero, in order.
    pub fn dirty_parts(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        dirty_parts(&self.clean, start, end)
    }

    /// Note `[start, end)` as memory the host mapped for a native module
    /// (see `host_data`).
    pub fn note_host_data(&mut self, start: u64, end: u64) {
        if end > start {
            self.host_data.push((start, end));
            self.host_live.push((start, end));
        }
    }

    /// The host's native-module memory, in the order mapped (see `host_data`),
    /// and after each range unmapped since, that range as `(end, start)`
    /// (a thread's `dlopen` TLS chunks, at its end): Wine's view of it goes
    /// too, or an address gex hands out there again is taken for part of it
    /// (a section's first view: `gex_section_alias` in Wine's virtual.c).
    pub fn host_data(&self) -> &[(u64, u64)] {
        &self.host_data
    }

    /// The ranges known to hold only zeros (see `clean`).
    pub fn clean_ranges(&self) -> &[(u64, u64)] {
        &self.clean
    }

    /// Give this process a 64-bit memory's high arena, filled bottom-up:
    /// the browser grows the memory to the highest address used, so low and
    /// dense is cheap.
    pub fn set_high_arena(&mut self, lo: u64, hi: u64) {
        self.high = Some((lo, hi));
        self.high_down = false;
    }

    /// As [`Self::set_high_arena`], filled from the top down: 64-bit Wine's,
    /// `[4 GiB, top)`, in a memory already as long as its top, where
    /// executables sit at their own low bases (0x100000000, 0x140000000), so
    /// data reaches them last.
    pub fn set_high_arena_down(&mut self, lo: u64, hi: u64) {
        self.high = Some((lo, hi));
        self.high_down = true;
    }

    /// The highest address a mapping may end at, exclusive.
    pub(crate) fn limit(&self) -> u64 {
        self.high.map_or(GUEST_LIMIT, |(_, hi)| hi)
    }

    /// First fit in the high arena, bottom-up or top-down
    /// ([`Self::set_high_arena_down`]), never over the M64 tables. Full, it
    /// says so once ([`set_high_arena_full_hook`]): data then goes below
    /// 4 GiB, and an image whose base the data has taken relocates (or, with
    /// no relocations, fails to load), as on Windows.
    fn find_high(&self, len: u64) -> Option<u64> {
        self.find_high_with_prot(len, 0, false)
    }

    fn find_high_with_prot(&self, len: u64, prot: u32, is_anon: bool) -> Option<u64> {
        let (lo, hi) = self.high?;
        let tables = |a: u64| gex_abi::mem64() && a < gex_abi::HIGH_TABLES_END && a + len > gex_abi::DISPATCH_DIR64;
        // On AArch64 16 GiB builds (`HIGH_ARENA_DOWN64`), pack a 1..=2 GiB
        // `PROT_NONE` anonymous reservation (such as bionic's 2 GiB CFI shadow)
        // into `[HIGH_ARENA_FLOOR64, IMAGE_ZONE64)` (`[2 GiB, 4 GiB)`) first,
        // leaving `[0, 2 GiB)` completely clear for the shim heap and ART's
        // boot image at `0x7000_0000`, and preserving the full `11.97 GiB`
        // contiguous band `[4 GiB, DISPATCH_DIR64)` for Scudo (8.25 GiB) +
        // ART LinearAlloc + shadow map.
        if self.high_down
            && gex_abi::HIGH_ARENA_DOWN64
            && is_anon
            && prot == prot::NONE
            && len >= (1 << 30)
            && len <= (2 << 30)
            && lo + len <= gex_abi::IMAGE_ZONE64
        {
            let mut candidate = lo;
            while candidate + len <= gex_abi::IMAGE_ZONE64 {
                if tables(candidate) {
                    candidate = gex_abi::HIGH_TABLES_END;
                    continue;
                }
                match self.vmas.iter().filter(|v| v.start < candidate + len && v.end > candidate).map(|v| v.end).max() {
                    Some(end) => candidate = page_align_up(end),
                    None => return Some(candidate),
                }
            }
        }
        let found = if self.high_down {
            let mut candidate = hi;
            loop {
                if candidate < lo + len {
                    break None;
                }
                let start = page_align_down(candidate - len);
                if tables(start) {
                    candidate = gex_abi::DISPATCH_DIR64;
                    continue;
                }
                match self.vmas.iter().filter(|v| v.start < start + len && v.end > start).map(|v| v.start).min() {
                    Some(below) => candidate = below,
                    None => break Some(start),
                }
            }
        } else {
            let mut candidate = lo;
            loop {
                if candidate + len > hi {
                    break None;
                }
                if tables(candidate) {
                    candidate = gex_abi::HIGH_TABLES_END;
                    continue;
                }
                match self.vmas.iter().filter(|v| v.start < candidate + len && v.end > candidate).map(|v| v.end).max() {
                    Some(end) => candidate = page_align_up(end),
                    None => break Some(candidate),
                }
            }
        };
        if found.is_none() {
            arena_full(lo, hi, len);
        }
        found
    }

    /// How many times the map has changed. Two equal readings mean the VMA
    /// tree is byte-for-byte the same, so anything derived from it still
    /// holds.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The mapping holding `addr`, if any.
    pub fn vma_at(&self, addr: u64) -> Option<&Vma> {
        // Sorted by start and disjoint: the last one starting at or below.
        let i = self.vmas.partition_point(|v| v.start <= addr);
        self.vmas[..i].last().filter(|v| addr < v.end)
    }

    pub fn vmas(&self) -> &[Vma] {
        &self.vmas
    }

    /// What a branch of an AArch64 program to `pc` comes to when `pc` cannot
    /// be run, as the signal and what its frame says: SIGBUS for an address
    /// that is no multiple of four (a PC alignment fault, taken before
    /// the address is looked at); SIGSEGV with `SEGV_MAPERR` where nothing
    /// is mapped, and with `SEGV_ACCERR` where the page may not be run
    /// (`do_page_fault`, for an instruction abort). `None` for an address
    /// in a mapping that may be run.
    pub fn exec_fault(&self, pc: u64) -> Option<(u32, crate::signal::Fault)> {
        use crate::signal::{sig, Fault, SEGV_ACCERR, SEGV_MAPERR};
        if pc % 4 != 0 {
            return Some((sig::SIGBUS, Fault::pc_alignment()));
        }
        match self.vma_at(pc).filter(|_| pc >= gex_abi::guest_floor()) {
            None => Some((sig::SIGSEGV, Fault::instruction_abort(SEGV_MAPERR, false))),
            Some(v) if v.prot & prot::EXEC == 0 => Some((sig::SIGSEGV, Fault::instruction_abort(SEGV_ACCERR, v.prot & 7 != 0))),
            Some(_) => None,
        }
    }

    /// Where code can change with nothing to say so, so that x86-64 blocks
    /// translated there carry a guard of their bytes (`Block::guard`):
    /// executable mappings that are writable (a JIT's), and the executable
    /// parts of shared mappings of a file open for writing. Those are
    /// written through another view: Wine gives a section's second view the
    /// first one's address (a wasm memory cannot show one page at two), so
    /// a JIT's read+write view of its read+execute code is the same pages,
    /// and its writes there come with no `mprotect` to retire what was
    /// translated (.NET's W^X). And code made writable and executable at
    /// once before ([`Vma::patched`]), executable only now: a loader that
    /// patches its `.text` one write at a time runs the code doing it there
    /// between the writes, and its translations there are kept across the
    /// next `mprotect` only if they check their bytes.
    pub fn volatile_code(&self) -> Vec<(u64, u64)> {
        let shared: Vec<(u64, u64)> = self.log.shared_maps.iter().filter(|s| s.file.writable).map(|s| (s.start, s.start + s.len)).collect();
        let mut out = Vec::new();
        for v in self.vmas.iter().filter(|v| v.prot & prot::EXEC != 0) {
            if v.prot & prot::WRITE != 0 || v.patched {
                out.push((v.start, v.end));
                continue;
            }
            for &(a, b) in &shared {
                let (lo, hi) = (a.max(v.start), b.min(v.end));
                if lo < hi {
                    out.push((lo, hi));
                }
            }
        }
        out
    }

    /// The map as readers that do not own it see it ([`MapView`]): the same
    /// view for the map's whole life, republished as it changes.
    pub fn view(&self) -> &std::sync::Arc<MapView> {
        &self.view.0
    }

    /// Publish the map as it stands to its [`MapView`].
    fn publish(&self) {
        if KEEPS_VIEWS {
            let ranges = MapView::ranges(&self.vmas);
            self.view.0.cur.write(|_| (Some(ranges), ()));
        }
    }

    /// Hand out arena addresses bottom-up, for a host whose memory must be
    /// allocated up to whatever it hands out.
    pub fn grows_on_demand(&mut self, take: fn(u64) -> u64, back: fn(u64, u64) -> Option<u64>) {
        self.take = Some(take);
        self.back = Some(back);
        self.arena.clear();
        self.take_end = 0;
    }

    /// Take `[lo, hi)` as this map's own arena: the host has backed it and
    /// handed it to the process (the browser's Windows address space),
    /// so mappings land in it, fixed or not, without asking the host again.
    pub fn adopt_arena(&mut self, lo: u64, hi: u64) {
        if lo >= hi {
            return;
        }
        self.arena.push((lo, hi));
        self.arena.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.arena.len());
        for (a, b) in std::mem::take(&mut self.arena) {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        self.arena = merged;
    }

    /// Never place a mapping that names no address in `[lo, hi)`: it is
    /// for mappings placed there (Wine's exe slot and pinned-DLL band). If
    /// a fixed mapping there made it arena, its holes would take anonymous
    /// mappings bottom-up, and a DLL mapped later would find its pin taken.
    pub fn keep_fixed_only(&mut self, lo: u64, hi: u64) {
        if lo >= hi || self.fixed_only.iter().any(|&(a, b)| a <= lo && hi <= b) {
            return;
        }
        self.fixed_only.push((lo, hi));
        self.fixed_only.sort_unstable();
    }

    /// The highest `len` free bytes in `[lo, hi)`, page-aligned, inside
    /// this map's arena and clear of every mapping and of the fixed-only
    /// ranges: for a mapping that has to be in a window of its own (mapped
    /// there then with `MAP_FIXED_NOREPLACE`).
    pub fn find_free_down(&self, lo: u64, hi: u64, len: u64) -> Option<u64> {
        for &(a, b) in self.arena.iter().rev() {
            let (a, b) = (a.max(lo), b.min(hi));
            let mut candidate = b;
            while candidate >= a + len {
                let start = page_align_down(candidate - len);
                if start < a {
                    break;
                }
                let mapped = self.vmas.iter().filter(|v| v.start < start + len && v.end > start).map(|v| v.start);
                let fixed = self.fixed_only.iter().filter(|&&(x, y)| x < start + len && y > start).map(|&(x, _)| x);
                match mapped.chain(fixed).min() {
                    Some(below) => candidate = below,
                    None => return Some(start),
                }
            }
        }
        None
    }

    /// The arena spans this map has been handed (sorted, disjoint).
    pub fn arena_spans(&self) -> &[(u64, u64)] {
        &self.arena
    }

    /// Give this map arena that is backed already and holds nothing anyone
    /// uses: an `execve`'s dead address space (the old image's mappings, and a
    /// forked child's inherited copy of its parent's). Without it the new
    /// program's mappings all go above the old ones, and a program exec'd from
    /// a fork of a large parent (node's child_process: a 1.3 GiB parent) ran
    /// against the 2 GiB ceiling at twice the time. Nothing here is known to be
    /// zero, so an anonymous `mmap` zeroes what it hands out of these, page by
    /// page, as it would any reused hole.
    pub fn donate_arena(&mut self, spans: &[(u64, u64)]) {
        for &(lo, hi) in spans {
            let (lo, hi) = (page_align_up(lo), page_align_down(hi));
            if lo >= hi {
                continue;
            }
            self.mark_dirty(lo, hi);
            let at = self.arena.partition_point(|&(s, _)| s < lo);
            // Disjoint from what is there already, or not given at all.
            if at > 0 && self.arena[at - 1].1 > lo {
                continue;
            }
            if at < self.arena.len() && self.arena[at].0 < hi {
                continue;
            }
            self.arena.insert(at, (lo, hi));
            if at + 1 < self.arena.len() && self.arena[at + 1].0 == hi {
                self.arena[at].1 = self.arena.remove(at + 1).1;
            }
            if at > 0 && self.arena[at - 1].1 == lo {
                self.arena[at - 1].1 = self.arena.remove(at).1;
            }
        }
    }

    /// The address one past the highest byte in use, which is how much memory
    /// a process actually needs.
    pub fn high_water(&self) -> u64 {
        self.vmas
            .iter()
            .map(|v| v.end)
            .chain(std::iter::once(self.brk_cur))
            .max()
            .unwrap_or(MMAP_BOTTOM)
    }

    /// Whether `[start, end)` lies in this map's own spans of the arena. The
    /// spans are sorted and disjoint (the cursor only climbs).
    fn in_arena(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        for &(lo, hi) in &self.arena {
            if hi <= at {
                continue;
            }
            if lo > at {
                return false;
            }
            at = hi;
            if at >= end {
                return true;
            }
        }
        at >= end
    }

    /// Make `[start, end)` this process's to map, for a mapping at an address
    /// the guest chose (MAP_FIXED, an honoured hint, an mremap growing in
    /// place): backed, and not memory the runtime holds.
    ///
    /// Natively everything is. In the browser the arena above
    /// [`gex_abi::ARENA_BOTTOM`] is shared with the shim's own heap through
    /// one cursor, so a range there must lie in this map's spans, or above
    /// the cursor, which `back` then moves past it. Below `ARENA_BOTTOM` is
    /// the guest's fixed layout and the placement window, which the heap
    /// never takes from. A range the heap has a span in is ENOMEM: honouring
    /// it put a guest mapping over the shim's heap, and a program whose
    /// malloc passed mmap hints (musl built by zig) trapped in the shim after
    /// a hundred or so large allocations.
    fn claim(&mut self, start: u64, end: u64) -> Result<(), Errno> {
        if self.take.is_none() {
            return Ok(());
        }
        let floor = arena_bottom();
        let ours = |m: &Self| end <= floor || m.in_arena(start.max(floor), end);
        if ours(self) {
            // Below the floor the memory may still need growing (the
            // placement window lies above what a process starts with).
            if end <= floor {
                if let Some(back) = self.back {
                    back(start, end).ok_or(Errno::ENOMEM)?;
                }
            }
            return Ok(());
        }
        // In an M64 memory's high arena (a fixed mapping or a hint there,
        // an image at its base, code or data): backed as the arena's own
        // mappings are, the memory grown over it, and never the low arena's
        // cursor.
        if let (Some((lo, hi)), Some(back)) = (self.high, self.back) {
            if start >= lo && end <= hi {
                back(start, end).ok_or(Errno::ENOMEM)?;
                return Ok(());
            }
        }
        let low_max = if gex_abi::mem64() { gex_abi::DISPATCH_DIR64 } else { MMAP_TOP };
        let Some(back) = self.back.filter(|_| end <= low_max) else {
            return Err(Errno::ENOMEM);
        };
        let Some(prev) = back(start, end) else {
            return Err(Errno::ENOMEM);
        };
        // An island's range (Wine's pinned DLL band, in the browser): backed
        // and the guest's, but never this map's arena. Adopted, an image's
        // slot would go to the next bottom-up mapping once the image was
        // unmapped, and the image, loaded again, would relocate and miss its
        // unit.
        if prev == BACKED_ISLAND {
            return Ok(());
        }
        // What the cursor stepped over is backed now and nobody else's:
        // arena, so the next mapping lands in it rather than growing the
        // memory again. Without this a MAP_FIXED high up (a pinned library,
        // a thread stack placed by hint) stranded everything between the old
        // cursor and itself.
        let prev = prev.max(floor);
        if prev < end {
            // Sorted, not pushed: an island lies above spans taken later.
            self.adopt_arena(prev, end);
        }
        if ours(self) {
            Ok(())
        } else {
            Err(Errno::ENOMEM)
        }
    }

    /// Say once what fills the address space below [`MMAP_TOP`] when a
    /// large mapping is refused for want of space (Wine's x86-64 user space
    /// is 4 GiB to it, and it asks above 2 GiB only once nothing below
    /// fits). Totals by kind, the biggest mappings and names, the free holes
    /// and the arena, so the program's own working set and a leak in gex can
    /// be told apart from the log.
    fn report_short(&self, addr: u64, len: u64) {
        use std::sync::atomic::{AtomicBool, Ordering};
        static DONE: AtomicBool = AtomicBool::new(false);
        if DONE.swap(true, Ordering::Relaxed) {
            return;
        }
        let mib = |b: u64| b as f64 / 1048576.0;
        let low: Vec<&Vma> = self.vmas.iter().filter(|v| v.start < MMAP_TOP).collect();
        let size = |v: &Vma| v.end.min(MMAP_TOP) - v.start;
        let (mut file, mut none, mut anon) = (0u64, 0u64, 0u64);
        let mut by_name: std::collections::BTreeMap<String, (u64, u32)> = Default::default();
        for v in &low {
            let n = size(v);
            if v.prot == prot::NONE {
                none += n;
            } else if v.name.starts_with('/') {
                file += n;
            } else {
                anon += n;
            }
            let key = format!("{} {}", if v.prot == prot::NONE { "---" } else { "rw?" }, if v.name.is_empty() { "[anon]" } else { &v.name });
            let e = by_name.entry(key).or_default();
            e.0 += n;
            e.1 += 1;
        }
        let mut holes = Vec::new();
        let mut at = MMAP_BOTTOM;
        for v in &low {
            if v.end <= MMAP_BOTTOM {
                continue;
            }
            if v.start > at {
                holes.push(v.start - at);
            }
            at = at.max(v.end);
        }
        if MMAP_TOP > at {
            holes.push(MMAP_TOP - at);
        }
        holes.sort_unstable_by(|a, b| b.cmp(a));
        let arena: u64 = self.arena.iter().map(|&(a, b)| b.min(MMAP_TOP).saturating_sub(a)).sum();
        let mut s = format!(
            "[gex] address space: {:.1} MiB at {addr:#x} refused (ENOMEM); below {:#x} {} mappings: files {:.1} MiB, \
             anonymous {:.1} MiB, PROT_NONE reservations {:.1} MiB; this process's arena {:.1} MiB of {:.1} MiB \
             ({:#x}-{:#x}; the rest is the runtime's heap or other processes'); holes in {:#x}-{:#x}: {:.1} MiB in {}, \
             largest {:.1} MiB\n",
            mib(len),
            MMAP_TOP,
            low.len(),
            mib(file),
            mib(anon),
            mib(none),
            mib(arena),
            mib(MMAP_TOP - arena_bottom()),
            arena_bottom(),
            MMAP_TOP,
            MMAP_BOTTOM,
            MMAP_TOP,
            mib(holes.iter().sum()),
            holes.len(),
            mib(holes.first().copied().unwrap_or(0)),
        );
        let mut names: Vec<_> = by_name.into_iter().collect();
        names.sort_unstable_by(|a, b| b.1 .0.cmp(&a.1 .0));
        for (n, (b, c)) in names.iter().take(16) {
            s.push_str(&format!("[gex] address space:   {:8.1} MiB in {c:5} {n}\n", mib(*b)));
        }
        let mut big = low.clone();
        big.sort_unstable_by_key(|v| std::cmp::Reverse(size(v)));
        for v in big.iter().take(12) {
            s.push_str(&format!("[gex] address space:   {:08x}-{:08x} {:8.1} MiB prot {} {}\n", v.start, v.end, mib(size(v)), v.prot, v.name));
        }
        say(&s);
    }

    /// How much of the top of the arena is free: the bytes between the highest
    /// mapping and the end of the highest span. A fresh claim continues from
    /// here so the tail the last user gave back is spent first.
    fn free_tail(&self) -> u64 {
        let Some(&(lo, hi)) = self.arena.iter().find(|s| s.1 == self.take_end) else {
            return 0;
        };
        let top = self
            .vmas
            .iter()
            .filter(|v| v.end > lo && v.start < hi)
            .map(|v| v.end)
            .max()
            .unwrap_or(lo);
        hi.saturating_sub(top.max(lo))
    }

    /// Claim `len` more bytes of arena, growing the memory behind it.
    fn extend_arena(&mut self, len: u64) -> Result<u64, Errno> {
        let Some(take) = self.take else {
            return Err(Errno::ENOMEM);
        };
        // A chunk at a time, so a guest that maps a page at a time does not
        // ask the host to grow its memory once per page.
        const CHUNK: u64 = 8 * 1024 * 1024;
        let need = page_align_up(len);
        // Carry on from the free tail instead of above it: glibc's `new_heap`
        // frees most of a `HEAP_MAX_SIZE` back and then asks for more, so
        // claiming a full `len` above the tail strands it every time. `apt-get
        // update` hit the 2 GiB ceiling this way.
        let tail = self.free_tail();
        // Subtracting the free tail lets a small heap grow carry on from it
        // instead of stranding it (glibc's `new_heap` free-and-remap, which hit
        // the 2 GiB ceiling otherwise). But that reuse only actually happens in
        // the *adjacent* branch below, where the span starts `tail` bytes before
        // `start`. For a mapping larger than a CHUNK the reduced `want` is what
        // gets taken and recorded, and if the take lands non-adjacent (the
        // shared cursor moved) the tail is never reused and the span is short by
        // `tail` -- a 107 MiB libLLVM mmap then hands back an address whose last
        // `tail` bytes were never backed, faulting OOB in Mesa's DRI screen init
        // (no GLX fbconfigs) and crashing glxinfo outright. Small grows floor to
        // CHUNK >= need and are backed regardless, so only shrink `want` for
        // them; back a large mapping in full.
        let want = if need > CHUNK {
            need
        } else {
            need.saturating_sub(tail).max(CHUNK)
        };
        let start = take(want);
        if start == 0 {
            if self.high.is_none() {
                self.short = self.short.max(len);
            }
            return Err(Errno::ENOMEM);
        }
        // Join to the span below when adjacent rather than recording a second
        // box: the take-cursor only goes up, so consecutive claims are really
        // one region, but the free-hole search runs within a single span and
        // would miss a hole straddling a boundary -- glibc's ordinary heap
        // pattern, which reached the 2 GiB ceiling and aborted.
        let take_end = self.take_end;
        if let Some(last) = self.arena.iter_mut().find(|s| s.1 == start && start == take_end) {
            last.1 = start + want;
            self.take_end = start + want;
            self.fresh = Some((start, start + want));
            // An island may begin right where this span now ends.
            self.adopt_arena(start, start + want);
            return Ok(start - tail);
        }
        // Record the span and hand back its start. A single `take` is one
        // contiguous claim whatever the cursor does. Never add a second `take`
        // to top up the tail `want` was shortened by: the arena cursor is
        // shared between a process's threads, so another thread's claim can
        // land between the two takes, and the span recorded here would then
        // cover memory that claim owns.
        // The common mapping (a pthread stack is 8 MiB == CHUNK, so `want` is
        // floored to CHUNK >= need) is fully backed by the one take above; the
        // only under-backed case is a mapping larger than a CHUNK that followed
        // a freed tail, which is rare and predates this code -- fix that in the
        // mmap path if it ever bites, not with a second racing take.
        self.adopt_arena(start, start + want);
        self.take_end = start + want;
        self.fresh = Some((start, start + want));
        Ok(start)
    }

    /// Absorb the fresh arena span claimed by the placement of `[start, start+len)`
    /// into `clean_before`, and mark any unused tail `[end.max(fs), fe)` clean
    /// while the map lock is still held so no concurrent mapping can race into
    /// the tail before it is marked clean.
    pub(crate) fn absorb_fresh(&mut self, start: u64, len: u64, clean_before: &mut Vec<(u64, u64)>) {
        if let Some((fs, fe)) = self.take_fresh() {
            let end = start + page_align_up(len);
            let at = clean_before.partition_point(|&(s, _)| s < fs);
            clean_before.insert(at, (fs, fe));
            if end < fe {
                self.mark_clean(end.max(fs), fe);
            }
        }
    }

    /// The span of arena the last mapping had to claim, which nothing has
    /// been in yet (`arena_take` hands out memory past everything the
    /// process used, and a recycled memory comes zeroed): zero without
    /// looking. Cleared by asking.
    pub fn take_fresh(&mut self) -> Option<(u64, u64)> {
        self.fresh.take()
    }

    pub fn brk_current(&self) -> u64 {
        self.brk_cur
    }

    /// Record a mapping made outside the allocator, such as an ELF segment or
    /// the initial stack.
    pub fn insert(&mut self, start: u64, end: u64, prot: u32, name: &str) {
        self.generation += 1;
        self.insert_from(start, end, prot, name, None);
    }

    /// Record a region exactly as another process had it, for `fork`: keep the
    /// parent's name and code identity so the child can still find the code in
    /// the shared store instead of re-translating from cold. No `origin`: that
    /// is a claim about a mapping this process made, not one to inherit.
    pub fn adopt(&mut self, start: u64, end: u64, prot: u32, name: &str, code: Option<(String, u64)>) {
        let r = self.adopt_unpublished(start, end, prot, name, code);
        self.publish();
        r
    }

    /// [`Self::adopt`] before it is published.
    fn adopt_unpublished(&mut self, start: u64, end: u64, prot: u32, name: &str, code: Option<(String, u64)>) {
        self.generation += 1;
        self.mark_dirty(page_align_down(start), page_align_up(end));
        self.vmas.push(Vma {
            start: page_align_down(start),
            end: page_align_up(end),
            prot,
            name: name.to_string(),
            origin: None,
            code,
            namings: 0,
            patched: false,
            anon_name: None,
            file_off: None,
            shown: None,
            never_write: false,
            shared_anon: false,
            interp: false,
        });
        self.vmas.sort_by_key(|v| v.start);
    }

    /// As [`Self::insert`], for bytes a loader placed: the file and offset name
    /// the *code*, but the mapping cannot be rebuilt by re-reading so it gets no
    /// `origin`. This is how an ELF segment arrives -- its `mem_size` runs past
    /// the file into a zeroed tail, yet its executable bytes are exactly a range
    /// of the file.
    pub fn insert_loaded(
        &mut self,
        start: u64,
        end: u64,
        prot: u32,
        name: &str,
        code: Option<(String, u64)>,
    ) {
        self.insert_from(start, end, prot, name, code);
        if let Some(v) = self.vmas.iter_mut().find(|v| v.start == page_align_down(start)) {
            v.origin = None;
            v.interp = false;
        }
    }

    /// As [`Self::insert_loaded`], specifically for segments placed from the
    /// program's ELF interpreter (`PT_INTERP`). Marks read-only executable
    /// interpreter text with `v.interp = true` so loader-only entropy seeding
    /// cannot be reached by guest mappings or non-interpreter executables.
    pub fn insert_loaded_interp(
        &mut self,
        start: u64,
        end: u64,
        prot: u32,
        name: &str,
        code: Option<(String, u64)>,
    ) {
        let is_interp = (prot & prot::EXEC) != 0
            && (prot & prot::WRITE) == 0
            && code.as_ref().is_some_and(|(id, _)| !id.starts_with(CONTENT_ID));
        self.insert_from(start, end, prot, name, code);
        if let Some(v) = self.vmas.iter_mut().find(|v| v.start == page_align_down(start)) {
            v.origin = None;
            v.interp = is_interp;
        }
    }

    /// [`Self::insert_from`] for `mmap`: a mapping of a file also keeps the
    /// file offset of its start, for `/proc/<pid>/maps`.
    fn insert_mapped(&mut self, start: u64, end: u64, prot: u32, name: &str, origin: Option<(String, u64)>) {
        let off = origin.as_ref().map(|&(_, off)| off);
        self.insert_from(start, end, prot, name, origin);
        let aligned = page_align_down(start);
        if let (Some(off), Some(v)) = (off, self.vmas.iter_mut().find(|v| v.start == aligned)) {
            v.file_off = Some(off.saturating_sub(start - aligned));
        }
    }

    /// As [`Self::insert`], recording where the bytes came from.
    pub fn insert_from(&mut self, start: u64, end: u64, prot: u32, name: &str, origin: Option<(String, u64)>) {
        let r = self.insert_from_unpublished(start, end, prot, name, origin);
        self.publish();
        r
    }

    /// [`Self::insert_from`] before it is published.
    fn insert_from_unpublished(
        &mut self,
        start: u64,
        end: u64,
        prot: u32,
        name: &str,
        origin: Option<(String, u64)>,
    ) {
        self.generation += 1;
        let aligned = page_align_down(start);
        // Whatever it will hold is the caller's to write; an anonymous
        // mapping the kernel zeroed is marked clean again after.
        self.mark_dirty(aligned, page_align_up(end));
        // The offset moves with the start: rounding down to a page boundary
        // walks backwards into the file by the same amount.
        let code = origin.map(|(id, off)| (id, off.saturating_sub(start - aligned)));
        // `origin` is only for a mapping that has *never* been writable. `ld.so`
        // maps a library's data segment RW from the file, so libc's GOT would
        // otherwise claim to be reconstructable by re-reading the very bytes the
        // linker overwrites. `code` is the different, surviving claim: where the
        // bytes were loaded, whatever happened after.
        let origin = if prot & prot::WRITE != 0 { None } else { code.clone() };
        self.vmas.push(Vma {
            start: aligned,
            end: page_align_up(end),
            prot,
            name: name.to_string(),
            code,
            origin,
            namings: 0,
            patched: false,
            anon_name: None,
            file_off: None,
            shown: None,
            never_write: false,
            shared_anon: false,
            interp: false,
        });
        // Sorted already but for the one just pushed: move it into place.
        let at = self.vmas[..self.vmas.len() - 1].partition_point(|v| v.start < aligned);
        let v = self.vmas.pop().expect("just pushed");
        self.vmas.insert(at, v);
        self.merge_adjacent();
    }

    /// Fold touching anonymous mappings with the same permissions and name
    /// into one, as Linux does. A program that reserves address space a
    /// chunk at a time otherwise leaves thousands of VMAs, which every
    /// placement scans and `/proc/self/maps` lists line by line (Wine
    /// re-parses that file with `sscanf`). Only mappings with no `code` or
    /// `origin` qualify: those identities are keyed on the exact span.
    fn merge_adjacent(&mut self) {
        let mut i = 0;
        while i + 1 < self.vmas.len() {
            if !self.merge_at(i) {
                i += 1;
            }
        }
    }

    /// Fold mapping `i + 1` into mapping `i` if they qualify
    /// ([`Self::merge_adjacent`]). Returns whether it did.
    fn merge_at(&mut self, i: usize) -> bool {
        let (Some(a), Some(b)) = (self.vmas.get(i), self.vmas.get(i + 1)) else { return false };
        if a.end == b.start
            && a.prot == b.prot
            && a.name == b.name
            && a.code.is_none()
            && b.code.is_none()
            && a.origin.is_none()
            && b.origin.is_none()
        {
            self.vmas[i].end = self.vmas[i + 1].end;
            self.vmas.remove(i + 1);
            return true;
        }
        false
    }

    /// `brk(0)` reports the break; `brk(addr)` moves it and returns the new
    /// value. Linux returns the *current* break on failure rather than an
    /// error, which is what libc's allocator probes for.
    ///
    /// The second return value is the range the break just grew over, which
    /// the caller must zero. See [`Self::brk`]'s note on why that is not
    /// optional.
    pub fn brk_grow(&mut self, addr: u64) -> (u64, Option<(u64, u64)>) {
        self.generation += 1;
        if addr == 0 {
            return (self.brk_cur, None);
        }
        let new = page_align_up(addr);
        if new < self.brk_start || new >= gex_abi::BRK_TOP {
            return (self.brk_cur, None);
        }
        let grew = (new > self.brk_cur).then_some((self.brk_cur, new));
        if let Some((from, to)) = grew {
            // Linux will not grow the break into an existing mapping: it
            // leaves the break where it was and returns it, and libc's
            // allocator falls back to mmap. Without this the break grows
            // straight over an mmap and a heap object aliases whatever was
            // mapped there (Wine reserves address space just above the heap).
            // The heap's own records are not in the way: a shrink leaves the
            // pages above the break recorded, and growing back over them is
            // what the break is for.
            if self.vmas.iter().any(|v| v.start < to && v.end > from && v.name != "[heap]") {
                return (self.brk_cur, None);
            }
            self.insert(from, to, prot::READ | prot::WRITE, "[heap]");
        }
        self.brk_cur = new;
        (addr, grew)
    }

    /// Move the break without zeroing what it exposed. Only for callers with no
    /// guest memory to hand (tests); a syscall must use [`Self::brk_grow`] and
    /// zero the range, because glibc's `calloc` skips its own memset for fresh
    /// `sbrk` memory and relies on Linux's zero guarantee.
    pub fn brk(&mut self, addr: u64) -> u64 {
        self.generation += 1;
        self.brk_grow(addr).0
    }

    /// Hand out no mapping above `top` unless asked for there (a process
    /// hosting Windows code: Windows keeps 0x7ffe0000 for
    /// KUSER_SHARED_DATA and the top of user space for itself).
    /// Such a process's mappings are also placed in bands
    /// ([`Self::place_banded`]).
    pub fn set_mmap_top(&mut self, top: u64) {
        self.mmap_next = self.mmap_next.min(page_align_down(top));
        self.mmap_ceiling = self.mmap_ceiling.min(page_align_down(top));
        self.banded = true;
    }

    /// Find and reserve a free range of `len` bytes. Top-down from [`MMAP_TOP`],
    /// matching Linux, so the heap and mappings grow apart.
    pub fn mmap(&mut self, addr: u64, len: u64, prot: u32, flags: u64, name: &str) -> SysResult {
        self.generation += 1;
        self.mmap_from(addr, len, prot, flags, name, None)
    }

    /// [`Self::mmap`] below the high arena whatever the protection: a
    /// mapping that will hold code (the dynamic loader's object reservation).
    pub fn mmap_low(&mut self, addr: u64, len: u64, prot: u32, flags: u64, name: &str) -> SysResult {
        let high = self.high.take();
        let r = self.mmap(addr, len, prot, flags, name);
        self.high = high;
        r
    }

    /// As [`Self::mmap`], recording the file and offset the bytes came from.
    pub fn mmap_from(&mut self, addr: u64, len: u64, prot: u32, flags: u64, name: &str, origin: Option<(String, u64)>) -> SysResult {
        if flags & flags::FIXED != 0 && addr.is_multiple_of(PAGE_SIZE) {
            self.break_aliases(addr, addr.saturating_add(page_align_up(len)));
        }
        let mut r = self.mmap_from_unpublished(addr, len, prot, flags, name, origin.clone());
        // A file's mapping is kept low because it is usually an object's,
        // and an object's text is mapped inside it. One with no room below
        // that is not executable is data all the same (a font, a table: ICU's
        // is 30 MiB), and goes where data goes in a 64-bit memory.
        if r == Err(Errno::ENOMEM) && origin.is_some() && prot & prot::EXEC == 0 && flags & (flags::FIXED | flags::FIXED_NOREPLACE) == 0 && len != 0 {
            let len = page_align_up(len);
            if let Some(start) = self.find_high(len) {
                if self.back.is_none_or(|back| back(start, start + len).is_some()) {
                    self.insert_mapped(start, start + len, prot, name, origin);
                    r = Ok(start);
                }
            }
        }
        if r == Err(Errno::ENOMEM) && len >= SHORT_REPORT_MIN {
            self.report_short(addr, len);
        }
        self.publish();
        r
    }

    /// [`Self::mmap_from`] before it is published.
    fn mmap_from_unpublished(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u64,
        name: &str,
        origin: Option<(String, u64)>,
    ) -> SysResult {
        self.generation += 1;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = page_align_up(len);

        if flags & (flags::FIXED | flags::FIXED_NOREPLACE) != 0 {
            if !addr.is_multiple_of(PAGE_SIZE) {
                return Err(Errno::EINVAL);
            }
            let end = addr.checked_add(len).ok_or(Errno::ENOMEM)?;
            if end > self.limit() {
                return Err(Errno::ENOMEM);
            }
            // `MAP_FIXED_NOREPLACE` (which wins over `MAP_FIXED`, as on
            // Linux) fails over any existing mapping, a PROT_NONE
            // reservation included: a program that probes for free address
            // space with it (Wine does, for every thread's stack) must not be
            // told that a taken range is free. The runtime's own regions
            // count as taken.
            if flags & flags::FIXED_NOREPLACE != 0 && (!self.is_free(addr, end) || hits_runtime(addr, end)) {
                return Err(Errno::EEXIST);
            }
            // A plain `MAP_FIXED` replaces the guest's mappings, never the
            // runtime's.
            if hits_runtime(addr, end) {
                return Err(Errno::ENOMEM);
            }
            // MAP_FIXED replaces whatever was there.
            self.claim(addr, end)?;
            self.unmap(addr, len)?;
            self.insert_mapped(addr, end, prot, name, origin);
            return Ok(addr);
        }

        // An address hint is honoured when the range happens to be free, and
        // is not the runtime's.
        if addr != 0 && addr.is_multiple_of(PAGE_SIZE) {
            let end = addr.saturating_add(len);
            if end <= self.limit()
                && self.is_free(addr, end)
                && !hits_runtime(addr, end)
                && self.claim(addr, end).is_ok()
            {
                self.insert_mapped(addr, end, prot, name, origin);
                return Ok(addr);
            }
            // In AArch64 mem64, when a hint below 4 GiB is refused (because it
            // touches runtime memory, the shim heap, or a packed reservation in
            // `[2 GiB, 4 GiB)`), search top-down inside the free low-4GB window
            // before falling through to the >= 4 GiB high arena so ART avoids
            // page-by-page rescans in `MemMap::MapInternal`.
            let low_hi = if gex_abi::HIGH_ARENA_DOWN64 {
                gex_abi::HIGH_ARENA_FLOOR64
            } else {
                gex_abi::GUEST_MEM_BYTES
            }
            .min(self.limit());
            let low_lo = page_align_up(if gex_abi::HIGH_ARENA_DOWN64 {
                gex_abi::MMAP_BOTTOM.max(low_arena_cursor())
            } else {
                gex_abi::MMAP_TOP.max(low_arena_cursor())
            });
            if !gex_abi::X86 && gex_abi::mem64() && addr < gex_abi::GUEST_MEM_BYTES && low_lo < low_hi {
                if let Some(low) = self.last_fit_aligned(low_lo, low_hi, len, PAGE_SIZE) {
                    if !hits_runtime(low, low + len) && self.claim(low, low + len).is_ok() {
                        self.insert_mapped(low, low + len, prot, name, origin);
                        return Ok(low);
                    }
                }
            }
            self.say_hint_refused(addr, end, name);
        }

        // Anonymous data in an M64 process goes to the high arena; code
        // stays below MMAP_TOP, where the dispatch directory reaches. A file
        // mapping stays low whatever its protection: ld.so reserves a whole
        // library read-only and then maps its text executable inside it.
        // An AArch64 process in an M64 memory, whose dispatch directory
        // covers all of it, has everything placed high as Linux places it
        // (`mmap_base` near the top): the low addresses stay free for what
        // asks for them by hint, as ART's boot image at 0x70000000 does,
        // which libraries and files filling down from MMAP_TOP had taken.
        let all_high = !gex_abi::X86 && gex_abi::mem64();
        if all_high || (prot & prot::EXEC == 0 && origin.is_none()) {
            if let Some(start) = self.find_high_with_prot(len, prot, origin.is_none()) {
                if let Some(back) = self.back {
                    back(start, start + len).ok_or(Errno::ENOMEM)?;
                }
                self.insert_mapped(start, start + len, prot, name, origin);
                return Ok(start);
            }
        }

        // Bottom-up when the host's memory grows with the arena, so the highest
        // address in use stays low: a `munmap` hole is reused before the arena
        // -- and the memory behind it -- gets bigger.
        if self.take.is_some() {
            let found = self.arena.iter().find_map(|&(lo, hi)| self.first_fit(lo, hi, len));
            if let Some(candidate) = found {
                self.insert_mapped(candidate, candidate + len, prot, name, origin);
                return Ok(candidate);
            }
            let start = self.extend_arena(len)?;
            self.insert_mapped(start, start + len, prot, name, origin);
            return Ok(start);
        }

        if self.banded {
            let Some(start) = self.place_banded(len, origin.is_none()) else {
                if self.high.is_none() {
                    self.short = self.short.max(len);
                }
                return Err(Errno::ENOMEM);
            };
            self.insert_mapped(start, start + len, prot, name, origin);
            return Ok(start);
        }

        let mut candidate = self.mmap_next;
        // The cursor only moves down; once it runs out, one more pass from
        // the top finds what `munmap` freed above it (Linux searches the whole
        // gap list each time: a program that maps and frees 1 GiB buffers in
        // turn, as expat's tests do, must get the second one).
        let mut wrapped = self.mmap_next >= self.mmap_ceiling;
        loop {
            if !wrapped && (candidate < len || candidate - len < MMAP_BOTTOM) {
                wrapped = true;
                candidate = self.mmap_ceiling;
                continue;
            }
            if candidate < len || candidate - len < MMAP_BOTTOM {
                if self.high.is_none() {
                    self.short = self.short.max(len);
                }
                return Err(Errno::ENOMEM);
            }
            let start = page_align_down(candidate - len);
            if let Some(&(a, _)) = self.fixed_only.iter().find(|&&(a, b)| start < b && a < start + len) {
                candidate = a;
                continue;
            }
            if self.is_free(start, start + len) {
                self.mmap_next = start;
                self.insert_mapped(start, start + len, prot, name, origin);
                return Ok(start);
            }
            // Skip below the mapping that got in the way.
            match self
                .vmas
                .iter()
                .rev()
                .find(|v| v.start < start + len && v.end > start)
            {
                Some(v) => candidate = v.start,
                None => return Err(Errno::ENOMEM),
            }
        }
    }

    /// Grow or shrink an existing mapping. Returns the new base -- the old one
    /// when extended in place, a fresh range otherwise; the caller moves the
    /// bytes. musl's `realloc` calls this for mmap-backed buffers, so `ENOSYS`
    /// would make it copy on every growth.
    pub fn mremap(&mut self, addr: u64, old_len: u64, new_len: u64, may_move: bool) -> Result<(u64, bool), Errno> {
        // (moved, the bytes are copied: a copy of its own)
        self.break_aliases(addr, addr.saturating_add(page_align_up(old_len.max(new_len))));
        let r = self.mremap_unpublished(addr, old_len, new_len, may_move);
        self.publish();
        r
    }

    /// `mremap` with `MREMAP_FIXED` (`mremap_to`, mm/mremap.c): the mapping
    /// at `[addr, addr + old_len)` becomes the one at `new_addr`, `new_len`
    /// long, over whatever was mapped there. The two ranges may not
    /// overlap. The old range is unmapped, unless `keep_old`
    /// (`MREMAP_DONTUNMAP`) leaves it mapped and empty. The caller moves
    /// the bytes, before this.
    pub fn mremap_to(&mut self, addr: u64, old_len: u64, new_len: u64, new_addr: u64, keep_old: bool) -> Result<u64, Errno> {
        self.break_aliases(addr, addr.saturating_add(page_align_up(old_len)));
        self.break_aliases(new_addr, new_addr.saturating_add(page_align_up(new_len)));
        let r = self.mremap_to_unpublished(addr, old_len, new_len, new_addr, keep_old);
        self.publish();
        r
    }

    fn mremap_to_unpublished(&mut self, addr: u64, old_len: u64, new_len: u64, new_addr: u64, keep_old: bool) -> Result<u64, Errno> {
        self.generation += 1;
        if !addr.is_multiple_of(PAGE_SIZE) || !new_addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let (old_len, new_len) = (page_align_up(old_len), page_align_up(new_len));
        let limit = self.limit();
        if new_len == 0 || new_len > limit || new_addr > limit - new_len {
            return Err(Errno::EINVAL);
        }
        if addr + old_len > new_addr && new_addr + new_len > addr {
            return Err(Errno::EINVAL);
        }
        // The whole range has to be one mapping, as Linux requires.
        let Some(v) = self.vmas.iter().find(|v| v.start <= addr && v.end >= addr + old_len).cloned() else {
            return Err(Errno::EFAULT);
        };
        let moved = v.slice(addr, addr + old_len.min(new_len), v.prot);
        self.mmap(new_addr, new_len, v.prot, flags::FIXED | flags::PRIVATE | flags::ANONYMOUS, &v.name)?;
        for n in self.vmas.iter_mut().filter(|n| n.start >= new_addr && n.end <= new_addr + new_len) {
            n.anon_name = moved.anon_name.clone();
            n.file_off = moved.file_off.map(|o| o + (n.start - new_addr));
        }
        if keep_old {
            return Ok(new_addr);
        }
        self.unmap(addr, old_len)?;
        Ok(new_addr)
    }

    /// [`Self::mremap`] before it is published.
    fn mremap_unpublished(
        &mut self,
        addr: u64,
        old_len: u64,
        new_len: u64,
        may_move: bool,
    ) -> Result<(u64, bool), Errno> {
        self.generation += 1;
        if !addr.is_multiple_of(PAGE_SIZE) || old_len == 0 || new_len == 0 {
            return Err(Errno::EINVAL);
        }
        let old_len = page_align_up(old_len);
        let new_len = page_align_up(new_len);
        // The whole range has to be one mapping, as Linux requires.
        let Some(v) = self
            .vmas
            .iter()
            .find(|v| v.start <= addr && v.end >= addr + old_len)
            .cloned()
        else {
            return Err(Errno::EFAULT);
        };
        if new_len <= old_len {
            if new_len < old_len {
                self.unmap(addr + new_len, old_len - new_len)?;
            }
            return Ok((addr, false));
        }
        let grown = addr + new_len;
        if grown <= self.limit()
            && self.is_free(addr + old_len, grown)
            && !hits_runtime(addr + old_len, grown)
            && self.claim(addr + old_len, grown).is_ok()
        {
            self.insert(addr + old_len, grown, v.prot, &v.name);
            return Ok((addr, false));
        }
        if !may_move {
            return Err(Errno::ENOMEM);
        }
        let dst = self.mmap(0, new_len, v.prot, 0, &v.name)?;
        self.unmap(addr, old_len)?;
        Ok((dst, true))
    }

    /// `GEX_MMAP_HINTS=1`: why a hint was not honoured, with the first
    /// mapping in its way, on standard error.
    fn say_hint_refused(&self, addr: u64, end: u64, name: &str) {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if !*ON.get_or_init(|| std::env::var_os("GEX_MMAP_HINTS").is_some_and(|v| v == "1")) {
            return;
        }
        let i = self.vmas.partition_point(|v| v.end <= addr);
        let why = if end > self.limit() {
            format!("past the limit {:#x}", self.limit())
        } else if hits_runtime(addr, end) {
            "the runtime's range".to_string()
        } else if let Some(v) = self.vmas.get(i).filter(|v| v.start < end) {
            format!("taken by {:#x}-{:#x} {:?}", v.start, v.end, v.name)
        } else {
            "not claimable".to_string()
        };
        eprintln!("[gex] mmap hint {addr:#x}-{end:#x} ({name}) not honoured: {why}");
    }

    fn is_free(&self, start: u64, end: u64) -> bool {
        // `vmas` is sorted and non-overlapping, so the ends are sorted too:
        // the first mapping ending above `start` is the only one to check.
        let i = self.vmas.partition_point(|v| v.end <= start);
        self.vmas.get(i).is_none_or(|v| v.start >= end)
    }

    #[cfg(test)]
    fn is_free_slow(&self, start: u64, end: u64) -> bool {
        !self.vmas.iter().any(|v| v.start < end && v.end > start)
    }

    /// The lowest page-aligned `len`-byte hole in `[lo, hi)`, first fit, in
    /// one pass over the sorted mappings from `lo` (the bottom-up search used
    /// to filter every mapping for each candidate: quadratic in the number of
    /// mappings, which a Wine process has thousands of, under the kernel
    /// lock, on every anonymous `mmap`).
    fn first_fit(&self, lo: u64, hi: u64, len: u64) -> Option<u64> {
        self.first_fit_aligned(lo, hi, len, PAGE_SIZE)
    }

    /// [`Self::first_fit`] at a power-of-two `align` (a multiple of the page).
    fn first_fit_aligned(&self, lo: u64, hi: u64, len: u64, align: u64) -> Option<u64> {
        let up = |v: u64| (v + align - 1) & !(align - 1);
        let mut candidate = up(lo);
        let mut i = self.vmas.partition_point(|v| v.end <= candidate);
        loop {
            let end = candidate.checked_add(len)?;
            if end > hi {
                return None;
            }
            if let Some(&(_, b)) = self.fixed_only.iter().find(|&&(a, b)| candidate < b && a < end) {
                candidate = up(b);
                i = self.vmas.partition_point(|v| v.end <= candidate);
                continue;
            }
            match self.vmas.get(i) {
                Some(v) if v.start < end => {
                    candidate = candidate.max(up(v.end));
                    i += 1;
                }
                _ => return Some(candidate),
            }
        }
    }

    /// The highest `align`-aligned `len`-byte hole in `[lo, hi)`: first fit
    /// from the top, in one pass down the sorted mappings.
    fn last_fit_aligned(&self, lo: u64, hi: u64, len: u64, align: u64) -> Option<u64> {
        let mut top = hi;
        loop {
            let start = top.checked_sub(len)? & !(align - 1);
            if start < lo {
                return None;
            }
            let end = start + len;
            if let Some(&(a, _)) = self.fixed_only.iter().rev().find(|&&(a, b)| start < b && a < end) {
                top = a;
                continue;
            }
            // The highest mapping starting below `end` is the only one that
            // can overlap from above `start`'s side; one ending above
            // `start` gets in the way.
            let i = self.vmas.partition_point(|v| v.start < end);
            match i.checked_sub(1).map(|i| &self.vmas[i]) {
                Some(v) if v.end > start => top = v.start,
                _ => return Some(start),
            }
        }
    }

    /// Where a mapping that names no address goes in a process hosting
    /// Windows code: address-ordered first fit in two bands. Below
    /// [`BAND_LARGE`], bottom-up from MMAP_BOTTOM; from it up, top-down from
    /// the ceiling. Such a process makes thousands of small short-lived
    /// mappings; packing them at the bottom, where a freed hole is reused at
    /// once, keeps the middle of the space whole for large ones, as first fit
    /// does on Windows and Linux.
    ///
    /// Anonymous mappings of 64 KiB or more are 64 KiB-aligned: a caller that
    /// asks for a view plus 60 KiB and trims to 64 KiB granularity then has
    /// only the tail to trim, not a sliver below too.
    fn place_banded(&self, len: u64, anon: bool) -> Option<u64> {
        let align = if anon && len >= BAND_ALIGN { BAND_ALIGN } else { PAGE_SIZE };
        if len < BAND_LARGE {
            self.first_fit_aligned(MMAP_BOTTOM, self.mmap_ceiling, len, align)
        } else {
            self.last_fit_aligned(MMAP_BOTTOM, self.mmap_ceiling, len, align)
        }
    }

    /// Remove `[addr, addr+len)` from the map, splitting mappings as needed.
    pub fn unmap(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        if addr.is_multiple_of(PAGE_SIZE) {
            self.break_aliases(addr, addr.saturating_add(page_align_up(len)));
        }
        let r = self.unmap_unpublished(addr, len);
        self.publish();
        r
    }

    /// [`Self::unmap`] before it is published.
    fn unmap_unpublished(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        self.generation += 1;
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let len = page_align_up(len);
        let end = addr.checked_add(len).ok_or(Errno::EINVAL)?;
        // What was registered there is not, mapped again or not.
        self.uffd.unmapped(addr, end);
        let mut out = Vec::with_capacity(self.vmas.len() + 1);
        for v in std::mem::take(&mut self.vmas) {
            if v.end <= addr || v.start >= end {
                out.push(v);
                continue;
            }
            if v.start < addr {
                out.push(v.slice(v.start, addr, v.prot));
            }
            if v.end > end {
                out.push(v.slice(end, v.end, v.prot));
            }
        }
        out.sort_by_key(|v| v.start);
        self.vmas = out;
        if !self.host_live.is_empty() {
            let gone = &mut self.host_data;
            self.host_live.retain(|&(a, b)| {
                let covered = addr <= a && b <= end;
                if covered {
                    gone.push((b, a));
                }
                !covered
            });
        }
        Ok(())
    }

    /// Name the code of the anonymous mappings over `[start, end)` that are
    /// executable and not writable by their bytes: `name(lo, hi)` gives the
    /// identity of the bytes in `[lo, hi)` ([`CONTENT_ID`] and a hash), or
    /// `None` to leave the mapping unnamed. A mapping named this way before
    /// is named again, since its bytes may have changed while it was
    /// writable. Mappings from a file are never named by their bytes. A
    /// mapping named [`CONTENT_NAMINGS`] times already stays unnamed.
    ///
    /// This is how code that was read into memory rather than mapped from a
    /// file gets an identity: a loader that `pread`s an image whose sections
    /// are not page-aligned in its file, then relocates and protects them.
    /// The bytes are the relocated ones, so the identity holds only for the
    /// address they were relocated for, and the key that uses it pairs it with
    /// the address anyway.
    pub fn name_by_content(&mut self, start: u64, end: u64, mut name: impl FnMut(u64, u64) -> Option<String>) {
        let mut changed = false;
        for v in self.vmas.iter_mut() {
            if v.end <= start || v.start >= end || v.origin.is_some() {
                continue;
            }
            if v.prot & prot::EXEC == 0 || v.prot & prot::WRITE != 0 {
                continue;
            }
            if v.code.as_ref().is_some_and(|(id, _)| !id.starts_with(CONTENT_ID)) {
                continue;
            }
            v.namings = v.namings.saturating_add(1);
            let fresh = if v.namings <= CONTENT_NAMINGS {
                CONTENT_HASHED[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                CONTENT_HASHED[1].fetch_add(v.end - v.start, std::sync::atomic::Ordering::Relaxed);
                name(v.start, v.end)
            } else {
                None
            };
            if fresh.is_none() && v.code.is_none() {
                continue;
            }
            v.code = fresh.map(|id| (id, 0));
            changed = true;
        }
        if changed {
            self.generation += 1;
            self.publish();
        }
    }

    /// The mappings over `[start, end)` lose what their code was loaded from
    /// (`code`), a file or their bytes ([`Self::name_by_content`]): they have
    /// been made writable, so their bytes may no longer be the ones named, and
    /// a translation another process (or this one, before the write) made of
    /// the named bytes there is not of what is there now. Kept, the name gives
    /// a rewritten page back its old number, and a block of the old code that
    /// a sibling jumps to directly passes its page check.
    pub fn forget_code(&mut self, start: u64, end: u64) {
        let mut changed = false;
        for v in self.vmas.iter_mut() {
            if v.end <= start || v.start >= end || v.code.is_none() {
                continue;
            }
            debug_assert!(v.start >= start && v.end <= end, "forget_code after the protect that split the range");
            v.code = None;
            changed = true;
        }
        if changed {
            self.generation += 1;
            self.publish();
        }
    }

    /// Change protection over a range, splitting mappings as needed.
    pub fn protect(&mut self, addr: u64, len: u64, new_prot: u32) -> Result<(), Errno> {
        let r = self.protect_unpublished(addr, len, new_prot);
        self.publish();
        r
    }

    /// [`Self::protect`] before it is published.
    fn protect_unpublished(&mut self, addr: u64, len: u64, new_prot: u32) -> Result<(), Errno> {
        self.generation += 1;
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let len = page_align_up(len);
        let end = addr.checked_add(len).ok_or(Errno::EINVAL)?;
        if new_prot & prot::WRITE != 0 {
            self.mark_dirty(addr, end);
        }
        let mut out = Vec::with_capacity(self.vmas.len() + 2);
        let mut touched = false;
        for v in std::mem::take(&mut self.vmas) {
            if v.end <= addr || v.start >= end {
                out.push(v);
                continue;
            }
            touched = true;
            if v.start < addr {
                out.push(v.slice(v.start, addr, v.prot));
            }
            // The changed piece loses its origin: a mapping read-only *now* may
            // have been written while writable (`ld.so` relocates a RELRO region
            // then mprotects it read-only), so it cannot be rebuilt by
            // re-reading. `code` survives -- the executable bytes are still the
            // file's, and two processes relocate them identically.
            let mut piece = v.slice(v.start.max(addr), v.end.min(end), new_prot);
            piece.origin = None;
            if new_prot & (prot::WRITE | prot::EXEC) == prot::WRITE | prot::EXEC {
                piece.patched = true;
            }
            out.push(piece);
            if v.end > end {
                out.push(v.slice(end, v.end, v.prot));
            }
        }
        out.sort_by_key(|v| v.start);
        // Neighbours the change made alike again are one mapping again, as
        // Linux merges them: a range made read-only and back is whole, so a
        // later `mremap` of it, which must name one mapping, finds one.
        // Only at the boundaries this call touched.
        let mut merged: Vec<Vma> = Vec::with_capacity(out.len());
        for v in out {
            if let Some(last) = merged.last_mut() {
                if last.end == v.start && (addr..=end).contains(&v.start) && last.joins(&v) {
                    last.end = v.end;
                    continue;
                }
            }
            merged.push(v);
        }
        self.vmas = merged;
        if touched {
            Ok(())
        } else {
            Err(Errno::ENOMEM)
        }
    }

    /// `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, len, name)`: name the
    /// anonymous mappings in a range, or with `None` take their names away
    /// (`madvise_set_anon_name`, mm/madvise.c). A mapping of a file in the
    /// range is `EBADF`, there and then; a gap is `ENOMEM`, once the
    /// mappings around it are named.
    pub fn set_anon_name(&mut self, addr: u64, len: u64, name: Option<&str>) -> Result<(), Errno> {
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        let rounded = len.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        if len != 0 && rounded == 0 {
            return Err(Errno::EINVAL);
        }
        let end = addr.checked_add(rounded).ok_or(Errno::EINVAL)?;
        if end == addr {
            return Ok(());
        }
        let name: Option<std::sync::Arc<str>> = name.map(Into::into);
        let mut out = Vec::with_capacity(self.vmas.len() + 2);
        let (mut at, mut gap, mut bad) = (addr, false, false);
        for v in std::mem::take(&mut self.vmas) {
            if bad || v.end <= addr || v.start >= end {
                out.push(v);
                continue;
            }
            gap |= v.start > at;
            at = v.end;
            if v.name.starts_with('/') {
                bad = true;
                out.push(v);
                continue;
            }
            if v.start < addr {
                out.push(v.slice(v.start, addr, v.prot));
            }
            let mut piece = v.slice(v.start.max(addr), v.end.min(end), v.prot);
            piece.anon_name = name.clone();
            out.push(piece);
            if v.end > end {
                out.push(v.slice(end, v.end, v.prot));
            }
        }
        gap |= at < end;
        out.sort_by_key(|v| v.start);
        let mut merged: Vec<Vma> = Vec::with_capacity(out.len());
        for v in out {
            if let Some(last) = merged.last_mut() {
                if last.end == v.start && (addr..=end).contains(&v.start) && last.joins(&v) {
                    last.end = v.end;
                    continue;
                }
            }
            merged.push(v);
        }
        self.vmas = merged;
        self.generation += 1;
        self.publish();
        if bad {
            Err(Errno::EBADF)
        } else if gap {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// Whether every page of `[start, end)` is mapped: the guest's own
    /// mappings, and the ranges the runtime holds ([`hits_runtime`]), which
    /// no mapping records but which are not free either. A program that
    /// looks for free address space by asking what is mapped (ART probes a
    /// page at a time with `msync`, then maps there by hint) must not be
    /// told a range is free that no `mmap` of its own will be given.
    pub fn all_mapped(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        while at < end {
            if let Some(past) = runtime_end(at) {
                at = past;
                continue;
            }
            let i = self.vmas.partition_point(|v| v.end <= at);
            match self.vmas.get(i) {
                Some(v) if v.start <= at => at = v.end,
                _ => return false,
            }
        }
        true
    }

    /// The first mapping in `[addr, addr + len)` that `mprotect` to `new`
    /// may not be given under `PR_SET_MDWE` (`map_deny_write_exec`): any,
    /// when `new` is writable and executable; one that is not executable
    /// now, when `new` is executable.
    /// Where `mprotect` to `new` first meets a mapping that may never be
    /// writable, when `new` asks for writing.
    pub fn denied_write_gain(&self, addr: u64, len: u64, new: u32) -> Option<u64> {
        if new & prot::WRITE == 0 {
            return None;
        }
        let end = addr.saturating_add(page_align_up(len));
        self.vmas.iter().find(|v| v.end > addr && v.start < end && v.never_write).map(|v| v.start.max(addr))
    }

    /// Mark `[start, end)` as never to be made writable.
    /// Mark the mapping at `[start, end)` anonymous and shared
    /// ([`Vma::shared_anon`]).
    pub fn set_shared_anon(&mut self, start: u64, end: u64) {
        for v in self.vmas.iter_mut().filter(|v| v.start >= start && v.end <= end) {
            v.shared_anon = true;
        }
    }

    pub fn set_never_write(&mut self, start: u64, end: u64) {
        for v in self.vmas.iter_mut().filter(|v| v.start >= start && v.end <= end) {
            v.never_write = true;
        }
    }

    pub fn denied_exec_gain(&self, addr: u64, len: u64, new: u32) -> Option<u64> {
        if new & prot::EXEC == 0 {
            return None;
        }
        let end = addr.saturating_add(page_align_up(len));
        self.vmas
            .iter()
            .find(|v| v.end > addr && v.start < end && (new & prot::WRITE != 0 || v.prot & prot::EXEC == 0))
            .map(|v| v.start.max(addr))
    }

    /// True when every page in the range is mapped with at least `need`.
    pub fn check_access(&self, addr: u64, len: u64, need: u32) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        let mut cursor = addr;
        while cursor < end {
            match self
                .vmas
                .iter()
                .find(|v| v.start <= cursor && cursor < v.end)
            {
                Some(v) if v.prot & need == need => cursor = v.end,
                _ => return false,
            }
        }
        // A missing page (`userfaultfd`) is the call's EFAULT.
        self.uffd.missing.within(addr, end).is_empty()
    }

    /// Render the map the way `/proc/self/maps` does.
    /// `/proc/self/status`'s memory sizes, in bytes: everything mapped
    /// (VmSize), what can be touched (VmRSS: gex never pages out, so every
    /// accessible page counts as resident), and the part of that no file
    /// can rebuild (RssAnon). Wine's GetProcessMemoryInfo reads them.
    pub fn vm_counters(&self) -> (u64, u64, u64) {
        let (mut size, mut rss, mut anon) = (0, 0, 0);
        for v in &self.vmas {
            let n = v.end - v.start;
            size += n;
            if v.prot != 0 {
                // What the host holds of it: a page never touched is not
                // resident on Linux, and here the host has never given it.
                let held = self.resident.as_ref().and_then(|r| (r.0)(v.start, v.end)).unwrap_or(n);
                rss += held;
                if v.origin.is_none() {
                    anon += held;
                }
            }
        }
        (size, rss, anon)
    }

    /// What the host holds of each mapping (as [`Self::vm_counters`] counts
    /// it), summed by what the mapping is (its file, or its name, or
    /// "[anon]"): for `GEX_RSS_MAP`, largest first.
    pub fn resident_by_origin(&self) -> Vec<(u64, String)> {
        let mut by: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for v in &self.vmas {
            if v.prot == 0 {
                continue;
            }
            let held = self.resident.as_ref().and_then(|r| (r.0)(v.start, v.end)).unwrap_or(v.end - v.start);
            let what = match (&v.origin, v.name.is_empty()) {
                (Some((f, _)), _) => f.clone(),
                (None, false) => v.name.clone(),
                (None, true) => format!("[anon] {:#x}-{:#x} ({} KiB mapped)", v.start, v.end, (v.end - v.start) >> 10),
            };
            *by.entry(what).or_default() += held;
        }
        let mut v: Vec<(u64, String)> = by.into_iter().map(|(k, n)| (n, k)).collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    }

    /// The host's way to say how much of a range of this process's memory
    /// it holds, for the resident sizes `/proc` gives.
    pub fn set_resident(&mut self, r: Resident) {
        self.resident = Some(r);
    }

    /// The host's way to make ranges of this process's memory one
    /// ([`HostAlias`]), where it has one.
    pub fn set_host_alias(&mut self, h: HostAlias) {
        self.aliases.host = Some(h);
    }

    /// The host's ways with whole pages ([`HostPages`]).
    pub fn set_host_pages(&mut self, p: HostPages) {
        self.pages = p;
    }

    /// Whether the host pages of `[s, e)` (in host pages) are all the
    /// process's own: neither part of a shared file mapping nor one with
    /// another range.
    fn own_pages(&self, s: u64, e: u64, p: u64) -> bool {
        let touches = |a: u64, b: u64| a < e && s < b;
        !self.aliases.ranges.iter().any(|&(a, b)| touches(a, b))
            && !self.log.shared_maps.iter().any(|m| touches(m.start / p * p, (m.start + m.len).next_multiple_of(p)))
            && !self.log.shared_maps.retiring_touches(s, e, p)
    }

    /// Move the host pages of `[src, src + len)` to the same places of
    /// `[dst, dst + len)` and leave fresh zeros at `src`, where the two are
    /// the same distance into a host page and the host can: the part moved
    /// (`(src, src)`: none), whose edges the caller copies itself. For an
    /// anonymous private range `mremap` moves (a Java heap's collector moves
    /// its whole space every collection): read and written over, every page
    /// of both became the process's, touched or not.
    pub fn move_pages(&mut self, dst: u64, src: u64, len: u64) -> (u64, u64) {
        let Some(h) = self.pages.0.clone() else { return (src, src) };
        let p = h.page;
        if !dst.abs_diff(src).is_multiple_of(p) || (dst < src + len && src < dst + len) {
            return (src, src);
        }
        let (a, b) = (src.next_multiple_of(p), (src + len) / p * p);
        let to = dst + (a - src);
        if b <= a || !self.own_pages(a, b, p) || !self.own_pages(to, to + (b - a), p) {
            return (src, src);
        }
        if !(h.moves)(to, a, b - a) {
            return (src, src);
        }
        (a, b)
    }

    /// Give the host back the host pages wholly inside `[lo, hi)`, an
    /// anonymous private range `madvise(MADV_DONTNEED)` empties: they read
    /// as zero after, as they would on Linux, and cost nothing until
    /// written. Returns the part given back (`(lo, lo)`: none), whose
    /// edges the caller zeroes itself. Nothing of a shared mapping or of a
    /// range made one with another ([`HostAlias`]) is given back: emptying
    /// it is not zeroing it.
    pub fn discard_pages(&mut self, lo: u64, hi: u64) -> (u64, u64) {
        let Some(h) = self.pages.0.clone() else { return (lo, lo) };
        let p = h.page;
        let (a, b) = (lo.next_multiple_of(p), hi / p * p);
        if b <= a || !self.own_pages(a, b, p) {
            return (lo, lo);
        }
        if !(h.discard)(a, b - a) {
            return (lo, lo);
        }
        (a, b)
    }

    /// Take the host pages wholly inside `[start, end)` from host file `fd`
    /// (a private mapping of it from `offset`, which is `size` bytes long),
    /// where the host can: those inside the file, the same distance into a
    /// host page in the file as in memory. The part taken (`(start, start)`:
    /// none); the caller reads in the rest as before.
    pub fn map_file_pages(&mut self, start: u64, end: u64, fd: i32, offset: u64, size: u64) -> (u64, u64) {
        let Some(h) = self.pages.0.clone() else { return (start, start) };
        let Some(map) = h.map_file.clone() else { return (start, start) };
        let p = h.page;
        if start % p != offset % p || offset >= size {
            return (start, start);
        }
        // Whole host pages wholly inside the file.
        let in_file = start.saturating_add(size - offset);
        let (a, b) = (start.next_multiple_of(p), (end.min(in_file)) / p * p);
        if b <= a || !self.own_pages(a, b, p) {
            return (start, start);
        }
        if !map(a, b - a, fd, offset + (a - start)) {
            return (start, start);
        }
        (a, b)
    }

    /// The host's page size, where it can give pages back ([`HostPages`]).
    pub fn host_page(&self) -> Option<u64> {
        self.pages.0.as_ref().map(|h| h.page)
    }

    /// Whether the host holds any of `[a, b)` (`None`: it cannot say). A
    /// page it never gave reads as zero, and reading it makes the host give
    /// it (on macOS): a copy asks first.
    pub fn holds_any(&self, a: u64, b: u64) -> Option<bool> {
        self.resident.as_ref().and_then(|r| (r.0)(a, b)).map(|n| n > 0)
    }

    /// Make `[lo, hi)` read as zero without reading it: the host pages
    /// wholly inside given back ([`Self::discard_pages`]), the rest left for
    /// the caller to zero (returned as the part given back, `(lo, lo)`:
    /// none).
    pub fn clear_pages(&mut self, lo: u64, hi: u64) -> (u64, u64) {
        self.discard_pages(lo, hi)
    }

    /// The host's page size, where it can make ranges one ([`HostAlias`]).
    pub fn alias_page(&self) -> Option<u64> {
        self.aliases.host.as_ref().map(|h| h.page)
    }

    /// Make as much of `[dst, dst + len)` as the host can the same memory as
    /// the same place in `[src, src + len)`: the host pages wholly inside
    /// it, when the two are the same distance into a host page. Returns the
    /// bytes made one, from `dst`'s first whole host page (0: none, and both
    /// stay as they were). For two shared mappings of one file in a
    /// process, which the kernel otherwise keeps as copies brought back
    /// into step at system calls.
    pub fn alias_pages(&mut self, dst: u64, src: u64, len: u64) -> u64 {
        let made = self.alias_pages_inner(dst, src, len);
        static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *TRACE.get_or_init(|| std::env::var_os("GEX_TRACE_ALIAS").is_some()) {
            eprintln!("gex: alias {dst:#x} as {src:#x}, {len:#x} bytes: {made:#x} made one (host page {:?})", self.alias_page());
        }
        made
    }

    fn alias_pages_inner(&mut self, dst: u64, src: u64, len: u64) -> u64 {
        let Some(h) = self.aliases.host.clone() else { return 0 };
        let p = h.page;
        if !dst.abs_diff(src).is_multiple_of(p) {
            return 0;
        }
        let lo = dst.next_multiple_of(p);
        let hi = (dst + len) / p * p;
        if hi <= lo {
            return 0;
        }
        let from = src + (lo - dst);
        if !(h.alias)(lo, from, hi - lo) {
            return 0;
        }
        self.aliases.ranges.push((lo, hi));
        self.aliases.ranges.push((from, from + (hi - lo)));
        self.aliases.pairs.push((lo, from, hi - lo));
        hi - lo
    }

    /// Make one again what a snapshot said was one ([`Self::unsnap`]), once
    /// the memory is back: each pair's destination takes its source's
    /// pages, which hold the same bytes. What the host cannot make one
    /// stays two copies, kept in step at system calls as before.
    pub fn realias(&mut self) {
        for (d, s, n) in std::mem::take(&mut self.aliases.pending) {
            self.alias_pages(d, s, n);
        }
    }

    /// Give every host page of `[start, end)` that is one with another
    /// range pages of its own again, keeping their bytes: before the range
    /// is unmapped, mapped over or moved, so that what is done to it (the
    /// zeroing of a new mapping, above all) is not done to the other.
    fn break_aliases(&mut self, start: u64, end: u64) {
        if self.aliases.ranges.is_empty() || end <= start {
            return;
        }
        let Some(h) = self.aliases.host.clone() else { return };
        let p = h.page;
        let (lo, hi) = (start / p * p, end.next_multiple_of(p));
        let mut keep = Vec::with_capacity(self.aliases.ranges.len());
        for &(a, b) in &self.aliases.ranges {
            let (x, y) = (a.max(lo), b.min(hi));
            if x >= y {
                keep.push((a, b));
                continue;
            }
            if !(h.unalias)(x, y - x) {
                eprintln!("gex: memory at {x:#x}..{y:#x} is still one with another range");
            }
            if a < x {
                keep.push((a, x));
            }
            if y < b {
                keep.push((y, b));
            }
        }
        self.aliases.ranges = keep;
        // The pairs, less what either side lost: of each, the offsets at
        // which neither side is in [lo, hi).
        let mut pairs = Vec::with_capacity(self.aliases.pairs.len());
        for &(d, s, n) in &self.aliases.pairs {
            let cut = |base: u64| (lo.saturating_sub(base).min(n), hi.saturating_sub(base).min(n));
            let mut gone = [cut(d), cut(s)];
            gone.sort_unstable();
            let mut at = 0;
            for (a, b) in gone {
                if a > at {
                    pairs.push((d + at, s + at, a - at));
                }
                at = at.max(b);
            }
            if at < n {
                pairs.push((d + at, s + at, n - at));
            }
        }
        self.aliases.pairs = pairs;
    }

    /// What the map holds, for a debug line on a memory's growth: its
    /// highest end, the bytes mapped no-access (reservations), writable
    /// anonymous, file-backed and other, the unmapped holes below the
    /// highest end, and the largest names by bytes.
    pub fn growth_summary(&self) -> String {
        const M: u64 = 1 << 20;
        let (mut none, mut anon, mut file, mut other, mut mapped) = (0u64, 0u64, 0u64, 0u64, 0u64);
        let mut by: std::collections::BTreeMap<(String, char), u64> = std::collections::BTreeMap::new();
        let mut top = 0u64;
        for v in &self.vmas {
            let n = v.end - v.start;
            mapped += n;
            top = top.max(v.end);
            let c = if v.prot == 0 {
                none += n;
                '-'
            } else if v.code.is_some() || v.origin.is_some() {
                file += n;
                'f'
            } else if v.prot & prot::WRITE != 0 {
                anon += n;
                'w'
            } else {
                other += n;
                'r'
            };
            let name = if v.name.is_empty() { "[anon]".to_string() } else { v.name.rsplit('/').next().unwrap_or(&v.name).to_string() };
            *by.entry((name, c)).or_default() += n;
        }
        let low = self.vmas.first().map_or(0, |v| v.start);
        let mut big: Vec<_> = by.into_iter().collect();
        big.sort_by(|a, b| b.1.cmp(&a.1));
        let names: Vec<String> = big.iter().take(8).map(|((n, c), b)| format!("{n}({c}) {}", b / M)).collect();
        format!(
            "top {top:#x}, {} vmas: no-access {} MiB, rw anon {} MiB, file {} MiB, other {} MiB, holes {} MiB, arena {} MiB; largest: {}",
            self.vmas.len(),
            none / M,
            anon / M,
            file / M,
            other / M,
            top.saturating_sub(low).saturating_sub(mapped) / M,
            self.arena.iter().map(|&(a, b)| b.saturating_sub(a)).sum::<u64>() / M,
            names.join(", ")
        )
    }

    pub fn proc_maps(&self) -> String {
        let mut s = String::new();
        for v in &self.vmas {
            s.push_str(&format!(
                "{:08x}-{:08x} {}{}{}p {:08x} 00:00 0 {}{}\n",
                v.start,
                v.end,
                if v.prot & prot::READ != 0 { 'r' } else { '-' },
                if v.prot & prot::WRITE != 0 { 'w' } else { '-' },
                if v.prot & prot::EXEC != 0 { 'x' } else { '-' },
                v.file_off.unwrap_or(0),
                if v.name.is_empty() && v.anon_name.is_none() {
                    ""
                } else {
                    "                    "
                },
                match (&v.shown, &v.anon_name) {
                    (Some(file), _) => file.to_string(),
                    (None, Some(n)) if v.name.is_empty() => format!("[anon:{n}]"),
                    _ => v.name.clone(),
                },
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A map written for a snapshot and read back into another: the same
    /// mappings, break and allocators, and the second map's protection
    /// table written whole from them; what snapshots do not carry refuses.
    #[test]
    fn a_map_comes_back_from_its_snapshot() {
        let at = MMAP_BOTTOM;
        let mut m = MemoryMap::new(0x100_0000);
        m.insert(at, at + 0x3000, prot::READ | prot::EXEC, "text");
        m.insert(at + 0x3000, at + 0x4000, prot::READ | prot::WRITE, "data");
        m.brk(0x100_0000 + 0x5000);
        let anon = m.mmap(0, 0x2000, prot::READ | prot::WRITE, 0x22, "").unwrap();
        let mut w = crate::snap::W::new();
        m.snap(&mut w).unwrap();
        let bytes = w.into_bytes();

        let mut back = MemoryMap::new(0x200_0000);
        back.perms = Some(Perms::default());
        let mut r = crate::snap::R::new(&bytes);
        back.unsnap(&mut r).unwrap();
        assert!(r.done());
        assert_eq!(back.vmas(), m.vmas());
        assert_eq!((back.brk_start, back.brk_cur), (m.brk_start, m.brk_cur));
        assert_eq!((back.mmap_next, back.mmap_ceiling, back.start_stack), (m.mmap_next, m.mmap_ceiling, m.start_stack));
        assert!(back.vmas().iter().any(|v| v.start == anon));
        // The next mapping goes where it would have gone.
        let next = m.mmap(0, 0x1000, prot::READ, 0x22, "").unwrap();
        assert_eq!(back.mmap(0, 0x1000, prot::READ, 0x22, "").unwrap(), next);
        // Its table is written whole: every mapping's pages.
        let writes = back.take_perm_writes();
        assert!(writes.iter().any(|(p, _)| *p <= at >> 12), "{writes:x?}");

        // What snapshots do not carry yet refuses, by name.
        m.host_data.push((at, at + 0x1000));
        assert!(m.snap(&mut crate::snap::W::new()).unwrap_err().0.contains("host's data"));
    }

    /// The protection table's bytes follow the map: a mapping's pages get
    /// its bits, with what each and the next both allow above; a change
    /// writes the pages it touches and the one before; an unchanged map
    /// writes nothing; and a new program's map or a copy writes all it has.
    #[test]
    fn the_protection_table_follows_the_map() {
        let at = MMAP_BOTTOM;
        let page = at >> 12;
        let mut m = MemoryMap::new(0x100_0000);
        m.perms = Some(Perms::default());
        m.insert(at, at + 0x3000, prot::READ | prot::EXEC, "text");
        m.insert(at + 0x3000, at + 0x4000, prot::READ | prot::WRITE, "data");
        // 0xd: mapped, read, execute. 0xb: mapped, read, write.
        assert_eq!(m.take_perm_writes(), vec![(page - 1, vec![0x00, 0xdd, 0xdd, 0x9d, 0x0b])]);
        assert_eq!(m.take_perm_writes(), vec![]);
        // No access to the second page: mapped still, and nothing else.
        m.protect(at + 0x1000, 0x1000, prot::NONE).unwrap();
        assert_eq!(m.take_perm_writes(), vec![(page, vec![0x8d, 0x88])]);
        // Write-only is readable; the page before it shares only that.
        m.protect(at + 0x1000, 0x1000, prot::WRITE).unwrap();
        assert_eq!(m.take_perm_writes(), vec![(page, vec![0x9d, 0x9b])]);
        // A copy's table holds nothing yet.
        let mut child = m.clone();
        assert_eq!(child.take_perm_writes(), vec![(page - 1, vec![0x00, 0x9d, 0x9b, 0x9d, 0x0b])]);
        // Unmapped, the pages are cleared.
        m.unmap(at + 0x2000, 0x2000).unwrap();
        assert_eq!(m.take_perm_writes(), vec![(page + 1, vec![0x0b, 0x00, 0x00])]);
        // A new program's map: what the old one had is cleared, whatever
        // the table holds, and what the new one has is written.
        m.renew(0x100_0000);
        m.insert(at + 0x8000, at + 0x9000, prot::READ, "ro");
        assert_eq!(m.take_perm_writes(), vec![(page - 1, vec![0x00, 0x00, 0x00]), (page + 7, vec![0x00, 0x09])]);
        // Nothing below what a guest maps is ever allowed, whatever is there.
        m.insert(0x2000, 0x3000, prot::READ | prot::WRITE, "low");
        assert_eq!(m.take_perm_writes(), vec![(1, vec![0x00, 0x00])]);
        // A map that keeps no table writes none.
        let mut plain = MemoryMap::new(0x100_0000);
        plain.insert(at, at + 0x1000, prot::READ, "ro");
        assert_eq!(plain.take_perm_writes(), vec![]);
    }

    /// `PR_SET_VMA_ANON_NAME` names the anonymous mappings of a range,
    /// splitting at its ends, and `/proc/self/maps` shows the name; a file's
    /// mapping stops it and a gap is reported once the rest is named.
    #[test]
    fn anonymous_mappings_take_a_name() {
        let mut m = MemoryMap::new(0x100_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS | flags::FIXED;
        let at = MMAP_BOTTOM;
        m.mmap(at, 0x4000, prot::READ | prot::WRITE, anon, "").unwrap();
        assert_eq!(m.set_anon_name(at + 0x800, 0x1000, Some("x")), Err(Errno::EINVAL), "not on a page");
        assert_eq!(m.set_anon_name(at, 0, Some("x")), Ok(()));
        assert_eq!(m.set_anon_name(at, u64::MAX, Some("x")), Err(Errno::EINVAL));
        assert_eq!(m.set_anon_name(at + 0x1000, 0x1001, Some("scudo:primary")), Ok(()));
        let named: Vec<_> = m.vmas().iter().map(|v| (v.start - at, v.end - at, v.anon_name.as_deref().map(str::to_string))).collect();
        assert_eq!(named, vec![(0, 0x1000, None), (0x1000, 0x3000, Some("scudo:primary".into())), (0x3000, 0x4000, None)]);
        assert!(m.proc_maps().contains("[anon:scudo:primary]"), "{}", m.proc_maps());
        // Taken away, the mapping is whole again.
        assert_eq!(m.set_anon_name(at + 0x1000, 0x2000, None), Ok(()));
        assert_eq!(m.vmas().iter().filter(|v| v.start >= at && v.end <= at + 0x4000).count(), 1);
        // A gap: what is mapped is named, and the call says so.
        assert_eq!(m.set_anon_name(at + 0x3000, 0x3000, Some("tail")), Err(Errno::ENOMEM));
        assert_eq!(m.vma_at(at + 0x3000).unwrap().anon_name.as_deref(), Some("tail"));
        assert_eq!(m.set_anon_name(at + 0x10_0000, 0x1000, Some("nothing")), Err(Errno::ENOMEM));
        // A file's mapping is not anonymous.
        m.mmap(at + 0x4000, 0x1000, prot::READ, anon, "/lib/x.so").unwrap();
        assert_eq!(m.set_anon_name(at + 0x3000, 0x2000, Some("both")), Err(Errno::EBADF));
        assert_eq!(m.vma_at(at + 0x3000).unwrap().anon_name.as_deref(), Some("both"), "named up to the file's");
        assert_eq!(m.vma_at(at + 0x4000).unwrap().anon_name, None);
    }

    /// A segment a loader placed is listed by the file it is of.
    #[test]
    fn a_placed_segment_is_listed_by_its_file() {
        let mut m = MemoryMap::new(0x100_0000);
        m.insert(0x40_0580, 0x40_3000, prot::READ | prot::EXEC, "[image]");
        m.show_file(0x40_0580, 0x40_3000, "/system/bin/toybox", 0x2580);
        let line = m.proc_maps().lines().find(|l| l.starts_with("00400000-")).unwrap().to_string();
        assert_eq!(line.split_whitespace().collect::<Vec<_>>(), ["00400000-00403000", "r-xp", "00002000", "00:00", "0", "/system/bin/toybox"]);
        // A piece split off keeps the name, at its own offset.
        m.protect(0x40_1000, 0x1000, prot::READ).unwrap();
        let offs: Vec<_> = m.proc_maps().lines().filter(|l| l.ends_with("/system/bin/toybox")).map(|l| l.split(' ').nth(2).unwrap().to_string()).collect();
        assert_eq!(offs, ["00002000", "00003000", "00004000"]);
        assert_eq!(m.vma_at(0x40_0000).unwrap().name, "[image]", "the name the runtime knows it by stays");
    }

    /// A mapping of a file shows the file offset of its start, and a piece
    /// of it the offset of the piece's.
    #[test]
    fn a_file_mapping_shows_its_offset() {
        let mut m = MemoryMap::new(0x100_0000);
        let at = MMAP_BOTTOM;
        m.mmap_from(at, 0x3000, prot::READ | prot::WRITE, flags::PRIVATE | flags::FIXED, "/lib/x.so", Some(("/lib/x.so".into(), 0x5000))).unwrap();
        m.protect(at + 0x1000, 0x1000, prot::READ).unwrap();
        let shown: Vec<_> = m.proc_maps().lines().filter(|l| l.ends_with("/lib/x.so")).map(|l| l.split(' ').nth(2).unwrap().to_string()).collect();
        assert_eq!(shown, ["00005000", "00006000", "00007000"]);
        // An anonymous mapping has none.
        m.mmap(at + 0x10000, 0x1000, prot::READ, flags::PRIVATE | flags::ANONYMOUS | flags::FIXED, "").unwrap();
        assert!(m.proc_maps().lines().any(|l| l.starts_with(&format!("{:08x}-", at + 0x10000)) && l.contains(" 00000000 ")));
    }

    /// `mremap` with `MREMAP_FIXED`: the mapping moves over what was at the
    /// new address, keeping its protection and name; overlap is refused.
    #[test]
    fn a_mapping_moves_to_a_fixed_address() {
        let mut m = MemoryMap::new(0x100_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS | flags::FIXED;
        let at = MMAP_BOTTOM;
        m.mmap(at, 0x2000, prot::READ, anon, "").unwrap();
        m.set_anon_name(at, 0x2000, Some("tmp")).unwrap();
        m.mmap(at + 0x10000, 0x4000, prot::NONE, anon, "").unwrap();
        assert_eq!(m.mremap_to(at, 0x2000, 0x2000, at + 0x11000, false), Ok(at + 0x11000));
        assert!(m.vma_at(at).is_none(), "the old range is gone");
        let layout: Vec<_> = m.vmas().iter().filter(|v| v.start >= at + 0x10000 && v.end <= at + 0x14000).map(|v| (v.start - at, v.end - at, v.prot, v.anon_name.as_deref().map(str::to_string))).collect();
        assert_eq!(layout, vec![(0x10000, 0x11000, prot::NONE, None), (0x11000, 0x13000, prot::READ, Some("tmp".into())), (0x13000, 0x14000, prot::NONE, None)]);
        // Overlapping ranges, a new address off a page, and no mapping to move.
        assert_eq!(m.mremap_to(at + 0x11000, 0x2000, 0x2000, at + 0x12000, false), Err(Errno::EINVAL));
        assert_eq!(m.mremap_to(at + 0x11000, 0x2000, 0x2000, at + 0x20800, false), Err(Errno::EINVAL));
        assert_eq!(m.mremap_to(at + 0x40000, 0x1000, 0x1000, at + 0x50000, false), Err(Errno::EFAULT));
        // MREMAP_DONTUNMAP leaves the old range mapped.
        assert_eq!(m.mremap_to(at + 0x11000, 0x2000, 0x2000, at + 0x30000, true), Ok(at + 0x30000));
        assert!(m.vma_at(at + 0x11000).is_some() && m.vma_at(at + 0x30000).is_some());
    }

    /// A file's mapping that has no room below goes to the high arena of a
    /// 64-bit memory when it is not executable; an executable one does not.
    #[test]
    fn a_data_file_with_no_room_below_is_mapped_high() {
        let mut m = MemoryMap::new(0x100_0000);
        m.set_high_arena(gex_abi::IMAGE_ZONE64, gex_abi::LIMIT64);
        // The low arena, all of it, reserved.
        let anon = flags::PRIVATE | flags::ANONYMOUS | flags::FIXED;
        m.mmap(MMAP_BOTTOM, MMAP_TOP - MMAP_BOTTOM, prot::NONE, anon, "").unwrap();
        let file = Some(("/data/x.dat".to_string(), 0));
        let at = m.mmap_from(0, 0x4000, prot::READ, flags::PRIVATE, "/data/x.dat", file.clone()).unwrap();
        assert!(at >= gex_abi::IMAGE_ZONE64, "{at:#x}");
        assert_eq!(m.vma_at(at).unwrap().file_off, Some(0));
        assert_eq!(m.mmap_from(0, 0x4000, prot::READ | prot::EXEC, flags::PRIVATE, "/lib/x.so", Some(("/lib/x.so".into(), 0))), Err(Errno::ENOMEM));
    }

    /// What a probe for free address space is told: the runtime's ranges
    /// are taken, page zero and a gap between mappings are not.
    #[test]
    fn the_runtimes_ranges_are_not_free_to_a_probe() {
        let mut m = MemoryMap::new(0x100_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS | flags::FIXED;
        m.mmap(MMAP_BOTTOM, 0x1000, prot::READ, anon, "").unwrap();
        m.mmap(MMAP_BOTTOM + 0x2000, 0x1000, prot::READ, anon, "").unwrap();
        assert!(!m.all_mapped(0, 0x1000), "page zero");
        assert!(m.all_mapped(gex_abi::RESERVED_BASE, gex_abi::DISPATCH_DIR_END));
        assert!(!m.all_mapped(gex_abi::DISPATCH_DIR_END, gex_abi::DISPATCH_DIR_END + 0x1000));
        assert!(m.all_mapped(gex_abi::STACK_TOP, MMAP_BOTTOM + 0x1000), "the gap, then a mapping");
        assert!(!m.all_mapped(gex_abi::STACK_TOP, MMAP_BOTTOM + 0x2000));
        assert!(!m.all_mapped(MMAP_BOTTOM + 0x1000, MMAP_BOTTOM + 0x2000));
        assert!(m.all_mapped(MMAP_BOTTOM + 0x2000, MMAP_BOTTOM + 0x3000));
        // Whatever is not free to a probe, a hint there is not given either.
        let got = m.mmap(gex_abi::STACK_TOP, 0x1000, prot::READ, flags::PRIVATE | flags::ANONYMOUS, "").unwrap();
        assert_ne!(got, gex_abi::STACK_TOP);
    }

    /// `PR_SET_MDWE`: which `mprotect` gains execute where it may not.
    #[test]
    fn execute_is_not_gained_under_mdwe() {
        let mut m = MemoryMap::new(0x100_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS | flags::FIXED;
        let at = MMAP_BOTTOM;
        m.mmap(at, 0x1000, prot::READ | prot::EXEC, anon, "").unwrap();
        m.mmap(at + 0x1000, 0x1000, prot::READ | prot::WRITE, anon, "").unwrap();
        let rx = prot::READ | prot::EXEC;
        assert_eq!(m.denied_exec_gain(at, 0x2000, prot::READ), None, "no execute asked");
        assert_eq!(m.denied_exec_gain(at, 0x1000, rx), None, "executable already");
        assert_eq!(m.denied_exec_gain(at, 0x2000, rx), Some(at + 0x1000), "the second was not");
        assert_eq!(m.denied_exec_gain(at, 0x1000, rx | prot::WRITE), Some(at), "never writable too");
    }

    /// A page of mapped code made writable no longer names the file as its
    /// code's source; the rest of the mapping still does.
    #[test]
    fn writable_code_loses_its_file_name() {
        let mut m = MemoryMap::new(0x100_0000);
        let at = MMAP_BOTTOM;
        m.adopt(at, at + 0x2000, prot::READ | prot::EXEC, "/lib/x.so", Some(("/lib/x.so".into(), 0)));
        m.protect(at, 0x1000, prot::READ | prot::WRITE).unwrap();
        m.forget_code(at, at + 0x1000);
        let code: Vec<_> = m.vmas().iter().map(|v| (v.start, v.code.clone())).collect();
        assert_eq!(code, vec![(at, None), (at + 0x1000, Some(("/lib/x.so".into(), 0x1000)))]);
    }

    /// A refused large mapping explains what holds the space, once, without
    /// tripping over mappings that straddle `MMAP_TOP` or sit below the arena.
    #[test]
    fn a_refused_big_mapping_is_explained() {
        let mut m = MemoryMap::new(0x100_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS;
        m.mmap(MMAP_BOTTOM, 0x10_0000, prot::READ, anon | flags::FIXED, "/lib/x.so").unwrap();
        m.mmap(MMAP_TOP - 0x1000, 0x2000, prot::NONE, anon | flags::FIXED, "").unwrap();
        assert_eq!(m.mmap(GUEST_LIMIT - 0x1000, 8 << 20, 3, anon | flags::FIXED, "big"), Err(Errno::ENOMEM));
        m.report_short(0, 8 << 20);
    }

    /// /proc/self/status's sizes: a reservation counts toward VmSize only,
    /// accessible memory toward VmRSS and RssAnon.
    #[test]
    fn vm_counters_split_reserved_from_resident() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x2000_0000);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        let (s0, r0, a0) = m.vm_counters();
        m.mmap(0, 0x10_0000, 0, 0, "reserved").unwrap();
        m.mmap(0, 0x4000, prot::READ | prot::WRITE, 0, "data").unwrap();
        let (s, r, a) = m.vm_counters();
        assert_eq!(s - s0, 0x10_4000);
        assert_eq!(r - r0, 0x4000);
        assert_eq!(a - a0, 0x4000);
    }

    /// glibc's heap pattern must not leak the arena a claim at a time.
    ///
    /// `new_heap` frees the head and tail of each claim; the freed tail of one
    /// and head of the next are adjacent and together fit the next request, so
    /// the second heap must land in them rather than extend the arena again.
    #[test]
    fn a_freed_tail_and_the_next_head_are_one_hole() {
        // A cursor that only goes up, which is what the browser shim has.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1000_0000);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        NEXT.store(0x1000_0000, std::sync::atomic::Ordering::SeqCst);

        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);

        const HEAP: u64 = 64 * 1024 * 1024;
        let mut kept = Vec::new();
        for _ in 0..4 {
            // Two heaps' worth, then trim to alignment, as glibc does.
            let got = m.mmap(0, HEAP * 2, 0, 0, "heap").unwrap() as u64;
            let aligned = (got + HEAP - 1) & !(HEAP - 1);
            if aligned > got {
                m.unmap(got, aligned - got).unwrap();
            }
            let tail = aligned + HEAP;
            if got + HEAP * 2 > tail {
                m.unmap(tail, got + HEAP * 2 - tail).unwrap();
            }
            kept.push(aligned);
        }

        // Four heaps of 64 MiB kept. Reusing the holes, the cursor should
        // have moved a little over 256 MiB; extending every time it is 512.
        let used = NEXT.load(std::sync::atomic::Ordering::SeqCst) - 0x1000_0000;
        assert!(
            used <= HEAP * 6,
            "the arena grew {} MiB for four 64 MiB heaps -- the freed head \
             and tail are not being reused",
            used / (1024 * 1024),
        );
        // And the heaps are all distinct and aligned.
        kept.sort();
        kept.dedup();
        assert_eq!(kept.len(), 4);
        for k in kept {
            assert_eq!(k % HEAP, 0);
        }
    }

    /// Bottom-up placement is first fit: with thousands of mappings and holes
    /// of every size, each `mmap` lands in the lowest hole that holds it (the
    /// one-pass search must agree with checking every page).
    #[test]
    fn bottom_up_placement_is_the_lowest_hole_that_fits() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x2000_0000);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        NEXT.store(0x2000_0000, std::sync::atomic::Ordering::SeqCst);
        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        // 3000 one-to-four-page mappings with alternating names (so they do
        // not merge), then every third one freed: holes of 1-4 pages.
        let mut at = Vec::new();
        for i in 0..3000u64 {
            let len = PAGE_SIZE * (1 + i % 4);
            let a = m.mmap(0, len, prot::READ, 0, if i % 2 == 0 { "a" } else { "b" }).unwrap() as u64;
            at.push((a, len));
        }
        for (i, &(a, len)) in at.iter().enumerate() {
            if i % 3 == 1 {
                m.unmap(a, len).unwrap();
            }
        }
        let lowest = |m: &MemoryMap, len: u64| {
            let mut a = page_align_up(m.arena[0].0);
            while !m.is_free_slow(a, a + len) {
                a += PAGE_SIZE;
            }
            a
        };
        for len in [PAGE_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE, 4 * PAGE_SIZE, 9 * PAGE_SIZE, PAGE_SIZE] {
            let want = lowest(&m, len);
            let got = m.mmap(0, len, prot::READ, 0, "c").unwrap() as u64;
            assert_eq!(got, want, "a {len:#x}-byte mapping");
        }
    }

    /// A range kept for fixed mappings (Wine's exe slot and pinned-DLL band)
    /// takes no anonymous mapping once it is arena, bottom-up or top-down;
    /// a fixed mapping or a free hint still goes there.
    #[test]
    fn fixed_only_range_takes_no_placed_mapping() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x3000_0000);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        let anon = flags::PRIVATE | flags::ANONYMOUS;
        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        m.adopt_arena(0x1000_0000, 0x3000_0000);
        m.keep_fixed_only(0x1000_0000, 0x2000_0000);
        let dll = m.mmap(0x1100_0000, 0x10_0000, prot::READ, anon | flags::FIXED_NOREPLACE, "dll").unwrap() as u64;
        assert_eq!(dll, 0x1100_0000);
        let heap = m.mmap(0, 64 << 20, prot::READ | prot::WRITE, anon, "heap").unwrap() as u64;
        assert!(heap >= 0x2000_0000, "an anonymous 64 MiB at {heap:#x}, in the band");
        let small = m.mmap(0, PAGE_SIZE, prot::READ, anon, "small").unwrap() as u64;
        assert!(small >= 0x2000_0000, "an anonymous page at {small:#x}, in the band");
        let hint = m.mmap(0x1200_0000, 0x10_0000, prot::READ, anon, "hinted").unwrap() as u64;
        assert_eq!(hint, 0x1200_0000);

        // Top-down (no `take`): the search steps below the range.
        let mut t = MemoryMap::new(0x40_1000);
        let top = t.mmap_next;
        t.keep_fixed_only(top - (16 << 20), top);
        let a = t.mmap(0, 64 << 20, prot::READ, anon, "low").unwrap() as u64;
        assert!(a + (64 << 20) <= top - (16 << 20), "a top-down 64 MiB at {a:#x}, in the range");
    }

    /// An exec's dead address space, donated back, is used before the arena
    /// grows again, and is never taken for zero.
    #[test]
    fn donated_arena_is_used_before_growing() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x5000_0000);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        NEXT.store(0x5000_0000, std::sync::atomic::Ordering::SeqCst);

        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        m.mark_clean(0x1000_0000, 0x1800_0000);
        // Two touching spans merge; an overlapping one and an unaligned
        // sliver are ignored.
        m.donate_arena(&[
            (0x1000_0000, 0x1400_0000),
            (0x1400_0000, 0x1800_0000),
            (0x1200_0000, 0x1300_0000),
            (0x2000_0100, 0x2000_0200),
        ]);
        assert_eq!(m.arena_spans(), &[(0x1000_0000, 0x1800_0000)]);
        // Donated memory held something: none of it is known zero.
        assert!(m.clean_ranges().iter().all(|&(s, e)| e <= 0x1000_0000 || s >= 0x1800_0000));

        let got = m.mmap(0, 64 << 20, 0, 0, "heap").unwrap() as u64;
        assert!((0x1000_0000..0x1800_0000).contains(&got), "mapped at {got:#x}");
        assert_eq!(NEXT.load(std::sync::atomic::Ordering::SeqCst), 0x5000_0000);
    }

    /// `MAP_FIXED_NOREPLACE` refuses any existing mapping, reservations
    /// included, and succeeds on free space.
    #[test]
    fn fixed_noreplace_refuses_any_existing_mapping() {
        let mut m = MemoryMap::new(0x40_1000);
        let anon = flags::ANONYMOUS | flags::PRIVATE;
        let base = 0x2000_0000;
        m.mmap(base, 0x4000, 0, anon | flags::FIXED, "reserved").unwrap();
        for prot in [0, prot::READ | prot::WRITE] {
            assert_eq!(
                m.mmap(base + 0x1000, 0x1000, prot, anon | flags::FIXED_NOREPLACE, "x"),
                Err(Errno::EEXIST),
                "NOREPLACE over a reservation, prot {prot}"
            );
            // And with MAP_FIXED as well: NOREPLACE wins.
            assert_eq!(
                m.mmap(base + 0x3000, 0x2000, prot, anon | flags::FIXED | flags::FIXED_NOREPLACE, "x"),
                Err(Errno::EEXIST),
            );
        }
        assert_eq!(m.mmap(base + 0x4000, 0x1000, 3, anon | flags::FIXED_NOREPLACE, "x"), Ok(base + 0x4000));
        // Plain MAP_FIXED still replaces the guest's own mapping.
        assert_eq!(m.mmap(base, 0x1000, 3, anon | flags::FIXED, "y"), Ok(base));
    }

    /// The contexts and dispatch directory below `DISPATCH_DIR_END`, and the
    /// gap the browser shim lives in above the stack, are not free space,
    /// though no VMA records them.
    #[test]
    fn the_runtime_regions_are_not_free_space() {
        let mut m = MemoryMap::new(0x40_1000);
        let anon = flags::ANONYMOUS | flags::PRIVATE;
        let gap = gex_abi::STACK_TOP + 0x30_0000;
        assert!(gap + 0x1000 <= MMAP_BOTTOM);
        for at in [0x10000, gex_abi::DISPATCH_DIR_END - 0x1000, gap] {
            assert_eq!(m.mmap(at, 0x1000, 0, anon | flags::FIXED_NOREPLACE, "r"), Err(Errno::EEXIST), "{at:#x}");
            assert_eq!(m.mmap(at, 0x1000, 3, anon | flags::FIXED, "f"), Err(Errno::ENOMEM), "{at:#x}");
            // A hint there is not honoured: the allocator places it instead.
            let got = m.mmap(at, 0x1000, 3, anon, "h").unwrap();
            assert!(!hits_runtime(got, got + 0x1000), "hint {at:#x} honoured at {got:#x}");
        }
        // A range that only straddles into the region is refused too.
        assert_eq!(
            m.mmap(gex_abi::STACK_TOP - 0x1000, 0x2000, 3, anon | flags::FIXED, "s"),
            Err(Errno::ENOMEM)
        );
        // Right above the directory and at the arena's bottom is fine.
        assert!(m.mmap(gex_abi::DISPATCH_DIR_END, 0x1000, 3, anon | flags::FIXED_NOREPLACE, "ok").is_ok());
        assert!(m.mmap(MMAP_BOTTOM, 0x1000, 3, anon | flags::FIXED_NOREPLACE, "ok").is_ok());
    }

    /// A MAP_FIXED above the arena moves the shared cursor past it; the
    /// bytes it stepped over are this map's, and the next mapping uses them
    /// instead of claiming more.
    #[test]
    fn memory_backed_for_a_fixed_mapping_is_reused() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        NEXT.store(0x1000_0000, std::sync::atomic::Ordering::SeqCst);
        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        let anon = flags::ANONYMOUS | flags::PRIVATE;
        let first = m.mmap(0, 0x1000, 3, anon, "a").unwrap();
        // Someone else sharing the cursor (the shim's heap) claims a span.
        let theirs = take(0x10_0000);
        let high = 0x2000_0000;
        assert_eq!(m.mmap(high, 0x1000, 3, anon | flags::FIXED, "high"), Ok(high));
        let cursor = NEXT.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(cursor, high + 0x1000);
        // The next ordinary mapping comes from below the fixed one, and not
        // from the span the other user took.
        let next = m.mmap(0, 0x10_0000, 3, anon, "b").unwrap();
        assert!(next < high && next > first, "{next:#x}");
        assert!(next + 0x10_0000 <= theirs || next >= theirs + 0x10_0000, "{next:#x} overlaps {theirs:#x}");
        assert_eq!(NEXT.load(std::sync::atomic::Ordering::SeqCst), cursor, "the arena grew");
    }

    /// A host's island (Wine's pinned DLL band): a fixed mapping there is
    /// backed but never becomes arena, so once it is unmapped the next
    /// bottom-up mapping does not take its slot, and the image mapped there
    /// again gets its address back.
    #[test]
    fn an_islands_slot_is_not_reused_by_the_arena() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(start: u64, end: u64) -> Option<u64> {
            if start >= 0x1100_0000 && end <= 0x2000_0000 {
                return Some(BACKED_ISLAND);
            }
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        NEXT.store(0x0800_0000, std::sync::atomic::Ordering::SeqCst);
        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        let anon = flags::ANONYMOUS | flags::PRIVATE;
        // The arena's first chunk, full: a free slot anywhere else in the
        // arena would be the next bottom-up mapping's.
        m.mmap(0, 0x80_0000, 3, anon, "filler").unwrap();
        let pin = 0x1150_0000;
        let cursor = NEXT.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(m.mmap(pin, 0x10_0000, 3, anon | flags::FIXED_NOREPLACE, "dll"), Ok(pin));
        assert_eq!(NEXT.load(std::sync::atomic::Ordering::SeqCst), cursor, "the cursor moved");
        m.unmap(pin, 0x10_0000).unwrap();
        for _ in 0..4 {
            let a = m.mmap(0, 0x4_0000, 3, anon, "heap").unwrap();
            assert!(a + 0x4_0000 <= pin || a >= pin + 0x10_0000, "the slot went to {a:#x}");
        }
        assert_eq!(m.mmap(pin, 0x10_0000, 3, anon | flags::FIXED_NOREPLACE, "dll again"), Ok(pin));
    }

    #[test]
    fn clean_ranges_split_merge_and_answer() {
        let mut m = MemoryMap::new(0x10000);
        m.mark_clean(0x10000, 0x20000);
        m.mark_clean(0x30000, 0x40000);
        m.mark_clean(0x20000, 0x30000);
        assert_eq!(m.clean_ranges(), &[(0x10000, 0x40000)]);
        m.mark_dirty(0x18000, 0x19000);
        assert_eq!(m.clean_ranges(), &[(0x10000, 0x18000), (0x19000, 0x40000)]);
        assert_eq!(m.dirty_parts(0x8000, 0x50000), vec![(0x8000, 0x10000), (0x18000, 0x19000), (0x40000, 0x50000)]);
        assert_eq!(m.dirty_parts(0x11000, 0x12000), vec![]);
        // A mapping placed with contents, and a protection made writable,
        // are no longer known to be zero.
        m.insert(0x20000, 0x21000, prot::READ, "x");
        m.protect(0x30000, 0x1000, prot::READ | prot::WRITE).ok();
        assert_eq!(m.dirty_parts(0x19000, 0x40000), vec![(0x20000, 0x21000), (0x30000, 0x31000)]);
        m.mark_dirty(0, u64::MAX);
        assert!(m.clean_ranges().is_empty());
    }

    #[test]
    fn touching_anonymous_mappings_merge() {
        let mut m = MemoryMap::new(0x40_1000);
        let anon = flags::ANONYMOUS | flags::PRIVATE | flags::FIXED;
        let base = 0x2000_0000;
        for i in 0..8 {
            m.mmap(base + i * 0x1000, 0x1000, 0, anon, "").unwrap();
        }
        assert_eq!(m.vmas().len(), 1, "{:?}", m.vmas());
        assert_eq!((m.vmas()[0].start, m.vmas()[0].end), (base, base + 0x8000));
        // A different permission, or a file's bytes, stay separate.
        m.mmap(base + 0x8000, 0x1000, prot::READ, anon, "").unwrap();
        m.mmap_from(base + 0x9000, 0x1000, 0, anon, "", Some(("f".into(), 0))).unwrap();
        m.mmap(base + 0xa000, 0x1000, 0, anon, "").unwrap();
        assert_eq!(m.vmas().len(), 4);
        // Unmapping from the middle of a merged mapping still splits it.
        m.unmap(base + 0x2000, 0x1000).unwrap();
        assert_eq!(m.vmas().len(), 5);
        assert!(m.check_access(base + 0x8000, 0x1000, prot::READ));
    }

    /// The arena is shared with the shim's heap through one cursor. A hint,
    /// MAP_FIXED or in-place mremap into a span the heap took must not put a
    /// guest mapping over it: musl (as zig builds it) passes mmap hints, and
    /// a large malloc placed there traps inside the browser shim.
    #[test]
    fn a_placed_mapping_never_lands_in_the_runtimes_heap() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fn take(len: u64) -> u64 {
            NEXT.fetch_add(len, std::sync::atomic::Ordering::SeqCst)
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(NEXT.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        NEXT.store(0x1000_0000, std::sync::atomic::Ordering::SeqCst);
        let mut m = MemoryMap::new(0x40_1000);
        m.grows_on_demand(take, back);
        let anon = flags::ANONYMOUS | flags::PRIVATE;
        let a = m.mmap(0, 0x10_0000, 3, anon, "a").unwrap();
        let a_top = a + 0x80_0000; // the kernel claims a CHUNK at a time
        // The heap takes the next span; the kernel's next claim lands above.
        let heap = take(0x100_0000);
        assert_eq!(heap, a_top);
        let b = m.mmap(0, 0x90_0000, 3, anon, "b").unwrap();
        assert!(b >= heap + 0x100_0000);
        let inside = heap + 0x1000;
        // A hint there is ignored; the mapping goes somewhere that is ours.
        let h = m.mmap(inside, 0x2000, 3, anon, "h").unwrap();
        assert!(h + 0x2000 <= heap || h >= heap + 0x100_0000, "hint honoured in the heap: {h:#x}");
        // MAP_FIXED there is refused.
        assert_eq!(m.mmap(inside, 0x2000, 3, anon | flags::FIXED, "f"), Err(Errno::ENOMEM));
        // A mapping at the top of the kernel's first span does not grow in
        // place into the heap span above it.
        let edge = m.mmap(a_top - 0x1000, 0x1000, 3, anon | flags::FIXED, "e").unwrap();
        let (moved_to, moved) = m.mremap(edge, 0x1000, 0x3000, true).unwrap();
        assert!(moved && (moved_to + 0x3000 <= heap || moved_to >= heap + 0x100_0000), "{moved_to:#x}");
        assert_eq!(m.mremap(moved_to, 0x3000, 0x3000, false), Ok((moved_to, false)));
        // Within its own spans a hint is still honoured.
        let own = a + 0x20_0000;
        assert_eq!(m.mmap(own, 0x1000, 3, anon, "o"), Ok(own));
        // Below the arena (the placement window) is the guest's.
        let placed = gex_abi::PLACE_BOTTOM + 0x1000;
        assert_eq!(m.mmap(placed, 0x1000, 3, anon | flags::FIXED, "p"), Ok(placed));
    }

    #[test]
    fn brk_grows_and_reports() {
        let mut m = MemoryMap::new(0x40_1000);
        assert_eq!(m.brk(0), 0x40_1000);
        assert_eq!(m.brk(0x40_2000), 0x40_2000);
        assert_eq!(m.brk(0), 0x40_2000);
        // Shrinking back is allowed.
        assert_eq!(m.brk(0x40_1000), 0x40_1000);
        // Below the start is refused, reported as "no change".
        assert_eq!(m.brk(0x10), 0x40_1000);
    }

    /// The break stops at a mapping, as on Linux, but not at its own pages: a
    /// shrink leaves them recorded and growing back over them must work
    /// (glibc trims the heap top and grows it again all the time).
    #[test]
    fn brk_stops_at_a_mapping_but_not_at_its_own_heap() {
        let mut m = MemoryMap::new(0x40_1000);
        assert_eq!(m.brk(0x40_3000), 0x40_3000);
        assert_eq!(m.brk(0x40_1000), 0x40_1000);
        assert_eq!(m.brk(0x40_4000), 0x40_4000, "regrowing over the trimmed heap");
        m.mmap(0x40_6000, 0x1000, prot::READ, flags::FIXED | flags::ANONYMOUS, "reserved")
            .unwrap();
        assert_eq!(m.brk(0x40_8000), 0x40_4000, "the break must not grow over a mapping");
        assert_eq!(m.brk(0), 0x40_4000);
        assert_eq!(m.brk(0x40_6000), 0x40_6000, "up to the mapping is fine");
    }

    #[test]
    fn mmap_allocates_downwards_without_overlap() {
        let mut m = MemoryMap::new(0x40_1000);
        let a = m
            .mmap(0, 0x1000, prot::READ, flags::ANONYMOUS, "a")
            .unwrap();
        let b = m
            .mmap(0, 0x1000, prot::READ, flags::ANONYMOUS, "b")
            .unwrap();
        assert!(b < a, "expected top-down allocation, got {a:x} then {b:x}");
        assert!(a + 0x1000 <= MMAP_TOP);
        assert_eq!(a % PAGE_SIZE, 0);
    }

    /// A process hosting Windows code (set_mmap_top): small mappings
    /// bottom-up, large ones top-down, 64 KiB ones aligned to 64 KiB.
    #[test]
    fn banded_placement_splits_small_and_large() {
        let mut m = MemoryMap::new(0x40_1000);
        m.set_mmap_top(0x7ffe_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS;
        let small = m.mmap(0, 0x1f000, prot::READ | prot::WRITE, anon, "view").unwrap();
        assert_eq!(small, MMAP_BOTTOM, "a small mapping at the bottom");
        let page = m.mmap(0, 0x1000, prot::READ, anon, "page").unwrap();
        assert_eq!(page, MMAP_BOTTOM + 0x1f000, "a page right above it, not 64 KiB-aligned");
        let next = m.mmap(0, 0x10000, prot::READ, anon, "64k").unwrap();
        assert_eq!(next % 0x10000, 0, "a 64 KiB mapping at {next:#x}, 64 KiB-aligned");
        let big = m.mmap(0, 64 << 20, prot::READ | prot::WRITE, anon, "chunk").unwrap();
        assert_eq!(big + (64 << 20), 0x7ffe_0000, "a large mapping at the top");
        // A freed small hole is used again at once.
        m.unmap(small, 0x1f000).unwrap();
        assert_eq!(m.mmap(0, 0x10000, prot::READ, anon, "again").unwrap(), MMAP_BOTTOM);
    }

    /// Thousands of small mappings that come and go leave room for a large
    /// one: the small ones reuse the holes at the bottom.
    #[test]
    fn banded_churn_keeps_a_large_hole() {
        let mut m = MemoryMap::new(0x40_1000);
        m.set_mmap_top(0x7ffe_0000);
        let anon = flags::PRIVATE | flags::ANONYMOUS;
        let mut live: Vec<u64> = Vec::new();
        let mut seed = 1u64;
        for _ in 0..40_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if live.len() > 3000 || (seed >> 62) == 0 && !live.is_empty() {
                let i = (seed >> 20) as usize % live.len();
                m.unmap(live.swap_remove(i), 0x20000).unwrap();
            } else {
                live.push(m.mmap(0, 0x20000, prot::READ | prot::WRITE, anon, "view").unwrap());
            }
        }
        // 3000 live 128 KiB views are 375 MiB: a 64 MiB request still fits.
        assert!(m.mmap(0, 64 << 20, prot::READ | prot::WRITE, anon, "chunk").is_ok());
        assert!(m.mmap(0, 512 << 20, prot::READ | prot::WRITE, anon, "heap").is_ok());
    }

    #[test]
    fn mmap_reuses_a_hole_above_the_cursor() {
        // more than half the arena, mapped, a small mapping below it, then
        // freed: the next big request fits only in the hole above the cursor
        let mut m = MemoryMap::new(0x40_1000);
        let big = page_align_down((MMAP_TOP - MMAP_BOTTOM) / 5 * 3);
        let a = m.mmap(0, big, prot::READ, flags::ANONYMOUS, "a").unwrap();
        m.mmap(0, 0x2000, prot::READ, flags::ANONYMOUS, "b").unwrap();
        m.unmap(a, big).unwrap();
        let c = m.mmap(0, big, prot::READ, flags::ANONYMOUS, "c").unwrap();
        assert_eq!(c, a);
    }

    #[test]
    fn vma_at_finds_the_mapping_holding_an_address() {
        let mut m = MemoryMap::new(0x40_1000);
        let a = m.mmap(0, 0x4000, prot::READ, flags::ANONYMOUS, "x").unwrap();
        m.unmap(a + 0x1000, 0x1000).unwrap();
        for addr in [a, a + 0xfff, a + 0x2000, a + 0x3fff] {
            assert_eq!(m.vma_at(addr).map(|v| v.name.as_str()), Some("x"), "{addr:#x}");
        }
        for addr in [a + 0x1000, a + 0x1fff, a + 0x4000, 0] {
            assert!(m.vma_at(addr).is_none_or(|v| v.name != "x"), "{addr:#x}");
        }
        for addr in [0u64, 0x1000, a, a + 0x1800, a + 0x3000, MMAP_TOP - 1] {
            let want = m.vmas().iter().find(|v| v.start <= addr && addr < v.end).map(|v| v.start);
            assert_eq!(m.vma_at(addr).map(|v| v.start), want, "{addr:#x}");
        }
    }

    #[test]
    fn unmap_splits_a_mapping_in_two() {
        let mut m = MemoryMap::new(0x40_1000);
        let a = m
            .mmap(0, 0x4000, prot::READ, flags::ANONYMOUS, "x")
            .unwrap();
        m.unmap(a + 0x1000, 0x1000).unwrap();
        let covering: Vec<_> = m.vmas().iter().filter(|v| v.name == "x").collect();
        assert_eq!(covering.len(), 2);
        assert_eq!(covering[0].end, a + 0x1000);
        assert_eq!(covering[1].start, a + 0x2000);
        assert!(!m.check_access(a + 0x1000, 0x1000, prot::READ));
        assert!(m.check_access(a, 0x1000, prot::READ));
    }

    #[test]
    fn protect_narrows_to_the_requested_range() {
        let mut m = MemoryMap::new(0x40_1000);
        let a = m
            .mmap(0, 0x3000, prot::READ | prot::WRITE, flags::ANONYMOUS, "x")
            .unwrap();
        m.protect(a + 0x1000, 0x1000, prot::READ | prot::EXEC)
            .unwrap();
        assert!(m.check_access(a + 0x1000, 0x1000, prot::EXEC));
        assert!(!m.check_access(a, 0x1000, prot::EXEC));
        assert!(!m.check_access(a + 0x2000, 0x1000, prot::EXEC));
    }

    /// Code made writable and executable at once stays volatile once it is
    /// executable only again, and only it; the flag goes with the mapping:
    /// mapped again over it, or unmapped and mapped again, it is not.
    #[test]
    fn patched_code_stays_volatile_until_mapped_again() {
        let mut m = MemoryMap::new(0x40_1000);
        let rx = prot::READ | prot::EXEC;
        let a = m.mmap(0, 0x3000, rx, flags::ANONYMOUS, "x").unwrap();
        assert!(m.volatile_code().is_empty());
        m.protect(a + 0x1000, 0x1000, rx | prot::WRITE).unwrap();
        m.protect(a + 0x1000, 0x1000, rx).unwrap();
        assert_eq!(m.volatile_code(), vec![(a + 0x1000, a + 0x2000)]);
        m.mmap(a, 0x3000, rx, flags::ANONYMOUS | flags::FIXED, "x").unwrap();
        assert!(m.volatile_code().is_empty());
        m.protect(a, 0x1000, rx | prot::WRITE).unwrap();
        m.protect(a, 0x1000, rx).unwrap();
        assert_eq!(m.volatile_code(), vec![(a, a + 0x1000)]);
        m.unmap(a, 0x3000).unwrap();
        m.mmap(a, 0x3000, rx, flags::ANONYMOUS | flags::FIXED, "x").unwrap();
        assert!(m.volatile_code().is_empty());
    }

    /// A range made read-only and writable again is one mapping again, as
    /// Linux merges it, so `mremap` of the whole of it works; neighbours
    /// that differ stay apart.
    #[test]
    fn protect_back_merges_and_mremap_takes_the_whole() {
        let mut m = MemoryMap::new(0x40_1000);
        let rw = prot::READ | prot::WRITE;
        let a = m.mmap(0, 0x4000, rw, flags::ANONYMOUS, "x").unwrap();
        m.protect(a + 0x1000, 0x1000, prot::READ).unwrap();
        assert_eq!(m.vmas().len(), 3);
        m.protect(a + 0x1000, 0x1000, rw).unwrap();
        assert_eq!(m.vmas().iter().filter(|v| v.start >= a && v.end <= a + 0x4000).count(), 1);
        assert!(m.mremap(a, 0x4000, 0x8000, true).is_ok());
        let b = m.mmap(0, 0x2000, rw, flags::ANONYMOUS, "y").unwrap();
        m.protect(b, 0x1000, prot::READ).unwrap();
        assert_eq!(m.vmas().iter().filter(|v| v.start >= b && v.end <= b + 0x2000).count(), 2);
    }

    /// Code read into anonymous memory is named by its bytes once it is
    /// executable and not writable, named again when it comes back from
    /// being writable, and never in place of a file's identity.
    #[test]
    fn anonymous_code_is_named_by_its_bytes() {
        let mut m = MemoryMap::new(0x40_1000);
        let rw = prot::READ | prot::WRITE;
        let rx = prot::READ | prot::EXEC;
        let a = m.mmap(0, 0x2000, rw, flags::ANONYMOUS, "").unwrap();
        let lib = m.mmap_from(0, 0x1000, rx, 0, "libx.so", Some(("libx.so".into(), 0))).unwrap();
        let code = |m: &MemoryMap, at: u64| m.vmas().iter().find(|v| v.start <= at && at < v.end).and_then(|v| v.code.clone());
        let mut n = 0;
        let mut name = |lo: u64, hi: u64| {
            n += 1;
            Some(format!("{CONTENT_ID}{lo:x}-{hi:x}-{n}"))
        };
        // Still writable: not named.
        m.name_by_content(a, a + 0x2000, &mut name);
        assert_eq!(code(&m, a), None);
        m.protect(a, 0x2000, rx).unwrap();
        m.name_by_content(a, a + 0x2000, &mut name);
        let first = code(&m, a).expect("named");
        assert!(first.0.starts_with(CONTENT_ID));
        // A file's mapping keeps its file.
        m.name_by_content(lib, lib + 0x1000, &mut name);
        assert_eq!(code(&m, lib), Some(("libx.so".into(), 0)));
        // Writable again, then executable: named afresh.
        m.protect(a, 0x2000, rw).unwrap();
        m.forget_code(a, a + 0x2000);
        assert_eq!(code(&m, a), None);
        m.protect(a, 0x2000, rx).unwrap();
        m.name_by_content(a, a + 0x2000, &mut name);
        let second = code(&m, a).expect("named again");
        assert_ne!(first, second);
        // Flipped on and on, as generated code is: named no more.
        for _ in 0..CONTENT_NAMINGS {
            m.protect(a, 0x2000, rw).unwrap();
            m.forget_code(a, a + 0x2000);
            m.protect(a, 0x2000, rx).unwrap();
            m.name_by_content(a, a + 0x2000, &mut name);
        }
        assert_eq!(code(&m, a), None);
        assert_eq!(n, CONTENT_NAMINGS as usize, "a range past the cap is not read");
    }

    #[test]
    fn fixed_mapping_replaces_whatever_was_there() {
        let mut m = MemoryMap::new(0x40_1000);
        let a = m
            .mmap(0, 0x2000, prot::READ, flags::ANONYMOUS, "x")
            .unwrap();
        let got = m
            .mmap(a, 0x1000, prot::WRITE, flags::ANONYMOUS | flags::FIXED, "y")
            .unwrap();
        assert_eq!(got, a);
        assert!(m.check_access(a, 0x1000, prot::WRITE));
    }

    /// What `madvise(MADV_DONTNEED)` gives back: the host pages wholly
    /// inside the range, never part of an alias, nothing without a host
    /// that can, and a fork's copy has no way to.
    #[test]
    fn only_whole_host_pages_outside_aliases_are_given_back() {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut m = MemoryMap::new(0x40_1000);
        assert_eq!(m.discard_pages(0x10_0000, 0x20_0000), (0x10_0000, 0x10_0000), "no host to give it to");
        let l = log.clone();
        let l2 = log.clone();
        m.set_host_pages(HostPages::new(
            0x4000,
            std::sync::Arc::new(move |s, n| {
                l.lock().unwrap().push(format!("discard {s:#x} {n:#x}"));
                true
            }),
            std::sync::Arc::new(move |d, s, n| {
                l2.lock().unwrap().push(format!("move {d:#x} {s:#x} {n:#x}"));
                true
            }),
        ));
        // A page in from either end: the 16 KiB pages inside.
        assert_eq!(m.discard_pages(0x10_1000, 0x10_f000), (0x10_4000, 0x10_c000));
        // Smaller than a host page: nothing.
        assert_eq!(m.discard_pages(0x10_1000, 0x10_3000), (0x10_1000, 0x10_1000));
        // Touching an alias: nothing.
        m.set_host_alias(alias_host(&log));
        assert_eq!(m.alias_pages(0x20_0000, 0x30_0000, 0x8000), 0x8000);
        assert_eq!(m.discard_pages(0x1f_c000, 0x20_4000), (0x1f_c000, 0x1f_c000));
        assert_eq!(log.lock().unwrap().iter().filter(|l| l.starts_with("discard")).cloned().collect::<Vec<_>>(), vec!["discard 0x104000 0x8000".to_string()]);
        // A move: the whole host pages, at the same distance into one.
        assert_eq!(m.move_pages(0x50_1000, 0x40_1000, 0xe000), (0x40_4000, 0x40_c000));
        assert!(log.lock().unwrap().contains(&"move 0x504000 0x404000 0x8000".to_string()));
        assert_eq!(m.move_pages(0x50_2000, 0x40_1000, 0xe000), (0x40_1000, 0x40_1000), "another distance into a host page");
        assert_eq!(m.move_pages(0x40_5000, 0x40_1000, 0xe000), (0x40_1000, 0x40_1000), "overlapping");
        let mut child = m.clone();
        assert_eq!(child.discard_pages(0x10_0000, 0x20_0000), (0x10_0000, 0x10_0000), "a fork's copy is another memory");
    }

    /// A host with 16 KiB pages that records what it is asked.
    fn alias_host(log: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> HostAlias {
        let (a, u) = (log.clone(), log.clone());
        HostAlias {
            page: 0x4000,
            alias: std::sync::Arc::new(move |d, s, n| {
                a.lock().unwrap().push(format!("alias {d:#x} {s:#x} {n:#x}"));
                true
            }),
            unalias: std::sync::Arc::new(move |s, n| {
                u.lock().unwrap().push(format!("unalias {s:#x} {n:#x}"));
                true
            }),
        }
    }

    #[test]
    fn aliases_are_whole_host_pages_and_broken_before_the_range_is_reused() {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut m = MemoryMap::new(0x40_1000);
        m.set_host_alias(alias_host(&log));
        // A different distance into a host page: nothing.
        assert_eq!(m.alias_pages(0x1000_1000, 0x2000_0000, 0x10000), 0);
        // The same: the host pages wholly inside.
        assert_eq!(m.alias_pages(0x1000_1000, 0x2000_1000, 0x10000), 0xc000);
        assert_eq!(*log.lock().unwrap(), ["alias 0x10004000 0x20004000 0xc000"]);
        log.lock().unwrap().clear();
        // Unmapping a guest page of one side gives its host page back.
        m.insert(0x1000_0000, 0x1001_4000, prot::READ, "a");
        m.unmap(0x1000_5000, 0x1000).unwrap();
        assert_eq!(*log.lock().unwrap(), ["unalias 0x10004000 0x4000"]);
        log.lock().unwrap().clear();
        // Mapping over another part of it, the same.
        m.mmap(0x1000_8000, 0x4000, prot::READ, flags::ANONYMOUS | flags::FIXED, "b").unwrap();
        assert_eq!(*log.lock().unwrap(), ["unalias 0x10008000 0x4000"]);
        log.lock().unwrap().clear();
        // What is given back is not given back again.
        m.unmap(0x1000_4000, 0x8000).unwrap();
        assert_eq!(*log.lock().unwrap(), Vec::<String>::new());
        // A fork's copy has none, and no host until given one.
        let mut c = m.clone();
        assert_eq!(c.alias_page(), None);
        assert_eq!(c.alias_pages(0x3000_0000, 0x4000_0000, 0x4000), 0);
    }

    /// The pairs a snapshot keeps follow what is broken of either side:
    /// a host page of the destination given back takes its pair's page out,
    /// and so does one of the source; a snapshot's restore makes the rest
    /// one again, pair by pair.
    #[test]
    fn alias_pairs_follow_what_is_broken() {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut m = MemoryMap::new(0x40_1000);
        m.set_host_alias(alias_host(&log));
        assert_eq!(m.alias_pages(0x1000_0000, 0x2000_0000, 0x10000), 0x10000);
        assert_eq!(m.aliases.pairs, [(0x1000_0000, 0x2000_0000, 0x10000)]);
        // The destination's second host page, and the source's fourth.
        m.insert(0x1000_0000, 0x1001_0000, prot::READ, "a");
        m.insert(0x2000_0000, 0x2001_0000, prot::READ, "b");
        m.unmap(0x1000_4000, 0x4000).unwrap();
        m.unmap(0x2000_c000, 0x4000).unwrap();
        assert_eq!(m.aliases.pairs, [(0x1000_0000, 0x2000_0000, 0x4000), (0x1000_8000, 0x2000_8000, 0x4000)]);
        // What a snapshot's restore makes one again.
        log.lock().unwrap().clear();
        m.aliases.pending = m.aliases.pairs.clone();
        m.realias();
        assert_eq!(*log.lock().unwrap(), ["alias 0x10000000 0x20000000 0x4000", "alias 0x10008000 0x20008000 0x4000"]);
    }

    #[test]
    fn check_access_spans_adjacent_mappings() {
        let mut m = MemoryMap::new(0x40_1000);
        m.insert(0x1000_0000, 0x1000_1000, prot::READ, "a");
        m.insert(0x1000_1000, 0x1000_2000, prot::READ, "b");
        assert!(m.check_access(0x1000_0800, 0x1000, prot::READ));
        assert!(!m.check_access(0x1000_1800, 0x1000, prot::READ));
    }

    /// In an M64 process, data goes above 4 GiB and code
    /// stays below MMAP_TOP, but a high page may become code (a W^X JIT's
    /// flip): the M64 dispatch directory covers the whole memory.
    #[test]
    fn a_64_bit_memory_puts_data_in_the_high_arena() {
        let mut m = MemoryMap::new(0x40_0000);
        m.set_high_arena_down(gex_abi::IMAGE_ZONE64, gex_abi::DISPATCH_DIR64);
        // A runtime's reservations: 512 MiB - 4 KiB with no access, seven of
        // them, top-down (the arena is the 4 GiB below the tables).
        let mut last = u64::MAX;
        for _ in 0..7 {
            let a = m.mmap(0, 0x1fff_f000, prot::NONE, 0, "res").unwrap();
            assert!(a >= gex_abi::IMAGE_ZONE64 && a + 0x1fff_f000 <= gex_abi::DISPATCH_DIR64);
            assert!(a < last);
            last = a;
        }
        let code = m.mmap(0, 0x10000, prot::READ | prot::WRITE | prot::EXEC, 0, "jit").unwrap();
        assert!(code < MMAP_TOP);
        assert!(m.protect(last, 0x1000, prot::READ | prot::WRITE).is_ok());
        assert!(m.protect(last, 0x1000, prot::READ | prot::EXEC).is_ok());
        // A plain high arena (any other M64 process's) is filled bottom-up,
        // so the memory grows only as far as it is used.
        let mut up = MemoryMap::new(0x40_0000);
        up.set_high_arena(gex_abi::IMAGE_ZONE64, gex_abi::LIMIT64);
        assert_eq!(up.mmap(0, 0x1_0000, prot::READ | prot::WRITE, 0, "d"), Ok(gex_abi::IMAGE_ZONE64));
        // A hint or a fixed address in the arena is honoured.
        let fixed = gex_abi::IMAGE_ZONE64 + 0x10_0000;
        assert_eq!(m.mmap(fixed, 0x1000, prot::READ, flags::FIXED, "f"), Ok(fixed));
        // A file mapping stays low whatever its protection (ld.so reserves a
        // library read-only, then maps its text inside), and so does a
        // reservation made with `mmap_low` (the loader's, for code).
        let lib = m.mmap_from(0, 0x20000, prot::READ, 0, "libx.so", Some(("libx.so".into(), 0))).unwrap();
        assert!(lib < MMAP_TOP);
        let res = m.mmap_low(0, 0x40_0000, prot::NONE, 0, "").unwrap();
        assert!(res < MMAP_TOP);
        // ... and takes executable pages in the arena in either form.
        assert_eq!(m.mmap(fixed + 0x10_0000, 0x1000, prot::READ | prot::EXEC, flags::FIXED, "x"), Ok(fixed + 0x10_0000));
    }

    /// In the browser (a map whose host grows the memory on demand), a fixed
    /// mapping in the high arena is backed there -- executable too, a W^X
    /// JIT's -- where it was refused for lying above MMAP_TOP.
    #[test]
    fn a_fixed_high_mapping_is_backed_on_demand() {
        static BACKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fn take(len: u64) -> u64 {
            0x2000_0000 + len
        }
        fn back(_start: u64, end: u64) -> Option<u64> {
            Some(BACKED.fetch_max(end, std::sync::atomic::Ordering::SeqCst))
        }
        let mut m = MemoryMap::new(0x40_0000);
        m.grows_on_demand(take, back);
        m.set_high_arena_down(gex_abi::IMAGE_ZONE64, gex_abi::DISPATCH_DIR64);
        let at = 6u64 << 30;
        assert_eq!(m.mmap(at, 0x1000, prot::READ | prot::WRITE | prot::EXEC, flags::FIXED_NOREPLACE, "jit"), Ok(at));
        assert!(BACKED.load(std::sync::atomic::Ordering::SeqCst) >= at + 0x1000);
        // An exe at Free Pascal's base is placed there by address, and data
        // without one fills the arena from the top, never over it.
        let exe = gex_abi::IMAGE_ZONE64;
        assert_eq!(m.mmap(exe, 0x10000, prot::READ, flags::FIXED_NOREPLACE, "exe"), Ok(exe));
        assert!(BACKED.load(std::sync::atomic::Ordering::SeqCst) >= exe + 0x10000);
        let data = m.mmap(0, 0x10000, prot::READ | prot::WRITE, 0, "data").unwrap();
        assert_eq!(data, gex_abi::DISPATCH_DIR64 - 0x10000);
    }

    /// A full M64 arena says so once and places data below 4 GiB, never
    /// over an image in it.
    #[test]
    fn a_full_high_arena_says_so_and_spares_its_images() {
        static FULL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        fn full(_lo: u64, _hi: u64, len: u64) {
            FULL.store(len, std::sync::atomic::Ordering::SeqCst);
        }
        set_high_arena_full_hook(full);
        let mut m = MemoryMap::new(0x40_0000);
        let (lo, hi) = (gex_abi::IMAGE_ZONE64, gex_abi::IMAGE_ZONE64 + 0x40_0000);
        m.set_high_arena_down(lo, hi);
        assert_eq!(m.mmap(lo, 0x10000, prot::READ, flags::FIXED_NOREPLACE, "exe"), Ok(lo));
        while let Ok(a) = m.mmap(0, 0x10000, prot::READ | prot::WRITE, 0, "data") {
            if a < lo {
                break;
            }
            assert!(a >= lo + 0x10000 && a + 0x10000 <= hi);
        }
        assert_eq!(FULL.load(std::sync::atomic::Ordering::SeqCst), 0x10000);
        assert_eq!(m.mmap(lo, 0x10000, prot::READ, flags::FIXED_NOREPLACE, "exe2"), Err(Errno::EEXIST));
    }

    /// An M32 map is unchanged, and the largest mapping it refused for want
    /// of address space is kept until taken.
    #[test]
    fn a_32_bit_memory_keeps_what_it_fell_short_of() {
        let mut m = MemoryMap::new(0x40_0000);
        let a = m.mmap(0, 0x1000, prot::READ, 0, "x").unwrap();
        assert!(a < MMAP_TOP);
        assert_eq!(m.mmap(1 << 33, 0x1000, prot::READ, flags::FIXED, "f"), Err(Errno::ENOMEM));
        assert_eq!(m.take_short(), 0);
        while m.mmap(0, 0x1fff_f000, prot::NONE, 0, "res").is_ok() {}
        assert_eq!(m.take_short(), 0x1fff_f000);
        assert_eq!(m.take_short(), 0);
    }

    #[test]
    fn interp_vma_provenance_survives_snap_and_cannot_be_forged_by_guest() {
        let mut m = MemoryMap::new(0x40_0000);
        let interp_lo = gex_abi::INTERP_BASE;
        // 1. Actual interpreter text segment gets interp=true.
        m.insert_loaded_interp(
            interp_lo,
            interp_lo + 0x2000,
            prot::READ | prot::EXEC,
            "/system/bin/linker64",
            Some(("/system/bin/linker64".into(), 0)),
        );
        assert!(m.vma_at(interp_lo).unwrap().interp);

        // 2. Non-interpreter executable segment even inside INTERP_BASE range stays interp=false.
        let non_interp = interp_lo + 0x4000;
        m.insert_loaded(
            non_interp,
            non_interp + 0x1000,
            prot::READ | prot::EXEC,
            "/bin/static_exe",
            Some(("/bin/static_exe".into(), 0)),
        );
        assert!(!m.vma_at(non_interp).unwrap().interp);

        // 3. Guest file-backed MAP_FIXED r-x mapping in the same address range stays interp=false,
        // even after mprotect clears its origin.
        let guest_lo = interp_lo + 0x6000;
        m.insert_from(
            guest_lo,
            guest_lo + 0x1000,
            prot::READ | prot::EXEC,
            "/tmp/evil.so",
            Some(("/tmp/evil.so".into(), 0)),
        );
        assert!(!m.vma_at(guest_lo).unwrap().interp);
        m.protect(guest_lo, 0x1000, prot::READ | prot::WRITE).unwrap();
        m.protect(guest_lo, 0x1000, prot::READ | prot::EXEC).unwrap();
        assert!(!m.vma_at(guest_lo).unwrap().interp);

        // 4. Making an interpreter page writable clears interp permanently (even if re-protected r-x).
        m.protect(interp_lo + 0x1000, 0x1000, prot::READ | prot::WRITE).unwrap();
        m.protect(interp_lo + 0x1000, 0x1000, prot::READ | prot::EXEC).unwrap();
        assert!(m.vma_at(interp_lo).unwrap().interp, "untouched interpreter page keeps interp=true");
        assert!(!m.vma_at(interp_lo + 0x1000).unwrap().interp, "writable-patched interpreter page clears interp permanently");

        // 5. SNAP_MAP v2 round-trip preserves exact interp provenance with zero heuristics.
        let mut w = crate::snap::W::new();
        m.snap(&mut w).unwrap();
        let bytes = w.into_bytes();
        let mut r = crate::snap::R::new(&bytes);
        let mut m2 = MemoryMap::new(0x40_0000);
        m2.unsnap(&mut r).unwrap();
        assert!(m2.vma_at(interp_lo).unwrap().interp, "unsnap must preserve interp=true");
        assert!(!m2.vma_at(interp_lo + 0x1000).unwrap().interp, "unsnap must NOT re-enable interp on patched page");
        assert!(!m2.vma_at(non_interp).unwrap().interp, "unsnap must keep non-interp exe interp=false");
        assert!(!m2.vma_at(guest_lo).unwrap().interp, "unsnap must keep guest MAP_FIXED interp=false");

        // 6. Legacy SNAP_MAP v1 fixture (no interp bool serialized) restores
        // conservatively with interp=false even for INTERP_BASE mappings.
        let mut wv1 = crate::snap::W::new();
        wv1.section(SNAP_MAP, 1, |w| {
            w.len_of(1);
            w.u64(interp_lo);
            w.u64(interp_lo + 0x1000);
            w.u32(prot::READ | prot::EXEC);
            w.str("/system/bin/linker64");
            w.opt(Some(("/system/bin/linker64", 0u64)), |w, (p, o)| {
                w.str(p);
                w.u64(o);
            });
            w.opt(None::<(&str, u64)>, |_, _| {});
            w.u32(0);
            w.bool(false);
            w.opt(None::<&str>, |_, _| {});
            w.opt(None::<u64>, |_, _| {});
            w.opt(None::<&str>, |_, _| {});
            w.bool(false);
            w.bool(false);
            // Trailing MemoryMap fields (defaults).
            w.u64(0);
            w.u64(0x40_0000);
            w.u64(0x40_0000);
            w.u64(0x700_0000);
            w.u64(0xf000_0000);
            w.bool(false);
            w.len_of(0);
            w.u64(1);
            w.opt(None::<(u64, u64)>, |_, _| {});
            w.bool(false);
            w.u64(0);
            w.len_of(0);
            w.opt(None::<(u64, u64)>, |_, _| {});
            w.len_of(0);
            w.u64(0);
            Ok(())
        }).unwrap();
        wv1.section(SNAP_ALIASES, 1, |w| { w.len_of(0); Ok(()) }).unwrap();
        let v1_bytes = wv1.into_bytes();
        let mut rv1 = crate::snap::R::new(&v1_bytes);
        let mut mv1 = MemoryMap::new(0x40_0000);
        mv1.unsnap(&mut rv1).unwrap();
        assert!(!mv1.vma_at(interp_lo).unwrap().interp, "SNAP_MAP v1 must restore interp conservatively as false");
    }
}
