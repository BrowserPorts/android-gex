//! Open files and the descriptor table.
//!
//! A descriptor points at a shared *open-file description* holding the seek
//! offset and status flags, which is what makes `dup` share a position with
//! its original while a second `open` of the same path does not. The
//! close-on-exec flag is the one property that belongs to the descriptor
//! rather than the description.

use crate::errno::{Errno, SysResult};
use crate::pipe::Pipe;
use crate::vfs::{DirEntry, FileHandle, FileType, Metadata};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// A shared open-file description.
#[derive(Debug)]
pub struct OpenFile {
    pub handle: Arc<dyn FileHandle>,
    offset: AtomicU64,
    flags: AtomicU64,
    /// Absolute path, for `/proc/self/fd` and diagnostics.
    pub path: String,
    /// Held across a positioned `read`, `write`, `readv`, `writev` and
    /// `lseek` of a seekable file: the offset's load, the transfer and the
    /// offset's update are one step, as Linux's `f_pos_lock` makes them (two
    /// threads reading one descriptor never get the same bytes). These calls
    /// run without the kernel lock. A stream
    /// has no position and locks itself.
    pos: Mutex<()>,
    /// Cursor into a directory listing, for `getdents64`.
    dir_pos: AtomicUsize,
    /// Cached listing, so a sequence of `getdents64` calls sees a stable
    /// snapshot even if the directory changes underneath.
    dir_cache: Mutex<Option<Vec<DirEntry>>>,
    pub readable: bool,
    pub writable: bool,
    /// A path to unlink when the last descriptor to this file closes. Set for
    /// `O_TMPFILE`: Linux makes such a file nameless at once, but gex keeps it
    /// named (`.gex-tmpfile-*`) so the `linkat("/proc/self/fd/N", target,
    /// AT_SYMLINK_FOLLOW)` idiom -- how QSaveFile, and thus every Qt/KDE app,
    /// materialises an atomic write -- can find it. Cleaned up when the
    /// description goes (`Drop`) so it does not linger visibly in the
    /// directory.
    pub unlink_on_close: Option<TmpName>,
    /// The `flock` table this description has taken a lock in, if any: its
    /// lock goes when the description does (`Drop`), as Linux's last `fput`
    /// releases it. Not when a descriptor's `close` counts what is left:
    /// without a kernel lock two threads closing the last two copies at
    /// once each still hold one, and a descriptor table's replaced copies
    /// hold one until their readers move on.
    locks: OnceLock<Arc<crate::unix::FileLocks>>,
    /// The regular file's inode number, 0 for anything else: with the path,
    /// which file a description is, so a second `open` of a file finds the
    /// first one's shared mappings ([`OpenFile::same_file`]). Read once.
    ino: OnceLock<u64>,
    /// The number of the device of the filesystem the file was opened in
    /// ([`OpenFile::on`]); 0 for an object no path led to, whose kind
    /// says ([`OpenFile::dev`]).
    dev: AtomicU64,
}

/// An `O_TMPFILE`'s name, and the namespace it was made in.
pub struct TmpName {
    pub path: String,
    ns: Arc<crate::vfs::Namespace>,
}

impl std::fmt::Debug for TmpName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TmpName").field(&self.path).finish()
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if let Some(locks) = self.locks.get() {
            locks.release(self as *const OpenFile as usize as u64);
        }
        // If a `linkat` gave it another name (the atomic-write idiom), that
        // name keeps the inode.
        if let Some(t) = &self.unlink_on_close {
            let _ = t.ns.unlink(&t.path);
        }
        // A unix socket's last descriptor: it stops listening and gives up an
        // abstract name, though its name list still holds it.
        if let Some(s) = Arc::clone(&self.handle).as_unix_socket() {
            s.release();
        }
    }
}

impl OpenFile {
    /// The absolute path this description's directory has now, for the
    /// calls that resolve through it (`openat(dirfd, ...)`, `fchdir`): the
    /// path it was opened at, unless the directory (or one above it) has
    /// been renamed since -- Linux resolves a directory descriptor by the
    /// directory, not by its name ([`FileHandle::moved`]). `ENOENT` once it
    /// is removed. A directory opened through a symlink among the
    /// directories of its path keeps the path it was opened at.
    ///
    /// [`FileHandle::moved`]: crate::vfs::FileHandle::moved
    pub fn dir_path(&self) -> Result<Option<String>, crate::errno::Errno> {
        Ok(self.dir_at()?.map(|(p, _)| p))
    }

    /// [`OpenFile::dir_path`], and how many times the directory has moved
    /// ([`crate::vfs::Moved::epoch`]).
    pub fn dir_at(&self) -> Result<Option<(String, u64)>, crate::errno::Errno> {
        let m = match self.handle.moved() {
            None => return Ok(None),
            Some(r) => r?,
        };
        Ok(Some((m.path_from(&self.path).unwrap_or_else(|| self.path.clone()), m.epoch)))
    }

    pub fn new(
        handle: Arc<dyn FileHandle>,
        path: String,
        flags: u64,
        readable: bool,
        writable: bool,
    ) -> Arc<OpenFile> {
        Arc::new(OpenFile {
            handle,
            offset: AtomicU64::new(0),
            flags: AtomicU64::new(flags),
            path,
            pos: Mutex::new(()),
            dir_pos: AtomicUsize::new(0),
            dir_cache: Mutex::new(None),
            readable,
            writable,
            unlink_on_close: None,
            locks: OnceLock::new(),
            ino: OnceLock::new(),
            dev: AtomicU64::new(0),
        })
    }

    /// An `O_TMPFILE` descriptor: named at `path` while open, unlinked when the
    /// last reference closes. See `unlink_on_close`.
    pub fn tmpfile(
        handle: Arc<dyn FileHandle>,
        path: String,
        ns: Arc<crate::vfs::Namespace>,
        flags: u64,
        readable: bool,
        writable: bool,
    ) -> Arc<OpenFile> {
        Arc::new(OpenFile {
            handle,
            offset: AtomicU64::new(0),
            flags: AtomicU64::new(flags),
            unlink_on_close: Some(TmpName { path: path.clone(), ns }),
            locks: OnceLock::new(),
            ino: OnceLock::new(),
            dev: AtomicU64::new(0),
            path,
            pos: Mutex::new(()),
            dir_pos: AtomicUsize::new(0),
            dir_cache: Mutex::new(None),
            readable,
            writable,
        })
    }

    /// Its `flock` key, the description's address: a stable name while it
    /// lives, and released before it is reused (`Drop`).
    pub fn lock_key(self: &Arc<Self>) -> u64 {
        Arc::as_ptr(self) as usize as u64
    }

    /// Note the `flock` table it has a lock in, for its `Drop` to release.
    pub fn note_locks(&self, locks: &Arc<crate::unix::FileLocks>) {
        let _ = self.locks.get_or_init(|| Arc::clone(locks));
    }

    /// Whether its going undoes something (a lock, a temporary name), which
    /// a `close` waits to see done ([`FdTable::settle`]).
    pub fn undoes_on_last_close(&self) -> bool {
        self.locks.get().is_some() || self.unlink_on_close.is_some()
    }

    pub fn flags(&self) -> u64 {
        self.flags.load(Ordering::Relaxed)
    }

    pub fn set_flags(&self, f: u64) {
        self.flags.store(f, Ordering::Relaxed);
    }

    pub fn offset(&self) -> u64 {
        self.offset.load(Ordering::Relaxed)
    }

    /// Put the cursor where another process's copy had it. A forked child is a
    /// separate address space, so it cannot truly share the open-file
    /// description; starting from the same offset is the nearest to it.
    pub fn set_offset(&self, at: u64) {
        self.offset.store(at, Ordering::Relaxed);
    }

    /// Whether a blocking `write` must be carried to completion by the syscall
    /// layer rather than issued once. A pipe must not wait (it runs with the
    /// kernel locked, and the reader needs that lock), so it takes what fits
    /// and reports a short count; something outside the lock writes the rest.
    pub fn write_is_atomic(&self) -> bool {
        self.writable
            && self.flags.load(Ordering::Relaxed) & crate::fs::oflags::O_NONBLOCK == 0
            && self.handle.is_stream()
    }

    /// Whether a `write` on this descriptor would have to wait.
    pub fn write_would_block(&self) -> bool {
        self.writable
            && self.flags.load(Ordering::Relaxed) & crate::fs::oflags::O_NONBLOCK == 0
            && !self.handle.poll_writable()
    }

    pub fn would_block(&self) -> bool {
        self.readable
            && self.flags.load(Ordering::Relaxed) & crate::fs::oflags::O_NONBLOCK == 0
            && !self.handle.poll_readable()
    }

    /// The position lock (`pos`) for a seekable file, `None` for a stream.
    /// [`read_here`](Self::read_here) and [`write_here`](Self::write_here)
    /// want it held; `read` and `write` take it themselves.
    pub fn pos_lock(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        (!self.handle.is_stream()).then(|| self.pos.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn read(&self, buf: &mut [u8]) -> SysResult {
        let _pos = self.pos_lock();
        self.read_here(buf)
    }

    /// `read` with the position lock already held (a vectored read holds it
    /// across its vectors).
    pub fn read_here(&self, buf: &mut [u8]) -> SysResult {
        if !self.readable {
            return Err(Errno::EBADF);
        }
        let off = self.offset.load(Ordering::Relaxed);
        let n = self.handle.read_at(off, buf)?;
        if !self.handle.is_stream() {
            self.offset.fetch_add(n, Ordering::Relaxed);
        }
        Ok(n)
    }

    pub fn write(&self, buf: &[u8]) -> SysResult {
        let _pos = self.pos_lock();
        self.write_here(buf)
    }

    /// `write` with the position lock already held.
    pub fn write_here(&self, buf: &[u8]) -> SysResult {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        // O_APPEND always writes at the current end, which has to be
        // re-read each time because another writer may have extended it.
        let off = if self.flags() & crate::fs::oflags::O_APPEND != 0 {
            self.handle.metadata().map(|m| m.size).unwrap_or(0)
        } else {
            self.offset.load(Ordering::Relaxed)
        };
        let n = self.handle.write_at(off, buf)?;
        if !self.handle.is_stream() && !self.handle.write_keeps_position() {
            self.offset.store(off + n, Ordering::Relaxed);
        }
        Ok(n)
    }

    pub fn pread(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        if !self.readable {
            return Err(Errno::EBADF);
        }
        if self.handle.refuses_positioned_io() {
            return Err(Errno::ESPIPE);
        }
        self.handle.read_at(offset, buf)
    }

    /// [`Self::pread`] as a mapping reads the file.
    pub fn pread_mapped(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        if !self.readable {
            return Err(Errno::EBADF);
        }
        self.handle.read_mapped(offset, buf)
    }

    /// [`Self::pwrite`] as a shared mapping writes it back.
    pub fn pwrite_mapped(&self, offset: u64, buf: &[u8]) -> SysResult {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        self.handle.write_mapped(offset, buf)
    }

    pub fn pwrite(&self, offset: u64, buf: &[u8]) -> SysResult {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        if self.handle.refuses_positioned_io() {
            return Err(Errno::ESPIPE);
        }
        self.handle.write_at(offset, buf)
    }

    pub fn seek(&self, offset: i64, whence: u32) -> SysResult {
        if let Some(r) = self.handle.seek(offset, whence) {
            return r;
        }
        if self.handle.is_stream() {
            return Err(Errno::ESPIPE);
        }
        let _pos = self.pos_lock();
        let base = match whence {
            0 => 0,
            1 => self.offset.load(Ordering::Relaxed),
            2 => match self.handle.device_size() {
                Some(size) => size,
                None => self.handle.metadata()?.size,
            },
            _ => return Err(Errno::EINVAL),
        };
        let new = base as i64 + offset;
        if new < 0 {
            return Err(Errno::EINVAL);
        }
        self.offset.store(new as u64, Ordering::Relaxed);
        Ok(new as u64)
    }

    pub fn metadata(&self) -> Result<Metadata, Errno> {
        self.handle.metadata()
    }

    /// The file was opened in the filesystem on device `dev`
    /// ([`crate::vfs::FileSystem::dev`]): said once, by the `open` that
    /// made the description.
    pub fn on(&self, dev: u64) {
        self.dev.store(dev, Ordering::Relaxed);
    }

    /// The number of the device its filesystem is on, its `st_dev`: the
    /// one it was opened in, or its kind's
    /// ([`FileHandle::fs_dev`]).
    pub fn dev(&self) -> u64 {
        match self.dev.load(Ordering::Relaxed) {
            0 => self.handle.fs_dev(),
            dev => dev,
        }
    }

    /// A regular file's inode number (0 for anything else), asked once.
    pub fn ino(&self) -> u64 {
        *self.ino.get_or_init(|| {
            if self.handle.is_stream() {
                return 0;
            }
            match self.handle.metadata() {
                Ok(md) if md.file_type == crate::vfs::FileType::Regular => md.ino,
                _ => 0,
            }
        })
    }

    /// Whether `other` is a description of the same file: the same
    /// description, or a regular file with the same inode at the same path
    /// (the device is not known here, so the path stands in for it; a hard
    /// link under another name is taken as another file).
    pub fn same_file(&self, other: &OpenFile) -> bool {
        std::ptr::eq(self, other) || (self.path == other.path && self.ino() != 0 && self.ino() == other.ino())
    }

    /// Fill `buf` with `getdents64` records, advancing the cursor.
    pub fn read_dirents(&self, buf_len: usize) -> Result<Vec<u8>, Errno> {
        let mut cache = self.dir_cache.lock().unwrap();
        if cache.is_none() {
            *cache = Some(self.handle.read_dir()?);
        }
        let entries = cache.as_ref().unwrap();
        let start = self.dir_pos.load(Ordering::Relaxed);
        let (bytes, consumed) = crate::vfs::encode_dirents(entries, start, buf_len);
        // A buffer too small for even one record is an error, not an
        // end-of-directory signal; otherwise callers loop forever.
        if consumed == 0 && start < entries.len() {
            return Err(Errno::EINVAL);
        }
        self.dir_pos.store(start + consumed, Ordering::Relaxed);
        Ok(bytes)
    }

    pub fn is_tty(&self) -> bool {
        self.handle.is_tty()
    }
}

/// The descriptors themselves: what one published snapshot of an
/// [`FdTable`] holds.
#[derive(Clone, Default)]
struct Table {
    entries: Vec<Option<Arc<OpenFile>>>,
    cloexec: Vec<bool>,
}

/// How many reader slots a table's epoch array has: one per Worker of the
/// page (`k_ws_self` is 0..=128, a reader's id that plus one), so a few more
/// than that. A reader whose id falls outside takes the writers' mutex.
pub const FD_READER_SLOTS: usize = 130;

/// The snapshot section of a descriptor table ([`FdTable::snap`]).
pub const SNAP_FDS: u32 = 0x4644_5300;

/// The per-process descriptor table.
///
/// No kernel lock: a lookup reads the published snapshot
/// ([`gex_atomic::rcu::Published`], announced in its epoch array) and
/// takes its own `Arc` to the description; a change (open, close, dup,
/// F_DUPFD, pipe, socket, accept, exec, exit) takes the table's mutex,
/// copies the snapshot, changes the copy and publishes it. The snapshot it
/// replaced is dropped as soon as no reader can still be looking at it --
/// at once, almost always, since a lookup holds its pin for a load and a
/// reference count -- so a `close` closes the description when it returns,
/// as on Linux: a pipe's reader sees its end of file without waiting for
/// another change to the table.
///
/// A read on a descriptor another thread closes keeps the description
/// alive through its own `Arc` until it is done, as Linux does.
pub struct FdTable {
    cur: gex_atomic::rcu::Published<Table>,
    /// Bumped by every change, so `/proc/self/fd` can skip rebuilding its
    /// listing when nothing changed -- as `MemoryMap::generation` does.
    generation: AtomicU64,
    /// `RLIMIT_NOFILE`'s soft limit: no descriptor at or above it.
    limit: AtomicUsize,
    /// The files its process holds record locks on ([`FdTable::note_record_lock`]):
    /// closing any descriptor of one drops them all, as on Linux. Not a
    /// fork's: its child holds none.
    record_locks: Mutex<Option<RecordLocks>>,
    /// Whether `record_locks` names any file: one load on every change of
    /// the table while none does.
    record_any: std::sync::atomic::AtomicBool,
    /// The write locks this process took (record ranges, and `flock`'s
    /// exclusive locks as the whole file), by file and owner: releasing one
    /// is where its stores to a shared mapping of the file go out
    /// ([`crate::syscalls::sync_shared_file`]); releasing a read lock does
    /// not look at the mapping at all. Not a fork's.
    write_held: Mutex<Vec<WriteHeld>>,
    /// Whether `write_held` has any.
    write_any: std::sync::atomic::AtomicBool,
    /// In-flight remote Binder descriptor reservations, kept outside the RCU
    /// `Table` so `reserve_free`/`release_reserved` do zero `Table` clones,
    /// RCU publishes, or generation bumps. Always locked *inside* `cur.write`
    /// when paired with table mutations, or alone in `release_reserved`.
    reserved: Mutex<Vec<bool>>,
    /// Number of currently reserved slots, for an O(1) fast path in
    /// `insert_at`/`install` when no Binder read is reserving fds.
    reserved_count: AtomicUsize,
}

/// One write lock this process holds ([`FdTable::note_write_lock`]).
#[derive(Clone, Debug)]
struct WriteHeld {
    file: String,
    owner: u64,
    start: u64,
    end: u64,
}

/// Which files a process has record locks on, and in which table.
struct RecordLocks {
    locks: Arc<crate::unix::FileLocks>,
    pid: i32,
    files: Vec<String>,
}

/// `RLIMIT_NOFILE`, as Linux starts a process: 1024 soft, 4096 hard.
pub const NOFILE_SOFT: usize = 1024;
pub const NOFILE_HARD: usize = 4096;
/// `fs.nr_open`: the most the hard limit can be raised to, by anyone.
pub const NR_OPEN: usize = 1 << 20;

impl Default for FdTable {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for FdTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FdTable").field("open", &self.list().len()).finish()
    }
}

/// A copy of the table that shares every open-file description: what `fork`
/// needs, so the child sees the same offsets. The copy is a table of its own.
impl Clone for FdTable {
    fn clone(&self) -> FdTable {
        let t = self.read(|t| t.clone());
        FdTable::from_parts(t, self.generation(), self.limit())
    }
}

/// A table that has just refused a descriptor for being full (`EMFILE`):
/// what fills it, by kind of file, said on standard error the first time a
/// table refuses one, since a full table is most often a leak and this says
/// of what. A file's kind is its path with numbers and names after its
/// directory left out (`pipe:[N]`, `socket:[N]`, `/data/system/…`).
fn say_full(t: &Table, limit: usize) {
    static SAID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if SAID.fetch_add(1, Ordering::Relaxed) >= 4 {
        return;
    }
    let mut kinds: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for f in t.entries.iter().flatten() {
        let kind = match f.path.rfind('/') {
            Some(i) if f.path.starts_with('/') => format!("{}/…", &f.path[..i]),
            _ => f.path.chars().map(|c| if c.is_ascii_digit() { 'N' } else { c }).collect(),
        };
        *kinds.entry(kind).or_default() += 1;
    }
    let mut by: Vec<(usize, String)> = kinds.into_iter().map(|(k, n)| (n, k)).collect();
    by.sort_by(|a, b| b.cmp(a));
    let top: Vec<String> = by.iter().take(8).map(|(n, k)| format!("{n} {k}")).collect();
    eprintln!("[gex] tid {}: no descriptor left under RLIMIT_NOFILE {limit} (EMFILE); open: {}", crate::sync::me(), top.join(", "));
}

impl FdTable {
    pub fn new() -> FdTable {
        FdTable::from_parts(Table::default(), 0, NOFILE_SOFT)
    }

    fn from_parts(t: Table, generation: u64, limit: usize) -> FdTable {
        FdTable {
            cur: gex_atomic::rcu::Published::new(t, FD_READER_SLOTS),
            generation: AtomicU64::new(generation),
            limit: AtomicUsize::new(limit),
            record_locks: Mutex::new(None),
            record_any: std::sync::atomic::AtomicBool::new(false),
            write_held: Mutex::new(Vec::new()),
            write_any: std::sync::atomic::AtomicBool::new(false),
            reserved: Mutex::new(Vec::new()),
            reserved_count: AtomicUsize::new(0),
        }
    }

    /// A write lock of `[start, end)` of `file` taken by `owner` (an
    /// encoded `locks::Owner`, or a flock key with bit 62).
    pub fn note_write_lock(&self, file: &str, owner: u64, start: u64, end: u64) {
        let mut g = self.write_held.lock().unwrap_or_else(|e| e.into_inner());
        if !g.iter().any(|w| w.file == file && w.owner == owner && w.start <= start && end <= w.end) {
            g.push(WriteHeld { file: file.to_string(), owner, start, end });
        }
        self.write_any.store(true, Ordering::SeqCst);
    }

    /// `owner` gives up (unlocks, or turns read) `[start, end)` of `file`:
    /// whether that covers a write lock it held, which is then forgotten
    /// over the range if `forget` (once the release is done).
    pub fn release_write_lock(&self, file: &str, owner: u64, start: u64, end: u64, forget: bool) -> bool {
        if !self.write_any.load(Ordering::SeqCst) {
            return false;
        }
        let mut g = self.write_held.lock().unwrap_or_else(|e| e.into_inner());
        if !forget {
            return g.iter().any(|w| w.file == file && w.owner == owner && w.start < end && start < w.end);
        }
        let mut hit = false;
        let mut kept = Vec::with_capacity(g.len());
        for w in g.drain(..) {
            if w.file != file || w.owner != owner || w.end <= start || end <= w.start {
                kept.push(w);
                continue;
            }
            hit = true;
            if w.start < start {
                kept.push(WriteHeld { end: start, ..w.clone() });
            }
            if end < w.end {
                kept.push(WriteHeld { start: end, ..w });
            }
        }
        *g = kept;
        self.write_any.store(!g.is_empty(), Ordering::SeqCst);
        hit
    }

    /// The process's record (not OFD or flock: `pid_owner`) write locks on
    /// `file` dropped, as closing any of its descriptors does: whether there
    /// were any. `any_owner` drops every owner's (the file's last close).
    pub fn drop_write_locks(&self, file: &str, pid_owner: u64, any_owner: bool) -> bool {
        if !self.write_any.load(Ordering::SeqCst) {
            return false;
        }
        let mut g = self.write_held.lock().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|w| !(w.file == file && (any_owner || w.owner == pid_owner)));
        let hit = g.len() != before;
        self.write_any.store(!g.is_empty(), Ordering::SeqCst);
        hit
    }

    /// Whether the process holds any write lock (one load when none).
    pub fn holds_write_locks(&self) -> bool {
        self.write_any.load(Ordering::SeqCst)
    }

    /// Process `pid` took a record lock on `file` in `locks`: its locks
    /// there go when it closes any descriptor of the file (or at exit,
    /// which closes them all).
    pub fn note_record_lock(&self, locks: &Arc<crate::unix::FileLocks>, pid: i32, file: &str) {
        let mut g = self.record_locks.lock().unwrap_or_else(|e| e.into_inner());
        let r = g.get_or_insert_with(|| RecordLocks { locks: Arc::clone(locks), pid, files: Vec::new() });
        r.pid = pid;
        if !r.files.iter().any(|f| f == file) {
            r.files.push(file.to_string());
        }
        self.record_any.store(true, Ordering::SeqCst);
    }

    /// Descriptors of these files closed: their record locks go.
    fn closed_files(&self, gone: Vec<String>) {
        let mut g = self.record_locks.lock().unwrap_or_else(|e| e.into_inner());
        let Some(r) = g.as_mut() else { return };
        for f in gone {
            if let Some(i) = r.files.iter().position(|x| *x == f) {
                r.files.swap_remove(i);
                r.locks.release_pid(r.pid, Some(&f));
            }
        }
        if r.files.is_empty() {
            self.record_any.store(false, Ordering::SeqCst);
        }
    }

    /// Look at the current snapshot, from this thread's reader slot (its
    /// [`crate::sync::me`] id; none, and the writers' mutex, without one).
    fn read<R>(&self, f: impl FnOnce(&Table) -> R) -> R {
        self.cur.read(crate::sync::me() as usize, f)
    }

    /// Change the table: copy the snapshot, let `f` change the copy, and
    /// publish it unless `f` failed. Every change bumps the generation, as
    /// before (a failed one included).
    fn update<R, E>(&self, f: impl FnOnce(&mut Table) -> Result<R, E>) -> Result<R, E> {
        self.generation.fetch_add(1, Ordering::Relaxed);
        // The paths of descriptors this change closes or replaces, while the
        // process holds record locks.
        let watch = self.record_any.load(Ordering::SeqCst);
        let mut gone = Vec::new();
        let r = self.cur.write(|old| {
            let mut t = old.clone();
            match f(&mut t) {
                Ok(r) => {
                    if watch {
                        for (i, e) in old.entries.iter().enumerate() {
                            if let Some(a) = e {
                                if !t.entries.get(i).is_some_and(|b| b.as_ref().is_some_and(|b| Arc::ptr_eq(a, b))) {
                                    gone.push(a.path.clone());
                                }
                            }
                        }
                    }
                    (Some(t), Ok(r))
                }
                Err(e) => (None, Err(e)),
            }
        });
        if !gone.is_empty() {
            self.closed_files(gone);
        }
        r
    }

    /// `RLIMIT_NOFILE`'s soft limit (descriptors already above it stay).
    pub fn set_limit(&self, limit: usize) {
        self.limit.store(limit.min(NR_OPEN), Ordering::Relaxed);
    }

    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn get(&self, fd: i32) -> Result<Arc<OpenFile>, Errno> {
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        self.read(|t| t.entries.get(fd as usize).and_then(|e| e.clone()))
            .ok_or(Errno::EBADF)
    }

    /// Install a description at the lowest free descriptor at or above `min`.
    pub fn insert_at(&self, file: Arc<OpenFile>, min: i32, cloexec: bool) -> SysResult {
        let limit = self.limit();
        // F_DUPFD's argument: negative or past the limit is EINVAL
        if min < 0 || min as usize >= limit {
            self.generation.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::EINVAL);
        }
        let min = min as usize;
        self.update(|t| {
            while t.entries.len() <= min {
                t.entries.push(None);
                t.cloexec.push(false);
            }
            let idx = if self.reserved_count.load(Ordering::Acquire) == 0 {
                let slot = t.entries[min..]
                    .iter()
                    .position(|e| e.is_none())
                    .map(|p| p + min);
                match slot {
                    Some(i) if i < limit => i,
                    Some(_) => {
                        say_full(t, limit);
                        return Err(Errno::EMFILE);
                    }
                    None => {
                        if t.entries.len() >= limit {
                            say_full(t, limit);
                            return Err(Errno::EMFILE);
                        }
                        t.entries.push(None);
                        t.cloexec.push(false);
                        t.entries.len() - 1
                    }
                }
            } else {
                let res = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
                let mut found = None;
                for i in min..limit {
                    let occupied = t.entries.get(i).is_some_and(|e| e.is_some());
                    let is_res = res.get(i).copied().unwrap_or(false);
                    if !occupied && !is_res {
                        found = Some(i);
                        break;
                    }
                }
                let Some(i) = found else {
                    say_full(t, limit);
                    return Err(Errno::EMFILE);
                };
                while t.entries.len() <= i {
                    t.entries.push(None);
                    t.cloexec.push(false);
                }
                i
            };
            t.entries[idx] = Some(file);
            t.cloexec[idx] = cloexec;
            Ok(idx as u64)
        })
    }

    pub fn insert(&self, file: Arc<OpenFile>, cloexec: bool) -> SysResult {
        self.insert_at(file, 0, cloexec)
    }

    /// Force a description into a specific descriptor, closing what was there.
    pub fn install(&self, fd: i32, file: Arc<OpenFile>, cloexec: bool) -> SysResult {
        // dup2/dup3 to a descriptor past RLIMIT_NOFILE: EBADF, as Linux
        if fd < 0 || fd as usize >= self.limit() {
            self.generation.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::EBADF);
        }
        let fd = fd as usize;
        self.update(|t| {
            if self.reserved_count.load(Ordering::Acquire) > 0 {
                let res = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
                if res.get(fd).copied().unwrap_or(false) {
                    return Err(Errno::EBUSY);
                }
            }
            while t.entries.len() <= fd {
                t.entries.push(None);
                t.cloexec.push(false);
            }
            t.entries[fd] = Some(file);
            t.cloexec[fd] = cloexec;
            Ok::<_, Errno>(fd as u64)
        })
    }

    /// Install a description into a descriptor slot previously reserved via
    /// [`Self::reserve_free`], clearing its reservation atomically.
    pub fn install_reserved(&self, fd: i32, file: Arc<OpenFile>, cloexec: bool) -> SysResult {
        if fd < 0 || fd as usize >= self.limit() {
            self.generation.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::EBADF);
        }
        let fd = fd as usize;
        self.update(|t| {
            let mut res = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
            if !res.get(fd).copied().unwrap_or(false) {
                return Err(Errno::EBADF);
            }
            res[fd] = false;
            self.reserved_count.fetch_sub(1, Ordering::Release);
            drop(res);
            while t.entries.len() <= fd {
                t.entries.push(None);
                t.cloexec.push(false);
            }
            t.entries[fd] = Some(file);
            t.cloexec[fd] = cloexec;
            Ok::<_, Errno>(fd as u64)
        })
    }

    /// Atomically reserve up to `max` lowest free descriptor numbers below
    /// `limit()` so concurrent allocations (`insert`/`dup2`) cannot claim them
    /// before [`Self::install_reserved`] or [`Self::release_reserved`]. Does
    /// not clone or republish the RCU `Table`.
    pub fn reserve_free(&self, max: usize) -> Vec<i32> {
        if max == 0 {
            return Vec::new();
        }
        let limit = self.limit();
        self.cur.write(|t| {
            let mut res = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::with_capacity(max);
            for i in 0..limit {
                if out.len() >= max {
                    break;
                }
                let occupied = t.entries.get(i).is_some_and(|e| e.is_some());
                let is_res = res.get(i).copied().unwrap_or(false);
                if !occupied && !is_res {
                    if res.len() <= i {
                        res.resize(i + 1, false);
                    }
                    res[i] = true;
                    out.push(i as i32);
                }
            }
            if !out.is_empty() {
                self.reserved_count.fetch_add(out.len(), Ordering::Release);
            }
            (None, out)
        })
    }

    /// Release descriptor numbers previously reserved by [`Self::reserve_free`].
    pub fn release_reserved(&self, fds: &[i32]) {
        if fds.is_empty() {
            return;
        }
        let mut res = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        let mut freed = 0usize;
        for &fd in fds {
            if fd >= 0 && (fd as usize) < res.len() && res[fd as usize] {
                res[fd as usize] = false;
                freed += 1;
            }
        }
        if freed > 0 {
            self.reserved_count.fetch_sub(freed, Ordering::Release);
        }
    }

    /// Drop every descriptor, as the kernel does when a process dies. A pipe
    /// end left open would leave a reader waiting for an EOF that never comes.
    pub fn close_all(&self) {
        let _ = self.update(|t| {
            t.entries.clear();
            t.cloexec.clear();
            Ok::<_, ()>(())
        });
    }

    /// Close (or mark close-on-exec) every open descriptor in `[first, last]`.
    /// Gaps in the range are skipped, not faulted -- the point is "shut
    /// everything from here up" without knowing which are open.
    pub fn close_range(&self, first: u32, last: u32, cloexec_only: bool) {
        let _ = self.update(|t| {
            let hi = (last as usize).min(t.entries.len().saturating_sub(1));
            for fd in (first as usize)..=hi {
                if t.entries.get(fd).is_none_or(|e| e.is_none()) {
                    continue;
                }
                if cloexec_only {
                    if fd < t.cloexec.len() {
                        t.cloexec[fd] = true;
                    }
                } else {
                    t.entries[fd] = None;
                }
            }
            Ok::<_, ()>(())
        });
    }

    /// Wait until no replaced copy of the table outlives this call: what
    /// the copies held that nothing else does is dropped by then. A
    /// `close` whose description undoes something when it goes calls it,
    /// so the lock or name is gone when the call returns, as on Linux.
    pub fn settle(&self) {
        self.cur.settle();
    }

    pub fn close(&self, fd: i32) -> Result<(), Errno> {
        if fd < 0 {
            self.generation.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::EBADF);
        }
        self.update(|t| match t.entries.get_mut(fd as usize) {
            Some(slot) if slot.is_some() => {
                *slot = None;
                Ok(())
            }
            _ => Err(Errno::EBADF),
        })
    }

    pub fn set_cloexec(&self, fd: i32, on: bool) -> Result<(), Errno> {
        self.update(|t| {
            if fd < 0 || fd as usize >= t.cloexec.len() || t.entries[fd as usize].is_none() {
                return Err(Errno::EBADF);
            }
            t.cloexec[fd as usize] = on;
            Ok(())
        })
    }

    pub fn cloexec(&self, fd: i32) -> Result<bool, Errno> {
        // A closed descriptor still has a slot in the flag vector, so check
        // the entry too -- otherwise `F_GETFD` answers for a descriptor that
        // is not there.
        self.read(|t| {
            if fd < 0
                || fd as usize >= t.cloexec.len()
                || t.entries.get(fd as usize).is_none_or(|e| e.is_none())
            {
                return Err(Errno::EBADF);
            }
            Ok(t.cloexec[fd as usize])
        })
    }

    /// Drop every close-on-exec descriptor, as `execve` does.
    pub fn close_on_exec(&self) {
        let _ = self.update(|t| {
            for (i, flag) in t.cloexec.iter().enumerate() {
                if *flag {
                    t.entries[i] = None;
                }
            }
            Ok::<_, ()>(())
        });
    }

    /// How many times the table has changed.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Every open descriptor, with its description. `fork` needs this when the
    /// child is a separate address space: a cloned `Arc` names a memory the
    /// child lacks, so it is sent a description of each fd and rebuilds it
    /// (`gex_fork_fds` in the browser shim).
    pub fn entries(&self) -> Vec<(i32, Arc<OpenFile>, bool)> {
        self.read(|t| {
            t.entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.as_ref().map(|f| (i as i32, Arc::clone(f), t.cloexec[i])))
                .collect()
        })
    }

    /// The table written for a snapshot ([`crate::snap`]): each open
    /// descriptor's number and close-on-exec flag, and its description (the
    /// path, flags, offset and access it was opened with, then what its
    /// handle writes of itself, `FileHandle::snap`). A description two
    /// descriptors share is written once ([`crate::snap::Ids`]). A handle
    /// that cannot be carried refuses the whole table.
    pub fn snap(&self, w: &mut crate::snap::W, ids: &mut crate::snap::Ids) -> Result<(), crate::snap::Refused> {
        let entries = self.entries();
        w.section(SNAP_FDS, 1, |w| {
            w.len_of(entries.len());
            for (fd, f, cloexec) in &entries {
                w.i32(*fd);
                w.bool(*cloexec);
                snap_desc(f, w, ids).map_err(|e| crate::snap::Refused::new(format!("fd {fd}: {}", e.0)))?;
            }
            Ok(())
        })
    }

    /// What a snapshot of this table would refuse, each descriptor tried on
    /// its own (where [`Self::snap`] stops at the first): for a survey of
    /// what a snapshot of a whole system still lacks. Writes nothing kept.
    pub fn snap_refusals(&self, ids: &mut crate::snap::Ids) -> Vec<(i32, String, String)> {
        let mut out = Vec::new();
        for (fd, f, _) in self.entries() {
            let (_, first) = ids.of(&f);
            if !first {
                continue;
            }
            if f.unlink_on_close.is_some() {
                out.push((fd, f.path.clone(), "a file to be removed at its close".to_string()));
                continue;
            }
            let mut scratch = crate::snap::W::new();
            if let Err(e) = f.handle.snap(&mut scratch, ids) {
                out.push((fd, f.path.clone(), e.0));
            }
        }
        out
    }

    /// Every open descriptor and the path behind it.
    pub fn list(&self) -> Vec<(i32, String)> {
        self.read(|t| {
            t.entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.as_ref().map(|f| (i as i32, f.path.clone())))
                .collect()
        })
    }

    /// Duplicate the table, sharing every open-file description. This is what
    /// `fork` needs: the child sees the same offsets.
    pub fn clone_table(&self) -> FdTable {
        self.clone()
    }
}

/// A handle over one end of a pipe.
#[derive(Debug)]
pub struct PipeEnd {
    pub pipe: Arc<Pipe>,
    pub write: bool,
}

impl FileHandle for PipeEnd {
    /// Which end, and its pipe: the pipe's contents the first time a
    /// snapshot meets it (its number after), so both ends, in however many
    /// descriptors and processes, are of one pipe again.
    fn snap(&self, w: &mut crate::snap::W, ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        w.bool(self.write);
        let (id, first) = ids.of(&self.pipe);
        w.u32(id);
        w.bool(first);
        if first {
            self.pipe.snap(w);
        }
        Ok(crate::snap::KIND_PIPE)
    }

    /// A pipe is in the pipes' filesystem.
    fn fs_dev(&self) -> u64 {
        crate::vfs::anon_dev(crate::vfs::DevKey::Kind("pipefs"))
    }

    /// An empty pipe is not readable -- the trait default "yes" is right for a
    /// file and wrong here, and a `select` on it would spin ready/read-nothing.
    /// A write end is never readable (select would report it ready for
    /// reading when asked about both directions; Linux does not).
    fn poll_readable(&self) -> bool {
        !self.write && self.pipe.readable()
    }

    fn available(&self) -> Option<u64> {
        Some(if self.write { 0 } else { self.pipe.buffered() as u64 })
    }

    fn poll_writable(&self) -> bool {
        !self.write || self.pipe.writable()
    }

    /// The read end hangs up when the last writer is gone, data or not.
    fn poll_hup(&self) -> bool {
        !self.write && self.pipe.hung_up()
    }

    fn write_room(&self) -> Option<u64> {
        self.write.then(|| self.pipe.room() as u64)
    }

    fn pipe_capacity(&self) -> Option<u64> {
        Some(self.pipe.capacity() as u64)
    }

    fn set_pipe_capacity(&self, arg: u32, privileged: bool) -> SysResult {
        self.pipe.set_capacity(arg, privileged)
    }

    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> SysResult {
        if self.write {
            return Err(Errno::EBADF);
        }
        self.pipe.read(buf)
    }

    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        if !self.write {
            return Err(Errno::EBADF);
        }
        self.pipe.write(buf)
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata {
            file_type: FileType::Fifo,
            size: 0,
            mode: 0o600,
            ino: crate::vfs::anon_ino(Arc::as_ptr(&self.pipe) as *const u8),
            mtime: 0,
            nlink: 1,
            rdev: 0,
            dev: 0,
            times: Default::default(),
            owner: None,
        })
    }

    fn is_stream(&self) -> bool {
        true
    }

    fn wait_queue(&self) -> u32 {
        self.pipe.wait_queue()
    }

    fn wakes(&self) -> Option<u64> {
        Some(self.pipe.wakes())
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        self.pipe.close_end(self.write);
    }
}

/// One open description as a snapshot keeps it: its number in `ids`, and
/// where it is first met, its path, flags, offset, access and its handle's
/// own state (`FileHandle::snap`). A descriptor table's entries, and
/// descriptions in flight in a socket, are written so.
pub fn snap_desc(f: &Arc<OpenFile>, w: &mut crate::snap::W, ids: &mut crate::snap::Ids) -> Result<(), crate::snap::Refused> {
    let (id, first) = ids.of(f);
    w.u32(id);
    if !first {
        return Ok(());
    }
    w.str(&f.path);
    w.u64(f.flags());
    w.u64(f.offset());
    w.bool(f.readable);
    w.bool(f.writable);
    if f.unlink_on_close.is_some() {
        return Err(crate::snap::Refused::new(format!("a file to be removed at its close ({})", f.path)));
    }
    let mut inner = crate::snap::W::new();
    let kind = f.handle.snap(&mut inner, ids).map_err(|e| crate::snap::Refused::new(format!("{}: {}", f.path, e.0)))?;
    w.u16(kind);
    w.bytes(&inner.into_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipe_pair() -> (Arc<OpenFile>, Arc<OpenFile>) {
        let p = Arc::new(Pipe::new());
        let r = OpenFile::new(Arc::new(PipeEnd { pipe: Arc::clone(&p), write: false }), "r".into(), 0, true, false);
        let w = OpenFile::new(Arc::new(PipeEnd { pipe: p, write: true }), "w".into(), 1, false, true);
        (r, w)
    }

    /// A close drops the description when it returns, with readers about:
    /// the pipe's reader sees end of file at once.
    #[test]
    fn a_close_closes_the_description_at_once() {
        let t = FdTable::new();
        let (r, w) = pipe_pair();
        let weak = Arc::downgrade(&w);
        t.install(3, r, false).unwrap();
        t.install(4, w, false).unwrap();
        let rd = t.get(3).unwrap();
        t.close(4).unwrap();
        assert!(weak.upgrade().is_none(), "the write end outlived its close");
        assert!(rd.handle.poll_hup());
    }

    /// Readers in their own slots (the page's Workers) look descriptors up
    /// while another thread closes and replaces them: every lookup finds one
    /// description or none, and nothing freed is ever read.
    #[test]
    fn lookups_race_closes_and_replacements() {
        use std::sync::atomic::AtomicBool;
        let t = Arc::new(FdTable::new());
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (1..5)
            .map(|id| {
                let (t, stop) = (t.clone(), stop.clone());
                std::thread::spawn(move || {
                    crate::sync::set_thread_id(id);
                    let (mut found, mut gone) = (0u64, 0u64);
                    while !stop.load(Ordering::Relaxed) {
                        match t.get(7) {
                            Ok(f) => {
                                assert!(f.path == "r" || f.path == "w");
                                found += 1;
                            }
                            Err(e) => {
                                assert_eq!(e, Errno::EBADF);
                                gone += 1;
                            }
                        }
                    }
                    (found, gone)
                })
            })
            .collect();
        for i in 0..20_000 {
            let (r, w) = pipe_pair();
            t.install(7, if i % 2 == 0 { r } else { w }, false).unwrap();
            if i % 3 == 0 {
                t.close(7).unwrap();
            }
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            let (found, _) = r.join().unwrap();
            assert!(found > 0);
        }
    }

    #[test]
    fn reserve_free_blocks_insert_and_releases() {
        let t = FdTable::new();
        let (r0, w0) = pipe_pair();
        assert_eq!(t.insert(r0, false).unwrap(), 0);
        let a = t.reserve_free(3);
        assert_eq!(a, vec![1, 2, 3]);
        // Second reservation must get disjoint descriptors.
        let b = t.reserve_free(2);
        assert_eq!(b, vec![4, 5]);
        // Ordinary insert must skip every reserved descriptor.
        assert_eq!(t.insert(w0.clone(), false).unwrap(), 6);
        // Reserved descriptors are not open yet.
        assert_eq!(t.get(1).unwrap_err(), Errno::EBADF);
        // Fork (`clone`) drops in-flight reservations in the child.
        let child = t.clone();
        assert_eq!(child.insert(w0.clone(), false).unwrap(), 1);
        // Ordinary `dup2`/`install` must refuse (`EBUSY`) to steal a reserved slot.
        assert_eq!(t.install(2, w0.clone(), true).unwrap_err(), Errno::EBUSY);
        // `install_reserved` opens the reserved slot and clears its reservation;
        // calling it on an unreserved slot fails with `EBADF`.
        assert_eq!(t.install_reserved(9, w0.clone(), true).unwrap_err(), Errno::EBADF);
        assert_eq!(t.install_reserved(2, w0.clone(), true).unwrap(), 2);
        assert!(t.get(2).is_ok());
        t.release_reserved(&[1, 3]);
        assert_eq!(t.insert(w0.clone(), false).unwrap(), 1);
        assert_eq!(t.insert(w0.clone(), false).unwrap(), 3);
        // `b` is still reserved until released.
        assert_eq!(t.insert(w0.clone(), false).unwrap(), 7);
        t.release_reserved(&b);
        assert_eq!(t.insert(w0, false).unwrap(), 4);
    }
}
