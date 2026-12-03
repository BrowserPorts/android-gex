//! A filesystem that lives in another wasm module.
//!
//! Each guest process is a Worker with its own memory, so a `TmpFs` in one is
//! invisible to the others; shared files instead live in the global kernel
//! module every Worker instantiates against one shared memory. This is the
//! client half: a `FileSystem`/`FileHandle` holding only an id and forwarding
//! every call, like [`crate::proc::Remote`].
//!
//! Addresses, not pointers, cross the boundary: every call passes an offset
//! into the caller's memory and the other side copies with `memory.copy` over
//! two memories, which is why the buffers here are ordinary `Vec<u8>`.
//! Structures cross as bytes in the layouts encoded below; both modules
//! compile these same functions.

use std::sync::{Arc, OnceLock};

use crate::errno::Errno;
use crate::vfs::{DirEntry, FileHandle, FileSystem, FileType, Metadata, SysResult};

/// Multi-filesystem remote calls taking a global-kernel `fs_id: u32`
/// (`0` = shared rootfs, `1..` = dynamically mounted filesystems).
#[derive(Clone, Copy)]
pub struct MultiRemote {
    pub open: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        flags: u64,
        mode: u32,
        now: i64,
        has_maker: i32,
        uid: u32,
        gid: u32,
        exact_mode: i32,
    ) -> i32,
    pub path_meta: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, nofollow: i32, out: crate::PAddr) -> i32,
    pub read_link: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, out: crate::PAddr, cap: u32) -> i32,
    pub walk: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        mounts: crate::PAddr,
        mounts_len: u32,
        follow: u32,
        out: crate::PAddr,
        cap: u32,
    ) -> i32,
    pub walk_meta: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        mounts: crate::PAddr,
        mounts_len: u32,
        out: crate::PAddr,
    ) -> i32,
    pub unlink: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, now: i64) -> i32,
    pub mkdir: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        mode: u32,
        now: i64,
        has_maker: i32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub rmdir: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, now: i64) -> i32,
    pub rename: extern "C" fn(
        fs_id: u32,
        from: crate::PAddr,
        from_len: u32,
        to: crate::PAddr,
        to_len: u32,
        noreplace: u32,
        now: i64,
    ) -> i32,
    pub chmod: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, mode: u32) -> i32,
    pub chown: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, uid_set: i32, uid: u32, gid_set: i32, gid: u32) -> i32,
    pub fchown: extern "C" fn(handle: i32, uid_set: i32, uid: u32, gid_set: i32, gid: u32) -> i32,
    pub symlink: extern "C" fn(
        fs_id: u32,
        target: crate::PAddr,
        target_len: u32,
        path: crate::PAddr,
        path_len: u32,
        now: i64,
        has_maker: i32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub link: extern "C" fn(fs_id: u32, from: crate::PAddr, from_len: u32, to: crate::PAddr, to_len: u32, now: i64) -> i32,
    pub mksocket: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, now: i64, has_maker: i32, uid: u32, gid: u32) -> i32,
    pub mknod: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        mode: u32,
        rdev: u64,
        now: i64,
        has_maker: i32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub set_mtime: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, secs: i64) -> i32,
    pub set_times: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        a_s: i64,
        a_ns: u32,
        m_s: i64,
        m_ns: u32,
        now: i64,
    ) -> i32,
    pub xattr: extern "C" fn(
        fs_id: u32,
        handle: i32,
        path: crate::PAddr,
        path_len: u32,
        op: u32,
        name: crate::PAddr,
        name_len: u32,
        buf: crate::PAddr,
        len: u32,
        flags: u32,
    ) -> i32,
    pub access: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, mode: u32) -> i32,
    pub fileattr: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, set: i32, flags: u32, projid: u32, out: crate::PAddr) -> i32,
    pub verity: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, set: i32, buf: crate::PAddr, len: u32) -> i32,
    pub info: extern "C" fn(fs_id: u32, out: crate::PAddr, cap: u32) -> i32,
    pub remount: extern "C" fn(fs_id: u32, flags: u64) -> i32,
    pub meta_ex: extern "C" fn(handle: i32, out: crate::PAddr) -> i32,
    pub write_as: extern "C" fn(
        handle: i32,
        offset: u64,
        at: crate::PAddr,
        len: u32,
        now: i64,
        has_sender: i32,
        pid: i32,
        uid: u32,
        gid: u32,
        sid: u32,
    ) -> i32,
    pub handle_info: extern "C" fn(handle: i32, op: u32, arg: u32) -> i64,
    pub bpf_pin: extern "C" fn(
        fs_id: u32,
        path: crate::PAddr,
        path_len: u32,
        blob: crate::PAddr,
        blob_len: u32,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub bpf_get: extern "C" fn(fs_id: u32, path: crate::PAddr, path_len: u32, out: crate::PAddr, cap: u32) -> i32,
}

static MULTI: OnceLock<MultiRemote> = OnceLock::new();

pub fn set_multi(m: MultiRemote) {
    let _ = MULTI.set(m);
}

/// The calls a remote filesystem is reached by.
///
/// Every address is an offset into the *calling* process's memory, and every
/// `i32` return is a count or a negated errno. Plain function pointers so a
/// host can fill them in from wasm imports; see [`crate::proc::Remote`].
#[derive(Clone, Copy)]
pub struct Remote {
    /// Open, returning a handle id or a negated errno. A file created or
    /// truncated is stamped at `now`, the caller's clock.
    pub open: extern "C" fn(path: crate::PAddr, path_len: u32, flags: u64, mode: u32, now: i64) -> i32,
    pub close: extern "C" fn(handle: i32),
    /// A second id for one open file, for a child to inherit. Returns the
    /// new id or a negated errno.
    pub dup: extern "C" fn(handle: i32) -> i32,
    pub read: extern "C" fn(handle: i32, offset: u64, at: crate::PAddr, len: u32) -> i32,
    /// Write, and stamp the file at `now` (the caller's clock: the global
    /// kernel has none) when anything was written.
    pub write: extern "C" fn(handle: i32, offset: u64, at: crate::PAddr, len: u32, now: i64) -> i32,
    /// Write this handle's metadata as [`META_BYTES`] bytes at `at`.
    pub meta: extern "C" fn(handle: i32, at: crate::PAddr) -> i32,
    pub truncate: extern "C" fn(handle: i32, len: u64) -> i32,
    /// [`FileHandle::advise`]: 0 or a negated errno.
    pub advise: extern "C" fn(handle: i32, offset: u64, len: u64, advice: u32) -> i32,
    /// [`FileHandle::share_from`]: handle `dst` (empty) made a copy of all
    /// of `src` that shares its bytes until written. The size copied, a
    /// negated errno, or [`NOT_SHARED`] where the file system cannot (the
    /// caller copies the bytes itself).
    pub share: extern "C" fn(dst: i32, src: i32) -> i64,
    /// [`FileHandle::sync`] (`data_only` 1 for `fdatasync`): 0 or a negated errno.
    pub sync: extern "C" fn(handle: i32, data_only: u32) -> i32,
    /// Write the directory listing at `at`, or `-ERANGE` if `cap` is short
    /// (with the size it takes in the first 4 bytes, little-endian, when
    /// `cap` holds them).
    pub read_dir: extern "C" fn(handle: i32, at: crate::PAddr, cap: u32) -> i32,
    pub path_meta: extern "C" fn(path: crate::PAddr, path_len: u32, at: crate::PAddr) -> i32,
    pub read_link: extern "C" fn(path: crate::PAddr, path_len: u32, at: crate::PAddr, cap: u32) -> i32,
    /// [`crate::vfs::walk_links`] there: the path reached into `at` (its
    /// length, with [`WALK_AT_MOUNT`] set if it stopped at a mount), or a
    /// negated errno. `mounts` is the other mount points, NUL-separated.
    pub walk: extern "C" fn(path: crate::PAddr, path_len: u32, mounts: crate::PAddr, mounts_len: u32, follow: u32, at: crate::PAddr, cap: u32) -> i32,
    /// [`crate::vfs::FileSystem::walk_metadata`] there: the metadata
    /// ([`META_BYTES`]) into `at` and 0, a negated errno, or
    /// [`WALK_META_AT_MOUNT`] with nothing written.
    pub walk_meta: extern "C" fn(path: crate::PAddr, path_len: u32, mounts: crate::PAddr, mounts_len: u32, at: crate::PAddr) -> i32,
    pub unlink: extern "C" fn(path: crate::PAddr, path_len: u32) -> i32,
    /// Make a directory, dated `now` (the caller's clock).
    pub mkdir: extern "C" fn(path: crate::PAddr, path_len: u32, mode: u32, now: i64) -> i32,
    pub rmdir: extern "C" fn(path: crate::PAddr, path_len: u32) -> i32,
    /// `rename`; `noreplace` bit 0 is `RENAME_NOREPLACE`, checked with the
    /// move under the filesystem's lock, and the bits above it the
    /// directory renames the calling thread holds off
    /// ([`super::own_holds`]), which its own rename does not wait for.
    pub rename: extern "C" fn(from: crate::PAddr, from_len: u32, to: crate::PAddr, to_len: u32, noreplace: u32) -> i32,
    /// [`FileHandle::moved`]: the path the handle's directory was opened at,
    /// the path it has now and the epoch in decimal, NUL-separated, at
    /// `at`; their length, `-ENOSYS` for
    /// a handle that does not follow its directory, `-ENOENT` once it is
    /// removed, `-ERANGE` when `cap` will not hold them.
    pub moved: extern "C" fn(handle: i32, at: crate::PAddr, cap: u32) -> i32,
    /// [`FileHandle::rename_epoch`] of the one filesystem there, truncated.
    pub rename_epoch: extern "C" fn() -> i32,
    /// [`FileHandle::hold_renames`]: 1 when the filesystem has the lock.
    pub hold_renames: extern "C" fn(handle: i32, owner: i32, on: u32) -> i32,
    pub chmod: extern "C" fn(path: crate::PAddr, path_len: u32, mode: u32) -> i32,
    /// `fchmod` on an open handle.
    pub fchmod: extern "C" fn(handle: i32, mode: u32) -> i32,
    pub symlink: extern "C" fn(target: crate::PAddr, target_len: u32, path: crate::PAddr, path_len: u32) -> i32,
    pub link: extern "C" fn(from: crate::PAddr, from_len: u32, to: crate::PAddr, to_len: u32) -> i32,
    /// Put a socket node at a path.
    ///
    /// Not read -- only stat'd: Xvfb binds `/tmp/.X11-unix/X0` and its startup
    /// script waits for that path to exist before launching a client.
    pub mksocket: extern "C" fn(path: crate::PAddr, path_len: u32) -> i32,
    /// Set a path's modification time (`utimensat`, a bundle's file times).
    pub set_mtime: extern "C" fn(path: crate::PAddr, path_len: u32, secs: i64) -> i32,
    /// Set an open file's modification time. The global kernel has no clock
    /// of its own, so a write's time is the writing process's: it stamps the
    /// file after each write.
    pub touch: extern "C" fn(handle: i32, secs: i64) -> i32,
    /// `utimensat` with nanoseconds: a time whose nanoseconds are
    /// [`OMIT`] is left alone; `now` is the caller's clock, for the change
    /// time.
    pub set_times: extern "C" fn(path: crate::PAddr, path_len: u32, a_s: i64, a_ns: u32, m_s: i64, m_ns: u32, now: i64) -> i32,
    /// `futimens`, likewise.
    pub set_times_fd: extern "C" fn(handle: i32, a_s: i64, a_ns: u32, m_s: i64, m_ns: u32, now: i64) -> i32,
    /// An extended-attribute call ([`super::XattrOp`]; `op` one of
    /// [`xattr_op`]) on open `handle`, or on `path` when `handle` is
    /// negative. `buf` is the value to set, or where a value or the name
    /// list goes (`len` 0: only the size). A count, or a negated errno.
    pub xattr: extern "C" fn(handle: i32, path: crate::PAddr, path_len: u32, op: u32, name: crate::PAddr, name_len: u32, buf: crate::PAddr, len: u32, flags: u32) -> i32,
}

/// `Remote::xattr`'s `op`.
pub mod xattr_op {
    pub const GET: u32 = 0;
    pub const SET: u32 = 1;
    pub const LIST: u32 = 2;
    pub const REMOVE: u32 = 3;
}

/// [`super::XattrOp`] as `Remote::xattr`'s arguments, called on `handle`
/// (or the path when negative): the one encoding both sides share.
fn xattr_call(remote: &Remote, handle: i32, path: &str, op: super::XattrOp<'_>) -> Result<usize, Errno> {
    use super::XattrOp;
    let (pa, pn) = at(path.as_bytes());
    let r = match op {
        XattrOp::Get { name, buf } => {
            let (na, nn) = at(name.as_bytes());
            (remote.xattr)(handle, pa, pn, xattr_op::GET, na, nn, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32, 0)
        }
        XattrOp::Set { name, value, flags } => {
            let (na, nn) = at(name.as_bytes());
            (remote.xattr)(handle, pa, pn, xattr_op::SET, na, nn, value.as_ptr() as crate::PAddr, value.len() as u32, flags)
        }
        XattrOp::List { buf } => (remote.xattr)(handle, pa, pn, xattr_op::LIST, 0 as crate::PAddr, 0, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32, 0),
        XattrOp::Remove { name } => {
            let (na, nn) = at(name.as_bytes());
            (remote.xattr)(handle, pa, pn, xattr_op::REMOVE, na, nn, 0 as crate::PAddr, 0, 0)
        }
    };
    ok(r).map(|n| n as usize)
}

/// The nanoseconds of a time `set_times` leaves alone.
pub const OMIT: u32 = u32::MAX;

/// Set in `walk`'s answer when the walk stopped at another mount.
pub const WALK_AT_MOUNT: i32 = 1 << 30;

/// `walk_meta`'s answer when the walk stopped at another mount.
pub const WALK_META_AT_MOUNT: i32 = 1;

/// `MultiRemote::open`'s sentinel when the path is a char or block device node
/// that must be opened against the calling process's local device drivers
/// (loop, dm, tun, goldfish, etc.) rather than inside the global kernel.
pub const OPEN_LOCAL_DEV: i32 = -4096;

/// A time for `Remote::set_times`.
pub fn time_arg(t: Option<(i64, u32)>) -> (i64, u32) {
    t.unwrap_or((0, OMIT))
}

/// The inverse of [`time_arg`].
pub fn time_of(s: i64, ns: u32) -> Option<(i64, u32)> {
    (ns != OMIT).then_some((s, ns))
}

/// Extended serialised [`Metadata`] size carrying `rdev` and `owner`.
pub const META_EX_BYTES: usize = 96;

pub fn encode_meta_ex(m: &Metadata, changes: u64) -> [u8; META_EX_BYTES] {
    let mut out = [0u8; META_EX_BYTES];
    out[..META_BYTES].copy_from_slice(&encode_meta(m, changes));
    out[72..80].copy_from_slice(&m.rdev.to_le_bytes());
    if let Some((uid, gid)) = m.owner {
        out[80..84].copy_from_slice(&1u32.to_le_bytes());
        out[84..88].copy_from_slice(&uid.to_le_bytes());
        out[88..92].copy_from_slice(&gid.to_le_bytes());
    }
    out
}

pub fn decode_meta_ex(b: &[u8]) -> Metadata {
    let mut md = decode_meta(&b[..META_BYTES]);
    let u32at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    md.rdev = u64::from_le_bytes(b[72..80].try_into().unwrap());
    if u32at(80) != 0 {
        md.owner = Some((u32at(84), u32at(88)));
    }
    md
}

/// Serialised [`Metadata`] size. Both modules compile this file so they agree,
/// but they are separate wasm artefacts -- a change here means rebuilding both.
pub const META_BYTES: usize = 72;

/// `Metadata` as bytes, in the one layout both modules read, and the
/// handle's [`FileHandle::changes`] (0 for a path's metadata).
pub fn encode_meta(m: &Metadata, changes: u64) -> [u8; META_BYTES] {
    let mut out = [0u8; META_BYTES];
    out[64..72].copy_from_slice(&changes.to_le_bytes());
    out[0..4].copy_from_slice(&(file_type_code(m.file_type)).to_le_bytes());
    out[4..8].copy_from_slice(&m.mode.to_le_bytes());
    out[8..16].copy_from_slice(&m.size.to_le_bytes());
    out[16..24].copy_from_slice(&m.ino.to_le_bytes());
    out[24..32].copy_from_slice(&m.mtime.to_le_bytes());
    out[32..36].copy_from_slice(&m.nlink.to_le_bytes());
    out[36..40].copy_from_slice(&m.times.mtime_ns.to_le_bytes());
    out[40..48].copy_from_slice(&m.times.atime.to_le_bytes());
    out[48..52].copy_from_slice(&m.times.atime_ns.to_le_bytes());
    out[52..60].copy_from_slice(&m.times.ctime.to_le_bytes());
    out[60..64].copy_from_slice(&m.times.ctime_ns.to_le_bytes());
    out
}

/// The inverse of [`encode_meta`]. A code this does not know becomes a
/// regular file, which is the answer that misleads a guest least.
pub fn decode_meta(b: &[u8]) -> Metadata {
    let u32at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let u64at = |i: usize| {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[i..i + 8]);
        u64::from_le_bytes(a)
    };
    Metadata {
        file_type: file_type_of(u32at(0)),
        mode: u32at(4),
        size: u64at(8),
        ino: u64at(16),
        mtime: u64at(24) as i64,
        nlink: u32at(32).max(1),
        rdev: 0,
        dev: 0,
        times: super::Times {
            mtime_ns: u32at(36),
            atime: u64at(40) as i64,
            atime_ns: u32at(48),
            ctime: u64at(52) as i64,
            ctime_ns: u32at(60),
        },
        owner: None,
    }
}

pub fn file_type_code(t: FileType) -> u32 {
    match t {
        FileType::Regular => 0,
        FileType::Directory => 1,
        FileType::Symlink => 2,
        FileType::CharDevice => 3,
        FileType::Fifo => 4,
        FileType::Socket => 5,
        FileType::BlockDevice => 6,
    }
}

pub fn file_type_of(code: u32) -> FileType {
    match code {
        1 => FileType::Directory,
        2 => FileType::Symlink,
        3 => FileType::CharDevice,
        4 => FileType::Fifo,
        5 => FileType::Socket,
        6 => FileType::BlockDevice,
        _ => FileType::Regular,
    }
}

/// A directory listing as bytes: per entry a 16-byte header (name length, type
/// code, inode) then the name. No count -- the reader stops at end of bytes.
pub fn encode_dir(entries: &[DirEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.extend_from_slice(&(e.name.len() as u32).to_le_bytes());
        out.extend_from_slice(&file_type_code(e.file_type).to_le_bytes());
        out.extend_from_slice(&e.ino.to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
    }
    out
}

/// The inverse of [`encode_dir`]. A truncated tail is dropped rather than
/// guessed at.
pub fn decode_dir(mut b: &[u8]) -> Vec<DirEntry> {
    let mut out = Vec::new();
    while b.len() >= 16 {
        let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
        let t = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        let mut ino = [0u8; 8];
        ino.copy_from_slice(&b[8..16]);
        if b.len() < 16 + n {
            break;
        }
        out.push(DirEntry {
            name: String::from_utf8_lossy(&b[16..16 + n]).into_owned(),
            file_type: file_type_of(t),
            ino: u64::from_le_bytes(ino),
        });
        b = &b[16 + n..];
    }
    out
}

/// A count or a negated errno, as every call here reports it.
fn ok(v: i32) -> Result<i32, Errno> {
    if v < 0 {
        Err(Errno(-v))
    } else {
        Ok(v)
    }
}

/// Where a path is staged for the other side to copy out. The address must be
/// real in this process's memory and stay valid across the call.
fn at(b: &[u8]) -> (crate::PAddr, u32) {
    (b.as_ptr() as crate::PAddr, b.len() as u32)
}

fn maker_args() -> (i32, u32, u32) {
    match super::Maker::current() {
        Some((u, g)) => (1, u, g),
        None => (0, 0, 0),
    }
}

fn static_fs_type(s: &str) -> &'static str {
    match s {
        "tmpfs" => "tmpfs",
        "ramfs" => "ramfs",
        "cgroup2" => "cgroup2",
        "cgroup" => "cgroup",
        "tracefs" => "tracefs",
        "sysfs" => "sysfs",
        "devtmpfs" => "devtmpfs",
        "devfs" => "devfs",
        "selinuxfs" => "selinuxfs",
        "bpf" => "bpf",
        "binder" => "binder",
        "ext4" => "ext4",
        "proc" => "proc",
        "debugfs" => "debugfs",
        _ => "tmpfs",
    }
}

struct FsProps {
    dev: u64,
    magic: u64,
    fs_type: &'static str,
    posix_acl: bool,
    keeps_links: bool,
    record: Option<super::mounted::Record>,
    show_options: String,
}

fn query_props(m: &MultiRemote, fs_id: u32) -> Option<FsProps> {
    let mut buf = [0u8; 1024];
    let n = (m.info)(fs_id, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32);
    if n < 32 {
        return None;
    }
    let n = (n as usize).min(buf.len());
    let dev = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let magic = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let mflags = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let bits = buf[24];
    let posix_acl = bits & 1 != 0;
    let keeps_links = bits & 2 != 0;
    let has_record = bits & 4 != 0;
    let tlen = u16::from_le_bytes(buf[26..28].try_into().unwrap()) as usize;
    let slen = u16::from_le_bytes(buf[28..30].try_into().unwrap()) as usize;
    let olen = u16::from_le_bytes(buf[30..32].try_into().unwrap()) as usize;
    if 32 + tlen + slen + olen > n {
        return None;
    }
    let tstr = std::str::from_utf8(&buf[32..32 + tlen]).unwrap_or("tmpfs");
    let source = String::from_utf8_lossy(&buf[32 + tlen..32 + tlen + slen]).into_owned();
    let show_options = String::from_utf8_lossy(&buf[32 + tlen + slen..32 + tlen + slen + olen]).into_owned();
    Some(FsProps {
        dev,
        magic,
        fs_type: static_fs_type(tstr),
        posix_acl,
        keeps_links,
        record: has_record.then_some(super::mounted::Record { source, flags: mflags }),
        show_options,
    })
}

/// A filesystem served by the global kernel.
pub struct RemoteFs {
    fs_id: u32,
    remote: Remote,
    dev: u64,
    magic: u64,
    fs_type: &'static str,
    posix_acl: bool,
    keeps_links: bool,
}

impl RemoteFs {
    pub fn new(remote: Remote) -> RemoteFs {
        Self::for_id(0, remote)
    }

    pub fn for_id(fs_id: u32, remote: Remote) -> RemoteFs {
        let props = MULTI.get().and_then(|m| query_props(m, fs_id));
        match props {
            Some(p) => RemoteFs {
                fs_id,
                remote,
                dev: p.dev,
                magic: p.magic,
                fs_type: p.fs_type,
                posix_acl: p.posix_acl,
                keeps_links: p.keeps_links,
            },
            None => RemoteFs {
                fs_id,
                remote,
                dev: 0,
                magic: 0x0102_1994,
                fs_type: "tmpfs",
                posix_acl: false,
                keeps_links: true,
            },
        }
    }

    /// The calls this filesystem is reached by, for a caller that has an id
    /// rather than a path -- a child adopting a descriptor across a fork.
    pub fn remote(&self) -> Remote {
        self.remote
    }

    fn open_impl(&self, path: &str, flags: u64, mode: u32, exact_mode: bool) -> Result<Arc<dyn FileHandle>, Errno> {
        let p = path.as_bytes();
        let (a, n) = at(p);
        let raw = if let Some(m) = MULTI.get() {
            let (hm, uid, gid) = maker_args();
            (m.open)(self.fs_id, a, n, flags, mode, super::tmpfs::now(), hm, uid, gid, exact_mode as i32)
        } else {
            (self.remote.open)(a, n, flags, mode, super::tmpfs::now())
        };
        if raw == OPEN_LOCAL_DEV {
            let at_open = self.metadata(path)?;
            let rdev = at_open.rdev;
            let block = at_open.file_type == FileType::BlockDevice;
            let ino = at_open.ino;
            let fs_id = self.fs_id;
            let owned_path = path.to_string();
            let fallback = at_open.clone();
            let node: super::devices::NodeMeta = Arc::new(move || {
                if let Some(m) = MULTI.get() {
                    let (pa, pn) = at(owned_path.as_bytes());
                    let mut buf = [0u8; META_EX_BYTES];
                    if (m.path_meta)(fs_id, pa, pn, 0, buf.as_mut_ptr() as crate::PAddr) == 0 {
                        let md = decode_meta_ex(&buf);
                        if matches!(md.file_type, FileType::CharDevice | FileType::BlockDevice) && md.ino == ino {
                            return md;
                        }
                    }
                }
                fallback.clone()
            });
            return if block {
                super::devices::open_block(rdev, node)
            } else {
                super::devices::open_char(rdev, node, flags)
            };
        }
        let h = ok(raw)?;
        Ok(Arc::new(RemoteHandle { id: h, remote: self.remote }))
    }
}

impl std::fmt::Debug for RemoteFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RemoteFs({}, {})", self.fs_id, self.fs_type)
    }
}

impl FileSystem for RemoteFs {
    /// Its watches are the global kernel's, beside the tree.
    fn watched_remotely(&self) -> bool {
        self.fs_id == 0
    }

    fn fs_type(&self) -> &'static str {
        self.fs_type
    }

    fn dev(&self) -> u64 {
        if self.dev != 0 {
            self.dev
        } else {
            super::anon_dev(super::DevKey::Instance(self as *const Self as *const u8 as usize))
        }
    }

    fn magic(&self) -> u64 {
        self.magic
    }

    fn posix_acl(&self) -> bool {
        self.posix_acl
    }

    fn keeps_links(&self) -> bool {
        self.keeps_links
    }

    fn mount_record(&self) -> Option<super::mounted::Record> {
        MULTI.get().and_then(|m| query_props(m, self.fs_id)).and_then(|p| p.record)
    }

    fn show_options(&self) -> String {
        MULTI.get().and_then(|m| query_props(m, self.fs_id)).map_or_else(String::new, |p| p.show_options)
    }

    fn remount(&self, flags: u64) -> bool {
        MULTI.get().is_some_and(|m| (m.remount)(self.fs_id, flags) != 0)
    }

    fn open(&self, path: &str, flags: u64, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        self.open_impl(path, flags, mode, false)
    }

    fn open_mode(&self, path: &str, flags: u64, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        self.open_impl(path, flags, mode, true)
    }

    fn metadata(&self, path: &str) -> Result<Metadata, Errno> {
        let p = path.as_bytes();
        let (a, n) = at(p);
        if let Some(m) = MULTI.get() {
            let mut buf = [0u8; META_EX_BYTES];
            ok((m.path_meta)(self.fs_id, a, n, 0, buf.as_mut_ptr() as crate::PAddr))?;
            return Ok(decode_meta_ex(&buf));
        }
        let mut buf = [0u8; META_BYTES];
        ok((self.remote.path_meta)(a, n, buf.as_mut_ptr() as crate::PAddr))?;
        Ok(decode_meta(&buf))
    }

    fn metadata_nofollow(&self, path: &str) -> Result<Metadata, Errno> {
        let p = path.as_bytes();
        let (a, n) = at(p);
        if let Some(m) = MULTI.get() {
            let mut buf = [0u8; META_EX_BYTES];
            ok((m.path_meta)(self.fs_id, a, n, 1, buf.as_mut_ptr() as crate::PAddr))?;
            return Ok(decode_meta_ex(&buf));
        }
        self.metadata(path)
    }

    fn access(&self, path: &str, mode: u32) -> Result<(), Errno> {
        if let Some(m) = MULTI.get() {
            let (a, n) = at(path.as_bytes());
            return ok((m.access)(self.fs_id, a, n, mode)).map(|_| ());
        }
        self.metadata(path).map(|_| ())
    }

    fn read_link(&self, path: &str) -> Result<String, Errno> {
        let p = path.as_bytes();
        let (a, n) = at(p);
        let mut buf = [0u8; 4096];
        let got = if let Some(m) = MULTI.get() {
            ok((m.read_link)(self.fs_id, a, n, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32))? as usize
        } else {
            ok((self.remote.read_link)(a, n, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32))? as usize
        };
        Ok(String::from_utf8_lossy(&buf[..got]).into_owned())
    }

    fn walk_metadata(&self, abs: &str, mounts: &str) -> Result<Option<Metadata>, Errno> {
        let (a, n) = at(abs.as_bytes());
        let (ma, mn) = at(mounts.as_bytes());
        if let Some(m) = MULTI.get() {
            let mut buf = [0u8; META_EX_BYTES];
            return match ok((m.walk_meta)(self.fs_id, a, n, ma, mn, buf.as_mut_ptr() as crate::PAddr))? {
                WALK_META_AT_MOUNT => Ok(None),
                _ => Ok(Some(decode_meta_ex(&buf))),
            };
        }
        let mut buf = [0u8; META_BYTES];
        match ok((self.remote.walk_meta)(a, n, ma, mn, buf.as_mut_ptr() as crate::PAddr))? {
            WALK_META_AT_MOUNT => Ok(None),
            _ => Ok(Some(decode_meta(&buf))),
        }
    }

    fn walk(&self, abs: &str, follow_final: bool, mounts: &str) -> Result<super::Walked, Errno> {
        let (a, n) = at(abs.as_bytes());
        let (ma, mn) = at(mounts.as_bytes());
        let mut buf = [0u8; 4096];
        let got = if let Some(m) = MULTI.get() {
            ok((m.walk)(self.fs_id, a, n, ma, mn, follow_final as u32, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32))?
        } else {
            ok((self.remote.walk)(a, n, ma, mn, follow_final as u32, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32))?
        };
        let len = (got & !WALK_AT_MOUNT) as usize;
        Ok(super::Walked {
            path: String::from_utf8_lossy(&buf[..len]).into_owned(),
            at_mount: got & WALK_AT_MOUNT != 0,
        })
    }

    fn unlink(&self, path: &str) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            return ok((m.unlink)(self.fs_id, a, n, super::tmpfs::now())).map(|_| ());
        }
        ok((self.remote.unlink)(a, n)).map(|_| ())
    }

    fn mkdir(&self, path: &str, mode: u32) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            let (hm, uid, gid) = maker_args();
            return ok((m.mkdir)(self.fs_id, a, n, mode, super::tmpfs::now(), hm, uid, gid)).map(|_| ());
        }
        ok((self.remote.mkdir)(a, n, mode, super::tmpfs::now())).map(|_| ())
    }

    fn rmdir(&self, path: &str) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            return ok((m.rmdir)(self.fs_id, a, n, super::tmpfs::now())).map(|_| ());
        }
        ok((self.remote.rmdir)(a, n)).map(|_| ())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), Errno> {
        self.rename2(from, to, false)
    }

    fn rename2(&self, from: &str, to: &str, noreplace: bool) -> Result<(), Errno> {
        let (fa, fn_) = at(from.as_bytes());
        let (ta, tn) = at(to.as_bytes());
        let nr = noreplace as u32 | super::own_holds() << 1;
        if let Some(m) = MULTI.get() {
            return ok((m.rename)(self.fs_id, fa, fn_, ta, tn, nr, super::tmpfs::now())).map(|_| ());
        }
        ok((self.remote.rename)(fa, fn_, ta, tn, nr)).map(|_| ())
    }

    fn chmod(&self, path: &str, mode: u32) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            return ok((m.chmod)(self.fs_id, a, n, mode)).map(|_| ());
        }
        ok((self.remote.chmod)(a, n, mode)).map(|_| ())
    }

    fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        if let Some(m) = MULTI.get() {
            let (a, n) = at(path.as_bytes());
            return ok((m.chown)(self.fs_id, a, n, uid.is_some() as i32, uid.unwrap_or(0), gid.is_some() as i32, gid.unwrap_or(0))).map(|_| ());
        }
        self.metadata_nofollow(path).map(|_| ())
    }

    fn xattr(&self, path: &str, op: super::XattrOp<'_>) -> Result<usize, Errno> {
        if let Some(m) = MULTI.get() {
            return xattr_call_multi(m, self.fs_id, -1, path, op);
        }
        xattr_call(&self.remote, -1, path, op)
    }

    fn bpf_pin(&self, rel: &str, obj: crate::bpf::Object, mode: u32, uid: u32, gid: u32) -> Result<(), Errno> {
        let Some(m) = MULTI.get() else {
            return Err(Errno::EPERM);
        };
        let bytes = crate::bpf::serialize_object(&obj)?;
        let (pa, pn) = at(rel.as_bytes());
        let (ba, bn) = at(&bytes);
        ok((m.bpf_pin)(self.fs_id, pa, pn, ba, bn, mode, uid, gid)).map(|_| ())
    }

    fn bpf_get(&self, rel: &str) -> Result<crate::bpf::Object, Errno> {
        let Some(m) = MULTI.get() else {
            self.metadata(rel)?;
            return Err(Errno::EACCES);
        };
        let (pa, pn) = at(rel.as_bytes());
        let mut cap = 65536usize;
        loop {
            let mut buf = vec![0u8; cap];
            let r = (m.bpf_get)(self.fs_id, pa, pn, buf.as_mut_ptr() as crate::PAddr, cap as u32);
            if r < 0 {
                return Err(Errno(-r));
            }
            let n = r as usize;
            if n <= cap {
                buf.truncate(n);
                return crate::bpf::deserialize_object(&buf);
            }
            cap = n;
        }
    }

    fn fileattr_get(&self, path: &str) -> Option<Result<(u32, u32), Errno>> {
        let m = MULTI.get()?;
        let (a, n) = at(path.as_bytes());
        let mut out = [0u8; 8];
        let r = (m.fileattr)(self.fs_id, a, n, 0, 0, 0, out.as_mut_ptr() as crate::PAddr);
        if r == -Errno::ENOSYS.0 {
            return None;
        }
        if r < 0 {
            return Some(Err(Errno(-r)));
        }
        let flags = u32::from_le_bytes(out[0..4].try_into().unwrap());
        let projid = u32::from_le_bytes(out[4..8].try_into().unwrap());
        Some(Ok((flags, projid)))
    }

    fn fileattr_set(&self, path: &str, v: (u32, u32)) -> Option<Result<(), Errno>> {
        let m = MULTI.get()?;
        let (a, n) = at(path.as_bytes());
        let r = (m.fileattr)(self.fs_id, a, n, 1, v.0, v.1, 0);
        if r == -Errno::ENOSYS.0 {
            return None;
        }
        Some(ok(r).map(|_| ()))
    }

    fn verity_get(&self, path: &str) -> Option<Result<Option<Vec<u8>>, Errno>> {
        let m = MULTI.get()?;
        let (a, n) = at(path.as_bytes());
        let mut cap = 4096usize;
        loop {
            let mut buf = vec![0u8; cap];
            let r = (m.verity)(self.fs_id, a, n, 0, buf.as_mut_ptr() as crate::PAddr, cap as u32);
            if r == -Errno::ENOSYS.0 {
                return None;
            }
            if r == -1 {
                return Some(Ok(None));
            }
            if r == -Errno::ERANGE.0 && cap < 1 << 20 {
                cap *= 4;
                continue;
            }
            if r < 0 {
                return Some(Err(Errno(-r)));
            }
            buf.truncate(r as usize);
            return Some(Ok(Some(buf)));
        }
    }

    fn verity_set(&self, path: &str, desc: &[u8]) -> Option<Result<(), Errno>> {
        let m = MULTI.get()?;
        let (a, n) = at(path.as_bytes());
        let r = (m.verity)(self.fs_id, a, n, 1, desc.as_ptr() as crate::PAddr, desc.len() as u32);
        if r == -Errno::ENOSYS.0 {
            return None;
        }
        Some(ok(r).map(|_| ()))
    }

    fn set_mtime(&self, path: &str, secs: i64) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            return ok((m.set_mtime)(self.fs_id, a, n, secs)).map(|_| ());
        }
        ok((self.remote.set_mtime)(a, n, secs)).map(|_| ())
    }

    fn set_times(&self, path: &str, atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        let ((as_, ans), (ms, mns)) = (time_arg(atime), time_arg(mtime));
        if let Some(m) = MULTI.get() {
            return ok((m.set_times)(self.fs_id, a, n, as_, ans, ms, mns, super::tmpfs::now())).map(|_| ());
        }
        ok((self.remote.set_times)(a, n, as_, ans, ms, mns, super::tmpfs::now())).map(|_| ())
    }

    fn link(&self, from: &str, to: &str) -> Result<(), Errno> {
        let (fa, fn_) = at(from.as_bytes());
        let (ta, tn) = at(to.as_bytes());
        if let Some(m) = MULTI.get() {
            return ok((m.link)(self.fs_id, fa, fn_, ta, tn, super::tmpfs::now())).map(|_| ());
        }
        ok((self.remote.link)(fa, fn_, ta, tn)).map(|_| ())
    }

    fn symlink(&self, target: &str, path: &str) -> Result<(), Errno> {
        let (ta, tn) = at(target.as_bytes());
        let (pa, pn) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            let (hm, uid, gid) = maker_args();
            return ok((m.symlink)(self.fs_id, ta, tn, pa, pn, super::tmpfs::now(), hm, uid, gid)).map(|_| ());
        }
        ok((self.remote.symlink)(ta, tn, pa, pn)).map(|_| ())
    }

    fn mksocket(&self, path: &str) -> Result<(), Errno> {
        let (a, n) = at(path.as_bytes());
        if let Some(m) = MULTI.get() {
            let (hm, uid, gid) = maker_args();
            return ok((m.mksocket)(self.fs_id, a, n, super::tmpfs::now(), hm, uid, gid)).map(|_| ());
        }
        ok((self.remote.mksocket)(a, n)).map(|_| ())
    }

    fn mknod(&self, path: &str, mode: u32, rdev: u64) -> Result<(), Errno> {
        if let Some(m) = MULTI.get() {
            let (a, n) = at(path.as_bytes());
            let (hm, uid, gid) = maker_args();
            return ok((m.mknod)(self.fs_id, a, n, mode, rdev, super::tmpfs::now(), hm, uid, gid)).map(|_| ());
        }
        Err(Errno::EPERM)
    }
}

fn xattr_call_multi(m: &MultiRemote, fs_id: u32, handle: i32, path: &str, op: super::XattrOp<'_>) -> Result<usize, Errno> {
    use super::XattrOp;
    let (pa, pn) = at(path.as_bytes());
    let r = match op {
        XattrOp::Get { name, buf } => {
            let (na, nn) = at(name.as_bytes());
            (m.xattr)(fs_id, handle, pa, pn, xattr_op::GET, na, nn, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32, 0)
        }
        XattrOp::Set { name, value, flags } => {
            let (na, nn) = at(name.as_bytes());
            (m.xattr)(fs_id, handle, pa, pn, xattr_op::SET, na, nn, value.as_ptr() as crate::PAddr, value.len() as u32, flags)
        }
        XattrOp::List { buf } => (m.xattr)(fs_id, handle, pa, pn, xattr_op::LIST, 0 as crate::PAddr, 0, buf.as_mut_ptr() as crate::PAddr, buf.len() as u32, 0),
        XattrOp::Remove { name } => {
            let (na, nn) = at(name.as_bytes());
            (m.xattr)(fs_id, handle, pa, pn, xattr_op::REMOVE, na, nn, 0 as crate::PAddr, 0, 0)
        }
    };
    ok(r).map(|n| n as usize)
}

/// One open file in the global kernel; the id is the whole of it. Dropping it
/// closes there, so a process that exits drops its handles with its file table.
struct RemoteHandle {
    id: i32,
    remote: Remote,
}

impl std::fmt::Debug for RemoteHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RemoteHandle({})", self.id)
    }
}

impl Drop for RemoteHandle {
    fn drop(&mut self) {
        (self.remote.close)(self.id);
    }
}

/// A handle onto an id the global kernel already holds -- what `fork` hands a
/// child, so an unlinked or renamed file crosses intact.
pub fn adopt(remote: Remote, id: i32) -> Arc<dyn FileHandle> {
    Arc::new(RemoteHandle { id, remote })
}

/// [`Remote::share`]'s answer where the file system cannot share.
pub const NOT_SHARED: i64 = i64::MIN;

impl FileHandle for RemoteHandle {
    fn remote_id(&self) -> Option<i32> {
        Some(self.id)
    }

    /// Both files the global kernel's: shared there.
    fn share_from(&self, src: &dyn FileHandle) -> Option<SysResult> {
        let src = src.remote_id()?;
        match (self.remote.share)(self.id, src) {
            NOT_SHARED => None,
            n if n < 0 => Some(Err(Errno((-n) as i32))),
            n => Some(Ok(n as u64)),
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        let n = ok((self.remote.read)(
            self.id,
            offset,
            buf.as_mut_ptr() as crate::PAddr,
            buf.len() as u32,
        ))?;
        Ok(n as u64)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> SysResult {
        if let Some(m) = MULTI.get() {
            let (hs, pid, uid, gid, sid) = match crate::unix::Sender::current() {
                Some(c) => (1, c.pid, c.uid, c.gid, c.sid),
                None => (0, 0, 0, 0, 0),
            };
            let n = ok((m.write_as)(
                self.id,
                offset,
                buf.as_ptr() as crate::PAddr,
                buf.len() as u32,
                super::tmpfs::now(),
                hs,
                pid,
                uid,
                gid,
                sid,
            ))?;
            return Ok(n as u64);
        }
        let n = ok((self.remote.write)(
            self.id,
            offset,
            buf.as_ptr() as crate::PAddr,
            buf.len() as u32,
            super::tmpfs::now(),
        ))?;
        Ok(n as u64)
    }

    fn set_mtime(&self, secs: i64) -> Result<(), Errno> {
        ok((self.remote.touch)(self.id, secs)).map(|_| ())
    }

    fn set_times(&self, atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<(), Errno> {
        let ((as_, ans), (ms, mns)) = (time_arg(atime), time_arg(mtime));
        ok((self.remote.set_times_fd)(self.id, as_, ans, ms, mns, super::tmpfs::now())).map(|_| ())
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        if let Some(m) = MULTI.get() {
            let mut buf = [0u8; META_EX_BYTES];
            ok((m.meta_ex)(self.id, buf.as_mut_ptr() as crate::PAddr))?;
            return Ok(decode_meta_ex(&buf));
        }
        let mut buf = [0u8; META_BYTES];
        ok((self.remote.meta)(self.id, buf.as_mut_ptr() as crate::PAddr))?;
        Ok(decode_meta(&buf))
    }

    fn changes(&self) -> u64 {
        self.metadata_changes().map_or(0, |(_, c)| c)
    }

    fn metadata_changes(&self) -> Result<(Metadata, u64), Errno> {
        if let Some(m) = MULTI.get() {
            let mut buf = [0u8; META_EX_BYTES];
            ok((m.meta_ex)(self.id, buf.as_mut_ptr() as crate::PAddr))?;
            return Ok((decode_meta_ex(&buf), u64::from_le_bytes(buf[64..72].try_into().unwrap())));
        }
        let mut buf = [0u8; META_BYTES];
        ok((self.remote.meta)(self.id, buf.as_mut_ptr() as crate::PAddr))?;
        Ok((decode_meta(&buf), u64::from_le_bytes(buf[64..72].try_into().unwrap())))
    }

    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        // Grown rather than sized up front: a listing has no bound the caller
        // knows, and asking its size first is a second call that can go stale.
        let mut cap = 4096;
        loop {
            let mut buf = vec![0u8; cap];
            match (self.remote.read_dir)(self.id, buf.as_mut_ptr() as crate::PAddr, cap as u32) {
                n if n >= 0 => {
                    buf.truncate(n as usize);
                    return Ok(decode_dir(&buf));
                }
                // the size the listing takes, when the other side says it
                n if -n == Errno::ERANGE.0 && cap < 1 << 24 => {
                    let need = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    cap = if need > cap && need <= 1 << 24 { need } else { cap * 4 };
                }
                n => return Err(Errno(-n)),
            }
        }
    }

    fn chmod(&self, mode: u32) -> Option<Result<(), Errno>> {
        Some(ok((self.remote.fchmod)(self.id, mode)).map(|_| ()))
    }

    fn chown(&self, uid: Option<u32>, gid: Option<u32>) -> Option<Result<(), Errno>> {
        let m = MULTI.get()?;
        Some(ok((m.fchown)(self.id, uid.is_some() as i32, uid.unwrap_or(0), gid.is_some() as i32, gid.unwrap_or(0))).map(|_| ()))
    }

    fn write_keeps_position(&self) -> bool {
        MULTI.get().is_some_and(|m| (m.handle_info)(self.id, 0, 0) != 0)
    }

    fn refuses_positioned_io(&self) -> bool {
        MULTI.get().is_some_and(|m| (m.handle_info)(self.id, 1, 0) != 0)
    }

    fn is_stream(&self) -> bool {
        MULTI.get().is_some_and(|m| (m.handle_info)(self.id, 8, 0) != 0)
    }

    fn poll_readable(&self) -> bool {
        MULTI.get().map_or(true, |m| (m.handle_info)(self.id, 2, 0) != 0)
    }

    fn poll_pri(&self) -> bool {
        MULTI.get().is_some_and(|m| (m.handle_info)(self.id, 3, 0) != 0)
    }

    fn poll_reported(&self, revents: u16) {
        if let Some(m) = MULTI.get() {
            (m.handle_info)(self.id, 4, revents as u32);
        }
    }

    fn wait_queue(&self) -> u32 {
        MULTI.get().map_or(0, |m| (m.handle_info)(self.id, 5, 0) as u32)
    }

    fn cgroup(&self) -> Option<u64> {
        let m = MULTI.get()?;
        let v = (m.handle_info)(self.id, 6, 0);
        (v >= 0).then_some(v as u64)
    }

    fn device_size(&self) -> Option<u64> {
        let m = MULTI.get()?;
        let v = (m.handle_info)(self.id, 7, 0);
        (v >= 0).then_some(v as u64)
    }

    fn xattr(&self, op: super::XattrOp<'_>) -> Option<Result<usize, Errno>> {
        Some(xattr_call(&self.remote, self.id, "", op))
    }

    fn rename_epoch(&self) -> Option<u64> {
        Some((self.remote.rename_epoch)() as u32 as u64)
    }

    fn hold_renames(&self, owner: i32, on: bool) -> bool {
        (self.remote.hold_renames)(self.id, owner, on as u32) == 1
    }

    fn moved(&self) -> Option<Result<super::Moved, Errno>> {
        let mut cap = 512;
        loop {
            let mut buf = vec![0u8; cap];
            match (self.remote.moved)(self.id, buf.as_mut_ptr() as crate::PAddr, cap as u32) {
                n if n >= 0 => {
                    buf.truncate(n as usize);
                    let s = String::from_utf8(buf).ok()?;
                    let mut parts = s.split('\0');
                    let (was, now, epoch) = (parts.next()?, parts.next()?, parts.next()?.parse().ok()?);
                    return Some(Ok(super::Moved { was: was.to_string(), now: now.to_string(), epoch }));
                }
                n if -n == Errno::ERANGE.0 && cap < 1 << 16 => cap *= 8,
                n if -n == Errno::ENOSYS.0 => return None,
                n => return Some(Err(Errno(-n))),
            }
        }
    }

    fn advise(&self, offset: u64, len: u64, advice: u32) -> Result<(), Errno> {
        ok((self.remote.advise)(self.id, offset, len, advice)).map(|_| ())
    }

    fn sync(&self, data_only: bool) -> Result<(), Errno> {
        ok((self.remote.sync)(self.id, data_only as u32)).map(|_| ())
    }

    fn truncate(&self, len: u64) -> Result<(), Errno> {
        ok((self.remote.truncate)(self.id, len))?;
        (self.remote.touch)(self.id, super::tmpfs::now());
        Ok(())
    }
}
