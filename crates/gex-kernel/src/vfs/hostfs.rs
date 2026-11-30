//! Passthrough to the host filesystem.
//!
//! Only meaningful on the native runtime; the browser mounts OPFS or a
//! read-only image at the same points. A `root` prefix confines the guest to
//! a subtree, which is what `gexc run --sysroot` uses to present a rootfs.
//!
//! `inotify` here hears only the changes made through this mount by this
//! process: not the host's own, nor another gex process's.

use super::{DirEntry, FileHandle, FileSystem, FileType, Metadata};
use crate::errno::{Errno, SysResult};
use crate::fs::oflags;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// A host directory presented as a guest filesystem.
pub struct HostFs {
    root: PathBuf,
    read_only: bool,
    /// `root` as the host resolves it, once asked (`HostDir::moved`).
    canon: std::sync::OnceLock<Option<PathBuf>>,
    /// The rename lock of the renames made through this mount. The host's
    /// own, and another process's, are not seen by it: a lookup racing
    /// one of those can still miss.
    gate: Arc<super::RenameGate>,
    /// `root` held open, once a walk asks ([`host_walk`]).
    root_dir: std::sync::OnceLock<Option<File>>,
    /// Its device number, once asked ([`FileSystem::dev`]).
    dev: std::sync::OnceLock<u64>,
}

impl HostFs {
    pub fn new(root: impl Into<PathBuf>) -> HostFs {
        HostFs {
            root: root.into(),
            read_only: false,
            canon: Default::default(),
            gate: Default::default(),
            root_dir: Default::default(),
            dev: Default::default(),
        }
    }

    pub fn read_only(root: impl Into<PathBuf>) -> HostFs {
        HostFs {
            root: root.into(),
            read_only: true,
            canon: Default::default(),
            gate: Default::default(),
            root_dir: Default::default(),
            dev: Default::default(),
        }
    }

    /// This mount's half of an [`inotify::Key`](crate::inotify::Key).
    fn watch_fs(&self) -> usize {
        Arc::as_ptr(&self.gate) as usize
    }

    /// Map a guest-relative path to a host path, refusing anything that would
    /// escape the root.
    ///
    /// The guest path has already been lexically normalised by the VFS, so a
    /// remaining `..` could only come from a symlink target and is rejected
    /// rather than followed out of the sandbox.
    fn host_path(&self, rel: &str) -> Result<PathBuf, Errno> {
        if rel.split('/').any(|p| p == "..") {
            return Err(Errno::EACCES);
        }
        Ok(if rel.is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        })
    }
}

fn file_type_of(md: &std::fs::Metadata) -> FileType {
    use std::os::unix::fs::FileTypeExt;
    let t = md.file_type();
    if md.is_dir() {
        FileType::Directory
    } else if md.is_symlink() {
        FileType::Symlink
    } else if md.is_file() {
        FileType::Regular
    } else if t.is_socket() {
        // A bound UNIX socket. Everything that waits for a server to come up
        // stats its path and asks for exactly this.
        FileType::Socket
    } else if t.is_fifo() {
        FileType::Fifo
    } else {
        FileType::CharDevice
    }
}

/// A host directory's entries, `.` and `..` first; `md` is its own.
fn list_dir(host: &Path, md: &Metadata) -> Result<Vec<DirEntry>, Errno> {
    let mut entries = vec![
        DirEntry {
            name: ".".into(),
            file_type: FileType::Directory,
            ino: md.ino,
        },
        DirEntry {
            name: "..".into(),
            file_type: FileType::Directory,
            ino: 1,
        },
    ];
    // Each entry's type and inode as the directory read gives them
    // (d_type, d_ino), as Linux's getdents does: no call per entry. A
    // filesystem that gives no type is asked, by lstat.
    for e in std::fs::read_dir(&host).map_err(|e| Errno::from_io(&e))? {
        use std::os::unix::fs::DirEntryExt;
        let e = e.map_err(|e| Errno::from_io(&e))?;
        let ft = e.file_type().map_err(|e| Errno::from_io(&e))?;
        entries.push(DirEntry {
            name: e.file_name().to_string_lossy().into_owned(),
            file_type: entry_type(ft),
            ino: e.ino(),
        });
    }
    Ok(entries)
}

/// [`file_type_of`] for a directory entry's type.
fn entry_type(t: std::fs::FileType) -> FileType {
    use std::os::unix::fs::FileTypeExt;
    if t.is_dir() {
        FileType::Directory
    } else if t.is_symlink() {
        FileType::Symlink
    } else if t.is_file() {
        FileType::Regular
    } else if t.is_socket() {
        FileType::Socket
    } else if t.is_fifo() {
        FileType::Fifo
    } else {
        FileType::CharDevice
    }
}

pub(crate) fn convert(md: &std::fs::Metadata) -> Metadata {
    Metadata {
        file_type: file_type_of(md),
        size: md.len(),
        mode: md.mode() & 0o7777,
        ino: md.ino(),
        mtime: md.mtime(),
        nlink: md.nlink() as u32,
        rdev: 0,
        // The host file's own filesystem: a tree crosses into others at
        // their mount points (every APFS volume's root is inode 2).
        dev: md.dev(),
        times: super::Times {
            mtime_ns: md.mtime_nsec() as u32,
            atime: md.atime(),
            atime_ns: md.atime_nsec() as u32,
            ctime: md.ctime(),
            ctime_ns: md.ctime_nsec() as u32,
        },
        // The host's owner, when this process could have made a file of
        // any owner there (it runs as the host's root, over a tree
        // unpacked with its owners kept); else none is said, since the
        // files are all the one host user's.
        owner: host_is_root().then(|| (md.uid(), md.gid())),
    }
}

/// Where this process is not the host's root, the guest's owner of a host
/// file is kept in this host attribute of it, "uid gid" in decimal: a tree
/// unpacked by a user with its owners written there (an Android image on
/// a Mac) says them, and `chown` and a file's making keep them. A file
/// without one says none, as before.
pub(crate) const OWNER_ATTR: &str = "user.gex.owner";

/// Where a file's inode flags and project id are kept ([`crate::fileattr`]).
const FILEATTR_ATTR: &str = "user.gex.fileattr";

/// Where a file's fs-verity descriptor is kept ([`crate::fsverity`]).
const VERITY_ATTR: &str = "user.gex.fsverity";

/// The fs-verity descriptor a host file was given, if any.
fn verity_of(host: &Path) -> Option<Vec<u8>> {
    let n = host_xattr::raw(host_xattr::On::Path(host), super::XattrOp::Get { name: VERITY_ATTR, buf: &mut [] }).ok()?;
    let mut b = vec![0u8; n];
    let got = host_xattr::raw(host_xattr::On::Path(host), super::XattrOp::Get { name: VERITY_ATTR, buf: &mut b }).ok()?;
    b.truncate(got);
    Some(b)
}

/// The owner kept in [`OWNER_ATTR`], where the host is not root.
fn kept_owner(on: host_xattr::On<'_>) -> Option<(u32, u32)> {
    if host_is_root() {
        return None;
    }
    let mut b = [0u8; 32];
    let n = host_xattr::raw(on, super::XattrOp::Get { name: OWNER_ATTR, buf: &mut b }).ok()?;
    let mut it = std::str::from_utf8(&b[..n]).ok()?.split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Keep `(uid, gid)` as the owner of a host file ([`OWNER_ATTR`]).
fn keep_owner(on: host_xattr::On<'_>, owner: (u32, u32)) -> Result<(), Errno> {
    let v = format!("{} {}", owner.0, owner.1);
    host_xattr::raw(on, super::XattrOp::Set { name: OWNER_ATTR, value: v.as_bytes(), flags: 0 }).map(|_| ())
}

/// `md` with the owner kept for it, where the host said none.
fn owned(mut md: Metadata, on: host_xattr::On<'_>) -> Metadata {
    if md.owner.is_none() {
        md.owner = kept_owner(on);
    }
    md
}

/// A `chown` where owners are kept in [`OWNER_ATTR`]: what is not changed
/// stays as kept, or as the host file's own ids where none is.
fn chown_kept(on: host_xattr::On<'_>, now: &std::fs::Metadata, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
    let (u0, g0) = kept_owner(match &on {
        host_xattr::On::Path(p) => host_xattr::On::Path(p),
        host_xattr::On::Fd(f) => host_xattr::On::Fd(f),
    })
    .unwrap_or((now.uid(), now.gid()));
    keep_owner(on, (uid.unwrap_or(u0), gid.unwrap_or(g0)))
}

/// Whether this process is the host's root: by the owner of its own
/// directory in the host's /proc (a Linux host; any other is taken not
/// to be).
fn host_is_root() -> bool {
    static ROOT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ROOT.get_or_init(|| std::fs::metadata("/proc/self").is_ok_and(|md| md.uid() == 0))
}

/// A file just made at `host` is the guest process's that made it
/// ([`super::Maker`]). The host made it its own process's; where that is
/// the host's root, and owners are said, it is given over here. Its group
/// is left as the host made it in a directory that hands its group down.
/// Give a file gex just made the mode `want`, where the host's umask took
/// bits from it.
fn exact_mode(file: &std::fs::File, want: u32) {
    use std::os::unix::fs::PermissionsExt;
    let want = want & 0o7777;
    if file.metadata().is_ok_and(|m| m.permissions().mode() & 0o7777 != want) {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(want));
    }
}

fn made(host: &Path) -> Result<(), Errno> {
    let Some((uid, gid)) = super::Maker::current() else {
        return Ok(());
    };
    if !host_is_root() {
        // Kept for the guest instead, where the host keeps attributes on
        // such a file (a Linux host keeps none on a symbolic link).
        let gid = match host.parent().and_then(|p| std::fs::metadata(p).ok()) {
            Some(m) if m.mode() & 0o2000 != 0 => kept_owner(host_xattr::On::Path(host.parent().unwrap())).map_or(gid, |(_, g)| g),
            _ => gid,
        };
        let _ = keep_owner(host_xattr::On::Path(host), (uid, gid));
        return Ok(());
    }
    let handed = host.parent().and_then(|p| std::fs::metadata(p).ok()).is_some_and(|m| m.mode() & 0o2000 != 0);
    std::os::unix::fs::lchown(host, Some(uid), (!handed).then_some(gid)).map_err(|e| Errno::from_io(&e))
}

/// An open host file.
#[derive(Debug)]
struct HostHandle {
    file: Mutex<File>,
    /// Not a regular file (a FIFO, a socket, a device): no offset.
    stream: bool,
    /// For `inotify`: the mount's key, the host path opened, and whether
    /// opened to write.
    at: (usize, PathBuf, bool),
}

/// The inode a host path names, and whether it is a directory.
fn host_ino(p: &Path) -> Option<(u64, bool)> {
    std::fs::symlink_metadata(p).ok().map(|m| (m.ino(), m.is_dir()))
}

/// `ev` about host path `p` (whose inode is `own`, when known), to its
/// directory's watches by name and to its own.
fn hnote(fs: usize, p: &Path, own: Option<(u64, bool)>, ev: u32, cookie: u32) {
    use crate::inotify::{entry_event, Key};
    if !crate::inotify::any() {
        return;
    }
    let (Some(dir), Some(name)) = (p.parent(), p.file_name()) else { return };
    let Some((dino, _)) = host_ino(dir) else { return };
    let isdir = own.is_some_and(|(_, d)| d);
    entry_event(Key { fs, ino: dino }, &name.to_string_lossy(), own.map(|(ino, _)| Key { fs, ino }), ev, cookie, isdir);
}

/// A name removed whose inode was `own`: as tmpfs says it.
fn hnote_removed(fs: usize, p: &Path, own: (u64, bool), links_left: u64) {
    use crate::inotify::{event, mask, Key};
    if !crate::inotify::any() {
        return;
    }
    let key = Key { fs, ino: own.0 };
    if !own.1 {
        event(key, mask::ATTRIB, 0, None, false);
    }
    hnote(fs, p, None, mask::DELETE | if own.1 { mask::ISDIR } else { 0 }, 0);
    if own.1 || links_left == 0 {
        event(key, mask::DELETE_SELF, 0, None, own.1);
    }
}

impl HostHandle {
    fn note(&self, ev: u32) {
        if crate::inotify::any() {
            let own = self.file.lock().ok().and_then(|f| f.metadata().ok()).map(|m| (m.ino(), m.is_dir()));
            hnote(self.at.0, &self.at.1, own, ev, 0);
        }
    }
}

impl Drop for HostHandle {
    fn drop(&mut self) {
        use crate::inotify::mask;
        if crate::inotify::any() {
            self.note(if self.at.2 { mask::CLOSE_WRITE } else { mask::CLOSE_NOWRITE });
        }
    }
}

/// `(seconds, nanoseconds)` since the epoch as a host time.
fn host_time((secs, ns): (i64, u32)) -> std::time::SystemTime {
    let d = std::time::Duration::new(secs.unsigned_abs(), 0);
    let t = if secs >= 0 { std::time::UNIX_EPOCH + d } else { std::time::UNIX_EPOCH - d };
    t + std::time::Duration::from_nanos(ns as u64)
}

fn file_times(atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> std::fs::FileTimes {
    let mut t = std::fs::FileTimes::new();
    if let Some(a) = atime {
        t = t.set_accessed(host_time(a));
    }
    if let Some(m) = mtime {
        t = t.set_modified(host_time(m));
    }
    t
}

impl FileHandle for HostHandle {
    /// A regular host file: its descriptor and size (`GuestMemory::map_file`).
    fn host_backing(&self) -> Option<(i32, u64)> {
        if self.stream {
            return None;
        }
        let f = self.file.lock().ok()?;
        let len = f.metadata().ok().filter(|m| m.is_file())?.len();
        Some((std::os::fd::AsRawFd::as_raw_fd(&*f), len))
    }

    /// A regular file of the host's: restore opens its path again, with
    /// the description's flags and offset. A FIFO, socket or device of the
    /// host's is not carried.
    fn snap(&self, w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        if self.stream {
            return Err(crate::snap::Refused::new(format!("a host file that is not a regular file: {}", self.at.1.display())));
        }
        w.str(&self.at.1.to_string_lossy());
        Ok(crate::snap::KIND_HOST_FILE)
    }

    /// The host's own `fchown`, where the host's owners are the ones said
    /// (`host_is_root`); nowhere else is there an owner to change.
    fn chown(&self, uid: Option<u32>, gid: Option<u32>) -> Option<Result<(), Errno>> {
        if !host_is_root() {
            let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
            let now = f.metadata().ok()?;
            // Kept, where the file keeps an owner (or none was said).
            if kept_owner(host_xattr::On::Fd(&f)).is_none() {
                return None;
            }
            let r = chown_kept(host_xattr::On::Fd(&f), &now, uid, gid);
            drop(f);
            if r.is_ok() {
                self.note(crate::inotify::mask::ATTRIB);
            }
            return Some(r);
        }
        let r = std::os::unix::fs::fchown(&*self.file.lock().unwrap_or_else(|e| e.into_inner()), uid, gid).map_err(|e| Errno::from_io(&e));
        if r.is_ok() {
            self.note(crate::inotify::mask::ATTRIB);
        }
        Some(r)
    }

    fn xattr(&self, op: super::XattrOp<'_>) -> Option<Result<usize, Errno>> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        Some(host_xattr::call(host_xattr::On::Fd(&f), op))
    }

    fn set_times(&self, atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<(), Errno> {
        self.file.lock().unwrap().set_times(file_times(atime, mtime)).map_err(|e| Errno::from_io(&e))?;
        self.note(crate::inotify::mask::ATTRIB);
        Ok(())
    }

    /// `ftruncate`. The trait default answers `EINVAL`; apt truncates a file to
    /// 0 before hashing a download and reported that as "Unable to truncate".
    fn truncate(&self, len: u64) -> Result<(), Errno> {
        self.file
            .lock()
            .unwrap()
            .set_len(len)
            .map_err(|e| Errno::from_io(&e))?;
        self.note(crate::inotify::mask::MODIFY);
        Ok(())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        let mut f = self.file.lock().unwrap();
        if !self.stream {
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| Errno::from_io(&e))?;
        }
        f.read(buf)
            .map(|n| n as u64)
            .map_err(|e| Errno::from_io(&e))
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> SysResult {
        let mut f = self.file.lock().unwrap();
        if !self.stream {
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| Errno::from_io(&e))?;
        }
        let n = f.write(buf).map(|n| n as u64).map_err(|e| Errno::from_io(&e))?;
        drop(f);
        self.note(crate::inotify::mask::MODIFY);
        Ok(n)
    }

    fn is_stream(&self) -> bool {
        self.stream
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        let f = self.file.lock().unwrap();
        f.metadata()
            .map(|m| owned(convert(&m), host_xattr::On::Fd(&f)))
            .map_err(|e| Errno::from_io(&e))
    }
}

/// An open host directory. Directories are listed eagerly, because the guest
/// expects a stable snapshot across a `getdents64` sequence.
#[derive(Debug)]
struct HostDir {
    /// Where it was opened, on the host: what is listed when the directory
    /// is not held open.
    host: PathBuf,
    md: Metadata,
    /// The directory held open, the path it was opened at (relative to the
    /// mount) and the mount's root as the host resolves it: where the
    /// directory is now is what the host says of the open descriptor
    /// ([`FileHandle::moved`]).
    held: Option<(File, String, PathBuf)>,
    gate: Arc<super::RenameGate>,
}

impl FileHandle for HostDir {
    /// Made again by its path ([`crate::snap::KIND_REOPEN`]).
    fn snap(&self, _w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        Ok(crate::snap::KIND_REOPEN)
    }

    fn xattr(&self, op: super::XattrOp<'_>) -> Option<Result<usize, Errno>> {
        let (f, _, _) = self.held.as_ref()?;
        Some(host_xattr::call(host_xattr::On::Fd(f), op))
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> SysResult {
        Err(Errno::EISDIR)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(self.md.clone())
    }
    /// Listed when asked, not at the open, as Linux reads a directory at
    /// `getdents`: an open for `fstatfs` or an ioctl lists nothing. The
    /// directory held open is listed, wherever it is now.
    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        use std::os::fd::AsRawFd;
        let at = match &self.held {
            // Linux lists the descriptor itself through its /proc link
            Some((f, _, _)) if cfg!(target_os = "linux") => PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd())),
            // elsewhere, where the host says it is now (`getdents` on a
            // directory removed fails with ENOENT)
            Some((f, _, _)) => match (crate::hostos::calls().fd_path)(f.as_raw_fd()) {
                Some(Ok(now)) => now,
                Some(Err(e)) => return Err(e),
                None => self.host.clone(),
            },
            None => self.host.clone(),
        };
        list_dir(&at, &self.md)
    }
    fn moved(&self) -> Option<Result<super::Moved, Errno>> {
        use std::os::fd::AsRawFd;
        let (file, was, root) = self.held.as_ref()?;
        let now = match (crate::hostos::calls().fd_path)(file.as_raw_fd())? {
            Ok(now) => now,
            Err(e) => return Some(Err(e)),
        };
        // Moved out of the mount: the path it was opened at is all there is.
        let rel = now.strip_prefix(root).ok()?;
        // Any directory renamed here counts as this one moving: the host
        // keeps no count per directory.
        Some(Ok(super::Moved { was: was.clone(), now: rel.to_str()?.to_string(), epoch: self.gate.epoch() }))
    }

    // No `rename_epoch`: the host renames directories too, so where the
    // directory is is asked each time it matters.
    fn own_rename_epoch(&self) -> Option<u64> {
        Some(self.gate.epoch())
    }

    fn hold_renames(&self, owner: i32, on: bool) -> bool {
        self.gate.hold(owner, on);
        true
    }
}

/// macOS's `O_SYMLINK`, which [`std::fs::OpenOptions`] does not express
/// (the other open flags are [`host_o`]'s).
#[cfg(target_os = "macos")]
mod hostflag {
    pub const O_SYMLINK: i32 = 0x20_0000;
}

impl FileSystem for HostFs {
    /// As ext4 keeps it (CONFIG_FS_VERITY), in a host attribute of its own.
    fn verity_get(&self, path: &str) -> Option<Result<Option<Vec<u8>>, Errno>> {
        Some(self.host_path(path).map(|host| verity_of(&host)))
    }

    fn verity_set(&self, path: &str, desc: &[u8]) -> Option<Result<(), Errno>> {
        Some((|| {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            let host = self.host_path(path)?;
            host_xattr::raw(host_xattr::On::Path(&host), super::XattrOp::Set { name: VERITY_ATTR, value: desc, flags: 0 }).map(|_| ())
        })())
    }

    /// As ext4 keeps them, in a host attribute of its own; a file and a
    /// directory say ext4's extents flag, as every inode ext4 makes does.
    fn fileattr_get(&self, path: &str) -> Option<Result<(u32, u32), Errno>> {
        Some((|| {
            let host = self.host_path(path)?;
            let md = std::fs::metadata(&host).map_err(|e| Errno::from_io(&e))?;
            let mut b = [0u8; 8];
            let (flags, projid) = match host_xattr::raw(host_xattr::On::Path(&host), super::XattrOp::Get { name: FILEATTR_ATTR, buf: &mut b }) {
                Ok(n) => crate::fileattr::decode(&b[..n]),
                Err(_) => (0, 0),
            };
            let extents = if md.is_file() || md.is_dir() { 0x0008_0000 } else { 0 };
            let verity = if md.is_file() && verity_of(&host).is_some() { crate::fileattr::VERITY } else { 0 };
            Ok((flags | extents | verity, projid))
        })())
    }

    fn fileattr_set(&self, path: &str, v: (u32, u32)) -> Option<Result<(), Errno>> {
        Some((|| {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            let host = self.host_path(path)?;
            let v = (v.0 & !(0x0008_0000 | crate::fileattr::VERITY), v.1);
            host_xattr::raw(host_xattr::On::Path(&host), super::XattrOp::Set { name: FILEATTR_ATTR, value: &crate::fileattr::encode(v), flags: 0 }).map(|_| ())
        })())
    }

    /// A host tree stands for a device's own filesystems (`/data`'s ext4
    /// or f2fs), which keep POSIX ACLs: in the host's attributes of its own.
    fn posix_acl(&self) -> bool {
        true
    }

    fn watch_fs(&self) -> Option<usize> {
        Some(HostFs::watch_fs(self))
    }

    /// Its root on the host and whether it is read-only: what it holds is
    /// the host's files, which are still there for a restore on this host.
    fn snap(&self, w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        let root = self.root.to_str().ok_or_else(|| crate::snap::Refused::new("a host tree whose path is not text"))?;
        w.str(root);
        w.bool(self.read_only);
        Ok(crate::snap::FS_HOSTFS)
    }

    /// By the host's number for the filesystem the tree is on: two
    /// mounts of one host tree (a sysroot, and a directory of it bound in
    /// again) are one filesystem, whose files are the same files by
    /// `st_dev` and `st_ino` as they are on the host. A file of the tree
    /// on another of the host's filesystems (past a host mount point)
    /// says its own ([`super::Metadata::dev`]).
    fn dev(&self) -> u64 {
        *self.dev.get_or_init(|| match std::fs::metadata(&self.root) {
            Ok(md) => super::anon_dev(super::DevKey::Host(md.dev())),
            Err(_) => super::anon_dev(super::DevKey::Instance(self as *const Self as usize)),
        })
    }

    /// [`super::walk_links`], which asks the host about each directory on
    /// the path (a call per component), but with the host's word on a
    /// whole stretch of the path at once ([`host_walk`]). No link on the
    /// path, the common case and every miss: one call. A link: the first
    /// one found by halving (a call per halving), followed, and the rest of
    /// the path after it the same way. A mount on the path, or a host that
    /// cannot say: `walk_links`.
    fn walk(&self, abs: &str, follow_final: bool, mounts: &str) -> Result<super::Walked, Errno> {
        use std::os::fd::AsRawFd;
        let long = |abs: String| super::walk_links(abs, follow_final, mounts, &|rel| self.read_link(rel));
        let mut abs = if super::is_normal(abs) { abs.to_string() } else { super::normalize(abs, "/") };
        let Some(no_links) = host_walk::hook() else { return long(abs) };
        let Some(root) = self.root_dir.get_or_init(|| File::open(&self.root).ok()) else { return long(abs) };
        let root = root.as_raw_fd();
        for _ in 0..40 {
            // what the walk looks at: the directories, and with
            // `follow_final` the last component too
            let end = if follow_final { abs.len() } else { abs.rfind('/').unwrap_or(0) };
            let looked = &abs[..end];
            // a mount on it resolves its own names
            if !looked.is_empty() && mounts.split('\0').any(|m| !m.is_empty() && super::within(looked, m)) {
                return long(abs);
            }
            let rel = looked.trim_start_matches('/');
            if rel.split('/').any(|c| c == "..") {
                return long(abs);
            }
            if no_links(root, rel) {
                return Ok(super::Walked { path: abs, at_mount: false });
            }
            // The first component whose prefix has a link: every prefix
            // before `lo` components has none, the one of `hi` has.
            let ends: Vec<usize> = rel.match_indices('/').map(|(i, _)| i).chain([rel.len()]).collect();
            let (mut lo, mut hi) = (0, ends.len());
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if no_links(root, &rel[..ends[mid - 1]]) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let link = &rel[..ends[hi - 1]];
            let Ok(target) = self.read_link(link) else {
                // not a link after all (a host error): the long way
                return long(abs);
            };
            let prefix = format!("/{link}");
            let base = if target.starts_with('/') {
                super::normalize(&target, "/")
            } else {
                super::normalize(&target, &super::parent_of(&prefix))
            };
            abs = super::normalize(abs[prefix.len()..].trim_start_matches('/'), &base);
        }
        Err(Errno::ELOOP)
    }

    fn open(&self, path: &str, flags: u64, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let host = self.host_path(path)?;
        let md = std::fs::metadata(&host);
        if let Ok(md) = &md {
            // a directory opens for reading only
            let acc = flags & oflags::ACCMODE;
            if md.is_dir() && (acc == oflags::O_WRONLY || acc == oflags::O_RDWR) {
                return Err(Errno::EISDIR);
            }
            if md.is_dir() {
                // one the host will not open (no read permission) fails here,
                // as on Linux, though it is listed only later
                let f = File::open(&host).map_err(|e| Errno::from_io(&e))?;
                let held = self.canon.get_or_init(|| self.root.canonicalize().ok()).clone().map(|root| (f, path.to_string(), root));
                let md = owned(convert(md), host_xattr::On::Path(&host));
                return Ok(Arc::new(HostDir {
                    host,
                    md,
                    held,
                    gate: Arc::clone(&self.gate),
                }));
            }
        }

        let acc = flags & oflags::ACCMODE;
        let want_write = acc == oflags::O_WRONLY || acc == oflags::O_RDWR;
        if want_write && self.read_only {
            return Err(Errno::EROFS);
        }
        // A file with fs-verity is never opened for writing
        // (`fsverity_file_open`).
        if (want_write || flags & oflags::O_TRUNC != 0) && md.as_ref().is_ok_and(|m| m.is_file()) && verity_of(&host).is_some() {
            return Err(Errno::EPERM);
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(acc == oflags::O_RDONLY || acc == oflags::O_RDWR)
            .write(want_write);
        // O_CREAT, O_EXCL, O_TRUNC and O_NONBLOCK as the host numbers them.
        let mut custom = 0;
        if flags & oflags::O_CREAT != 0 {
            // The guest's mode but never without owner rw: gex does not enforce
            // permissions, but the host process is not root, and a file it
            // creates mode 0 (as dpkg does for `.dpkg-new`) it cannot reopen.
            opts.mode(mode | 0o600);
            if want_write {
                opts.create(true);
            } else {
                // std refuses to create without write access; Linux creates
                // with O_RDONLY (gnulib's open tests, `touch`-like opens)
                custom |= host_o::CREAT;
            }
        }
        if flags & oflags::O_EXCL != 0 {
            if want_write {
                opts.create_new(true);
            } else if flags & oflags::O_CREAT != 0 {
                custom |= host_o::EXCL;
            }
        }
        if flags & oflags::O_TRUNC != 0 {
            // std refuses to truncate without write access or with append
            if want_write && flags & oflags::O_APPEND == 0 {
                opts.truncate(true);
            } else {
                custom |= host_o::TRUNC;
            }
        }
        if flags & oflags::O_APPEND != 0 {
            opts.append(true);
        }
        // O_NONBLOCK reaches the host: opening a host FIFO without a writer
        // must not block (grep -D skip opens one so, to fstat and skip it).
        if flags & oflags::O_NONBLOCK != 0 {
            custom |= host_o::NONBLOCK;
        }
        opts.custom_flags(custom);
        let file = opts.open(&host).map_err(|e| Errno::from_io(&e))?;
        if md.is_err() && flags & oflags::O_CREAT != 0 {
            made(&host)?;
            // The mode the guest asked, which the host's own umask (gex's
            // process's) would otherwise have cut again: the guest's umask
            // was applied already, or a default ACL held it instead.
            exact_mode(&file, mode | 0o600);
        }
        // A FIFO, socket or device has no offset: read and write it as is.
        let stream = file.metadata().is_ok_and(|m| !m.is_file());
        let h = HostHandle {
            file: Mutex::new(file),
            stream,
            at: (self.watch_fs(), host, want_write),
        };
        if crate::inotify::any() {
            use crate::inotify::mask;
            if md.is_err() {
                h.note(mask::CREATE);
            } else if flags & oflags::O_TRUNC != 0 {
                h.note(mask::MODIFY);
            }
            h.note(mask::OPEN);
        }
        Ok(Arc::new(h))
    }

    fn metadata(&self, path: &str) -> Result<Metadata, Errno> {
        let host = self.host_path(path)?;
        let md = std::fs::metadata(&host).map_err(|e| Errno::from_io(&e))?;
        // The owner kept on what a link leads to.
        let at = std::fs::canonicalize(&host).unwrap_or(host);
        Ok(owned(convert(&md), host_xattr::On::Path(&at)))
    }

    /// The host's answer: a guest that believes it owns everything (stat
    /// reports the guest's uid) would otherwise be told it may write
    /// root's directories, and pick them over its fallbacks (Xwayland's
    /// keymap directory, `/var/lib/xkb`, over `/tmp`).
    fn access(&self, path: &str, mode: u32) -> Result<(), Errno> {
        let host = self.host_path(path)?;
        if mode & 2 != 0 && self.read_only {
            std::fs::metadata(&host).map_err(|e| Errno::from_io(&e))?;
            return Err(Errno::EROFS);
        }
        host_access(&host, mode)
    }

    fn metadata_nofollow(&self, path: &str) -> Result<Metadata, Errno> {
        let host = self.host_path(path)?;
        std::fs::symlink_metadata(&host).map(|md| owned(convert(&md), host_xattr::On::Path(&host))).map_err(|e| Errno::from_io(&e))
    }

    fn read_link(&self, path: &str) -> Result<String, Errno> {
        let host = self.host_path(path)?;
        // `read_link` on a non-symlink reports EINVAL, which the VFS uses to
        // decide it has reached the real file.
        let md = std::fs::symlink_metadata(&host).map_err(|e| Errno::from_io(&e))?;
        if !md.is_symlink() {
            return Err(Errno::EINVAL);
        }
        std::fs::read_link(&host)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| Errno::from_io(&e))
    }

    fn unlink(&self, path: &str) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let host = self.host_path(path)?;
        let own = host_ino(&host);
        let md = std::fs::symlink_metadata(&host);
        // What Linux answers; macOS's unlink says EPERM.
        if md.as_ref().is_ok_and(|m| m.is_dir()) {
            return Err(Errno::EISDIR);
        }
        let links = md.map_or(1, |m| m.nlink());
        std::fs::remove_file(&host).map_err(|e| Errno::from_io(&e))?;
        if let Some(own) = own {
            hnote_removed(self.watch_fs(), &host, own, links.saturating_sub(1));
        }
        Ok(())
    }

    fn mkdir(&self, path: &str, mode: u32) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        // The guest's mode (its umask already applied), as Linux would make
        // it: wineserver refuses a server directory others can read. The
        // owner keeps rwx, as `chmod` does for files, so gex can always
        // manage what it made.
        use std::os::unix::fs::DirBuilderExt;
        let host = self.host_path(path)?;
        std::fs::DirBuilder::new()
            .mode((mode & 0o7777) | 0o700)
            .create(&host)
            .map_err(|e| Errno::from_io(&e))?;
        made(&host)?;
        if let Ok(d) = std::fs::File::open(&host) {
            exact_mode(&d, (mode & 0o7777) | 0o700);
        }
        hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::CREATE, 0);
        Ok(())
    }

    fn rmdir(&self, path: &str) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let host = self.host_path(path)?;
        let own = host_ino(&host);
        std::fs::remove_dir(&host).map_err(|e| Errno::from_io(&e))?;
        self.gate.bump();
        if let Some(own) = own {
            hnote_removed(self.watch_fs(), &host, own, 0);
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let (from, to) = (self.host_path(from)?, self.host_path(to)?);
        let dir = std::fs::symlink_metadata(&from).is_ok_and(|m| m.is_dir());
        let watched = crate::inotify::any();
        let own = if watched { host_ino(&from) } else { None };
        let replaced = if watched { std::fs::symlink_metadata(&to).ok().map(|m| ((m.ino(), m.is_dir()), m.nlink())) } else { None };
        self.gate.rename(super::own_holds(), dir, || std::fs::rename(&from, &to).map_err(|e| Errno::from_io(&e)))?;
        if watched {
            use crate::inotify::{event, mask, Key};
            let fs = self.watch_fs();
            let cookie = crate::inotify::cookie();
            let isdir = own.is_some_and(|(_, d)| d);
            let say = |p: &Path, ev: u32| {
                let (Some(d), Some(name)) = (p.parent(), p.file_name()) else { return };
                if let Some((dino, _)) = host_ino(d) {
                    event(Key { fs, ino: dino }, ev, cookie, Some(&name.to_string_lossy()), isdir);
                }
            };
            say(&from, mask::MOVED_FROM);
            say(&to, mask::MOVED_TO);
            if let Some((ino, d)) = own {
                event(Key { fs, ino }, mask::MOVE_SELF, 0, None, d);
            }
            if let Some(((ino, d), links)) = replaced {
                if Some(ino) != own.map(|o| o.0) {
                    if !d {
                        event(Key { fs, ino }, mask::ATTRIB, 0, None, false);
                    }
                    if d || links <= 1 {
                        event(Key { fs, ino }, mask::DELETE_SELF, 0, None, d);
                    }
                }
            }
        }
        Ok(())
    }

    fn watch_key(&self, path: &str) -> Result<(Option<crate::inotify::Key>, bool), Errno> {
        let md = std::fs::metadata(self.host_path(path)?).map_err(|e| Errno::from_io(&e))?;
        Ok((Some(crate::inotify::Key { fs: self.watch_fs(), ino: md.ino() }), md.is_dir()))
    }

    /// `chmod`, same floor as creation: the host must keep owner rw on what it
    /// owns for the guest.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        use std::os::unix::fs::PermissionsExt;
        let host = self.host_path(path)?;
        std::fs::set_permissions(&host, std::fs::Permissions::from_mode((mode & 0o7777) | 0o600)).map_err(|e| Errno::from_io(&e))?;
        hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::ATTRIB, 0);
        Ok(())
    }

    /// The host's own `lchown`, where the host's owners are the ones said
    /// (this process is the host's root); elsewhere every file is the one
    /// host user's, `stat` says the caller's ids, and the call is taken
    /// for a file that is there without effect.
    fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        let host = self.host_path(path)?;
        if !host_is_root() {
            let now = std::fs::symlink_metadata(&host).map_err(|e| Errno::from_io(&e))?;
            // A tree whose owners are kept: the change is kept too.
            if kept_owner(host_xattr::On::Path(&host)).is_some() {
                if self.read_only {
                    return Err(Errno::EROFS);
                }
                chown_kept(host_xattr::On::Path(&host), &now, uid, gid)?;
                hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::ATTRIB, 0);
            }
            return Ok(());
        }
        if self.read_only {
            return Err(Errno::EROFS);
        }
        std::os::unix::fs::lchown(&host, uid, gid).map_err(|e| Errno::from_io(&e))?;
        hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::ATTRIB, 0);
        Ok(())
    }

    fn xattr(&self, path: &str, op: super::XattrOp<'_>) -> Result<usize, Errno> {
        if self.read_only && matches!(op, super::XattrOp::Set { .. } | super::XattrOp::Remove { .. }) {
            return Err(Errno::EROFS);
        }
        let host = self.host_path(path)?;
        let changes = matches!(op, super::XattrOp::Set { .. } | super::XattrOp::Remove { .. });
        let r = host_xattr::call(host_xattr::On::Path(&host), op)?;
        if changes {
            hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::ATTRIB, 0);
        }
        Ok(r)
    }

    fn set_times(&self, path: &str, atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let host = self.host_path(path)?;
        // A symlink's own times (`utimensat` with AT_SYMLINK_NOFOLLOW: dpkg
        // stamps every link it unpacks, before its target exists). macOS opens
        // the link itself with O_SYMLINK; Linux has no such open that std can
        // set times through, so there this leaves the link's times as they are.
        if std::fs::symlink_metadata(&host).is_ok_and(|m| m.file_type().is_symlink()) {
            #[cfg(target_os = "macos")]
            {
                let f = std::fs::OpenOptions::new().read(true).custom_flags(hostflag::O_SYMLINK).open(&host).map_err(|e| Errno::from_io(&e))?;
                f.set_times(file_times(atime, mtime)).map_err(|e| Errno::from_io(&e))?;
            }
            return Ok(());
        }
        let f = std::fs::File::open(&host).map_err(|e| Errno::from_io(&e))?;
        f.set_times(file_times(atime, mtime)).map_err(|e| Errno::from_io(&e))?;
        hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::ATTRIB, 0);
        Ok(())
    }

    fn set_mtime(&self, path: &str, secs: i64) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let t = if secs >= 0 {
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
        } else {
            std::time::UNIX_EPOCH - std::time::Duration::from_secs(secs.unsigned_abs())
        };
        let host = self.host_path(path)?;
        let f = std::fs::File::open(&host).map_err(|e| Errno::from_io(&e))?;
        f.set_times(std::fs::FileTimes::new().set_modified(t).set_accessed(t)).map_err(|e| Errno::from_io(&e))?;
        hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::ATTRIB, 0);
        Ok(())
    }

    fn link(&self, from: &str, to: &str) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let to = self.host_path(to)?;
        std::fs::hard_link(self.host_path(from)?, &to).map_err(|e| Errno::from_io(&e))?;
        if let Some((ino, d)) = host_ino(&to) {
            crate::inotify::event(crate::inotify::Key { fs: self.watch_fs(), ino }, crate::inotify::mask::ATTRIB, 0, None, d);
        }
        hnote(self.watch_fs(), &to, None, crate::inotify::mask::CREATE, 0);
        Ok(())
    }

    fn symlink(&self, target: &str, path: &str) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let host = self.host_path(path)?;
        std::os::unix::fs::symlink(Path::new(target), &host).map_err(|e| Errno::from_io(&e))?;
        made(&host)?;
        hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::CREATE, 0);
        Ok(())
    }

    /// A real socket node, made by binding a `UnixListener` and dropping it,
    /// which leaves the node. `mknod` would mean a libc dependency for one call.
    fn mksocket(&self, path: &str) -> Result<(), Errno> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        let host = self.host_path(path)?;
        match std::os::unix::net::UnixListener::bind(&host) {
            Ok(l) => {
                drop(l);
                made(&host)?;
                hnote(self.watch_fs(), &host, host_ino(&host), crate::inotify::mask::CREATE, 0);
                Ok(())
            }
            Err(e) => Err(Errno::from_io(&e)),
        }
    }
}

use std::os::unix::fs::OpenOptionsExt;

/// The host's open flags `OpenOptions` leaves to `custom_flags`: Linux's
/// (asm-generic/fcntl.h) and XNU's (sys/fcntl.h).
#[cfg(not(target_os = "macos"))]
mod host_o {
    pub const CREAT: i32 = 0o100;
    pub const EXCL: i32 = 0o200;
    pub const TRUNC: i32 = 0o1000;
    pub const NONBLOCK: i32 = 0o4000;
}
#[cfg(target_os = "macos")]
mod host_o {
    pub const CREAT: i32 = 0x200;
    pub const EXCL: i32 = 0x800;
    pub const TRUNC: i32 = 0x400;
    pub const NONBLOCK: i32 = 0x4;
}

/// Extended attributes on the host's files, `user.` only either way: a
/// guest neither sets nor sees the host's other namespaces. The calls
/// themselves are the host's ([`set_host_xattr`]: this crate has no unsafe
/// code); without one, `EOPNOTSUPP`.
/// The host's word on a whole path at once, for [`HostFs`]'s walk. The call
/// is the host's (the native shim's `openat2` with `RESOLVE_NO_SYMLINKS`;
/// this crate has no unsafe), so it is a hook.
pub mod host_walk {
    /// Whether the host meets no symbolic link walking `rel` (relative,
    /// normalised, no `..`) from the directory open as `root`, up to the
    /// end of `rel` or to its first missing component, whichever comes
    /// first. `false` when it meets one, or cannot say.
    pub type NoLinks = fn(root: i32, rel: &str) -> bool;

    static HOOK: std::sync::OnceLock<NoLinks> = std::sync::OnceLock::new();

    /// Install the host's call (the native shim's). The first call wins.
    pub fn set_host_no_links(f: NoLinks) {
        let _ = HOOK.set(f);
    }

    pub(super) fn hook() -> Option<NoLinks> {
        HOOK.get().copied()
    }
}

pub mod host_identity {
    /// The host's effective user, effective group and groups.
    pub type Call = fn() -> (u32, u32, Vec<u32>);

    static CALL: std::sync::OnceLock<Call> = std::sync::OnceLock::new();

    /// Install it (the native host's). The first call wins.
    pub fn set_host_identity(call: Call) {
        let _ = CALL.set(call);
    }

    pub fn get() -> Option<(u32, u32, Vec<u32>)> {
        CALL.get().map(|c| c())
    }
}

pub mod host_xattr {
    use super::super::{xattr_name, XattrOp};
    use crate::errno::Errno;

    /// The node: a host path (its final link not followed: the guest's walk
    /// already followed it, or was asked not to) or an open file.
    pub enum On<'a> {
        Path(&'a std::path::Path),
        Fd(&'a std::fs::File),
    }

    /// The host's `l*xattr`/`f*xattr` calls, one [`XattrOp`] on `on`: what
    /// they return, or the host's errno.
    pub type Calls = fn(on: &On<'_>, op: XattrOp<'_>) -> Result<usize, Errno>;

    static CALLS: std::sync::OnceLock<Calls> = std::sync::OnceLock::new();

    /// Install the host's calls (the native shim's). The first call wins.
    pub fn set_host_xattr(calls: Calls) {
        let _ = CALLS.set(calls);
    }

    /// A file's SELinux label, and the host attribute it is kept in: the
    /// host keeps `security.` for itself, so a label the guest sets is one
    /// of the host's `user.` attributes, which the guest does not see
    /// under that name. (Where the host keeps no `user.` attribute for a
    /// kind of file, Linux's symbolic links and devices, that file's
    /// label cannot be set, and setting it says so.)
    ///
    /// A file the guest has not labelled has the label the host's own
    /// `security.selinux` gives it, where the host has one to read: a
    /// tree unpacked from an Android image with its attributes kept is
    /// labelled as the image was.
    const LABEL: &str = "security.selinux";
    const HOST_LABEL: &str = "user.gex.selinux";
    /// Where a file's POSIX ACLs are kept (`system.` names the host does
    /// not take from a program).
    const HOST_ACL_ACCESS: &str = "user.gex.posix_acl_access";
    const HOST_ACL_DEFAULT: &str = "user.gex.posix_acl_default";

    /// The host's name for the guest's attribute `name`.
    fn host_name(name: &str) -> Result<&str, Errno> {
        if name == LABEL {
            return Ok(HOST_LABEL);
        }
        if name == crate::posix_acl::ACCESS {
            return Ok(HOST_ACL_ACCESS);
        }
        if name == crate::posix_acl::DEFAULT {
            return Ok(HOST_ACL_DEFAULT);
        }
        xattr_name(name)?;
        // The label's, the lists' and the owner's own keeping are not the
        // guest's to touch.
        if name == HOST_LABEL || name == HOST_ACL_ACCESS || name == HOST_ACL_DEFAULT || name == super::OWNER_ATTR || name == super::FILEATTR_ATTR || name == super::VERITY_ATTR {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(name)
    }

    /// The host's call as it is, no name mapped: for what the kernel keeps
    /// in the host's attributes of its own ([`super::OWNER_ATTR`]).
    pub(super) fn raw(on: On<'_>, op: XattrOp<'_>) -> Result<usize, Errno> {
        let calls = CALLS.get().ok_or(Errno::EOPNOTSUPP)?;
        calls(&on, op)
    }

    pub fn call(on: On<'_>, op: XattrOp<'_>) -> Result<usize, Errno> {
        let calls = CALLS.get().ok_or(Errno::EOPNOTSUPP)?;
        let not_user = |e: Errno| if e == Errno::EOPNOTSUPP { Errno::ENODATA } else { e };
        match op {
            XattrOp::Get { name: LABEL, buf } => match calls(&on, XattrOp::Get { name: HOST_LABEL, buf: &mut *buf }) {
                // Not labelled here: as the host's file is.
                Err(Errno::ENODATA) => calls(&on, XattrOp::Get { name: LABEL, buf }).map_err(|_| Errno::ENODATA),
                r => r,
            },
            // (A `user.` name's rules are the Linux calls', above every
            // filesystem: `sys_xattr`.)
            XattrOp::Get { name, buf } => {
                let name = host_name(name).map_err(not_user)?;
                calls(&on, XattrOp::Get { name, buf })
            }
            XattrOp::Set { name: LABEL, value, flags } => {
                // There already, for XATTR_CREATE, if the host's file has
                // one; and then there to replace, for XATTR_REPLACE.
                let host_has = calls(&on, XattrOp::Get { name: LABEL, buf: &mut [] }).is_ok();
                let ours = calls(&on, XattrOp::Get { name: HOST_LABEL, buf: &mut [] }).is_ok();
                if flags & super::super::XATTR_CREATE != 0 && (host_has || ours) {
                    return Err(Errno::EEXIST);
                }
                let flags = if host_has && !ours { flags & !super::super::XATTR_REPLACE } else { flags };
                calls(&on, XattrOp::Set { name: HOST_LABEL, value, flags })
            }
            XattrOp::Set { name, value, flags } => {
                let name = host_name(name)?;
                calls(&on, XattrOp::Set { name, value, flags })
            }
            XattrOp::Remove { name } => {
                let name = host_name(name).map_err(not_user)?;
                calls(&on, XattrOp::Remove { name })
            }
            XattrOp::List { buf } => {
                // The host's whole list, then only its `user.` names.
                let size = calls(&on, XattrOp::List { buf: &mut [] })?;
                let mut all = vec![0u8; size];
                let got = calls(&on, XattrOp::List { buf: &mut all })?;
                all.truncate(got);
                // Its label once, whether the guest's or the host's own.
                let mut mine = Vec::new();
                if all.split(|&c| c == 0).any(|n| n == HOST_LABEL.as_bytes() || n == LABEL.as_bytes()) {
                    mine.extend_from_slice(LABEL.as_bytes());
                    mine.push(0);
                }
                // Its lists by their own names.
                for (host, acl) in [(HOST_ACL_ACCESS, crate::posix_acl::ACCESS), (HOST_ACL_DEFAULT, crate::posix_acl::DEFAULT)] {
                    if all.split(|&c| c == 0).any(|n| n == host.as_bytes()) {
                        mine.extend_from_slice(acl.as_bytes());
                        mine.push(0);
                    }
                }
                let ours = [HOST_LABEL, HOST_ACL_ACCESS, HOST_ACL_DEFAULT, super::OWNER_ATTR, super::FILEATTR_ATTR, super::VERITY_ATTR];
                for name in all.split(|&c| c == 0).filter(|n| n.starts_with(b"user.") && !ours.iter().any(|o| o.as_bytes() == *n)) {
                    mine.extend_from_slice(name);
                    mine.push(0);
                }
                if buf.is_empty() {
                    return Ok(mine.len());
                }
                if buf.len() < mine.len() {
                    return Err(Errno::ERANGE);
                }
                buf[..mine.len()].copy_from_slice(&mine);
                Ok(mine.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_file_keeps_its_device() {
        // Two volumes' roots share an inode on macOS (2); only the device
        // tells them apart, as it tells a mount point from what it hides.
        use std::os::unix::fs::MetadataExt;
        let tmp = std::env::temp_dir();
        for p in [std::path::Path::new("/"), tmp.as_path()] {
            let host = std::fs::metadata(p).unwrap();
            assert_eq!(convert(&host).dev, host.dev(), "{}", p.display());
        }
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gex-hostfs-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn reads_a_real_file() {
        let dir = scratch();
        std::fs::write(dir.join("a.txt"), b"contents").unwrap();
        let fs = HostFs::new(&dir);
        let f = fs.open("a.txt", oflags::O_RDONLY, 0).unwrap();
        let mut buf = [0u8; 16];
        let n = f.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf[..n as usize], b"contents");
    }

    #[test]
    fn escaping_the_root_is_refused() {
        let fs = HostFs::new(scratch());
        assert_eq!(fs.metadata("../../etc/passwd").err(), Some(Errno::EACCES));
    }

    #[test]
    fn read_only_mounts_refuse_writes() {
        let dir = scratch();
        std::fs::write(dir.join("ro.txt"), b"x").unwrap();
        let fs = HostFs::read_only(&dir);
        assert_eq!(
            fs.open("ro.txt", oflags::O_WRONLY, 0).err(),
            Some(Errno::EROFS)
        );
        assert!(fs.open("ro.txt", oflags::O_RDONLY, 0).is_ok());
    }

    /// The directory the walk test's file system is rooted at, which the
    /// emulated call walks from: a path to the directory open as its root
    /// descriptor on any host (`/proc/self/fd` is Linux's alone).
    static WALK_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

    /// The host's call as the native shim makes it, in safe code: a
    /// component at a time (what `openat2(RESOLVE_NO_SYMLINKS)` answers),
    /// from the walk test's root (the directory `_root` is open on).
    fn emulated_no_links(_root: i32, rel: &str) -> bool {
        let Some(base) = WALK_ROOT.get() else { return false };
        let mut at = base.clone();
        for c in rel.split('/').filter(|c| !c.is_empty()) {
            at.push(c);
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.is_symlink() => return false,
                Ok(_) => {}
                Err(e) => return matches!(e.raw_os_error(), Some(2) | Some(20)),
            }
        }
        true
    }

    #[test]
    fn the_hosts_walk_follows_what_walk_links_follows() {
        use crate::vfs::FileSystem;
        let dir = scratch().join("walk");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
        std::fs::write(dir.join("a/b/c/f"), b"").unwrap();
        let link = |t: &str, at: &str| std::os::unix::fs::symlink(t, dir.join(at)).unwrap();
        link("a/b", "l");
        link("/a", "abs");
        link("../..", "a/b/up");
        link("nothere", "dangle");
        link("l", "l2");
        link("loop2", "loop1");
        link("loop1", "loop2");
        let fs = HostFs::new(&dir);
        let _ = WALK_ROOT.set(dir.clone());
        host_walk::set_host_no_links(emulated_no_links);
        let paths = [
            "/a/b/c/f", "/l/c/f", "/l2/c/f", "/abs/b/c", "/a/b/up/l/c", "/a/b/up/a/b/up/abs/b", "/dangle",
            "/dangle/x", "/l", "/l2", "/missing/l/c", "/a/b/c/f/g", "/loop1/x", "/loop1", "/", "/a/./b/../b/c",
        ];
        for mounts in ["", "\0/a/b", "\0/proc\0/a"] {
            for p in paths {
                for follow in [false, true] {
                    let long = crate::vfs::walk_links(p.to_string(), follow, mounts, &|rel| fs.read_link(rel));
                    let short = fs.walk(p, follow, mounts);
                    let show = |w: &Result<crate::vfs::Walked, Errno>| w.as_ref().map(|w| (w.path.clone(), w.at_mount)).map_err(|e| *e);
                    assert_eq!(show(&short), show(&long), "{p} follow {follow} mounts {mounts:?}");
                }
            }
        }
    }
}

/// `access(2)` against the host's permission bits, for this process's
/// effective ids and groups (the host's word, [`crate::hostos`]; no unsafe
/// here, so not the host call itself). Root may read and write anything and
/// execute what has an execute bit. ACLs and read-only mounts are not seen.
#[cfg(unix)]
fn host_access(host: &std::path::Path, mode: u32) -> Result<(), Errno> {
    let md = std::fs::metadata(host).map_err(|e| Errno::from_io(&e))?;
    access_by(&md, mode)
}

/// [`host_access`] for a node already looked at.
#[cfg(unix)]
fn access_by(md: &std::fs::Metadata, mode: u32) -> Result<(), Errno> {
    use std::os::unix::fs::MetadataExt;
    let mode = mode & 7;
    if mode == 0 {
        return Ok(());
    }
    let ids = host_ids();
    let bits = md.mode();
    let ok = if ids.uid == 0 {
        mode & 1 == 0 || md.is_dir() || bits & 0o111 != 0
    } else {
        let have = if md.uid() == ids.uid {
            bits >> 6
        } else if md.gid() == ids.gid || ids.groups.contains(&md.gid()) {
            bits >> 3
        } else {
            bits
        } & 7;
        have & mode == mode
    };
    if ok {
        Ok(())
    } else {
        Err(Errno::EACCES)
    }
}

#[cfg(unix)]
struct HostIds {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

#[cfg(unix)]
fn host_ids() -> &'static HostIds {
    static IDS: std::sync::OnceLock<HostIds> = std::sync::OnceLock::new();
    IDS.get_or_init(|| match (crate::hostos::calls().ids)() {
        // the effective ids decide
        Some(ids) => HostIds { uid: ids.euid, gid: ids.egid, groups: ids.groups },
        // Unknown ids count as nobody's, the cautious answer.
        None => HostIds { uid: u32::MAX - 1, gid: u32::MAX - 1, groups: Vec::new() },
    })
}

#[cfg(not(unix))]
fn host_access(host: &std::path::Path, _mode: u32) -> Result<(), Errno> {
    std::fs::metadata(host).map(|_| ()).map_err(|e| Errno::from_io(&e))
}
