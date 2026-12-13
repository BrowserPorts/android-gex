//! Directories the page serves: a host filesystem (a desktop's own files,
//! IndexedDB, OPFS, the network) mounted into the tree every process shares.
//!
//! The page answers asynchronously, and a guest's call blocks the thread
//! that made it, so each call here is one request handed to the host
//! (`env.page_fs`), which waits in the calling Worker until the page has
//! answered (runtime/src/mount.js). Nothing else waits: another thread,
//! another process, a call elsewhere in the tree all go on.
//!
//! Mounted here rather than in each process's mount table so that every
//! process, those already running too, sees a mount at once. The root's
//! exports send a path under a mount point here ([`find`]); a walk through
//! the root stops at the mount point, and the mount's own paths are taken as
//! they are (a mount's symlinks are not followed on the way through it).
//!
//! A request, little-endian: `op`, `mount`, `handle`, `flags`, `mode`, `len`
//! (u32 each), `offset` (u64), then `path` and `path2`, each a u32 length and
//! its bytes, then the data. The answer is the call's result (a count, a
//! handle, or a negated errno) and its bytes, written where the call said.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use gex_kernel::errno::{Errno, SysResult};
use gex_kernel::fs::oflags;
use gex_kernel::vfs::{DirEntry, FileHandle, FileSystem, FileType, Metadata, XattrOp};

fn xattr_store() -> &'static Mutex<HashMap<(u32, String), BTreeMap<String, Option<Vec<u8>>>>> {
    static S: OnceLock<Mutex<HashMap<(u32, String), BTreeMap<String, Option<Vec<u8>>>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn owner_store() -> &'static Mutex<HashMap<(u32, String), (u32, u32)>> {
    static S: OnceLock<Mutex<HashMap<(u32, String), (u32, u32)>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn mode_store() -> &'static Mutex<HashMap<(u32, String), u32>> {
    static S: OnceLock<Mutex<HashMap<(u32, String), u32>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn fileattr_store() -> &'static Mutex<HashMap<(u32, String), (u32, u32)>> {
    static S: OnceLock<Mutex<HashMap<(u32, String), (u32, u32)>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn verity_store() -> &'static Mutex<HashMap<(u32, String), Vec<u8>>> {
    static S: OnceLock<Mutex<HashMap<(u32, String), Vec<u8>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ro_stat_cache() -> &'static RwLock<HashMap<(u32, String), Result<[u8; STAT_BYTES], Errno>>> {
    static C: OnceLock<RwLock<HashMap<(u32, String), Result<[u8; STAT_BYTES], Errno>>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

fn ro_lstat_cache() -> &'static RwLock<HashMap<(u32, String), Result<[u8; STAT_BYTES], Errno>>> {
    static C: OnceLock<RwLock<HashMap<(u32, String), Result<[u8; STAT_BYTES], Errno>>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

fn ro_readlink_cache() -> &'static RwLock<HashMap<(u32, String), Result<String, Errno>>> {
    static C: OnceLock<RwLock<HashMap<(u32, String), Result<String, Errno>>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

fn ro_readdir_cache() -> &'static RwLock<HashMap<(u32, String), Result<Vec<DirEntry>, Errno>>> {
    static C: OnceLock<RwLock<HashMap<(u32, String), Result<Vec<DirEntry>, Errno>>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

fn purge_ro_caches(id: u32) {
    ro_stat_cache().write().unwrap_or_else(|e| e.into_inner()).retain(|(k, _), _| *k != id);
    ro_lstat_cache().write().unwrap_or_else(|e| e.into_inner()).retain(|(k, _), _| *k != id);
    ro_readlink_cache().write().unwrap_or_else(|e| e.into_inner()).retain(|(k, _), _| *k != id);
    ro_readdir_cache().write().unwrap_or_else(|e| e.into_inner()).retain(|(k, _), _| *k != id);
}

fn cacheable_ro_err(e: Errno, allow_einval: bool) -> bool {
    matches!(e, Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) || (allow_einval && e == Errno::EINVAL)
}

fn hash_ino(id: u32, rel: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ ((id as u64) << 32);
    for c in rel.trim_matches('/').bytes() {
        h = (h ^ c as u64).wrapping_mul(0x100_0000_01b3);
    }
    (h >> 2) | 2
}

fn probe_host_xattr(fs: &PageFs, rel: &str, name: &str) -> Result<Option<Vec<u8>>, Errno> {
    let mut tmp = vec![0u8; 4096];
    let p = abs(rel);
    match fs.req(GETXATTR).paths(&p, name).call(&mut tmp) {
        Ok(n) if n <= tmp.len() => {
            tmp.truncate(n);
            Ok(Some(tmp))
        }
        Ok(n) => {
            tmp.resize(n, 0);
            let got = fs.req(GETXATTR).paths(&p, name).call(&mut tmp)?;
            tmp.truncate(got.min(tmp.len()));
            Ok(Some(tmp))
        }
        Err(Errno::ENODATA | Errno::EOPNOTSUPP | Errno::ENOSYS) => Ok(None),
        Err(e) => Err(e),
    }
}

fn page_xattr(fs: &PageFs, rel: &str, op: XattrOp<'_>) -> Result<usize, Errno> {
    const XATTR_CREATE: u32 = 1;
    const XATTR_REPLACE: u32 = 2;
    let key = (fs.id, rel.trim_matches('/').to_string());
    match op {
        XattrOp::Get { name, buf } => {
            let cached = {
                let store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
                store.get(&key).and_then(|m| m.get(name)).cloned()
            };
            let val = match cached {
                Some(Some(v)) => v,
                Some(None) => return Err(Errno::ENODATA),
                None => match probe_host_xattr(fs, rel, name)? {
                    Some(v) => {
                        let mut store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
                        store.entry(key).or_default().insert(name.to_string(), Some(v.clone()));
                        v
                    }
                    None => {
                        let mut store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
                        store.entry(key).or_default().insert(name.to_string(), None);
                        return Err(Errno::ENODATA);
                    }
                },
            };
            if buf.is_empty() {
                return Ok(val.len());
            }
            if buf.len() < val.len() {
                return Err(Errno::ERANGE);
            }
            buf[..val.len()].copy_from_slice(&val);
            Ok(val.len())
        }
        XattrOp::Set { name, value, flags } => {
            if fs.readonly {
                return Err(Errno::EROFS);
            }
            let need_probe = flags & (XATTR_CREATE | XATTR_REPLACE) != 0 && {
                let store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
                !store.get(&key).is_some_and(|m| m.contains_key(name))
            };
            let probed = if need_probe { Some(probe_host_xattr(fs, rel, name)?) } else { None };
            let mut store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
            let map = store.entry(key).or_default();
            if let Some(p) = probed {
                map.entry(name.to_string()).or_insert(p);
            }
            let exists = matches!(map.get(name), Some(Some(_)));
            if flags & XATTR_CREATE != 0 && exists {
                return Err(Errno::EEXIST);
            }
            if flags & XATTR_REPLACE != 0 && !exists {
                return Err(Errno::ENODATA);
            }
            map.insert(name.to_string(), Some(value.to_vec()));
            Ok(0)
        }
        XattrOp::List { buf } => {
            let store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
            let Some(map) = store.get(&key) else {
                return Ok(0);
            };
            let keys: Vec<&String> = map.iter().filter_map(|(k, v)| v.as_ref().map(|_| k)).collect();
            let need: usize = keys.iter().map(|k| k.len() + 1).sum();
            if buf.is_empty() {
                return Ok(need);
            }
            if buf.len() < need {
                return Err(Errno::ERANGE);
            }
            let mut at = 0;
            for k in keys {
                buf[at..at + k.len()].copy_from_slice(k.as_bytes());
                buf[at + k.len()] = 0;
                at += k.len() + 1;
            }
            Ok(need)
        }
        XattrOp::Remove { name } => {
            if fs.readonly {
                return Err(Errno::EROFS);
            }
            let need_probe = {
                let store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
                !store.get(&key).is_some_and(|m| m.contains_key(name))
            };
            let probed = if need_probe { Some(probe_host_xattr(fs, rel, name)?) } else { None };
            let mut store = xattr_store().lock().unwrap_or_else(|e| e.into_inner());
            let map = store.entry(key).or_default();
            if let Some(p) = probed {
                map.entry(name.to_string()).or_insert(p);
            }
            if !matches!(map.get(name), Some(Some(_))) {
                return Err(Errno::ENODATA);
            }
            map.insert(name.to_string(), None);
            Ok(0)
        }
    }
}

#[link(wasm_import_module = "env")]
extern "C" {
    /// Hand the request at `req` (`req_len` bytes, this module's memory) to
    /// the page and wait for its answer: the result, and up to `cap` bytes
    /// of it written at `out`.
    fn page_fs(req: u32, req_len: u32, out: u32, cap: u32) -> i32;
}

pub const STAT: u32 = 1;
pub const LSTAT: u32 = 2;
pub const READDIR: u32 = 3;
pub const OPEN: u32 = 4;
pub const READ: u32 = 5;
pub const WRITE: u32 = 6;
pub const CLOSE: u32 = 7;
pub const MKDIR: u32 = 8;
pub const UNLINK: u32 = 9;
pub const RMDIR: u32 = 10;
pub const RENAME: u32 = 11;
pub const TRUNCATE: u32 = 12;
pub const CHMOD: u32 = 13;
pub const UTIMES: u32 = 14;
pub const READLINK: u32 = 15;
pub const SYMLINK: u32 = 16;
/// A program's call to the page (/dev/gex-host): `NAME\0JSON` as the data,
/// the answer's whole length as the result, and a u32 id then the answer's
/// first part as its bytes.
pub const HOSTCALL: u32 = 17;
/// More of answer `handle`, `len` bytes from `offset`.
pub const HOSTREAD: u32 = 18;
/// The program is done with answer `handle`.
pub const HOSTDONE: u32 = 19;
/// Read an extended attribute (`lgetxattr`): `path` is the path, `path2` is the attribute name.
pub const GETXATTR: u32 = 20;

/// The most one request carries or one answer brings back: a read or a write
/// is cut into calls of this much (the host's slot holds it).
pub const CHUNK: usize = 128 << 10;
/// A STAT's answer: type, mode, size, mtime, ino, uid, gid.
const STAT_BYTES: usize = 40;

/// Whether anything is mounted: the one load every root export pays.
static ANY: AtomicBool = AtomicBool::new(false);
/// Mount points, relative to the root as the root's exports name paths
/// (`root`, `home/user/files`), longest first.
static MOUNTS: RwLock<Vec<(String, Arc<PageFs>)>> = RwLock::new(Vec::new());

fn mount_inner(at: &str, id: u32, readonly: bool) {
    let at = at.trim_matches('/').to_string();
    let mut removed = Vec::new();
    let mut m = MOUNTS.write().unwrap_or_else(|e| e.into_inner());
    m.retain(|(a, fs)| {
        if *a == at {
            if fs.readonly {
                removed.push(fs.id);
            }
            false
        } else {
            true
        }
    });
    m.push((at, Arc::new(PageFs { id, readonly })));
    m.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    ANY.store(true, Ordering::Release);
    drop(m);
    for old_id in removed {
        purge_ro_caches(old_id);
    }
}

/// Mount the page's filesystem `id` at `at` (relative to the root).
pub fn mount(at: &str, id: u32) {
    mount_inner(at, id, false);
}

/// Mount an immutable read-only page filesystem `id` at `at`, enabling
/// in-kernel metadata/readlink/readdir caching across all processes.
/// Callers must only use this for trees whose host contents never change
/// (including across snapshot save and restore).
pub fn mount_ro(at: &str, id: u32) {
    mount_inner(at, id, true);
}

/// Unmount what is at `at`; whether something was.
pub fn unmount(at: &str) -> bool {
    let at = at.trim_matches('/');
    let mut removed = Vec::new();
    let mut m = MOUNTS.write().unwrap_or_else(|e| e.into_inner());
    let n = m.len();
    m.retain(|(a, fs)| {
        if a == at {
            if fs.readonly {
                removed.push(fs.id);
            }
            false
        } else {
            true
        }
    });
    ANY.store(!m.is_empty(), Ordering::Release);
    let changed = m.len() != n;
    drop(m);
    for old_id in removed {
        purge_ro_caches(old_id);
    }
    changed
}

#[inline]
pub fn any() -> bool {
    ANY.load(Ordering::Acquire)
}

fn under<'a>(p: &'a str, at: &str) -> Option<&'a str> {
    let rest = p.strip_prefix(at)?;
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('/')
    }
}

/// The mount holding `p` (relative to the root, or absolute) and the path in
/// it (relative, "" for the mount point itself).
pub fn find(p: &str) -> Option<(Arc<PageFs>, String)> {
    if !any() {
        return None;
    }
    let p = p.trim_start_matches('/');
    let m = MOUNTS.read().unwrap_or_else(|e| e.into_inner());
    m.iter().find_map(|(at, fs)| under(p, at).map(|rest| (fs.clone(), rest.to_string())))
}

/// The mount points, absolute and NUL-separated, after `others` (a walk's
/// `mounts`).
pub fn with_points(others: &str) -> String {
    let m = MOUNTS.read().unwrap_or_else(|e| e.into_inner());
    let mut s = others.to_string();
    for (at, _) in m.iter() {
        if !s.is_empty() {
            s.push('\0');
        }
        s.push('/');
        s.push_str(at);
    }
    s
}

struct Req {
    b: Vec<u8>,
}

impl Req {
    fn new(op: u32, id: u32) -> Req {
        let mut b = Vec::with_capacity(64);
        for v in [op, id, 0, 0, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&0u64.to_le_bytes());
        Req { b }
    }
    fn set(mut self, at: usize, v: u32) -> Req {
        self.b[at * 4..at * 4 + 4].copy_from_slice(&v.to_le_bytes());
        self
    }
    fn handle(self, h: u32) -> Req {
        self.set(2, h)
    }
    fn flags(self, f: u32) -> Req {
        self.set(3, f)
    }
    fn mode(self, m: u32) -> Req {
        self.set(4, m)
    }
    fn len(self, n: u32) -> Req {
        self.set(5, n)
    }
    fn offset(mut self, o: u64) -> Req {
        self.b[24..32].copy_from_slice(&o.to_le_bytes());
        self
    }
    fn paths(mut self, a: &str, b: &str) -> Req {
        for p in [a, b] {
            self.b.extend_from_slice(&(p.len() as u32).to_le_bytes());
            self.b.extend_from_slice(p.as_bytes());
        }
        self
    }
    fn data(mut self, d: &[u8]) -> Req {
        self.b.extend_from_slice(d);
        self
    }
    /// Send it; the result and the answer's bytes, `cap` at most.
    fn call(&self, out: &mut [u8]) -> Result<usize, Errno> {
        // SAFETY: both buffers are this module's memory, borrowed for the call.
        let r = unsafe { page_fs(self.b.as_ptr() as u32, self.b.len() as u32, out.as_mut_ptr() as u32, out.len() as u32) };
        if r < 0 {
            Err(Errno(-r))
        } else {
            Ok(r as usize)
        }
    }
    fn unit(&self) -> Result<(), Errno> {
        self.call(&mut []).map(|_| ())
    }
}

/// Whether the page answers host calls (`k_host_calls_serve`).
static HOST_CALLS: AtomicBool = AtomicBool::new(false);

pub fn serve_host_calls() {
    HOST_CALLS.store(true, Ordering::Release);
}

pub fn host_calls() -> bool {
    HOST_CALLS.load(Ordering::Acquire)
}

/// Make the host call `req` (`NAME\0JSON`): the answer's id, its whole
/// length, and its first part, written into `first` (how much is in the
/// length and `first`'s size, `CHUNK` at most).
pub fn host_call(req: &[u8], first: &mut [u8]) -> Result<(u32, usize), Errno> {
    if req.len() > CHUNK {
        return Err(Errno::E2BIG);
    }
    let mut out = vec![0u8; 4 + CHUNK.min(first.len())];
    let total = Req::new(HOSTCALL, 0).paths("", "").data(req).call(&mut out)?;
    let id = u32_at(&out, 0);
    let n = total.min(out.len() - 4);
    first[..n].copy_from_slice(&out[4..4 + n]);
    Ok((id, total))
}

/// More of answer `id`, from `offset`: how much was written into `buf`.
pub fn host_call_read(id: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
    let want = buf.len().min(CHUNK);
    Req::new(HOSTREAD, 0).handle(id).len(want as u32).offset(offset).call(&mut buf[..want]).map(|n| n.min(want))
}

pub fn host_call_done(id: u32) {
    let _ = Req::new(HOSTDONE, 0).handle(id).unit();
}

/// `/x/y`, as the page names a path in its filesystem.
fn abs(rel: &str) -> String {
    format!("/{}", rel.trim_matches('/'))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn file_type(t: u32) -> FileType {
    match t {
        2 => FileType::Directory,
        3 => FileType::Symlink,
        _ => FileType::Regular,
    }
}

/// One mount: the page's filesystem `id`.
pub struct PageFs {
    id: u32,
    readonly: bool,
}

impl PageFs {
    fn req(&self, op: u32) -> Req {
        Req::new(op, self.id)
    }

    fn stat(&self, op: u32, rel: &str) -> Result<Metadata, Errno> {
        if self.readonly {
            let key = (self.id, rel.trim_matches('/').to_string());
            let cache = if op == STAT { ro_stat_cache() } else { ro_lstat_cache() };
            if let Some(hit) = cache.read().unwrap_or_else(|e| e.into_inner()).get(&key).copied() {
                return hit.map(|raw| self.meta(&raw, rel));
            }
            let mut out = [0u8; STAT_BYTES];
            match self.req(op).paths(&abs(rel), "").call(&mut out) {
                Ok(_) => {
                    cache.write().unwrap_or_else(|e| e.into_inner()).insert(key, Ok(out));
                    return Ok(self.meta(&out, rel));
                }
                Err(e) => {
                    if cacheable_ro_err(e, false) {
                        cache.write().unwrap_or_else(|e| e.into_inner()).insert(key, Err(e));
                    }
                    return Err(e);
                }
            }
        }
        let mut out = [0u8; STAT_BYTES];
        self.req(op).paths(&abs(rel), "").call(&mut out)?;
        Ok(self.meta(&out, rel))
    }

    fn meta(&self, b: &[u8], rel: &str) -> Metadata {
        let ft = file_type(u32_at(b, 0));
        let mut ino = u64_at(b, 24);
        if ino == 0 {
            // The page keeps none: one from the name, the same for the
            // file's life under it, apart from every other mount's.
            ino = hash_ino(self.id, rel);
        }
        let uid = u32_at(b, 32);
        let gid = u32_at(b, 36);
        let key = (self.id, rel.trim_matches('/').to_string());
        let owner = owner_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .copied()
            .or_else(|| (uid != u32::MAX && gid != u32::MAX).then_some((uid, gid)));
        let mode = mode_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .copied()
            .unwrap_or_else(|| u32_at(b, 4) & 0o7777);
        Metadata {
            file_type: ft,
            size: u64_at(b, 8),
            mode,
            ino,
            mtime: u64_at(b, 16) as i64,
            nlink: if ft == FileType::Directory { 2 } else { 1 },
            rdev: 0,
            dev: 0,
            times: Default::default(),
            owner,
        }
    }

    fn list(&self, rel: &str) -> Result<Vec<DirEntry>, Errno> {
        let ro_key = if self.readonly {
            let key = (self.id, rel.trim_matches('/').to_string());
            if let Some(hit) = ro_readdir_cache().read().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
                return hit;
            }
            Some(key)
        } else {
            None
        };
        let path = abs(rel);
        let mut out = vec![0u8; CHUNK];
        let mut entries = Vec::new();
        // In pages: each answer is the entries from `offset` on that fit.
        loop {
            let n = match self.req(READDIR).offset(entries.len() as u64).paths(&path, "").call(&mut out) {
                Ok(n) => n,
                Err(e) => {
                    if let Some(key) = ro_key {
                        if cacheable_ro_err(e, false) {
                            ro_readdir_cache().write().unwrap_or_else(|e| e.into_inner()).insert(key, Err(e));
                        }
                    }
                    return Err(e);
                }
            };
            if n == 0 {
                if let Some(key) = ro_key {
                    ro_readdir_cache().write().unwrap_or_else(|e| e.into_inner()).insert(key, Ok(entries.clone()));
                }
                return Ok(entries);
            }
            let mut at = 0;
            for _ in 0..n {
                let t = out[at] as u32;
                let len = u16::from_le_bytes([out[at + 1], out[at + 2]]) as usize;
                let name = String::from_utf8_lossy(&out[at + 3..at + 3 + len]).into_owned();
                at += 3 + len;
                let child = format!("{}/{}", rel.trim_matches('/'), name);
                let ino = hash_ino(self.id, &child);
                entries.push(DirEntry { name, file_type: file_type(t), ino });
            }
        }
    }
}

impl FileSystem for PageFs {
    fn fs_type(&self) -> &'static str {
        "page"
    }

    fn posix_acl(&self) -> bool {
        true
    }

    fn verity_get(&self, rel: &str) -> Option<Result<Option<Vec<u8>>, Errno>> {
        Some((|| {
            self.metadata(rel)?;
            let key = (self.id, rel.trim_matches('/').to_string());
            Ok(verity_store().lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned())
        })())
    }

    fn verity_set(&self, rel: &str, desc: &[u8]) -> Option<Result<(), Errno>> {
        Some((|| {
            if self.readonly {
                return Err(Errno::EROFS);
            }
            self.metadata(rel)?;
            let key = (self.id, rel.trim_matches('/').to_string());
            verity_store().lock().unwrap_or_else(|e| e.into_inner()).insert(key, desc.to_vec());
            Ok(())
        })())
    }

    fn fileattr_get(&self, rel: &str) -> Option<Result<(u32, u32), Errno>> {
        Some((|| {
            let md = self.metadata(rel)?;
            let key = (self.id, rel.trim_matches('/').to_string());
            let (flags, projid) = fileattr_store()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .copied()
                .unwrap_or((0, 0));
            let extents = if matches!(md.file_type, FileType::Regular | FileType::Directory) { 0x0008_0000 } else { 0 };
            let verity = if md.file_type == FileType::Regular
                && verity_store().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key)
            {
                gex_kernel::fileattr::VERITY
            } else {
                0
            };
            Ok((flags | extents | verity, projid))
        })())
    }

    fn fileattr_set(&self, rel: &str, v: (u32, u32)) -> Option<Result<(), Errno>> {
        Some((|| {
            if self.readonly {
                return Err(Errno::EROFS);
            }
            self.metadata(rel)?;
            let key = (self.id, rel.trim_matches('/').to_string());
            let stored = (v.0 & !(0x0008_0000 | gex_kernel::fileattr::VERITY), v.1);
            fileattr_store().lock().unwrap_or_else(|e| e.into_inner()).insert(key, stored);
            Ok(())
        })())
    }

    fn open(&self, rel: &str, flags: u64, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let want_write = flags & oflags::ACCMODE != oflags::O_RDONLY || flags & oflags::O_TRUNC != 0;
        let excl_create = flags & oflags::O_CREAT != 0 && flags & oflags::O_EXCL != 0;
        if want_write && !excl_create {
            let key = (self.id, rel.trim_matches('/').to_string());
            if verity_store().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key) {
                return Err(Errno::EPERM);
            }
        }
        let ro_cache_ok = self.readonly
            && (flags & oflags::ACCMODE == oflags::O_RDONLY)
            && (flags & (oflags::O_CREAT | oflags::O_NOFOLLOW | oflags::O_TRUNC) == 0);
        let ro_key = if ro_cache_ok {
            let key = (self.id, rel.trim_matches('/').to_string());
            if let Some(Err(e)) = ro_stat_cache().read().unwrap_or_else(|e| e.into_inner()).get(&key).copied() {
                return Err(e);
            }
            Some(key)
        } else {
            None
        };
        let created = (flags & oflags::O_CREAT != 0) && self.stat(LSTAT, rel).is_err();
        let host_mode = if flags & oflags::O_CREAT != 0 { (mode & 0o7777) | 0o600 } else { mode & 0o7777 };
        let mut out = [0u8; STAT_BYTES + 4];
        // The page opens a file; a directory it only stats (handle -1).
        if let Err(e) = self.req(OPEN).flags(flags as u32).mode(host_mode).paths(&abs(rel), "").call(&mut out) {
            if let Some(key) = ro_key {
                if cacheable_ro_err(e, false) {
                    ro_stat_cache().write().unwrap_or_else(|e| e.into_inner()).insert(key, Err(e));
                }
            }
            return Err(e);
        }
        if created {
            let key = (self.id, rel.trim_matches('/').to_string());
            mode_store().lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), mode & 0o7777);
            if let Some(owner) = gex_kernel::vfs::Maker::current() {
                owner_store().lock().unwrap_or_else(|e| e.into_inner()).insert(key, owner);
            }
        }
        let meta = self.meta(&out, rel);
        if let Some(key) = ro_key {
            let raw: [u8; STAT_BYTES] = out[..STAT_BYTES].try_into().unwrap();
            ro_stat_cache().write().unwrap_or_else(|e| e.into_inner()).insert(key, Ok(raw));
        }
        let h = i32::from_le_bytes(out[STAT_BYTES..].try_into().unwrap());
        if meta.file_type == FileType::Directory {
            if flags & oflags::ACCMODE != oflags::O_RDONLY {
                return Err(Errno::EISDIR);
            }
        } else if flags & oflags::O_DIRECTORY != 0 {
            if h >= 0 {
                let _ = self.req(CLOSE).handle(h as u32).unit();
            }
            return Err(Errno::ENOTDIR);
        }
        Ok(Arc::new(PageFile { fs: PageFs { id: self.id, readonly: self.readonly }, rel: rel.to_string(), h, meta: std::sync::Mutex::new(meta) }))
    }

    fn metadata(&self, rel: &str) -> Result<Metadata, Errno> {
        self.stat(STAT, rel)
    }

    fn metadata_nofollow(&self, rel: &str) -> Result<Metadata, Errno> {
        self.stat(LSTAT, rel)
    }

    fn read_link(&self, rel: &str) -> Result<String, Errno> {
        if self.readonly {
            let key = (self.id, rel.trim_matches('/').to_string());
            if let Some(hit) = ro_readlink_cache().read().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
                return hit;
            }
            let mut out = vec![0u8; 4096];
            let res = self
                .req(READLINK)
                .paths(&abs(rel), "")
                .call(&mut out)
                .map(|n| String::from_utf8_lossy(&out[..n.min(out.len())]).into_owned());
            match &res {
                Ok(_) => {
                    ro_readlink_cache().write().unwrap_or_else(|e| e.into_inner()).insert(key, res.clone());
                }
                Err(e) if cacheable_ro_err(*e, true) => {
                    ro_readlink_cache().write().unwrap_or_else(|e| e.into_inner()).insert(key, Err(*e));
                }
                Err(_) => {}
            }
            return res;
        }
        let mut out = vec![0u8; 4096];
        let n = self.req(READLINK).paths(&abs(rel), "").call(&mut out)?;
        Ok(String::from_utf8_lossy(&out[..n.min(out.len())]).into_owned())
    }

    fn unlink(&self, rel: &str) -> Result<(), Errno> {
        self.req(UNLINK).paths(&abs(rel), "").unit()?;
        let key = (self.id, rel.trim_matches('/').to_string());
        owner_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        mode_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        xattr_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        fileattr_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        verity_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        Ok(())
    }

    fn mkdir(&self, rel: &str, mode: u32) -> Result<(), Errno> {
        self.req(MKDIR).mode((mode & 0o7777) | 0o700).paths(&abs(rel), "").unit()?;
        let key = (self.id, rel.trim_matches('/').to_string());
        mode_store().lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), mode & 0o7777);
        if let Some(owner) = gex_kernel::vfs::Maker::current() {
            owner_store().lock().unwrap_or_else(|e| e.into_inner()).insert(key, owner);
        }
        Ok(())
    }

    fn rmdir(&self, rel: &str) -> Result<(), Errno> {
        self.req(RMDIR).paths(&abs(rel), "").unit()?;
        let key = (self.id, rel.trim_matches('/').to_string());
        owner_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        mode_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        xattr_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        fileattr_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        verity_store().lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), Errno> {
        self.req(RENAME).paths(&abs(from), &abs(to)).unit()?;
        let from_norm = from.trim_matches('/');
        let to_norm = to.trim_matches('/');
        if from_norm == to_norm {
            return Ok(());
        }
        fn rename_subtree<V>(map: &mut HashMap<(u32, String), V>, fs_id: u32, from_norm: &str, to_norm: &str) {
            let from_prefix = format!("{from_norm}/");
            let to_prefix = format!("{to_norm}/");
            let drop_keys: Vec<(u32, String)> = map
                .keys()
                .filter(|(id, p)| *id == fs_id && (p == to_norm || p.starts_with(&to_prefix)))
                .cloned()
                .collect();
            for k in drop_keys {
                map.remove(&k);
            }
            let move_keys: Vec<(u32, String)> = map
                .keys()
                .filter(|(id, p)| *id == fs_id && (p == from_norm || p.starts_with(&from_prefix)))
                .cloned()
                .collect();
            for old_k in move_keys {
                if let Some(v) = map.remove(&old_k) {
                    let new_p = if old_k.1 == from_norm {
                        to_norm.to_string()
                    } else {
                        format!("{to_prefix}{}", &old_k.1[from_prefix.len()..])
                    };
                    map.insert((fs_id, new_p), v);
                }
            }
        }
        rename_subtree(&mut owner_store().lock().unwrap_or_else(|e| e.into_inner()), self.id, from_norm, to_norm);
        rename_subtree(&mut mode_store().lock().unwrap_or_else(|e| e.into_inner()), self.id, from_norm, to_norm);
        rename_subtree(&mut xattr_store().lock().unwrap_or_else(|e| e.into_inner()), self.id, from_norm, to_norm);
        rename_subtree(&mut fileattr_store().lock().unwrap_or_else(|e| e.into_inner()), self.id, from_norm, to_norm);
        rename_subtree(&mut verity_store().lock().unwrap_or_else(|e| e.into_inner()), self.id, from_norm, to_norm);
        Ok(())
    }

    fn rename2(&self, from: &str, to: &str, noreplace: bool) -> Result<(), Errno> {
        if noreplace && self.stat(LSTAT, to).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.rename(from, to)
    }

    fn chmod(&self, rel: &str, mode: u32) -> Result<(), Errno> {
        let is_dir = self.stat(LSTAT, rel).is_ok_and(|m| m.file_type == FileType::Directory);
        let host_mode = (mode & 0o7777) | if is_dir { 0o700 } else { 0o600 };
        self.req(CHMOD).mode(host_mode).paths(&abs(rel), "").unit()?;
        mode_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((self.id, rel.trim_matches('/').to_string()), mode & 0o7777);
        Ok(())
    }

    fn chown(&self, rel: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        let cur = self.metadata_nofollow(rel)?;
        let (cur_u, cur_g) = cur.owner.unwrap_or((0, 0));
        let next = (uid.unwrap_or(cur_u), gid.unwrap_or(cur_g));
        owner_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((self.id, rel.trim_matches('/').to_string()), next);
        Ok(())
    }

    fn set_mtime(&self, rel: &str, secs: i64) -> Result<(), Errno> {
        self.req(UTIMES).offset(secs as u64).paths(&abs(rel), "").unit()
    }

    fn set_times(&self, rel: &str, _atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<(), Errno> {
        match mtime {
            Some((s, _)) => self.set_mtime(rel, s),
            None => Ok(()),
        }
    }

    fn symlink(&self, target: &str, rel: &str) -> Result<(), Errno> {
        self.req(SYMLINK).paths(target, &abs(rel)).unit()?;
        if let Some(owner) = gex_kernel::vfs::Maker::current() {
            owner_store().lock().unwrap_or_else(|e| e.into_inner()).insert((self.id, rel.trim_matches('/').to_string()), owner);
        }
        Ok(())
    }

    fn link(&self, _from: &str, _to: &str) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }

    fn xattr(&self, rel: &str, op: XattrOp<'_>) -> Result<usize, Errno> {
        if let XattrOp::Get { name, .. } = &op {
            let key = (self.id, rel.trim_matches('/').to_string());
            let cached = xattr_store()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .is_some_and(|m| m.contains_key(*name));
            if cached {
                return page_xattr(self, rel, op);
            }
        }
        self.metadata_nofollow(rel)?;
        page_xattr(self, rel, op)
    }
}

/// An open file or directory of a mount. `h` is the page's handle, -1 for a
/// directory (listed by its path).
pub struct PageFile {
    fs: PageFs,
    rel: String,
    h: i32,
    /// What the open said, and the size since, as this handle wrote it.
    meta: std::sync::Mutex<Metadata>,
}

impl std::fmt::Debug for PageFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PageFile({}:{}, {})", self.fs.id, self.rel, self.h)
    }
}

impl Drop for PageFile {
    fn drop(&mut self) {
        if self.h >= 0 {
            let _ = self.fs.req(CLOSE).handle(self.h as u32).unit();
        }
    }
}

impl FileHandle for PageFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        if self.h < 0 {
            return Err(Errno::EISDIR);
        }
        let mut done = 0;
        while done < buf.len() {
            let want = (buf.len() - done).min(CHUNK);
            let n = self
                .fs
                .req(READ)
                .handle(self.h as u32)
                .len(want as u32)
                .offset(offset + done as u64)
                .call(&mut buf[done..done + want])?;
            done += n.min(want);
            if n < want {
                break;
            }
        }
        Ok(done as u64)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> SysResult {
        if self.h < 0 {
            return Err(Errno::EISDIR);
        }
        let mut done = 0;
        while done < buf.len() {
            let part = &buf[done..(done + CHUNK).min(buf.len())];
            let n = self
                .fs
                .req(WRITE)
                .handle(self.h as u32)
                .len(part.len() as u32)
                .offset(offset + done as u64)
                .paths("", "")
                .data(part)
                .call(&mut [])?;
            done += n.min(part.len());
            if n < part.len() {
                break;
            }
        }
        let mut m = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        m.size = m.size.max(offset + done as u64);
        Ok(done as u64)
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        // The page's, when it answers (another writer may have changed the
        // file); this handle's own idea otherwise (unlinked since).
        match self.fs.stat(STAT, &self.rel) {
            Ok(m) => {
                *self.meta.lock().unwrap_or_else(|e| e.into_inner()) = m.clone();
                Ok(m)
            }
            Err(_) => Ok(self.meta.lock().unwrap_or_else(|e| e.into_inner()).clone()),
        }
    }

    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        if self.h >= 0 {
            return Err(Errno::ENOTDIR);
        }
        self.fs.list(&self.rel)
    }

    fn truncate(&self, len: u64) -> Result<(), Errno> {
        let key = (self.fs.id, self.rel.trim_matches('/').to_string());
        if verity_store().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key) {
            return Err(Errno::EPERM);
        }
        let h = if self.h >= 0 { self.h as u32 } else { u32::MAX };
        self.fs.req(TRUNCATE).handle(h).offset(len).paths(&abs(&self.rel), "").unit()?;
        self.meta.lock().unwrap_or_else(|e| e.into_inner()).size = len;
        Ok(())
    }

    fn set_mtime(&self, secs: i64) -> Result<(), Errno> {
        self.fs.set_mtime(&self.rel, secs)
    }

    fn set_times(&self, atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<(), Errno> {
        self.fs.set_times(&self.rel, atime, mtime)
    }

    fn chmod(&self, mode: u32) -> Option<Result<(), Errno>> {
        Some(self.fs.chmod(&self.rel, mode))
    }

    fn chown(&self, uid: Option<u32>, gid: Option<u32>) -> Option<Result<(), Errno>> {
        Some(self.fs.chown(&self.rel, uid, gid))
    }

    fn xattr(&self, op: XattrOp<'_>) -> Option<Result<usize, Errno>> {
        Some(page_xattr(&self.fs, &self.rel, op))
    }
}
