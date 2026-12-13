//! Shared cross-process mount namespaces and multi-filesystem dispatch.
//!
//! `fs_id = 0` is the shared rootfs (`crate::rootfs()`, with `crate::pagefs`
//! overlays); `fs_id >= 1` are dynamically mounted filesystems (tmpfs,
//! bind-mount subtrees, cgroup2, cgroup1, tracefs, sysfs, devtmpfs).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use gex_kernel::errno::Errno;
use gex_kernel::vfs::mounted::Mount;
use gex_kernel::vfs::remote::{self, xattr_op};
use gex_kernel::vfs::{FileSystem, Maker, MountNs, Propagation, TmpFs, XattrOp};

struct FsTable {
    entries: Vec<Arc<dyn FileSystem>>,
    by_ptr: HashMap<usize, u32>,
}

fn fs_table() -> &'static Mutex<FsTable> {
    crate::note_panics();
    static TABLE: OnceLock<Mutex<FsTable>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let root: Arc<dyn FileSystem> = Arc::clone(crate::rootfs()) as Arc<dyn FileSystem>;
        let ptr = Arc::as_ptr(&root) as *const () as usize;
        let mut by_ptr = HashMap::new();
        by_ptr.insert(ptr, 0);
        Mutex::new(FsTable { entries: vec![root], by_ptr })
    })
}

fn fs_id_of(fs: &Arc<dyn FileSystem>) -> u32 {
    let ptr = Arc::as_ptr(fs) as *const () as usize;
    let mut t = fs_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&id) = t.by_ptr.get(&ptr) {
        return id;
    }
    let id = t.entries.len() as u32;
    t.entries.push(Arc::clone(fs));
    t.by_ptr.insert(ptr, id);
    id
}

fn fs_at(id: u32) -> Option<Arc<dyn FileSystem>> {
    if id == 0 {
        return Some(Arc::clone(crate::rootfs()) as Arc<dyn FileSystem>);
    }
    fs_table().lock().unwrap_or_else(|e| e.into_inner()).entries.get(id as usize).cloned()
}

struct MntState {
    root_ns: Arc<MountNs>,
    by_pid: HashMap<i32, Arc<MountNs>>,
    handles: Vec<Option<Arc<MountNs>>>,
}

fn mnt_state() -> &'static Mutex<MntState> {
    crate::note_panics();
    static STATE: OnceLock<Mutex<MntState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let root: Arc<dyn FileSystem> = Arc::clone(crate::rootfs()) as Arc<dyn FileSystem>;
        let _ = fs_id_of(&root);
        let ns = MountNs::root(root);
        // Shared `/dev/shm` across all Workers.
        let shm: Arc<dyn FileSystem> = Arc::new(TmpFs::new());
        let _ = fs_id_of(&shm);
        ns.mount_at("/dev/shm".to_string(), shm, false, false);
        Mutex::new(MntState { root_ns: ns, by_pid: HashMap::new(), handles: Vec::new() })
    })
}

fn ns_of(pid: i32) -> Arc<MountNs> {
    let s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    s.by_pid.get(&pid).cloned().unwrap_or_else(|| Arc::clone(&s.root_ns))
}

pub(crate) fn on_fork(ppid: i32, child: i32) {
    let mut s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    let parent_ns = s.by_pid.get(&ppid).cloned().unwrap_or_else(|| Arc::clone(&s.root_ns));
    s.by_pid.insert(child, parent_ns);
}

pub(crate) fn on_exit(pid: i32) {
    mnt_state().lock().unwrap_or_else(|e| e.into_inner()).by_pid.remove(&pid);
    quiescent_map().lock().unwrap_or_else(|e| e.into_inner()).remove(&pid);
    bpf_on_exit(pid);
    crate::loop_reap_unmounted();
}

// -- cgroup exports ----------------------------------------------------------

fn quiescent_map() -> &'static Mutex<HashMap<i32, Arc<std::sync::atomic::AtomicBool>>> {
    crate::note_panics();
    static Q: OnceLock<Mutex<HashMap<i32, Arc<std::sync::atomic::AtomicBool>>>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(HashMap::new()))
}

#[no_mangle]
pub extern "C" fn k_cgroup_proc_file(pid: i32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let _ = crate::procs();
    let b = gex_kernel::cgroup::proc_file(pid);
    let n = b.len().min(cap as usize);
    if n > 0 {
        unsafe { gex_kmem::push_checked(out, b.as_ptr(), n as u32) };
    }
    b.len() as i32
}

#[no_mangle]
pub extern "C" fn k_cgroup_proc_cgroups(out: gex_kmem::PAddr, cap: u32) -> i32 {
    let _ = crate::procs();
    let b = gex_kernel::cgroup1::proc_cgroups();
    let n = b.len().min(cap as usize);
    if n > 0 {
        unsafe { gex_kmem::push_checked(out, b.as_ptr(), n as u32) };
    }
    b.len() as i32
}

#[no_mangle]
pub extern "C" fn k_cgroup_group_of(pid: i32) -> u64 {
    let _ = crate::procs();
    gex_kernel::cgroup::tree().group_of(pid)
}

#[no_mangle]
pub extern "C" fn k_cgroup_any_freezing() -> i32 {
    gex_kernel::cgroup::any_freezing() as i32
}

#[no_mangle]
pub extern "C" fn k_cgroup_freezing(pid: i32) -> i32 {
    gex_kernel::cgroup::freezing(pid) as i32
}

#[no_mangle]
pub extern "C" fn k_cgroup_set_quiescent(pid: i32, q: i32) {
    let want = q != 0;
    let (flag, inserted) = {
        let mut m = quiescent_map().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = m.get(&pid) {
            (Arc::clone(f), false)
        } else {
            let f = Arc::new(std::sync::atomic::AtomicBool::new(want));
            let f2 = Arc::clone(&f);
            gex_kernel::cgroup::set_quiescent(
                pid,
                Arc::new(move || f2.load(std::sync::atomic::Ordering::Acquire)),
            );
            m.insert(pid, Arc::clone(&f));
            (f, true)
        }
    };
    let changed = inserted || flag.swap(want, std::sync::atomic::Ordering::AcqRel) != want;
    if changed {
        gex_kernel::cgroup::frozen_changed();
    }
}

#[no_mangle]
pub extern "C" fn k_cgroup_freeze_queue() -> u32 {
    gex_kernel::cgroup::freeze_queue().id()
}

// -- mount namespace exports -------------------------------------------------

#[no_mangle]
pub extern "C" fn k_mnt_gen(pid: i32) -> u64 {
    let ns = ns_of(pid);
    let id_lo = ns.id() & 0x7fff_ffff;
    let ch_lo = ns.changes() & 0xffff_ffff;
    (id_lo << 32) | ch_lo
}

#[no_mangle]
pub extern "C" fn k_mnt_ns_id(pid: i32) -> u64 {
    ns_of(pid).id()
}

#[no_mangle]
pub extern "C" fn k_mnt_list(pid: i32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let ns = ns_of(pid);
    let entries = ns.entries();
    let mut buf = Vec::new();
    for (path, fs) in entries {
        let id = fs_id_of(&fs);
        let pb = path.as_bytes();
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        buf.extend_from_slice(pb);
    }
    if buf.len() > cap as usize {
        return -Errno::ERANGE.0;
    }
    if !buf.is_empty() {
        unsafe { gex_kmem::push_checked(out, buf.as_ptr(), buf.len() as u32) };
    }
    buf.len() as i32
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mnt_mount(
    pid: i32,
    target: gex_kmem::PAddr,
    target_len: u32,
    fstype: gex_kmem::PAddr,
    fstype_len: u32,
    source: gex_kmem::PAddr,
    source_len: u32,
    flags: u64,
    opts: gex_kmem::PAddr,
    opts_len: u32,
    unless_there: i32,
) -> i32 {
    let target = crate::path_of_raw(target, target_len);
    let fstype = crate::path_of_raw(fstype, fstype_len);
    let source = crate::path_of_raw(source, source_len);
    let opts = crate::path_of_raw(opts, opts_len);
    let fs: Arc<dyn FileSystem> = match fstype.as_str() {
        "tmpfs" | "ramfs" => match TmpFs::mounted(&opts) {
            Ok(t) => Arc::new(t),
            Err(e) => return -e.0,
        },
        "devtmpfs" | "devfs" => Arc::new(gex_kernel::vfs::DevFs::new()),
        "sysfs" => Arc::new(gex_kernel::vfs::SysFs),
        "cgroup2" => {
            let _ = crate::procs();
            gex_kernel::vfs::cgroupfs::instance()
        }
        "cgroup" => {
            let _ = crate::procs();
            match gex_kernel::cgroup1::mount(&opts) {
                Ok(hier) => gex_kernel::vfs::cgroup1fs::instance(hier),
                Err(e) => return -e.0,
            }
        }
        "tracefs" => {
            if let Err(e) = gex_kernel::vfs::tracefs::mount(&opts) {
                return -e.0;
            }
            gex_kernel::vfs::tracefs::instance()
        }
        "debugfs" => Arc::new(TmpFs::new()),
        "bpf" => {
            if !opts.is_empty() {
                return -Errno::EINVAL.0;
            }
            Arc::new(gex_kernel::vfs::BpfFs::new())
        }
        _ => return -Errno::ENODEV.0,
    };
    let wrapped = Mount::new(fs, &source, flags);
    let _ = fs_id_of(&wrapped);
    let ns = ns_of(pid);
    ns.mount_at(target, wrapped, unless_there != 0, true);
    0
}

#[derive(Debug)]
struct RemoteSliceFile {
    backing: Arc<dyn gex_kernel::vfs::FileHandle>,
    offset: u64,
    size: u64,
    rdev: u64,
}

impl gex_kernel::vfs::FileHandle for RemoteSliceFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> gex_kernel::errno::SysResult {
        if offset >= self.size {
            return Ok(0);
        }
        let want = (self.size - offset).min(buf.len() as u64) as usize;
        let mut done = 0usize;
        while done < want {
            let n = self.backing.read_at(self.offset + offset + done as u64, &mut buf[done..want])? as usize;
            if n == 0 {
                buf[done..want].fill(0);
                done = want;
                break;
            }
            done += n;
        }
        Ok(done as u64)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> gex_kernel::errno::SysResult {
        Err(Errno::EROFS)
    }

    fn metadata(&self) -> Result<gex_kernel::vfs::Metadata, Errno> {
        Ok(gex_kernel::vfs::Metadata {
            file_type: gex_kernel::vfs::FileType::BlockDevice,
            size: 0,
            mode: 0o600,
            ino: 1,
            mtime: 0,
            nlink: 1,
            rdev: self.rdev,
            dev: 0,
            times: Default::default(),
            owner: None,
        })
    }

    fn device_size(&self) -> Option<u64> {
        Some(self.size)
    }
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mnt_mount_ext4(
    pid: i32,
    target: gex_kmem::PAddr,
    target_len: u32,
    source: gex_kmem::PAddr,
    source_len: u32,
    flags: u64,
    backing_handle: i32,
    offset: u64,
    size: u64,
    rdev: u64,
) -> i32 {
    let target = crate::path_of_raw(target, target_len);
    let source = crate::path_of_raw(source, source_len);
    let Some(backing) = crate::handle_at(backing_handle) else {
        return -Errno::EBADF.0;
    };
    let slice: Arc<dyn gex_kernel::vfs::FileHandle> = Arc::new(RemoteSliceFile {
        backing,
        offset,
        size,
        rdev,
    });
    let ext4 = match gex_kernel::vfs::ext4::Ext4Fs::new(slice) {
        Ok(fs) => Arc::new(fs) as Arc<dyn FileSystem>,
        Err(e) => return -e.0,
    };
    let wrapped = Mount::new(ext4, &source, flags);
    let _ = fs_id_of(&wrapped);
    ns_of(pid).mount_at(target, wrapped, false, true);
    0
}

/// Run `f` while holding `mnt_state()`, passing a predicate that reports
/// whether any mount namespace currently mounts loop device `7:minor`.
/// Lock ordering: always acquire `mnt_state()` before `loop_registry()`.
pub(crate) fn with_loop_mount_check<R>(f: impl FnOnce(&dyn Fn(u32) -> bool) -> R) -> R {
    let s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    let has = |minor: u32| -> bool {
        let want = gex_kernel::vfs::devices::makedev(7, minor);
        let check = |ns: &Arc<MountNs>| ns.entries().iter().any(|(_, fs)| fs.dev() == want);
        check(&s.root_ns) || s.by_pid.values().any(check)
    };
    f(&has)
}

#[no_mangle]
pub extern "C" fn k_mnt_unmount(pid: i32, target: gex_kmem::PAddr, target_len: u32, detach: i32) -> i32 {
    let target = crate::path_of_raw(target, target_len);
    match ns_of(pid).unmount_at(&target, detach != 0) {
        Ok(()) => {
            crate::loop_reap_unmounted();
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mnt_bind(
    pid: i32,
    source: gex_kmem::PAddr,
    source_len: u32,
    target: gex_kmem::PAddr,
    target_len: u32,
    rec: i32,
) -> i32 {
    let source = crate::path_of_raw(source, source_len);
    let target = crate::path_of_raw(target, target_len);
    let ns = ns_of(pid);
    let covered_by_non_root = ns.entries().iter().any(|(at, _)| {
        at != "/" && (source == *at || source.starts_with(&format!("{at}/")))
    });
    if !covered_by_non_root {
        if let Some((pfs, rel)) = crate::pagefs::find(&source) {
            let base: Arc<dyn FileSystem> = pfs;
            let sub: Arc<dyn FileSystem> = if rel.is_empty() {
                base
            } else {
                Arc::new(gex_kernel::vfs::subtree::Subtree::new(base, &rel))
            };
            let wrapped = Mount::new(sub, &source, 0);
            let _ = fs_id_of(&wrapped);
            ns.mount_at(target, wrapped, false, true);
            return 0;
        }
    }
    match ns.bind_at(&source, &target, rec != 0) {
        Ok(()) => 0,
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mnt_propagation(pid: i32, target: gex_kmem::PAddr, target_len: u32, kind: u32, rec: i32) -> i32 {
    let target = crate::path_of_raw(target, target_len);
    let prop = match kind {
        0 => Propagation::Shared,
        1 => Propagation::Private,
        2 => Propagation::Slave,
        _ => Propagation::Unbindable,
    };
    ns_of(pid).set_propagation_at(&target, prop, rec != 0) as i32
}

#[no_mangle]
pub extern "C" fn k_mnt_unshare(pid: i32) -> i32 {
    let mut s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    let cur = s.by_pid.get(&pid).cloned().unwrap_or_else(|| Arc::clone(&s.root_ns));
    let copy = cur.clone_ns();
    s.by_pid.insert(pid, copy);
    0
}

fn keep_ns(s: &mut MntState, ns: Arc<MountNs>) -> i32 {
    match s.handles.iter().position(|e| e.is_none()) {
        Some(i) => {
            s.handles[i] = Some(ns);
            i as i32
        }
        None => {
            s.handles.push(Some(ns));
            (s.handles.len() - 1) as i32
        }
    }
}

#[no_mangle]
pub extern "C" fn k_mnt_open_ns(pid: i32) -> i32 {
    let mut s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    let cur = s.by_pid.get(&pid).cloned().unwrap_or_else(|| Arc::clone(&s.root_ns));
    keep_ns(&mut s, cur)
}

#[no_mangle]
pub extern "C" fn k_mnt_dup_ns(handle: i32) -> i32 {
    let mut s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(ns) = s.handles.get(handle as usize).and_then(|e| e.clone()) else {
        return -9;
    };
    keep_ns(&mut s, ns)
}

#[no_mangle]
pub extern "C" fn k_mnt_close_ns(handle: i32) {
    let gone = mnt_state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .handles
        .get_mut(handle as usize)
        .and_then(Option::take);
    drop(gone);
}

#[no_mangle]
pub extern "C" fn k_mnt_setns(pid: i32, handle: i32) -> i32 {
    let mut s = mnt_state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(ns) = s.handles.get(handle as usize).and_then(|e| e.clone()) else {
        return -9;
    };
    s.by_pid.insert(pid, ns);
    0
}

// -- multi-filesystem exports ------------------------------------------------

fn with_maker<R>(has_maker: i32, uid: u32, gid: u32, f: impl FnOnce() -> R) -> R {
    if has_maker != 0 {
        let _m = Maker::enter(uid, gid);
        f()
    } else {
        f()
    }
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_open(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    flags: u64,
    mode: u32,
    now: i64,
    has_maker: i32,
    uid: u32,
    gid: u32,
    exact_mode: i32,
) -> i32 {
    use gex_kernel::fs::oflags::{O_CREAT, O_DIRECTORY, O_EXCL, O_TRUNC};
    use gex_kernel::vfs::FileType;
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    let dev_meta = if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) {
            m.metadata(&rel)
        } else {
            fs.metadata(&p)
        }
    } else {
        fs.metadata(&p)
    };
    if let Ok(md) = dev_meta {
        if matches!(md.file_type, FileType::CharDevice | FileType::BlockDevice) {
            if fs.mount_record().is_some_and(|r| r.flags & gex_kernel::vfs::mounted::flag::NODEV != 0) {
                return -Errno::EACCES.0;
            }
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return -Errno::EEXIST.0;
            }
            if flags & O_DIRECTORY != 0 {
                return -Errno::ENOTDIR.0;
            }
            return remote::OPEN_LOCAL_DEV;
        }
    }
    let opened = gex_kernel::vfs::tmpfs::at_time(now, || {
        with_maker(has_maker, uid, gid, || {
            if fs_id == 0 {
                if let Some((m, rel)) = crate::pagefs::find(&p) {
                    return if exact_mode != 0 { m.open_mode(&rel, flags, mode) } else { m.open(&rel, flags, mode) };
                }
            }
            if exact_mode != 0 { fs.open_mode(&p, flags, mode) } else { fs.open(&p, flags, mode) }
        })
    });
    match opened {
        Ok(h) => {
            if flags & (O_CREAT | O_TRUNC) != 0 {
                let _ = h.set_mtime(now);
            }
            crate::install_handle(h)
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_path_meta(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, nofollow: i32, out: gex_kmem::PAddr) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    let res = if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) {
            if nofollow != 0 { m.metadata_nofollow(&rel) } else { m.metadata(&rel) }
        } else if nofollow != 0 {
            fs.metadata_nofollow(&p)
        } else {
            fs.metadata(&p)
        }
    } else if nofollow != 0 {
        fs.metadata_nofollow(&p)
    } else {
        fs.metadata(&p)
    };
    match res {
        Ok(md) => {
            let b = remote::encode_meta_ex(&md, 0);
            unsafe { gex_kmem::push_checked(out, b.as_ptr(), b.len() as u32) };
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_read_link(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    let res = if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) { m.read_link(&rel) } else { fs.read_link(&p) }
    } else {
        fs.read_link(&p)
    };
    match res {
        Ok(target) => {
            let n = target.len().min(cap as usize);
            if n > 0 {
                unsafe { gex_kmem::push_checked(out, target.as_ptr(), n as u32) };
            }
            n as i32
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_walk(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    mounts: gex_kmem::PAddr,
    mounts_len: u32,
    follow: u32,
    out: gex_kmem::PAddr,
    cap: u32,
) -> i32 {
    if fs_id == 0 {
        return crate::k_fs_walk(path, path_len, mounts, mounts_len, follow, out, cap);
    }
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let abs = crate::path_of_raw(path, path_len);
    let mstr = crate::path_of_raw(mounts, mounts_len);
    match fs.walk(&abs, follow != 0, &mstr) {
        Ok(w) => {
            let n = w.path.len().min(cap as usize);
            if n > 0 {
                unsafe { gex_kmem::push_checked(out, w.path.as_ptr(), n as u32) };
            }
            n as i32 | if w.at_mount { remote::WALK_AT_MOUNT } else { 0 }
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_walk_meta(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    mounts: gex_kmem::PAddr,
    mounts_len: u32,
    out: gex_kmem::PAddr,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let abs = crate::path_of_raw(path, path_len);
    let mstr = crate::path_of_raw(mounts, mounts_len);
    if fs_id == 0 && crate::pagefs::any() {
        let r = crate::page_walk_links(abs, true, &mstr).and_then(|w| {
            if w.at_mount {
                return Ok(None);
            }
            match crate::pagefs::find(&w.path) {
                Some((m, rel)) => m.metadata(&rel).map(Some),
                None => crate::rootfs().metadata(w.path.trim_start_matches('/')).map(Some),
            }
        });
        return match r {
            Ok(None) => remote::WALK_META_AT_MOUNT,
            Ok(Some(md)) => {
                let b = remote::encode_meta_ex(&md, 0);
                unsafe { gex_kmem::push_checked(out, b.as_ptr(), b.len() as u32) };
                0
            }
            Err(e) => -e.0,
        };
    }
    match fs.walk_metadata(&abs, &mstr) {
        Ok(None) => remote::WALK_META_AT_MOUNT,
        Ok(Some(md)) => {
            let b = remote::encode_meta_ex(&md, 0);
            unsafe { gex_kmem::push_checked(out, b.as_ptr(), b.len() as u32) };
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_unlink(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, now: i64) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        if fs_id == 0 {
            if let Some((m, rel)) = crate::pagefs::find(&p) {
                return m.unlink(&rel);
            }
        }
        fs.unlink(&p)
    }))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_mkdir(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    mode: u32,
    now: i64,
    has_maker: i32,
    uid: u32,
    gid: u32,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        with_maker(has_maker, uid, gid, || {
            if fs_id == 0 {
                if let Some((m, rel)) = crate::pagefs::find(&p) {
                    return m.mkdir(&rel, mode);
                }
            }
            fs.mkdir(&p, mode)
        })
    }))
}

#[no_mangle]
pub extern "C" fn k_mfs_rmdir(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, now: i64) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        if fs_id == 0 {
            if let Some((m, rel)) = crate::pagefs::find(&p) {
                return m.rmdir(&rel);
            }
        }
        fs.rmdir(&p)
    }))
}

#[no_mangle]
pub extern "C" fn k_mfs_rename(
    fs_id: u32,
    from: gex_kmem::PAddr,
    from_len: u32,
    to: gex_kmem::PAddr,
    to_len: u32,
    noreplace: u32,
    now: i64,
) -> i32 {
    if fs_id == 0 {
        return crate::k_fs_rename_now(from, from_len, to, to_len, noreplace, now);
    }
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let f = crate::path_of(from, from_len);
    let t = crate::path_of(to, to_len);
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || fs.rename2(&f, &t, noreplace & 1 != 0)))
}

#[no_mangle]
pub extern "C" fn k_mfs_chmod(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, mode: u32) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) {
            return crate::as_unit(m.chmod(&rel, mode));
        }
    }
    crate::as_unit(fs.chmod(&p, mode))
}

#[no_mangle]
pub extern "C" fn k_mfs_chown(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    uid_set: i32,
    uid: u32,
    gid_set: i32,
    gid: u32,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    let u = (uid_set != 0).then_some(uid);
    let g = (gid_set != 0).then_some(gid);
    if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) {
            return crate::as_unit(m.chown(&rel, u, g));
        }
    }
    crate::as_unit(fs.chown(&p, u, g))
}

#[no_mangle]
pub extern "C" fn k_mfs_fchown(handle: i32, uid_set: i32, uid: u32, gid_set: i32, gid: u32) -> i32 {
    let Some(h) = crate::handle_at(handle) else { return -9 };
    let u = (uid_set != 0).then_some(uid);
    let g = (gid_set != 0).then_some(gid);
    match h.chown(u, g) {
        Some(r) => crate::as_unit(r),
        None => 0,
    }
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_symlink(
    fs_id: u32,
    target: gex_kmem::PAddr,
    target_len: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    now: i64,
    has_maker: i32,
    uid: u32,
    gid: u32,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let t = crate::path_of_raw(target, target_len);
    let p = crate::path_of(path, path_len);
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        with_maker(has_maker, uid, gid, || {
            if fs_id == 0 {
                if let Some((m, rel)) = crate::pagefs::find(&p) {
                    return m.symlink(&t, &rel);
                }
            }
            fs.symlink(&t, &p)
        })
    }))
}

fn resolve_mfs(fs_id: u32, p: String) -> Option<(Arc<dyn FileSystem>, String)> {
    let fs = fs_at(fs_id)?;
    if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) {
            return Some((m, rel));
        }
    }
    Some((fs, p))
}

#[no_mangle]
pub extern "C" fn k_mfs_link(
    fs_id: u32,
    from: gex_kmem::PAddr,
    from_len: u32,
    to: gex_kmem::PAddr,
    to_len: u32,
    now: i64,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let f = crate::path_of(from, from_len);
    let t = crate::path_of(to, to_len);
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        if fs_id == 0 {
            match (crate::pagefs::find(&f), crate::pagefs::find(&t)) {
                (Some((mf, rf)), Some((mt, rt))) if Arc::ptr_eq(&mf, &mt) => return mf.link(&rf, &rt),
                (Some(_), _) | (_, Some(_)) => return Err(Errno::EXDEV),
                (None, None) => {}
            }
        }
        fs.link(&f, &t)
    }))
}

#[no_mangle]
pub extern "C" fn k_mfs_mksocket(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    now: i64,
    has_maker: i32,
    uid: u32,
    gid: u32,
) -> i32 {
    let Some((fs, p)) = resolve_mfs(fs_id, crate::path_of(path, path_len)) else { return -Errno::ENOENT.0 };
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        with_maker(has_maker, uid, gid, || fs.mksocket(&p))
    }))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_mknod(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    mode: u32,
    rdev: u64,
    now: i64,
    has_maker: i32,
    uid: u32,
    gid: u32,
) -> i32 {
    let Some((fs, p)) = resolve_mfs(fs_id, crate::path_of(path, path_len)) else { return -Errno::ENOENT.0 };
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        with_maker(has_maker, uid, gid, || fs.mknod(&p, mode, rdev))
    }))
}

#[no_mangle]
pub extern "C" fn k_mfs_set_mtime(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, secs: i64) -> i32 {
    let Some((fs, p)) = resolve_mfs(fs_id, crate::path_of(path, path_len)) else { return -Errno::ENOENT.0 };
    crate::as_unit(fs.set_mtime(&p, secs))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_set_times(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    a_s: i64,
    a_ns: u32,
    m_s: i64,
    m_ns: u32,
    now: i64,
) -> i32 {
    let Some((fs, p)) = resolve_mfs(fs_id, crate::path_of(path, path_len)) else { return -Errno::ENOENT.0 };
    crate::as_unit(gex_kernel::vfs::tmpfs::at_time(now, || {
        fs.set_times(&p, remote::time_of(a_s, a_ns), remote::time_of(m_s, m_ns))
    }))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_xattr(
    fs_id: u32,
    handle: i32,
    path: gex_kmem::PAddr,
    path_len: u32,
    op: u32,
    name: gex_kmem::PAddr,
    name_len: u32,
    buf: gex_kmem::PAddr,
    len: u32,
    flags: u32,
) -> i32 {
    if handle >= 0 || fs_id == 0 {
        return crate::k_fs_xattr(handle, path, path_len, op, name, name_len, buf, len, flags);
    }
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    let n = crate::path_of_raw(name, name_len);
    let len = len.min(65536) as usize;
    let res = match op {
        xattr_op::GET => {
            let mut out = vec![0u8; len];
            match fs.xattr(&p, XattrOp::Get { name: &n, buf: &mut out }) {
                Ok(got) => {
                    if len > 0 && got > 0 {
                        unsafe { gex_kmem::push_checked(buf, out.as_ptr(), got.min(len) as u32) };
                    }
                    Ok(got)
                }
                Err(e) => Err(e),
            }
        }
        xattr_op::SET => {
            let mut val = vec![0u8; len];
            if len > 0 {
                unsafe { gex_kmem::pull_checked(val.as_mut_ptr(), buf, len as u32) };
            }
            fs.xattr(&p, XattrOp::Set { name: &n, value: &val, flags })
        }
        xattr_op::LIST => {
            let mut out = vec![0u8; len];
            match fs.xattr(&p, XattrOp::List { buf: &mut out }) {
                Ok(got) => {
                    if len > 0 && got > 0 {
                        unsafe { gex_kmem::push_checked(buf, out.as_ptr(), got.min(len) as u32) };
                    }
                    Ok(got)
                }
                Err(e) => Err(e),
            }
        }
        xattr_op::REMOVE => fs.xattr(&p, XattrOp::Remove { name: &n }),
        _ => Err(Errno::EINVAL),
    };
    match res {
        Ok(got) => got as i32,
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_access(fs_id: u32, path: gex_kmem::PAddr, path_len: u32, mode: u32) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let p = crate::path_of(path, path_len);
    if fs_id == 0 {
        if let Some((m, rel)) = crate::pagefs::find(&p) {
            return crate::as_unit(m.access(&rel, mode));
        }
    }
    crate::as_unit(fs.access(&p, mode))
}

#[no_mangle]
pub extern "C" fn k_mfs_fileattr(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    set: i32,
    flags: u32,
    projid: u32,
    out: gex_kmem::PAddr,
) -> i32 {
    let Some((target_fs, target_path)) = resolve_mfs(fs_id, crate::path_of(path, path_len)) else {
        return -Errno::ENOENT.0;
    };
    if set != 0 {
        match target_fs.fileattr_set(&target_path, (flags, projid)) {
            None => -Errno::ENOSYS.0,
            Some(Ok(())) => 0,
            Some(Err(e)) => -e.0,
        }
    } else {
        match target_fs.fileattr_get(&target_path) {
            None => -Errno::ENOSYS.0,
            Some(Ok((f, pr))) => {
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&f.to_le_bytes());
                b[4..8].copy_from_slice(&pr.to_le_bytes());
                unsafe { gex_kmem::push_checked(out, b.as_ptr(), 8) };
                0
            }
            Some(Err(e)) => -e.0,
        }
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_verity(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    set: i32,
    buf: gex_kmem::PAddr,
    len: u32,
) -> i32 {
    let Some((target_fs, target_path)) = resolve_mfs(fs_id, crate::path_of(path, path_len)) else {
        return -Errno::ENOENT.0;
    };
    if set != 0 {
        let mut data = vec![0u8; len.min(1 << 20) as usize];
        if !data.is_empty() {
            unsafe { gex_kmem::pull_checked(data.as_mut_ptr(), buf, data.len() as u32) };
        }
        match target_fs.verity_set(&target_path, &data) {
            None => -Errno::ENOSYS.0,
            Some(Ok(())) => 0,
            Some(Err(e)) => -e.0,
        }
    } else {
        match target_fs.verity_get(&target_path) {
            None => -Errno::ENOSYS.0,
            Some(Ok(None)) => -1,
            Some(Ok(Some(data))) => {
                if data.len() > len as usize {
                    return -Errno::ERANGE.0;
                }
                if !data.is_empty() {
                    unsafe { gex_kmem::push_checked(buf, data.as_ptr(), data.len() as u32) };
                }
                data.len() as i32
            }
            Some(Err(e)) => -e.0,
        }
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_info(fs_id: u32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return -Errno::ENOENT.0 };
    let t = fs.fs_type().as_bytes();
    let rec = fs.mount_record();
    let src = rec.as_ref().map_or(&[][..], |r| r.source.as_bytes());
    let opts = fs.show_options();
    let optb = opts.as_bytes();
    let need = 32 + t.len() + src.len() + optb.len();
    if need > cap as usize {
        return -Errno::ERANGE.0;
    }
    let mut b = vec![0u8; need];
    b[0..8].copy_from_slice(&fs.dev().to_le_bytes());
    b[8..16].copy_from_slice(&fs.magic().to_le_bytes());
    b[16..24].copy_from_slice(&rec.as_ref().map_or(0u64, |r| r.flags).to_le_bytes());
    let mut bits = 0u8;
    if fs.posix_acl() {
        bits |= 1;
    }
    if fs.keeps_links() {
        bits |= 2;
    }
    if rec.is_some() {
        bits |= 4;
    }
    b[24] = bits;
    b[26..28].copy_from_slice(&(t.len() as u16).to_le_bytes());
    b[28..30].copy_from_slice(&(src.len() as u16).to_le_bytes());
    b[30..32].copy_from_slice(&(optb.len() as u16).to_le_bytes());
    b[32..32 + t.len()].copy_from_slice(t);
    b[32 + t.len()..32 + t.len() + src.len()].copy_from_slice(src);
    b[32 + t.len() + src.len()..].copy_from_slice(optb);
    unsafe { gex_kmem::push_checked(out, b.as_ptr(), b.len() as u32) };
    b.len() as i32
}

#[no_mangle]
pub extern "C" fn k_mfs_remount(fs_id: u32, flags: u64) -> i32 {
    let Some(fs) = fs_at(fs_id) else { return 0 };
    fs.remount(flags) as i32
}

#[no_mangle]
pub extern "C" fn k_mfs_meta_ex(handle: i32, out: gex_kmem::PAddr) -> i32 {
    let Some(h) = crate::handle_at(handle) else { return -9 };
    match h.metadata_changes() {
        Ok((md, ch)) => {
            let b = remote::encode_meta_ex(&md, ch);
            unsafe { gex_kmem::push_checked(out, b.as_ptr(), b.len() as u32) };
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_write_as(
    handle: i32,
    offset: u64,
    at: gex_kmem::PAddr,
    len: u32,
    now: i64,
    has_sender: i32,
    pid: i32,
    uid: u32,
    gid: u32,
    sid: u32,
) -> i32 {
    let Some(h) = crate::handle_at(handle) else { return -9 };
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        unsafe { gex_kmem::pull_checked(buf.as_mut_ptr(), at, len) };
    }
    let res = gex_kernel::vfs::tmpfs::at_time(now, || {
        if has_sender != 0 {
            let _s = gex_kernel::unix::Sender::enter(gex_kernel::unix::Cred { pid, uid, gid, sid });
            h.write_at(offset, &buf)
        } else {
            h.write_at(offset, &buf)
        }
    });
    match res {
        Ok(n) => {
            if n > 0 {
                let _ = h.set_mtime(now);
            }
            n as i32
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_handle_info(handle: i32, op: u32, arg: u32) -> i64 {
    let Some(h) = crate::handle_at(handle) else { return -1 };
    match op {
        0 => h.write_keeps_position() as i64,
        1 => h.refuses_positioned_io() as i64,
        2 => h.poll_readable() as i64,
        3 => h.poll_pri() as i64,
        4 => {
            h.poll_reported(arg as u16);
            0
        }
        5 => h.wait_queue() as i64,
        6 => h.cgroup().map_or(-1, |g| g as i64),
        7 => h.device_size().map_or(-1, |s| s as i64),
        8 => h.is_stream() as i64,
        _ => 0,
    }
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_mfs_bpf_pin(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    blob: gex_kmem::PAddr,
    blob_len: u32,
    mode: u32,
    uid: u32,
    gid: u32,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else {
        return -Errno::ENODEV.0;
    };
    let p = crate::path_of_raw(path, path_len);
    let mut buf = vec![0u8; (blob_len as usize).min(16 * 1024 * 1024)];
    if !buf.is_empty() {
        unsafe { gex_kmem::pull_checked(buf.as_mut_ptr(), blob, buf.len() as u32) };
    }
    let obj = match gex_kernel::bpf::deserialize_object(&buf) {
        Ok(o) => o,
        Err(e) => return -e.0,
    };
    match fs.bpf_pin(&p, obj, mode, uid, gid) {
        Ok(()) => 0,
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_mfs_bpf_get(
    fs_id: u32,
    path: gex_kmem::PAddr,
    path_len: u32,
    out: gex_kmem::PAddr,
    cap: u32,
) -> i32 {
    let Some(fs) = fs_at(fs_id) else {
        return -Errno::ENODEV.0;
    };
    let p = crate::path_of_raw(path, path_len);
    let obj = match fs.bpf_get(&p) {
        Ok(o) => o,
        Err(e) => return -e.0,
    };
    let bytes = match gex_kernel::bpf::serialize_object(&obj) {
        Ok(b) => b,
        Err(e) => return -e.0,
    };
    let n = bytes.len().min(cap as usize);
    if n > 0 {
        unsafe { gex_kmem::push_checked(out, bytes.as_ptr(), n as u32) };
    }
    bytes.len() as i32
}

// -- cross-worker BPF store & cgroup BPF hooks -------------------------------

struct BpfStore {
    next_blob: i32,
    blobs: HashMap<i32, Vec<u8>>,
    prog_blobs: HashMap<u32, Vec<u8>>,
    progs: HashMap<u32, Arc<gex_kernel::bpfprog::Prog>>,
    writers: HashMap<u32, HashMap<i32, u32>>,
}

static BPF_ATTACHED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static BPF_NEXT_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

fn bpf_store() -> &'static Mutex<BpfStore> {
    crate::note_panics();
    static S: OnceLock<Mutex<BpfStore>> = OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(BpfStore {
            next_blob: 1,
            blobs: HashMap::new(),
            prog_blobs: HashMap::new(),
            progs: HashMap::new(),
            writers: HashMap::new(),
        })
    })
}

fn bpf_on_exit(pid: i32) {
    let mut s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    for by_pid in s.writers.values_mut() {
        by_pid.remove(&pid);
    }
    s.writers.retain(|_, by_pid| !by_pid.is_empty());
}

#[no_mangle]
pub extern "C" fn k_bpf_next_id() -> u32 {
    BPF_NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn k_bpf_blob_put(at: gex_kmem::PAddr, len: u32) -> i32 {
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        unsafe { gex_kmem::pull_checked(buf.as_mut_ptr(), at, len) };
    }
    let mut s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    let id = s.next_blob;
    s.next_blob = s.next_blob.wrapping_add(1).max(1);
    s.blobs.insert(id, buf);
    id
}

#[no_mangle]
pub extern "C" fn k_bpf_blob_get(id: i32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    let Some(b) = s.blobs.get(&id) else { return -Errno::ENOENT.0 };
    let n = b.len().min(cap as usize);
    if n > 0 && out != 0 {
        unsafe { gex_kmem::push_checked(out, b.as_ptr(), n as u32) };
    }
    b.len() as i32
}

#[no_mangle]
pub extern "C" fn k_bpf_prog_blob_get(prog_id: u32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    let Some(b) = s.prog_blobs.get(&prog_id) else { return -Errno::ENOENT.0 };
    let n = b.len().min(cap as usize);
    if n > 0 && out != 0 {
        unsafe { gex_kmem::push_checked(out, b.as_ptr(), n as u32) };
    }
    b.len() as i32
}

#[no_mangle]
pub extern "C" fn k_bpf_writer_inc(map_id: u32, pid: i32) {
    let mut s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    *s.writers.entry(map_id).or_default().entry(pid).or_insert(0) += 1;
}

#[no_mangle]
pub extern "C" fn k_bpf_writer_dec(map_id: u32, pid: i32) {
    let mut s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(by_pid) = s.writers.get_mut(&map_id) {
        if let Some(c) = by_pid.get_mut(&pid) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                by_pid.remove(&pid);
            }
        }
        if by_pid.is_empty() {
            s.writers.remove(&map_id);
        }
    }
}

#[no_mangle]
pub extern "C" fn k_bpf_writers(map_id: u32) -> i32 {
    let s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
    s.writers
        .get(&map_id)
        .map_or(0, |by_pid| by_pid.values().copied().sum::<u32>() as i32)
}

#[no_mangle]
pub extern "C" fn k_cgroup_bpf_any() -> i32 {
    (BPF_ATTACHED.load(std::sync::atomic::Ordering::Relaxed) != 0) as i32
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_cgroup_bpf_attach(
    id: u64,
    ty: u32,
    prog_id: u32,
    blob: gex_kmem::PAddr,
    blob_len: u32,
    replace_id: u32,
    flags: u32,
    revision: u64,
) -> i32 {
    let _ = crate::procs();
    let mut buf = vec![0u8; blob_len as usize];
    if blob_len > 0 {
        unsafe { gex_kmem::pull_checked(buf.as_mut_ptr(), blob, blob_len) };
    }
    let (prog, replace) = {
        let mut s = bpf_store().lock().unwrap_or_else(|e| e.into_inner());
        let prog = if let Some(p) = s.progs.get(&prog_id) {
            Arc::clone(p)
        } else {
            let Ok(p) = gex_kernel::bpf::deserialize_prog(&buf) else {
                return -Errno::EINVAL.0;
            };
            s.progs.insert(prog_id, Arc::clone(&p));
            p
        };
        s.prog_blobs.insert(prog_id, buf);
        let replace = if replace_id != 0 {
            match s.progs.get(&replace_id) {
                Some(p) => Some(Arc::clone(p)),
                None => return -Errno::ENOENT.0,
            }
        } else {
            None
        };
        (prog, replace)
    };
    match gex_kernel::cgroup::bpf_attach(id, ty, prog, replace, flags, revision) {
        Ok(()) => {
            BPF_ATTACHED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_cgroup_bpf_detach(id: u64, ty: u32, prog_id: u32, revision: u64) -> i32 {
    let _ = crate::procs();
    let prog = if prog_id != 0 {
        bpf_store().lock().unwrap_or_else(|e| e.into_inner()).progs.get(&prog_id).cloned()
    } else {
        None
    };
    match gex_kernel::cgroup::bpf_detach(id, ty, prog, revision) {
        Ok(()) => {
            BPF_ATTACHED.try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |v| Some(v.saturating_sub(1)),
            ).ok();
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_cgroup_bpf_query(
    id: u64,
    ty: u32,
    effective: i32,
    out_ids: gex_kmem::PAddr,
    cap: u32,
    out_meta: gex_kmem::PAddr,
) -> i32 {
    let _ = crate::procs();
    match gex_kernel::cgroup::bpf_query(id, ty, effective != 0) {
        Ok((flags, progs, rev)) => {
            let mut meta = [0u8; 16];
            meta[0..4].copy_from_slice(&flags.to_le_bytes());
            meta[8..16].copy_from_slice(&rev.to_le_bytes());
            if out_meta != 0 {
                unsafe { gex_kmem::push_checked(out_meta, meta.as_ptr(), 16) };
            }
            let n = progs.len().min(cap as usize);
            if n > 0 && out_ids != 0 {
                let ids: Vec<u32> = progs.iter().take(n).map(|p| p.id).collect();
                unsafe { gex_kmem::push_checked(out_ids, ids.as_ptr() as *const u8, (n * 4) as u32) };
            }
            progs.len() as i32
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_cgroup_bpf_effective(pid: i32, ty: u32, out_ids: gex_kmem::PAddr, cap: u32) -> i32 {
    let _ = crate::procs();
    let t = gex_kernel::cgroup::tree();
    let g = t.group_of(pid);
    let progs = gex_kernel::cgroup::bpf_effective(&t, g, ty);
    let n = progs.len().min(cap as usize);
    if n > 0 && out_ids != 0 {
        let ids: Vec<u32> = progs.iter().take(n).map(|p| p.id).collect();
        unsafe { gex_kmem::push_checked(out_ids, ids.as_ptr() as *const u8, (n * 4) as u32) };
    }
    progs.len() as i32
}
