//! Global cross-process Android Binder driver & binderfs mounts in `hosts/kernel`.
//!
//! Runs the unmodified `gex_kernel::binder` and `gex_kernel::vfs::BinderFs`
//! inside the shared 4 GiB `SharedArrayBuffer` kernel memory, reading/writing
//! the calling Worker's `process64` (or `process`) memory via `gex_kmem`.

use gex_kernel::binder::{BinderFds, BinderFile, BinderMem, Caller, Outcome, WaitKind};
use gex_kernel::errno::{Errno, SysResult};
use gex_kernel::file::OpenFile;
use gex_kernel::vfs::{BinderFs, FileHandle, FileSystem};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

struct HandleTable {
    files: Vec<Option<Arc<BinderFile>>>,
}

fn handles() -> &'static Mutex<HandleTable> {
    static T: OnceLock<Mutex<HandleTable>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HandleTable { files: Vec::new() }))
}

fn alloc_handle(f: Arc<BinderFile>) -> i32 {
    let mut t = handles().lock().unwrap_or_else(|e| e.into_inner());
    for (i, slot) in t.files.iter_mut().enumerate() {
        if slot.is_none() {
            *slot = Some(f);
            return i as i32;
        }
    }
    let id = t.files.len() as i32;
    t.files.push(Some(f));
    id
}

fn handle_at(id: i32) -> Option<Arc<BinderFile>> {
    if id < 0 {
        return None;
    }
    handles().lock().unwrap_or_else(|e| e.into_inner()).files.get(id as usize).and_then(|o| o.clone())
}

fn mounts() -> &'static Mutex<Vec<Arc<BinderFs>>> {
    static M: OnceLock<Mutex<Vec<Arc<BinderFs>>>> = OnceLock::new();
    M.get_or_init(|| {
        let default = BinderFs::new_local(1 << 20).expect("default binderfs");
        Mutex::new(vec![Arc::new(default)])
    })
}

fn mount_at(id: i32) -> Option<Arc<BinderFs>> {
    if id < 0 {
        return None;
    }
    mounts().lock().unwrap_or_else(|e| e.into_inner()).get(id as usize).cloned()
}

/// Calling process's memory viewed from `hosts/kernel` via `gex_kmem`.
struct KMem {
    user: bool,
    untag: bool,
}

impl KMem {
    #[inline]
    fn addr(&self, a: u64) -> u64 {
        if self.untag && !gex_abi::X86 {
            let low56 = a & 0x00ff_ffff_ffff_ffff;
            if (low56 >> 55) & 1 != 0 { low56 | 0xff00_0000_0000_0000 } else { low56 }
        } else {
            a
        }
    }

    fn check_perm(&self, addr: u64, len: usize, need: u8) -> Result<(), Errno> {
        if !self.user || len == 0 {
            return Ok(());
        }
        let lo = addr;
        let hi = addr.checked_add(len as u64 - 1).ok_or(Errno::EFAULT)?;
        if lo >= gex_abi::RESERVED_BASE && hi < gex_abi::RESERVED_END {
            return Ok(());
        }
        let is64 = gex_kmem::process_pages() > (1u64 << 16);
        let perm_table = if is64 { gex_abi::PERM_TABLE64 } else { gex_abi::PERM_TABLE };
        let perm_limit = if is64 { gex_abi::LIMIT64 } else { gex_abi::PERM_TABLE_BYTES << gex_abi::PERM_PAGE_SHIFT };
        if hi >= perm_limit {
            return Err(Errno::EFAULT);
        }
        let first = lo >> gex_abi::PERM_PAGE_SHIFT;
        let last = hi >> gex_abi::PERM_PAGE_SHIFT;
        let count = (last - first + 1) as usize;
        if !gex_kmem::in_process(perm_table + first, count as u32) {
            return Err(Errno::EFAULT);
        }
        let mut buf = [0u8; 64];
        let mut done = 0usize;
        while done < count {
            let n = (count - done).min(buf.len());
            unsafe { gex_kmem::pull(buf.as_mut_ptr(), perm_table + first + done as u64, n as u32) };
            if !buf[..n].iter().all(|b| b & need != 0) {
                return Err(Errno::EFAULT);
            }
            done += n;
        }
        Ok(())
    }
}

impl BinderMem for KMem {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), Errno> {
        if out.is_empty() {
            return Ok(());
        }
        let a = self.addr(addr);
        if out.len() > u32::MAX as usize || !gex_kmem::in_process(a, out.len() as u32) {
            return Err(Errno::EFAULT);
        }
        self.check_perm(a, out.len(), gex_abi::perm::READ)?;
        unsafe { gex_kmem::pull(out.as_mut_ptr(), a, out.len() as u32) };
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let a = self.addr(addr);
        if data.len() > u32::MAX as usize || !gex_kmem::in_process(a, data.len() as u32) {
            return Err(Errno::EFAULT);
        }
        self.check_perm(a, data.len(), gex_abi::perm::WRITE)?;
        unsafe { gex_kmem::push(a, data.as_ptr(), data.len() as u32) };
        Ok(())
    }

    fn write_kernel_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let a = self.addr(addr);
        if data.len() > u32::MAX as usize || !gex_kmem::in_process(a, data.len() as u32) {
            return Err(Errno::EFAULT);
        }
        unsafe { gex_kmem::push(a, data.as_ptr(), data.len() as u32) };
        Ok(())
    }
}

/// Cross-process FD table proxy used while `k_binder_ioctl` runs.
struct RemoteFds {
    pid: i32,
    incoming: Mutex<HashMap<i32, VecDeque<Arc<OpenFile>>>>,
    free: Mutex<VecDeque<i32>>,
    installed: Mutex<Vec<(i32, String)>>,
    closed: Mutex<Vec<i32>>,
}

impl BinderFds for RemoteFds {
    fn get_fd(&self, fd: i32) -> Result<Arc<OpenFile>, Errno> {
        let mut map = self.incoming.lock().unwrap_or_else(|e| e.into_inner());
        map.get_mut(&fd).and_then(|q| q.pop_front()).ok_or(Errno::EBADF)
    }

    fn insert_fd(&self, file: Arc<OpenFile>, _cloexec: bool) -> SysResult {
        let fd = self.free.lock().unwrap_or_else(|e| e.into_inner()).pop_front().ok_or(Errno::EMFILE)?;
        let desc = crate::claim_fd_token(&file, self.pid).ok_or(Errno::EBADF)?;
        self.installed.lock().unwrap_or_else(|e| e.into_inner()).push((fd, desc));
        Ok(fd as u64)
    }

    fn install_fd(&self, fd: i32, file: Arc<OpenFile>, _cloexec: bool) -> SysResult {
        let desc = crate::claim_fd_token(&file, self.pid).ok_or(Errno::EBADF)?;
        self.installed.lock().unwrap_or_else(|e| e.into_inner()).push((fd, desc));
        Ok(fd as u64)
    }

    fn close_fd(&self, fd: i32) -> Result<(), Errno> {
        // If we just allocated `fd` during this same ioctl (rollback), drop it
        // from `installed`; otherwise ask the caller to close its real `fd`.
        let mut ins = self.installed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = ins.iter().position(|(f, _)| *f == fd) {
            ins.remove(pos);
            return Ok(());
        }
        drop(ins);
        self.closed.lock().unwrap_or_else(|e| e.into_inner()).push(fd);
        Ok(())
    }

    // `RemoteFds` is constructed per-call from descriptors already reserved by
    // the caller's `FdTable::reserve_free`, so no further reservation or release
    // is needed inside the remote kernel call.
    fn reserve_free_fds(&self, max: usize) -> Vec<i32> {
        self.free.lock().unwrap_or_else(|e| e.into_inner()).iter().take(max).copied().collect()
    }

    fn release_reserved_fds(&self, _fds: &[i32]) {}
}

thread_local! {
    static CALL_NOW_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn binder_clock() -> (u64, u32) {
    let ns = CALL_NOW_NS.with(|c| c.get());
    (ns / 1_000_000_000, (ns % 1_000_000_000) as u32)
}

#[no_mangle]
pub extern "C" fn k_binder_queue(handle: i32, target_proc: u64) -> u32 {
    if target_proc != 0 {
        return gex_kernel::binder::proc_queue_id(target_proc);
    }
    handle_at(handle).map_or_else(gex_kernel::binder::driver_queue_id, |f| f.proc_queue_id())
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn k_binder_ioctl(
    handle: i32,
    pid: i32,
    tid: i32,
    euid: u32,
    flags: u32,
    secid: u32,
    now_ns: u64,
    req: u64,
    arg: u64,
    in_fds: gex_kmem::PAddr,
    in_fds_len: u32,
    free_fds: gex_kmem::PAddr,
    free_fds_cnt: u32,
    out_buf: gex_kmem::PAddr,
    out_cap: u32,
) -> i32 {
    let Some(file) = handle_at(handle) else { return -Errno::EBADF.0 };
    CALL_NOW_NS.with(|c| c.set(now_ns));
    let mut incoming: HashMap<i32, VecDeque<Arc<OpenFile>>> = HashMap::new();
    if in_fds_len > 0 {
        let text = crate::path_of_raw(in_fds, in_fds_len);
        for line in text.lines() {
            if let Some((fd_s, desc)) = line.split_once(' ') {
                if let Ok(fd) = fd_s.parse::<i32>() {
                    incoming.entry(fd).or_default().push_back(crate::make_fd_token(desc));
                }
            }
        }
    }
    let mut free = VecDeque::new();
    if free_fds_cnt > 0 {
        let cnt = (free_fds_cnt as usize).min(256);
        let mut raw = vec![0u8; cnt * 4];
        unsafe { gex_kmem::pull_checked(raw.as_mut_ptr(), free_fds, (cnt * 4) as u32) };
        for chunk in raw.chunks_exact(4) {
            free.push_back(i32::from_le_bytes(chunk.try_into().unwrap()));
        }
    }
    let rfds = RemoteFds {
        pid,
        incoming: Mutex::new(incoming),
        free: Mutex::new(free),
        installed: Mutex::new(Vec::new()),
        closed: Mutex::new(Vec::new()),
    };
    let cx = Caller {
        pid,
        tid,
        euid,
        fds: &rfds,
        nonblock: flags & 1 != 0,
        clock: binder_clock,
        secid: (secid != 0).then_some(secid),
        handing: None,
    };
    let mut kmem = KMem { user: flags & 2 != 0, untag: flags & 4 != 0 };
    let (outcome, wait_kind) = file.ioctl_with(&cx, &mut kmem, req, arg);

    // Encode close_fds, installed_fds, and optional freeze wait info into out_buf.
    let closed = rfds.closed.into_inner().unwrap_or_else(|e| e.into_inner());
    let installed = rfds.installed.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut install_text = String::new();
    for (fd, desc) in installed {
        install_text.push_str(&format!("{fd} {desc}\n"));
    }
    let mut encoded = Vec::with_capacity(12 + closed.len() * 4 + install_text.len() + 24);
    encoded.extend_from_slice(&0u32.to_le_bytes()); // total len patched below
    encoded.extend_from_slice(&(closed.len() as u32).to_le_bytes());
    encoded.extend_from_slice(&(install_text.len() as u32).to_le_bytes());
    for fd in closed {
        encoded.extend_from_slice(&fd.to_le_bytes());
    }
    encoded.extend_from_slice(install_text.as_bytes());
    let rc = match outcome {
        Outcome::Done(Ok(_)) => 0,
        Outcome::Done(Err(e)) => -e.0,
        Outcome::Wait(_) => match wait_kind {
            Some(WaitKind::Freeze { target, deadline_ns }) => {
                encoded.extend_from_slice(&target.to_le_bytes());
                encoded.extend_from_slice(&(deadline_ns as u64).to_le_bytes());
                encoded.extend_from_slice(&((deadline_ns >> 64) as u64).to_le_bytes());
                2
            }
            _ => 1,
        },
    };
    let total = encoded.len() as u32;
    encoded[0..4].copy_from_slice(&total.to_le_bytes());
    if total <= out_cap && out_buf != 0 {
        unsafe { gex_kmem::push_checked(out_buf, encoded.as_ptr(), total) };
    }
    rc
}

#[no_mangle]
pub extern "C" fn k_binder_mapped(handle: i32, start: u64, len: u64) {
    if let Some(f) = handle_at(handle) {
        f.mapped(start, len);
    }
}

#[no_mangle]
pub extern "C" fn k_binder_poll(handle: i32) -> i32 {
    handle_at(handle).is_some_and(|f| f.poll_readable()) as i32
}

#[no_mangle]
pub extern "C" fn k_binder_wait_ready(handle: i32, tid: i32, freeze_target: u64) -> i32 {
    if freeze_target != 0 {
        return gex_kernel::binder::freeze_target_ready(freeze_target) as i32;
    }
    handle_at(handle).is_some_and(|f| f.wait_work_ready(tid)) as i32
}

#[no_mangle]
pub extern "C" fn k_binder_interrupted(handle: i32, tid: i32) {
    if let Some(f) = handle_at(handle) {
        f.interrupted(tid);
    }
}

#[no_mangle]
pub extern "C" fn k_binder_dup(handle: i32) -> i32 {
    let Some(f) = handle_at(handle) else { return -1 };
    alloc_handle(f)
}

#[no_mangle]
pub extern "C" fn k_binder_close(handle: i32) {
    if handle < 0 {
        return;
    }
    let dropped = {
        let mut t = handles().lock().unwrap_or_else(|e| e.into_inner());
        t.files.get_mut(handle as usize).and_then(|s| s.take())
    };
    drop(dropped);
}

// --- binderfs mounts in hosts/kernel ---

#[no_mangle]
pub extern "C" fn k_binderfs_mount(max: u32) -> i32 {
    match BinderFs::new_local(max) {
        Ok(fs) => {
            let mut m = mounts().lock().unwrap_or_else(|e| e.into_inner());
            let id = m.len() as i32;
            m.push(Arc::new(fs));
            id
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_binderfs_open_dev(mount_id: i32, name: gex_kmem::PAddr, name_len: u32, meta_out: gex_kmem::PAddr) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let name = crate::path_of_raw(name, name_len);
    match fs.open_dev_local(&name) {
        Ok((bf, minor, mode)) => {
            let mut buf = [0u8; 8];
            buf[0..4].copy_from_slice(&minor.to_le_bytes());
            buf[4..8].copy_from_slice(&mode.to_le_bytes());
            unsafe { gex_kmem::push_checked(meta_out, buf.as_ptr(), 8) };
            alloc_handle(Arc::new(bf))
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_binderfs_stat(mount_id: i32, path: gex_kmem::PAddr, path_len: u32, out: gex_kmem::PAddr) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let path = if path_len == 0 { String::new() } else { crate::path_of_raw(path, path_len) };
    match fs.stat_local(&path) {
        Ok((mode, minor, kind)) => {
            let mut buf = [0u8; 12];
            buf[0..4].copy_from_slice(&mode.to_le_bytes());
            buf[4..8].copy_from_slice(&minor.to_le_bytes());
            buf[8..12].copy_from_slice(&kind.to_le_bytes());
            unsafe { gex_kmem::push_checked(out, buf.as_ptr(), 12) };
            0
        }
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_binderfs_list(mount_id: i32, out: gex_kmem::PAddr, cap: u32) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let mut text = String::new();
    for (minor, name) in fs.list_local() {
        text.push_str(&format!("{minor} {name}\n"));
    }
    let n = text.len().min(cap as usize);
    if n > 0 {
        unsafe { gex_kmem::push_checked(out, text.as_ptr(), n as u32) };
    }
    n as i32
}

#[no_mangle]
pub extern "C" fn k_binderfs_unlink(mount_id: i32, path: gex_kmem::PAddr, path_len: u32) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let path = crate::path_of_raw(path, path_len);
    match fs.unlink(&path) {
        Ok(()) => 0,
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_binderfs_rename(
    mount_id: i32,
    from: gex_kmem::PAddr,
    from_len: u32,
    to: gex_kmem::PAddr,
    to_len: u32,
) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let from = crate::path_of_raw(from, from_len);
    let to = crate::path_of_raw(to, to_len);
    match fs.rename(&from, &to) {
        Ok(()) => 0,
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_binderfs_chmod(mount_id: i32, path: gex_kmem::PAddr, path_len: u32, mode: u32) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let path = if path_len == 0 { String::new() } else { crate::path_of_raw(path, path_len) };
    match fs.chmod(&path, mode) {
        Ok(()) => 0,
        Err(e) => -e.0,
    }
}

#[no_mangle]
pub extern "C" fn k_binderfs_ctl_add(mount_id: i32, name: gex_kmem::PAddr, name_len: u32, out: gex_kmem::PAddr) -> i32 {
    let Some(fs) = mount_at(mount_id) else { return -Errno::ENOENT.0 };
    let name = crate::path_of_raw(name, name_len);
    match fs.ctl_add_local(&name) {
        Ok((major, minor, refused)) => {
            let mut buf = [0u8; 12];
            buf[0..4].copy_from_slice(&major.to_le_bytes());
            buf[4..8].copy_from_slice(&minor.to_le_bytes());
            buf[8..12].copy_from_slice(&(refused.map_or(0, |e| e.0)).to_le_bytes());
            unsafe { gex_kmem::push_checked(out, buf.as_ptr(), 12) };
            0
        }
        Err(e) => -e.0,
    }
}
