//! `/proc` for one process, read from the process's own published state
//! rather than from a snapshot the kernel refreshes.
//!
//! What `/proc/self` shows is live everywhere it can be: the memory map
//! through its own lock (`Mm::shared`), the descriptor table through its
//! published copy, the working directory through the process's fs_struct
//! and the process relations through the process table. What only changes
//! at a process's start and at `execve` -- its image's name, command line
//! and environment -- is published then ([`Kernel::publish_proc`]). So an
//! open of a `/proc` file needs nothing from the kernel lock, and nothing
//! has to be brought up to date before a syscall that might open one.

use crate::file::FdTable;
use crate::mem::Mm;
use crate::proc::ProcTable;
use crate::syscalls::Kernel;
use crate::vfs::{ProcSource, VfsView};
use std::sync::{Arc, Mutex, RwLock, Weak};

/// The handles a process's `/proc` reads, and its image.
///
/// The descriptor table and the namespace are held weakly. The namespace
/// mounts this process's `/proc`, whose source holds this: strong handles
/// made a cycle, so an ended process's descriptor table was never dropped
/// and its pipes and sockets never closed (the wineserver never saw a client
/// go, and the process that waited for it hung).
struct Live {
    pid: i32,
    procs: Arc<ProcTable>,
    ptys: Option<crate::pty::Remote>,
    mm: Mm,
    fds: Weak<FdTable>,
    vfs: Weak<VfsView>,
    /// The process's fs_struct: its working directory.
    fs: Weak<crate::syscalls::FsCwd>,
    /// Its resource limits.
    rlimits: Weak<crate::syscalls::Rlimits>,
    exe: String,
    argv: Vec<String>,
    envp: Vec<String>,
    /// Its ids and capabilities, read when `status` is.
    creds: Arc<crate::syscalls::Creds>,
    /// Its threads' own state, and the publishing thread's (a thread no
    /// one has asked about yet is not among them): `status`'s
    /// `NoNewPrivs:` line.
    threads: Arc<crate::signal::ThreadSigs>,
    thread: Arc<crate::signal::ThreadSig>,
    /// What the process holds as one: its saved auxiliary vector (`auxv`).
    process: Arc<crate::signal::ProcSig>,
    /// The host's clock (`Kernel::clock`): uptime, and `btime`.
    clock: crate::syscalls::ClockFn,
}

/// One process's `/proc` source: empty until the process is first
/// published, then replaced whole at each publication.
#[derive(Default)]
pub struct ProcCell {
    live: RwLock<Option<Arc<Live>>>,
    /// `maps` as last rendered, and the map's generation it was rendered at:
    /// formatting the VMA tree is the expensive part, and between two
    /// changes to the map it is the same string.
    maps: Mutex<(u64, String)>,
    /// Live memory reader for this process (used by wasm hosts where `procs`
    /// is remote and has no `PeerVm`), so `/proc/self/cmdline` reads live
    /// argument strings directly from guest memory.
    self_mem: RwLock<Option<Arc<dyn crate::proc::PeerMem>>>,
}

impl ProcCell {
    pub fn set_mem(&self, mem: Arc<dyn crate::proc::PeerMem>) {
        *self.self_mem.write().unwrap_or_else(|e| e.into_inner()) = Some(mem);
    }
    fn get(&self) -> Option<Arc<Live>> {
        self.live.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The image's path as last published (empty before the first).
    pub fn exe(&self) -> String {
        self.get().map(|l| l.exe.clone()).unwrap_or_default()
    }

    /// Its argument vector as last published.
    pub fn argv(&self) -> Vec<String> {
        self.get().map(|l| l.argv.clone()).unwrap_or_default()
    }

    /// Its environment as last published.
    pub fn envp(&self) -> Vec<String> {
        self.get().map(|l| l.envp.clone()).unwrap_or_default()
    }
}

/// The `/proc` source a process's namespace mounts.
pub struct KernelProcSource(pub Arc<ProcCell>);

impl KernelProcSource {
    pub fn new() -> KernelProcSource {
        KernelProcSource(Arc::new(ProcCell::default()))
    }
}

impl Default for KernelProcSource {
    fn default() -> Self {
        Self::new()
    }
}

fn comm(exe: &str) -> String {
    exe.rsplit('/').next().unwrap_or("gex").chars().take(15).collect()
}

impl ProcSource for KernelProcSource {
    fn pid(&self) -> i32 {
        self.0.get().map_or(0, |l| l.pid)
    }
    fn mount_ns_id(&self) -> Option<u64> {
        self.0.get().and_then(|l| l.vfs.upgrade()).map(|view| view.mount_ns().id())
    }
    fn attr_ids(&self) -> Option<[u32; 6]> {
        self.0.get().map(|l| l.creds.sec())
    }
    fn attr_writer(&self) -> Result<bool, crate::errno::Errno> {
        /// `CAP_MAC_ADMIN`.
        const CAP_MAC_ADMIN: u64 = 33;
        let l = self.0.get().ok_or(crate::errno::Errno::ESRCH)?;
        // Another process with a descriptor of this one's file is not it.
        if crate::signalfd::running_process_is(&l.process) == Some(false) {
            return Err(crate::errno::Errno::EPERM);
        }
        Ok(l.creds.capable(CAP_MAC_ADMIN))
    }
    fn oom_score_adj(&self) -> Option<i32> {
        let l = self.0.get()?;
        if l.procs.is_remote() {
            if let Some(v) = l.procs.oom_of(l.pid) {
                return Some(v);
            }
        }
        Some(l.creds.oom_score_adj())
    }
    fn set_oom_score_adj(&self, value: i32) -> Result<(), crate::errno::Errno> {
        const CAP_SYS_RESOURCE: u64 = 24;
        let l = self.0.get().ok_or(crate::errno::Errno::ESRCH)?;
        if l.procs.is_remote() {
            l.procs.set_oom_of(l.pid, value, l.creds.capable(CAP_SYS_RESOURCE))?;
            let _ = l.creds.set_oom_score_adj(value);
            return Ok(());
        }
        l.creds.set_oom_score_adj(value)
    }
    fn oom_score_adj_of(&self, pid: i32) -> Option<i32> {
        let l = self.0.get()?;
        if let Ok(vm) = l.procs.vm(pid) {
            return Some(vm.creds.as_ref()?.upgrade()?.oom_score_adj());
        }
        l.procs.oom_of(pid)
    }
    fn set_oom_score_adj_of(&self, pid: i32, value: i32) -> Result<(), crate::errno::Errno> {
        const CAP_SYS_RESOURCE: u64 = 24;
        let l = self.0.get().ok_or(crate::errno::Errno::ESRCH)?;
        if let Ok(vm) = l.procs.vm(pid) {
            let theirs = vm.creds.as_ref().and_then(std::sync::Weak::upgrade).ok_or(crate::errno::Errno::ESRCH)?;
            return theirs.set_oom_score_adj_by(value, &l.creds);
        }
        l.procs.set_oom_of(pid, value, l.creds.capable(CAP_SYS_RESOURCE))
    }
    fn set_attr_id(&self, which: usize, sid: u32) {
        if let Some(l) = self.0.get() {
            l.creds.set_sec(which, sid);
            // What another process's /proc/<pid>/attr reads.
            l.procs.set_creds(l.pid, &l.creds.save());
        }
    }
    fn maps(&self) -> String {
        let Some(l) = self.0.get() else { return String::new() };
        let mut cache = self.0.maps.lock().unwrap_or_else(|e| e.into_inner());
        let mm = l.mm.lock();
        let generation = mm.generation();
        if cache.0 != generation || cache.1.is_empty() {
            *cache = (generation, mm.proc_maps());
        }
        cache.1.clone()
    }
    fn cmdline(&self) -> Vec<u8> {
        self.0.get().map(|l| nul_joined(&l.argv)).unwrap_or_default()
    }
    fn environ(&self) -> Vec<u8> {
        self.0.get().map(|l| nul_joined(&l.envp)).unwrap_or_default()
    }
    fn auxv(&self) -> Vec<u8> {
        // `auxv_read`: the saved vector by pairs of the kernel's words, up
        // to and with the first whose type is zero.
        let Some(l) = self.0.get() else { return Vec::new() };
        let saved = l.process.saved_auxv();
        let end = saved.chunks(16).position(|pair| pair[..8] == [0; 8]).map_or(saved.len(), |i| (i + 1) * 16);
        saved[..end].to_vec()
    }
    fn exe(&self) -> String {
        self.0.get().map(|l| l.exe.clone()).unwrap_or_default()
    }
    fn cwd(&self) -> String {
        self.0.get().and_then(|l| l.fs.upgrade()).map_or_else(
            || "/".to_string(),
            |fs| match fs.get() {
                // Removed, as Linux shows one.
                c if c == crate::syscalls::GONE_CWD => "/ (deleted)".to_string(),
                c => c,
            },
        )
    }
    fn fds(&self) -> Vec<(i32, String)> {
        // A pty end under the name a program can open and `stat`, which is
        // how `ttyname` and `ps` find it.
        self.0
            .get()
            .and_then(|l| l.fds.upgrade())
            .map(|fds| fds.list().into_iter().map(|(fd, p)| (fd, crate::pty::link_name(&p))).collect())
            .unwrap_or_default()
    }
    fn fd_link(&self, fd: i32) -> Option<String> {
        // One descriptor, not the whole table rendered. Its path as opened,
        // with the symlinks on it followed: a program asks this to learn a
        // file's real name in one call (the wineserver, for every file it
        // opens, where `realpath` is a `readlink` per directory, each one a
        // proxied system call out of a door).
        let l = self.0.get()?;
        let path = l.fds.upgrade()?.get(fd).ok()?.path.clone();
        if !path.starts_with('/') {
            return Some(crate::pty::link_name(&path));
        }
        let canon = l.vfs.upgrade().map_or_else(
            || path.clone(),
            |v| {
                // The root filesystem's links, then a link another mount
                // names: `/proc/self/exe` opened is the program's file, and
                // its descriptor says so (bionic's loader learns the
                // program's path this way). Linux shows where the walk
                // ended; a bound on it stands in for `ELOOP`.
                let v = v.get();
                let mut at = v.canonical(&path);
                for _ in 0..40 {
                    let Ok(to) = v.read_link(&at) else { break };
                    // A relative link is from the directory it is in.
                    let to = if to.starts_with('/') {
                        to
                    } else {
                        let dir = at.rsplit_once('/').map_or("", |(d, _)| d);
                        let mut parts: Vec<&str> = dir.split('/').filter(|c| !c.is_empty()).collect();
                        for c in to.split('/') {
                            match c {
                                "" | "." => {}
                                ".." => {
                                    parts.pop();
                                }
                                c => parts.push(c),
                            }
                        }
                        format!("/{}", parts.join("/"))
                    };
                    // A link to a descriptor's own link names a descriptor,
                    // not a file: the name ends here. The host's standard
                    // streams are `/dev/stdin` and its kin, which lead to
                    // `/proc/self/fd/0`: following that asked this
                    // question again, of the same descriptor, without end.
                    let fd_link = to.strip_prefix("/proc/").and_then(|r| r.split_once("/fd/")).is_some_and(|(who, n)| !who.contains('/') && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                    if to == at || fd_link {
                        break;
                    }
                    at = v.canonical(&to);
                }
                at
            },
        );
        Some(crate::pty::link_name(&canon))
    }
    fn fd_info(&self, fd: i32) -> Option<String> {
        let fds = self.0.get()?.fds.upgrade()?;
        let f = fds.get(fd).ok()?;
        let cloexec = if fds.cloexec(fd).unwrap_or(false) { crate::fs::oflags::O_CLOEXEC } else { 0 };
        let ino = f.handle.metadata().map_or(0, |m| m.ino);
        let mut out = format!("pos:\t{}\nflags:\t0{:o}\nmnt_id:\t0\nino:\t{ino}\n", f.offset(), f.flags() | cloexec);
        if let Some(pid) = f.handle.pidfd() {
            out.push_str(&format!("Pid:\t{pid}\nNSpid:\t{pid}\n"));
        }
        Some(out)
    }
    fn stat(&self, tid: i32, threads: usize, task: Option<&crate::proc::TaskUsage>) -> String {
        let Some(l) = self.0.get() else { return String::new() };
        let (ppid, pgid, sid) = relations(&l);
        let tty = tty_of(l.ptys, sid);
        let mut u = usage(&l);
        let name = match task {
            Some(t) => {
                (u.cpu_ns, u.child_cpu_ns) = (t.cpu_ns, 0);
                t.own_name().unwrap_or_else(|| comm(&l.exe))
            }
            None => comm(&l.exe),
        };
        let start_stack = l.mm.lock().start_stack();
        let sched = crate::sched::Sched::from_word(task.map_or(0, |t| t.sched));
        crate::vfs::procfs::stat_line_at(tid, &name, 'R', ppid, pgid, sid, tty, threads, &u, start_stack, sched)
    }
    fn usage(&self) -> crate::proc::Usage {
        self.0.get().map(|l| usage(&l)).unwrap_or_default()
    }
    fn system(&self) -> Option<crate::vfs::procfs::System> {
        let l = self.0.get()?;
        let uptime_ns = crate::syscalls::clock_ns(l.clock, 1);
        let all = l.procs.entries();
        Some(crate::vfs::procfs::System {
            uptime_ns,
            cpu_ns: l.procs.cpu_total(),
            load: l.procs.loadavg(uptime_ns),
            rss: all.iter().map(|e| e.usage.rss).sum(),
            procs: all.len(),
            last_pid: all.iter().map(|e| e.pid).max().unwrap_or(l.pid),
        })
    }
    fn wall_secs(&self) -> u64 {
        self.0.get().map_or(0, |l| crate::syscalls::clock_ns(l.clock, 0) / 1_000_000_000)
    }
    fn others(&self) -> Vec<crate::proc::ProcEntry> {
        self.0.get().map(|l| l.procs.entries()).unwrap_or_default()
    }
    fn tty_of(&self, sid: i32) -> Option<(u32, i32)> {
        tty_of(self.0.get()?.ptys, sid)
    }
    fn mount_table(&self) -> Vec<crate::vfs::MountLine> {
        self.0.get().and_then(|l| l.vfs.upgrade()).map(|v| v.get().mount_table()).unwrap_or_default()
    }
    fn mount_changes(&self) -> (u64, u32) {
        self.0.get().and_then(|l| l.vfs.upgrade()).map_or((0, 0), |v| (v.mounts(), v.mounts_queue()))
    }
    fn umask_of(&self, pid: i32) -> Option<u32> {
        let l = self.0.get()?;
        if let Ok(vm) = l.procs.vm(pid) {
            return Some(vm.fs.as_ref()?.upgrade()?.umask());
        }
        l.procs.umask_of(pid)
    }
    fn rlimits(&self) -> Option<[[u64; 2]; crate::syscalls::RLIM_NLIMITS]> {
        let l = self.0.get()?;
        let mut lim = l.rlimits.upgrade()?.get();
        if let Some(fds) = l.fds.upgrade() {
            lim[crate::syscalls::RLIMIT_NOFILE][0] = fds.limit() as u64;
        }
        Some(lim)
    }
    fn maps_of(&self, pid: i32) -> Option<String> {
        let l = self.0.get()?;
        if pid == l.pid {
            return Some(self.maps());
        }
        if let Ok(vm) = l.procs.vm(pid) {
            let maps = vm.mm.lock().proc_maps();
            return Some(maps);
        }
        l.procs.maps_of(pid)
    }
    fn environ_of(&self, pid: i32) -> Option<Vec<u8>> {
        let l = self.0.get()?;
        if let Ok(vm) = l.procs.vm(pid) {
            return crate::proc::environ_from(&vm);
        }
        l.procs.environ_of(pid)
    }
    fn cmdline_of(&self, pid: i32) -> Option<Vec<u8>> {
        let l = self.0.get()?;
        if pid == l.pid {
            if let Some(mem) = self.0.self_mem.read().unwrap_or_else(|e| e.into_inner()).clone() {
                let vm = crate::proc::PeerVm {
                    mm: l.mm.clone(),
                    mem,
                    fs: None,
                    rlimits: None,
                    creds: None,
                };
                if let Some(bytes) = crate::proc::cmdline_from(&vm) {
                    return Some(bytes);
                }
            }
        }
        if let Ok(vm) = l.procs.vm(pid) {
            return crate::proc::cmdline_from(&vm);
        }
        l.procs.cmdline_of(pid)
    }
    fn rlimits_of(&self, pid: i32) -> Option<[[u64; 2]; crate::syscalls::RLIM_NLIMITS]> {
        let l = self.0.get()?;
        if pid == l.pid {
            return self.rlimits();
        }
        if let Ok(vm) = l.procs.vm(pid) {
            return Some(vm.rlimits.as_ref()?.upgrade()?.get());
        }
        l.procs.rlimits_of(pid)
    }
    fn task_owner(&self, id: i32) -> Option<i32> {
        self.0.get()?.procs.task_owner(id)
    }
    fn set_task_name(&self, tid: i32, name: &[u8]) -> bool {
        let Some(l) = self.0.get() else { return false };
        l.procs.set_task_name(tid, name);
        true
    }
    fn status(&self, tid: i32, threads: usize, task: Option<&crate::proc::TaskUsage>) -> String {
        let Some(l) = self.0.get() else { return String::new() };
        let (ppid, _, _) = relations(&l);
        // (no peak is kept: the peaks are the current sizes)
        let (size, rss, anon) = l.mm.lock().vm_counters();
        let (size, rss, anon) = (size >> 10, rss >> 10, anon >> 10);
        let (uid, gid, caps) = crate::vfs::procfs::status_ids(&l.creds.save());
        // The task's own flag, and its own seccomp.
        let task_sig = l.threads.get(tid).unwrap_or_else(|| Arc::clone(&l.thread));
        let nnp = task_sig.prctl().no_new_privs as u8;
        let seccomp = task_sig.seccomp();
        let (sc_mode, sc_filters) = (seccomp.mode, seccomp.filters());
        let umask = l.fs.upgrade().map_or(0o022, |f| f.umask());
        format!(
            "Name:\t{}\nUmask:\t{umask:04o}\nState:\tR (running)\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\n{uid}{gid}\
             VmPeak:\t{size:8} kB\nVmSize:\t{size:8} kB\nVmHWM:\t{rss:8} kB\nVmRSS:\t{rss:8} kB\n\
             RssAnon:\t{anon:8} kB\nVmSwap:\t       0 kB\nThreads:\t{threads}\n{caps}\
             NoNewPrivs:\t{nnp}\nSeccomp:\t{sc_mode}\nSeccomp_filters:\t{sc_filters}\n",
            task.and_then(|t| t.own_name()).unwrap_or_else(|| l.exe.rsplit('/').next().unwrap_or("gex").to_string()),
            l.pid,
            tid,
            ppid
        )
    }
}

/// What this process has used: its processor time and memory now, and the
/// rest (its start, its children's time) as the process table has them.
fn usage(l: &Live) -> crate::proc::Usage {
    let mut u = l.procs.entries().into_iter().find(|e| e.pid == l.pid).map(|e| e.usage).unwrap_or_default();
    if let Some(ns) = crate::proc::cpu_clock(false) {
        u.cpu_ns = ns;
    }
    let (size, rss, _) = l.mm.lock().vm_counters();
    (u.vsize, u.rss) = (size, rss);
    u
}

/// Parent, group and session, as the process table has them now.
fn relations(l: &Live) -> (i32, i32, i32) {
    (l.procs.ppid(l.pid), l.procs.pgid(l.pid, 0).unwrap_or(l.pid), l.procs.sid(l.pid, 0).unwrap_or(l.pid))
}

/// The session's controlling terminal: its pts number (the pair's id) and
/// foreground group.
fn tty_of(ptys: Option<crate::pty::Remote>, sid: i32) -> Option<(u32, i32)> {
    let r = ptys?;
    let id = (r.for_sid)(sid);
    (id >= 0).then(|| (id as u32, (r.fg)(id)))
}

fn nul_joined(v: &[String]) -> Vec<u8> {
    v.iter().flat_map(|a| a.bytes().chain(std::iter::once(0))).collect()
}

impl Kernel {
    /// Publish this process to the `/proc` it mounts: at its start (and a
    /// fork's, a vfork child's), and after `execve`, which changes the
    /// image. Cheap when nothing changed. Also tells the process table the
    /// image's name and command line once per image, for the other
    /// processes' `/proc/<pid>` (`ps`, `htop`).
    pub fn publish_proc(&self, cell: &ProcCell) {
        let old = cell.get();
        let same = old.as_ref().is_some_and(|o| {
            o.pid == self.pid
                && o.exe == self.exe_path
                && Arc::ptr_eq(&o.procs, &self.procs)
                // (A dead handle's address may be reused: only a live one matches.)
                && o.fds.strong_count() > 0
                && o.vfs.strong_count() > 0
                && std::ptr::eq(o.fds.as_ptr(), Arc::as_ptr(&self.fds))
                && std::ptr::eq(o.vfs.as_ptr(), Arc::as_ptr(self.vfs.view()))
                && o.fs.strong_count() > 0
                && std::ptr::eq(o.fs.as_ptr(), Arc::as_ptr(&self.proc_fs))
                && o.mm.same(&self.mem)
                && o.ptys.is_some() == self.ptys.is_some()
                && o.argv == self.argv
                && o.envp == self.envp
                && Arc::ptr_eq(&o.creds, &self.creds)
                && o.rlimits.ptr_eq(&Arc::downgrade(&self.rlimits))
                && Arc::ptr_eq(&o.threads, &self.thread_signals)
                && Arc::ptr_eq(&o.thread, self.signals.thread())
                && Arc::ptr_eq(&o.process, self.signals.process())
        });
        // The ids as they are now, for the other processes' `status` (an
        // exec's capabilities, a fork child's own).
        self.procs.set_creds(self.pid, &self.creds.save());
        if self.procs.is_remote() {
            self.procs.set_umask(self.pid, self.proc_fs.umask());
            let mut lim = self.rlimits.get();
            lim[crate::syscalls::RLIMIT_NOFILE][0] = self.fds.limit() as u64;
            self.procs.set_rlimits(self.pid, &lim);
            let (adj, min) = self.creds.oom_pair();
            self.procs.set_oom_raw(self.pid, adj, min);
            self.procs.set_dumpable(self.pid, self.signals.process().prctl().dumpable == 1);
            self.procs.set_maps(self.pid, &self.mem.lock().proc_maps());
            if !self.envp.is_empty() {
                self.procs.set_environ(self.pid, &nul_joined(&self.envp));
            }
        }
        if same {
            return;
        }
        let live = Live {
            pid: self.pid,
            procs: Arc::clone(&self.procs),
            ptys: self.ptys,
            mm: self.mem.shared(),
            fds: Arc::downgrade(&self.fds),
            vfs: Arc::downgrade(self.vfs.view()),
            fs: Arc::downgrade(&self.proc_fs),
            rlimits: Arc::downgrade(&self.rlimits),
            exe: self.exe_path.clone(),
            argv: self.argv.clone(),
            envp: self.envp.clone(),
            creds: Arc::clone(&self.creds),
            threads: Arc::clone(&self.thread_signals),
            thread: Arc::clone(self.signals.thread()),
            process: Arc::clone(self.signals.process()),
            clock: self.clock,
        };
        // A program's publication (an exec arms its own, as it chooses the
        // new program's memory: `Kernel::exec_flavour`).
        if old.as_ref().is_none_or(|o| o.pid != live.pid || o.exe != live.exe) {
            self.outgrow_arm(&self.exe_path, false);
        }
        if old.as_ref().is_none_or(|o| o.exe != live.exe || o.argv != live.argv || o.pid != live.pid) {
            let name = live.exe.rsplit('/').next().unwrap_or("gex");
            let mut info = name.as_bytes().to_vec();
            info.push(b'\n');
            info.extend_from_slice(&nul_joined(&live.argv));
            self.procs.set_info(self.pid, &info);
        }
        *cell.maps.lock().unwrap_or_else(|e| e.into_inner()) = (0, String::new());
        *cell.live.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(live));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::tmpfs::TmpFs;

    /// What `/proc/self` shows follows the process without republishing:
    /// the map, the descriptors and the directory live; the image after a
    /// publication.
    #[test]
    fn proc_reads_the_process_live() {
        let mut k = Kernel::new(0x1000, 0x10000, "/bin/a".into());
        k.vfs.mount("/", Arc::new(TmpFs::new()));
        k.vfs.mkdir("/d", 0o755).unwrap();
        k.argv = vec!["a".into(), "one".into()];
        let src = KernelProcSource::new();
        k.publish_proc(&src.0);
        assert_eq!(src.pid(), k.pid);
        assert_eq!(src.cmdline(), b"a\0one\0");
        // And the same image for what reads it without the kernel lock.
        assert_eq!((src.0.exe(), src.0.argv()), ("/bin/a".to_string(), vec!["a".to_string(), "one".to_string()]));
        let at = k.mem.lock().mmap(0, 0x3000, crate::mem::prot::READ, crate::mem::flags::PRIVATE | crate::mem::flags::ANONYMOUS, "").unwrap();
        assert!(src.maps().contains(&format!("{at:x}-{:x} ", at + 0x3000)));
        k.mem.lock().unmap(at, 0x3000).unwrap();
        assert!(!src.maps().contains(&format!("{at:x}-")));
        let h = k.vfs.open("/d/f", crate::fs::oflags::O_CREAT | crate::fs::oflags::O_RDWR, 0o644).unwrap();
        let fd = k.fds.insert(crate::file::OpenFile::new(h, "/d/f".into(), 0, true, true), false).unwrap() as i32;
        assert!(src.fds().contains(&(fd, "/d/f".to_string())));
        k.set_cwd("/d").unwrap();
        assert_eq!(src.cwd(), "/d");
        // An exec: the new image once published.
        k.argv = vec!["a".into(), "two".into()];
        assert_eq!(src.cmdline(), b"a\0one\0");
        k.publish_proc(&src.0);
        assert_eq!(src.cmdline(), b"a\0two\0");
    }

    /// `/proc/self/fd/N` names the file with the symlinks on the path it
    /// was opened by followed, as Linux does, so one `readlink` of it is a
    /// `realpath` of an open file.
    #[test]
    fn an_fd_link_is_the_real_path() {
        let mut k = Kernel::new(0x1000, 0x10000, "/bin/a".into());
        k.vfs.mount("/", Arc::new(TmpFs::new()));
        k.vfs.mkdir("/real", 0o755).unwrap();
        k.vfs.symlink("real", "/via").unwrap();
        k.vfs.symlink("f", "/real/g").unwrap();
        let src = KernelProcSource::new();
        k.publish_proc(&src.0);
        let h = k.vfs.open("/via/f", crate::fs::oflags::O_CREAT | crate::fs::oflags::O_RDWR, 0o644).unwrap();
        let fd = k.fds.insert(crate::file::OpenFile::new(h, "/via/g".into(), 0, true, true), false).unwrap() as i32;
        assert_eq!(src.fd_link(fd).as_deref(), Some("/real/f"));
        // Listed as opened; and a name that walks nowhere is kept.
        assert!(src.fds().contains(&(fd, "/via/g".to_string())));
        let h = k.vfs.open("/real/f", crate::fs::oflags::O_RDONLY, 0).unwrap();
        let gone = k.fds.insert(crate::file::OpenFile::new(h, "/nowhere/x".into(), 0, true, false), false).unwrap() as i32;
        assert_eq!(src.fd_link(gone).as_deref(), Some("/nowhere/x"));
        assert_eq!(src.fd_link(999), None);
    }

    /// `/proc/self/fdinfo/N` as Linux writes it: position and flags (with
    /// `O_CLOEXEC`), and a process descriptor's `Pid:` -- where polkit finds
    /// the process a pidfd it opened names.
    #[test]
    fn fdinfo_shows_a_pidfds_process() {
        let mut k = Kernel::new(0x1000, 0x10000, "/bin/a".into());
        k.vfs.mount("/", Arc::new(TmpFs::new()));
        let src = KernelProcSource::new();
        k.publish_proc(&src.0);
        let p = k.fds.insert(crate::pidfd::open_file(k.pid, &k.procs, false), true).unwrap() as i32;
        assert_eq!(src.fd_info(p).unwrap(), format!("pos:\t0\nflags:\t02000002\nmnt_id:\t0\nino:\t0\nPid:\t{0}\nNSpid:\t{0}\n", k.pid));
        let h = k.vfs.open("/f", crate::fs::oflags::O_CREAT | crate::fs::oflags::O_RDWR, 0o644).unwrap();
        let f = k.fds.insert(crate::file::OpenFile::new(h, "/f".into(), crate::fs::oflags::O_RDWR, true, true), false).unwrap() as i32;
        let info = src.fd_info(f).unwrap();
        assert!(info.starts_with("pos:\t0\nflags:\t02\n"), "{info}");
        assert!(!info.contains("Pid:"));
        assert_eq!(src.fd_info(999), None);
    }

    /// A process that mounts its own `/proc` (as every gex process does)
    /// and ends lets go of its descriptors: the source must not keep the
    /// table or the namespace alive through the mount that holds it.
    #[test]
    fn an_ended_process_drops_its_descriptors() {
        let mut k = Kernel::new(0x1000, 0x10000, "/bin/a".into());
        k.vfs.mount("/", Arc::new(TmpFs::new()));
        k.vfs.mkdir("/proc", 0o755).unwrap();
        let cell = Arc::new(ProcCell::default());
        k.vfs.mount("/proc", Arc::new(crate::vfs::ProcFs::new(Arc::new(KernelProcSource(Arc::clone(&cell))))));
        k.publish_proc(&cell);
        let fds = Arc::downgrade(&k.fds);
        drop(cell);
        drop(k);
        assert!(fds.upgrade().is_none(), "the descriptor table outlived its process");
    }

    /// The same with the process's working directory in /proc: its
    /// fs_struct holds that directory open, and `Live` holds the fs_struct
    /// (weakly, like the table; a /proc directory handle does not hold the
    /// cell today, so this guards the shape rather than a known cycle).
    #[test]
    fn an_ended_process_in_proc_drops_its_descriptors() {
        let mut k = Kernel::new(0x1000, 0x10000, "/bin/a".into());
        k.vfs.mount("/", Arc::new(TmpFs::new()));
        k.vfs.mkdir("/proc", 0o755).unwrap();
        let cell = Arc::new(ProcCell::default());
        k.vfs.mount("/proc", Arc::new(crate::vfs::ProcFs::new(Arc::new(KernelProcSource(Arc::clone(&cell))))));
        k.publish_proc(&cell);
        k.set_cwd("/proc/self").unwrap();
        k.publish_proc(&cell);
        assert_eq!(KernelProcSource(Arc::clone(&cell)).cwd(), "/proc/self");
        let fds = Arc::downgrade(&k.fds);
        let fs = Arc::downgrade(&k.proc_fs);
        drop(cell);
        drop(k);
        assert!(fds.upgrade().is_none(), "the descriptor table outlived its process");
        assert!(fs.upgrade().is_none(), "the fs_struct outlived its process");
    }

    /// `/proc/self/mountinfo` and `/proc/mounts` are the namespace's mount
    /// table in Linux's format (`mountpoint`, `findmnt` and libmount read
    /// them), each mount's id the one `statx` gives a path in it, and a
    /// mount made later is in them.
    #[test]
    fn the_mount_table_is_in_proc() {
        let mut k = Kernel::new(0x1000, 0x10000, "/bin/a".into());
        k.vfs.mount("/", Arc::new(TmpFs::new()));
        for d in ["/proc", "/dev", "/a b"] {
            k.vfs.mkdir(d, 0o755).unwrap();
        }
        let cell = Arc::new(ProcCell::default());
        k.vfs.mount("/proc", Arc::new(crate::vfs::ProcFs::new(Arc::new(KernelProcSource(Arc::clone(&cell))))));
        k.vfs.mount("/dev", Arc::new(crate::vfs::DevFs::new()));
        k.vfs.mount("/dev/shm", Arc::new(TmpFs::new()));
        k.publish_proc(&cell);
        let read = |k: &Kernel, path: &str| {
            let h = k.vfs.open(path, 0, 0).unwrap();
            let mut buf = vec![0u8; 4096];
            let n = h.read_at(0, &mut buf).unwrap() as usize;
            String::from_utf8(buf[..n].to_vec()).unwrap()
        };
        let info = read(&k, "/proc/self/mountinfo");
        let lines: Vec<Vec<&str>> = info.lines().map(|l| l.split(' ').collect()).collect();
        let at = |p: &str| lines.iter().find(|f| f[4] == p).unwrap_or_else(|| panic!("{p} not in {info}"));
        let id = |p: &str| at(p)[0].parse::<u64>().unwrap();
        assert_eq!(lines.len(), 4, "{info}");
        assert_eq!(at("/")[..2], ["1", "0"], "{info}");
        assert_eq!(&at("/proc")[6..10], ["-", "proc", "proc", "rw"], "{info}");
        assert_eq!(at("/dev")[1].parse::<u64>().unwrap(), 1, "/dev under the root");
        assert_eq!(at("/dev/shm")[1].parse::<u64>().unwrap(), id("/dev"), "/dev/shm under /dev");
        assert_eq!(at("/dev/shm")[8], "tmpfs");
        for (path, mount) in [("/proc/self/maps", "/proc"), ("/proc", "/proc"), ("/dev/null", "/dev"), ("/dev/shm/x", "/dev/shm"), ("/devx", "/"), ("/", "/")] {
            assert_eq!(k.vfs.mount_id_of(path), id(mount), "statx's mount id for {path}");
        }
        let mounts = read(&k, "/proc/mounts");
        assert!(mounts.lines().any(|l| l == "devtmpfs /dev devtmpfs rw,relatime 0 0"), "{mounts}");
        assert_eq!(mounts, read(&k, "/proc/self/mounts"));
        // a mount point with a space, escaped; and one made after
        k.vfs.mount("/a b", Arc::new(TmpFs::new()));
        let info = read(&k, "/proc/self/mountinfo");
        assert!(info.lines().any(|l| l.contains(r" /a\040b rw,relatime - tmpfs ")), "{info}");
        assert_eq!(k.vfs.mount_id_of("/dev"), id("/dev"), "an id stays as other mounts come");
    }
}
