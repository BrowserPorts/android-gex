//! The synthetic `/proc`.
//!
//! Contents are generated on open from live kernel state rather than stored,
//! because that is what makes them true. `self/maps` in particular has to
//! reflect the VMA tree exactly: glibc, OpenSSL and every JVM read it, and
//! C++ exception unwinding locates `.eh_frame` through the same picture of
//! the address space.

use super::{DirEntry, FileHandle, FileSystem, FileType, Metadata};
use crate::errno::{Errno, SysResult};
use crate::selinux::procattr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Live process state that `/proc` reports on.
///
/// The kernel implements this; keeping it a trait means procfs does not need
/// a reference back into the whole kernel, which would be a borrow knot.
pub trait ProcSource: Send + Sync {
    fn pid(&self) -> i32;
    /// The process's SELinux ids, as `attr` shows them
    /// ([`crate::selinux::procattr::NAMES`]). `None`: a source with no
    /// process behind it, whose `attr` is not there.
    fn attr_ids(&self) -> Option<[u32; 6]> {
        None
    }
    /// For a write to one of `attr`'s files: whether the process has
    /// `CAP_MAC_ADMIN`, or `EPERM` when it is not the process itself that
    /// writes (a descriptor another process came by).
    fn attr_writer(&self) -> Result<bool, Errno> {
        Err(Errno::EPERM)
    }
    /// The number of the mount namespace the process is in, for the link
    /// `ns/mnt` (`mnt:[n]`). `None`: a source that knows of none.
    fn mount_ns_id(&self) -> Option<u64> {
        None
    }
    /// The process's `oom_score_adj`, where the source keeps one.
    fn oom_score_adj(&self) -> Option<i32> {
        None
    }
    /// A write of `value` to it by the process itself
    /// ([`crate::syscalls::Creds::set_oom_score_adj`]).
    fn set_oom_score_adj(&self, _value: i32) -> Result<(), Errno> {
        Err(Errno::ENOENT)
    }
    /// Another process's `oom_score_adj`, where the source can reach it.
    fn oom_score_adj_of(&self, _pid: i32) -> Option<i32> {
        None
    }
    /// A write of `value` to another process's, by this one.
    fn set_oom_score_adj_of(&self, _pid: i32, _value: i32) -> Result<(), Errno> {
        Err(Errno::ESRCH)
    }
    /// Set one of the process's SELinux ids.
    fn set_attr_id(&self, which: usize, sid: u32) {
        let _ = (which, sid);
    }
    fn maps(&self) -> String;
    fn cmdline(&self) -> Vec<u8>;
    fn environ(&self) -> Vec<u8>;
    /// `/proc/self/auxv`: the saved auxiliary vector through its end.
    fn auxv(&self) -> Vec<u8>;
    fn exe(&self) -> String;
    fn cwd(&self) -> String;
    /// Names of the currently open descriptors, as `(fd, target)`.
    fn fds(&self) -> Vec<(i32, String)>;
    /// What `/proc/self/fd/N` links to: the file's path with its symlinks
    /// followed, as Linux shows it. By default the name [`Self::fds`] lists.
    fn fd_link(&self, fd: i32) -> Option<String> {
        self.fds().into_iter().find(|&(f, _)| f == fd).map(|(_, t)| t)
    }
    /// `/proc/self/fdinfo/N`: the descriptor's position and flags, and for a
    /// process descriptor its process (`Pid:`), as Linux writes them. polkit
    /// opens a pidfd for the process it checks and finds the pid again here.
    fn fd_info(&self, _fd: i32) -> Option<String> {
        None
    }
    /// `stat` for task `tid` of this process (its pid for the process
    /// itself), one of `threads`; `task`, the task's own time and name, for
    /// `task/<tid>/stat` (`None`: the process's, `/proc/self/stat`).
    fn stat(&self, tid: i32, threads: usize, task: Option<&TaskUsage>) -> String;
    /// `status` for task `tid`, as [`Self::stat`].
    fn status(&self, tid: i32, threads: usize, task: Option<&TaskUsage>) -> String;
    /// Another process's umask, where this kernel can see it.
    fn umask_of(&self, _pid: i32) -> Option<u32> {
        None
    }
    /// The process's resource limits (soft, hard), for its `limits`.
    fn rlimits(&self) -> Option<[[u64; 2]; crate::syscalls::RLIM_NLIMITS]> {
        None
    }
    /// Another process's, the same.
    /// `/proc/<pid>/cmdline` read from that process's memory
    /// ([`crate::proc::cmdline_from`]); `None` to answer with the
    /// arguments it was started with.
    fn cmdline_of(&self, _pid: i32) -> Option<Vec<u8>> {
        None
    }
    /// Another process's `maps`, from its memory map; `None` where the
    /// source cannot reach it (the file then reads empty).
    fn maps_of(&self, _pid: i32) -> Option<String> {
        None
    }
    /// Another process's `environ`, from its memory
    /// ([`crate::proc::environ_from`]).
    fn environ_of(&self, _pid: i32) -> Option<Vec<u8>> {
        None
    }
    fn rlimits_of(&self, _pid: i32) -> Option<[[u64; 2]; crate::syscalls::RLIM_NLIMITS]> {
        None
    }
    /// Every process on the system, this one included, for `/proc/<pid>`
    /// and the listing of `/proc` (what `ps` and `htop` read). Empty where
    /// the kernel knows only this process.
    fn others(&self) -> Vec<crate::proc::ProcEntry> {
        Vec::new()
    }
    /// A session's controlling terminal, as its pts number and the terminal's
    /// foreground process group (`stat`'s `tty_nr` and `tpgid`).
    fn tty_of(&self, _sid: i32) -> Option<(u32, i32)> {
        None
    }
    /// The process task `id` is part of, where `id` is a thread that is not
    /// its process's first (`ProcTable::task_owner`): `/proc/<tid>` is that
    /// thread's process's, as Linux shows it.
    fn task_owner(&self, _id: i32) -> Option<i32> {
        None
    }
    /// Task `tid` of this process is now called `name`: a write of
    /// `/proc/self/comm` or `/proc/self/task/<tid>/comm`, as
    /// `prctl(PR_SET_NAME)` does it (Wine's SetThreadDescription takes this
    /// path). False where the kernel keeps no names: the write fails.
    fn set_task_name(&self, _tid: i32, _name: &[u8]) -> bool {
        false
    }
    /// The process's mounts ([`crate::vfs::Namespace::mount_table`]).
    fn mount_table(&self) -> Vec<crate::vfs::MountLine> {
        Vec::new()
    }
    /// How many times the mount table has changed, and the wait queue
    /// notified at each change ([`crate::vfs::VfsView::mounts_queue`]).
    fn mount_changes(&self) -> (u64, u32) {
        (0, 0)
    }
    /// What this process has used: `stat`'s times and sizes, `statm`.
    fn usage(&self) -> Usage {
        Usage::default()
    }
    /// The system's uptime, processor time and load, for `/proc/uptime`,
    /// `/proc/stat` and `/proc/loadavg`; `None` where the kernel knows none.
    fn system(&self) -> Option<System> {
        None
    }
    /// The wall clock, seconds since the epoch (`/proc/stat`'s `btime`).
    fn wall_secs(&self) -> u64 {
        0
    }
}

use crate::proc::{TaskUsage, Usage};

/// The whole system as `/proc` shows it.
#[derive(Clone, Copy, Debug, Default)]
pub struct System {
    /// The monotonic clock: time since boot.
    pub uptime_ns: u64,
    /// The processor time every process has used ([`crate::proc::ProcTable::cpu_total`]).
    pub cpu_ns: u64,
    /// Hundredths ([`crate::proc::ProcTable::loadavg`]).
    pub load: [u32; 3],
    /// The memory every process has mapped and accessible, summed.
    pub rss: u64,
    /// How many processes, and the newest pid.
    pub procs: usize,
    pub last_pid: i32,
}

/// `USER_HZ`: the clock ticks `/proc` counts processor time in.
const TICK_NS: u64 = 10_000_000;

/// `/proc/uptime`: seconds since boot, and the seconds the processors
/// spent idle (all of them, so up to their count times the first): their
/// time less what every process used.
pub fn uptime_text(sys: &System, cpus: u64) -> String {
    let idle = (sys.uptime_ns * cpus).saturating_sub(sys.cpu_ns);
    let cs = |ns: u64| format!("{}.{:02}", ns / 1_000_000_000, ns % 1_000_000_000 / 10_000_000);
    format!("{} {}\n", cs(sys.uptime_ns), cs(idle))
}

/// `/proc/stat`: the processors' time in ticks, all of it, then each's.
/// Busy time is all user time (nothing tells a process's own work from the
/// kernel's on its behalf), and is split evenly between the processors: the
/// browser does not say which core ran a Worker. Idle is the rest of each
/// one's time since boot. `btime` is the wall clock at boot.
pub fn stat_text(sys: &System, cpus: u64, wall_s: u64) -> String {
    let cpus = cpus.max(1);
    let up = sys.uptime_ns / TICK_NS;
    let busy = sys.cpu_ns / TICK_NS;
    let mut s = format!("cpu  {busy} 0 0 {} 0 0 0 0 0 0\n", (up * cpus).saturating_sub(busy));
    for i in 0..cpus {
        let b = busy / cpus + u64::from(i < busy % cpus);
        s.push_str(&format!("cpu{i} {b} 0 0 {} 0 0 0 0 0 0\n", up.saturating_sub(b)));
    }
    s.push_str(&format!(
        "intr 0\nctxt 0\nbtime {}\nprocesses {}\nprocs_running 1\nprocs_blocked 0\n",
        wall_s.saturating_sub(sys.uptime_ns / 1_000_000_000),
        sys.last_pid.max(1)
    ));
    s
}

/// `/proc/loadavg`. Of the running count, only the reader is known to be
/// running: a parked Worker says nothing as it parks.
pub fn loadavg_text(sys: &System) -> String {
    let l = |h: u32| format!("{}.{:02}", h / 100, h % 100);
    format!("{} {} {} 1/{} {}\n", l(sys.load[0]), l(sys.load[1]), l(sys.load[2]), sys.procs.max(1), sys.last_pid)
}

/// `/proc/<pid>/limits` as `proc_pid_limits` writes it: a header, then a
/// line a resource, soft and hard limits (`unlimited` for infinity) and its
/// unit, in columns 25, 20, 20 and 10 wide.
fn limits_text(rl: &[[u64; 2]; crate::syscalls::RLIM_NLIMITS]) -> String {
    const NAMES: [(&str, &str); 16] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    let value = |v: u64| if v == u64::MAX { "unlimited".to_string() } else { v.to_string() };
    let mut out = format!("{:<25} {:<20} {:<20} {:<10}\n", "Limit", "Soft Limit", "Hard Limit", "Units");
    for (i, (name, unit)) in NAMES.iter().enumerate() {
        let [soft, hard] = rl.get(i).copied().unwrap_or([u64::MAX, u64::MAX]);
        out += &format!("{name:<25} {:<20} {:<20} ", value(soft), value(hard));
        if !unit.is_empty() {
            out += &format!("{unit:<10}");
        }
        out.push('\n');
    }
    out
}

/// `/proc/<pid>/statm`, in pages: the size, what is resident, and nothing
/// for the shared, text, library, data and dirty counts, which are not kept.
pub fn statm_text(u: &Usage) -> String {
    format!("{} {} 0 0 0 0 0\n", u.vsize / 4096, u.rss / 4096)
}

/// A mount point as Linux writes one in a mount table: space, tab, newline
/// and backslash in octal.
fn mount_path(at: &str) -> String {
    let mut out = String::with_capacity(at.len());
    for c in at.chars() {
        match c {
            ' ' | '\t' | '\n' | '\\' => out.push_str(&format!("\\{:03o}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// `/proc/self/mountinfo`: one line per mount, Linux's fields -- id,
/// parent's id, device (its files' `st_dev`), root, mount point,
/// options, `-`, type, source, superblock options. The root's parent is 0,
/// one not listed, as a chroot's is.
pub fn mountinfo(table: &[crate::vfs::MountLine]) -> String {
    let mut out = String::new();
    for line in table {
        let at = &line.at;
        let parent = if at == "/" {
            0
        } else {
            table
                .iter()
                .map(|l| &l.at)
                .filter(|p| *p != at && (*p == "/" || at.strip_prefix(p.as_str()).is_some_and(|r| r.starts_with('/'))))
                .max_by_key(|p| p.len())
                .map_or(1, |p| crate::vfs::mount_id(p))
        };
        let id = crate::vfs::mount_id(at);
        let (major, minor) = (super::devices::major(line.dev), super::devices::minor(line.dev));
        out.push_str(&format!("{id} {parent} {major}:{minor} / {} {} - {} {} {}\n", mount_path(at), line.mount_options(), line.fs_type, mount_path(&line.record.source), line.super_options()));
    }
    out
}

/// `/proc/mounts` (`/proc/self/mounts`, what `/etc/mtab` links to): source,
/// mount point, type, options, and the two zeros.
pub fn mounts(table: &[crate::vfs::MountLine]) -> String {
    // The filesystem's options, then the mount's, then the filesystem's
    // own (`show_vfsmnt`).
    table
        .iter()
        .map(|l| {
            let own = &l.fs_options;
            let sb = l.super_options();
            let sb = sb.strip_suffix(own.as_str()).unwrap_or(&sb);
            format!("{} {} {} {sb}{}{own} 0 0\n", mount_path(&l.record.source), mount_path(&l.at), l.fs_type, l.record.mount_options())
        })
        .collect()
}

/// A `/proc/<pid>/stat` line: all 52 fields, as Linux has them. `ps` and
/// `htop` parse it strictly -- by position after the `)` -- and a short line
/// is a process they skip (htop listed none) or a fatal error (`ps`: "fatal
/// library error, reap"). `id` is the task's: the pid for a process, a
/// thread's id in its `task/<tid>/stat`; `threads` counts the process's.
/// The times, start and sizes are the process's `u`: all of its processor
/// time counts as user time, a thread's as its process's. `sched` is the
/// task's ([`crate::sched`]): its priority, nice value, real-time priority
/// and policy.
#[allow(clippy::too_many_arguments)]
pub fn stat_line(id: i32, comm: &str, state: char, ppid: i32, pgid: i32, sid: i32, tty: Option<(u32, i32)>, threads: usize, u: &Usage, sched: crate::sched::Sched) -> String {
    stat_line_at(id, comm, state, ppid, pgid, sid, tty, threads, u, 0, sched)
}

/// [`stat_line`] with `startstack`, where the process's stack began, which
/// a process knows of itself (0: not known, another process's).
#[allow(clippy::too_many_arguments)]
pub fn stat_line_at(id: i32, comm: &str, state: char, ppid: i32, pgid: i32, sid: i32, tty: Option<(u32, i32)>, threads: usize, u: &Usage, start_stack: u64, sched: crate::sched::Sched) -> String {
    let (tty_nr, tpgid) = tty.map_or((0, -1), |(n, fg)| (crate::pty::tty_nr(n), if fg > 0 { fg } else { -1 }));
    // pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt
    // majflt cmajflt utime stime cutime cstime priority nice num_threads
    // itrealvalue starttime vsize rss rsslim startcode endcode startstack
    // kstkesp kstkeip signal blocked sigignore sigcatch wchan nswap cnswap
    // exit_signal processor rt_priority policy delayacct_blkio_ticks
    // guest_time cguest_time start_data end_data start_brk arg_start arg_end
    // env_start env_end exit_code
    let (utime, cutime, start) = (u.cpu_ns / TICK_NS, u.child_cpu_ns / TICK_NS, u.start_ns / TICK_NS);
    let (vsize, rss) = (u.vsize, u.rss / 4096);
    let (prio, nice, rt, policy) = (sched.prio(), sched.nice, sched.rt_priority, sched.policy);
    format!(
        "{id} ({comm}) {state} {ppid} {pgid} {sid} {tty_nr} {tpgid} 4194560 0 0 0 0 {utime} 0 {cutime} 0 {prio} {nice} {threads} 0 {start} {vsize} {rss} \
         18446744073709551615 0 0 {start_stack} 0 0 0 0 0 0 0 0 0 17 0 {rt} {policy} 0 0 0 0 0 0 0 0 0 0 0\n"
    )
}

/// `/proc/<pid>/status`, the fields programs look for: task `id` of process
/// `tgid`, which has `threads`.
/// `umask`: the process's, where it is known; the usual 022 where the
/// host keeps no way to it (the page's other processes).
pub fn status_text(id: i32, tgid: i32, comm: &str, state: char, ppid: i32, threads: usize, creds: &[u8], u: &Usage, umask: Option<u32>) -> String {
    let umask = umask.unwrap_or(0o022);
    let st = match state {
        'Z' => "Z (zombie)",
        'T' => "T (stopped)",
        _ => "R (running)",
    };
    let (uid, gid, caps) = status_ids(creds);
    let (size, rss) = (u.vsize >> 10, u.rss >> 10);
    format!(
        "Name:\t{comm}\nUmask:\t{umask:04o}\nState:\t{st}\nTgid:\t{tgid}\nNgid:\t0\nPid:\t{id}\n\
         PPid:\t{ppid}\nTracerPid:\t0\n{uid}{gid}FDSize:\t64\n\
         Groups:\t\nVmSize:\t{size:8} kB\nVmRSS:\t{rss:8} kB\nThreads:\t{threads}\n{caps}voluntary_ctxt_switches:\t0\n\
         nonvoluntary_ctxt_switches:\t0\n"
    )
}

/// `status`'s `Uid:` and `Gid:` lines (real, effective, saved and
/// filesystem ids, the last the effective one) and its `Cap*:` lines, from
/// [`crate::syscalls::Creds::save`]'s bytes; root's, every capability, for
/// a process that has published none.
pub fn status_ids(creds: &[u8]) -> (String, String, String) {
    let c = crate::syscalls::Creds::new(0, 0);
    c.restore(creds);
    let ([r, e, s], [gr, ge, gs]) = (c.uids(), c.gids());
    let [eff, perm, inh] = c.caps();
    (
        format!("Uid:\t{r}\t{e}\t{s}\t{e}\n"),
        format!("Gid:\t{gr}\t{ge}\t{gs}\t{ge}\n"),
        format!(
            "CapInh:\t{inh:016x}\nCapPrm:\t{perm:016x}\nCapEff:\t{eff:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\n",
            c.bounding(),
            c.ambient()
        ),
    )
}

/// A generated file: contents are captured when it is opened.
#[derive(Debug)]
struct Generated {
    data: Vec<u8>,
}

/// `/proc/<pid>/oom_score_adj`: how much to prefer the process when one
/// has to be ended for want of memory, -1000 (never) to 1000. It reads as
/// it is when read, and a write is a number as `kstrtoint` reads one
/// (space around it stripped, a sign, base by its beginning), which the
/// process's ids decide on ([`crate::syscalls::Creds::set_oom_score_adj`]).
/// Android's init writes -1000 to its own; lmkd and the activity manager
/// write every app's.
struct OomScoreAdj {
    source: Arc<dyn ProcSource>,
    /// Another process's (`/proc/<pid>/oom_score_adj`), or the opener's own.
    pid: Option<i32>,
}

impl std::fmt::Debug for OomScoreAdj {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OomScoreAdj")
    }
}

impl FileHandle for OomScoreAdj {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        let now = match self.pid {
            Some(pid) => self.source.oom_score_adj_of(pid),
            None => self.source.oom_score_adj(),
        };
        Generated { data: format!("{}\n", now.unwrap_or(0)).into_bytes() }.read_at(offset, buf)
    }
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        // `PROC_NUMBUF` less one is all that is looked at.
        let text = std::str::from_utf8(&buf[..buf.len().min(12)]).map_err(|_| Errno::EINVAL)?;
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0');
        let (negative, digits) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        let (base, digits) = if let Some(rest) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
            (16, rest)
        } else if digits.len() > 1 && digits.starts_with('0') {
            (8, &digits[1..])
        } else {
            (10, digits)
        };
        if digits.is_empty() || digits.starts_with(['+', '-']) {
            return Err(Errno::EINVAL);
        }
        let value = i64::from_str_radix(digits, base).map_err(|_| Errno::EINVAL)?;
        let value = i32::try_from(if negative { -value } else { value }).map_err(|_| Errno::EINVAL)?;
        match self.pid {
            Some(pid) => self.source.set_oom_score_adj_of(pid, value)?,
            None => self.source.set_oom_score_adj(value)?,
        }
        Ok(buf.len() as u64)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata { mode: 0o644, ..Generated { data: Vec::new() }.metadata()? })
    }
}

/// The configuration `/proc/config.gz` gives: what this kernel does, in
/// the words of a kernel built so (the drivers and filesystems it has, its
/// security, its event and memory calls), and what it does not, as such a
/// kernel says it.
const KERNEL_CONFIG: &str = "\
CONFIG_64BIT=y
CONFIG_ARM64=y
CONFIG_HZ=100
CONFIG_SMP=y
CONFIG_MMU=y
CONFIG_VMAP_STACK=y
CONFIG_STACKPROTECTOR_STRONG=y
CONFIG_IKCONFIG=y
CONFIG_IKCONFIG_PROC=y
# CONFIG_MODULES is not set
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_DEVTMPFS=y
CONFIG_TMPFS=y
CONFIG_TMPFS_XATTR=y
# CONFIG_TMPFS_POSIX_ACL is not set
CONFIG_EXT4_FS=y
CONFIG_EXT4_FS_SECURITY=y
CONFIG_BLK_DEV_LOOP=y
CONFIG_BLK_DEV_DM=y
CONFIG_DM_LINEAR=y
# CONFIG_DM_VERITY is not set
CONFIG_ANDROID_BINDER_IPC=y
CONFIG_ANDROID_BINDERFS=y
CONFIG_ANDROID_BINDER_DEVICES=\"\"
CONFIG_FUTEX=y
CONFIG_EPOLL=y
CONFIG_EVENTFD=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_INOTIFY_USER=y
CONFIG_MEMFD_CREATE=y
CONFIG_USERFAULTFD=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_PSI=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_BPF=y
CONFIG_CGROUP_FREEZER=y
CONFIG_CGROUP_SCHED=y
CONFIG_CPUSETS=y
CONFIG_BLK_CGROUP=y
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_SECURITY=y
CONFIG_SECURITY_NETWORK=y
CONFIG_SECURITY_SELINUX=y
CONFIG_AUDIT=y
CONFIG_NET=y
CONFIG_UNIX=y
CONFIG_INET=y
CONFIG_IPV6=y
CONFIG_NETFILTER=y
CONFIG_TUN=y
CONFIG_VSOCKETS=y
CONFIG_HW_RANDOM=y
";

/// `data` as a gzip stream of stored (uncompressed) deflate blocks: what
/// `gunzip` and zlib read, with no compressor needed.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let mut chunks = data.chunks(0xffff).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(c) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let n = c.len() as u16;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&(!n).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&gex_store::format::crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A pressure file as its snapshot wrote it.
pub fn unsnap_pressure(r: &mut crate::snap::R<'_>) -> Result<Arc<dyn FileHandle>, crate::snap::Refused> {
    let p = Pressure::new(r.bool()?);
    p.armed.store(r.bool()?, std::sync::atomic::Ordering::Relaxed);
    Ok(Arc::new(p))
}

/// `/proc/pressure/<resource>`: pressure-stall information, how much of
/// the time tasks waited for memory, a processor or I/O (`kernel/sched/
/// psi.c`). **Here the answer is always none**: this kernel keeps no task
/// waiting for memory it would have to reclaim, schedules nothing itself
/// (a guest thread is a host thread), and measures no I/O wait, so the
/// averages and the total read 0 and stay there.
///
/// A write arms a trigger on the open file, "some" or "full", a stall in
/// microseconds and the window it is counted over, for `poll` to report
/// with `POLLPRI` when that much stall is seen: one a file (`EBUSY`), a
/// window of at most ten seconds and a stall of no more than the window
/// (`EINVAL`). An armed trigger never goes off here. A file with none
/// reports `POLLPRI` and `POLLERR` at once, as Linux's does. Android's
/// lmkd arms three on memory and ends at once without the file.
///
/// And interrupts' (`irq`, as GKI is built with `IRQ_TIME_ACCOUNTING`):
/// only "full", which is all a trigger on it may be (`EINVAL` for "some").
/// A cgroup's pressure files are these too ([`crate::vfs::cgroupfs`]).
#[derive(Debug, Default)]
pub(crate) struct Pressure {
    armed: std::sync::atomic::AtomicBool,
    irq: bool,
}

impl Pressure {
    const NONE: &'static str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
    const NONE_IRQ: &'static str = "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

    pub(crate) fn new(irq: bool) -> Pressure {
        Pressure { armed: Default::default(), irq }
    }

    fn text(irq: bool) -> &'static str {
        if irq { Self::NONE_IRQ } else { Self::NONE }
    }

    /// Whether `path` (under `/proc`) is one of the four files.
    fn at(path: &str) -> bool {
        matches!(path, "pressure/memory" | "pressure/cpu" | "pressure/io" | "pressure/irq")
    }
}

impl FileHandle for Pressure {
    /// Which file, and whether a trigger is armed ([`unsnap_pressure`]).
    fn snap(&self, w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        w.bool(self.irq);
        w.bool(self.armed.load(std::sync::atomic::Ordering::Relaxed));
        Ok(crate::snap::KIND_PRESSURE)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        Generated { data: Pressure::text(self.irq).as_bytes().to_vec() }.read_at(offset, buf)
    }
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        use std::sync::atomic::Ordering::Relaxed;
        if buf.is_empty() {
            return Err(Errno::EINVAL);
        }
        // At most 32 bytes are looked at, and the last of them is taken
        // for the text's end whatever it is (`psi_write`).
        let text = &buf[..buf.len().min(32)];
        let text = String::from_utf8_lossy(&text[..text.len() - 1]).into_owned();
        if self.armed.load(Relaxed) {
            return Err(Errno::EBUSY);
        }
        // `sscanf(buf, "some %u %u")`: the word, then two numbers, each
        // after any space; what follows the second is not looked at.
        let rest = text.strip_prefix("some").filter(|_| !self.irq).or_else(|| text.strip_prefix("full")).ok_or(Errno::EINVAL)?;
        let mut numbers = [0u64; 2];
        let mut rest = rest;
        for n in numbers.iter_mut() {
            rest = rest.trim_start();
            let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
            *n = rest[..digits].parse::<u32>().map_err(|_| Errno::EINVAL)? as u64;
            rest = &rest[digits..];
        }
        let [threshold_us, window_us] = numbers;
        const WINDOW_MAX_US: u64 = 10_000_000;
        if window_us == 0 || window_us > WINDOW_MAX_US || threshold_us == 0 || threshold_us > window_us {
            return Err(Errno::EINVAL);
        }
        self.armed.store(true, Relaxed);
        Ok(buf.len() as u64)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata { mode: 0o666, ..Generated { data: Vec::new() }.metadata()? })
    }
    /// With no trigger, `POLLPRI` (and `POLLERR`) at once; with one, when
    /// it goes off, which is never.
    fn poll_pri(&self) -> bool {
        !self.armed.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// A setting under `/proc/sys` that can be set: its value as it was at
/// the open to read, and a write of a number to set it
/// (`proc_dointvec_minmax`; `EINVAL` for what is not a number and for a
/// value out of its range).
///
/// A read gives the value as it is when it is read, not as it was at the
/// open: Android's init keeps one descriptor open to read a setting back
/// after each write of it through another.
#[derive(Debug)]
struct Sysctl {
    which: Setting,
}

/// Which setting a [`Sysctl`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Setting {
    /// `net.core.<name>`: a socket buffer's limit.
    NetCore(String),
    /// A named `quota2` quota's counter, `/proc/net/xt_quota/<name>`
    /// (`crate::xtables::quota_get`).
    XtQuota(String),
    /// `vm.mmap_rnd_bits`.
    MmapRndBits,
    /// `vm.overcommit_memory` ([`overcommit`]).
    Overcommit,
    /// `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_enable`,
    /// `net.core.bpf_jit_kallsyms` ([`bpf_sysctl`]).
    Bpf(bpf_sysctl::Which),
    /// A per-interface network setting (`crate::netconf`), by path.
    NetConf(String),
}

impl Setting {
    /// The setting at `path` (under `/proc`), if it is one that can be set.
    fn at(path: &str) -> Option<Setting> {
        if crate::netconf::mode(path).is_some() {
            return Some(Setting::NetConf(path.to_string()));
        }
        if let Some(name) = path.strip_prefix("net/xt_quota/").filter(|n| crate::xtables::quota_get(n).is_some()) {
            return Some(Setting::XtQuota(name.to_string()));
        }
        if path == "sys/vm/mmap_rnd_bits" {
            return Some(Setting::MmapRndBits);
        }
        if path == "sys/vm/overcommit_memory" {
            return Some(Setting::Overcommit);
        }
        if let Some(w) = bpf_sysctl::Which::at(path) {
            return Some(Setting::Bpf(w));
        }
        let name = path.strip_prefix("sys/net/core/")?;
        crate::netlink::sysctl::get(name).map(|_| Setting::NetCore(name.to_string()))
    }

    /// Its value now, as its file reads.
    fn text(&self) -> Vec<u8> {
        if let Setting::XtQuota(name) = self {
            return format!("{}\n", crate::xtables::quota_get(name).unwrap_or(0)).into_bytes();
        }
        let value = match self {
            Setting::NetCore(name) => crate::netlink::sysctl::get(name).unwrap_or(0),
            Setting::MmapRndBits => mmap_rnd_bits::get(),
            Setting::Overcommit => overcommit::get(),
            Setting::Bpf(w) => w.get(),
            Setting::NetConf(p) => return crate::netconf::read(p).and_then(|r| r.ok()).unwrap_or_default(),
            Setting::XtQuota(_) => unreachable!("said above"),
        };
        format!("{value}\n").into_bytes()
    }

    /// Its file's mode: the socket limits are anyone's to read, the
    /// address space's randomness root's alone.
    fn mode(&self) -> u32 {
        match self {
            Setting::NetCore(_) => 0o644,
            // `quota_list_perms`: anyone's to read, root's to write.
            Setting::XtQuota(_) => 0o644,
            Setting::MmapRndBits => 0o600,
            Setting::Overcommit => 0o644,
            Setting::Bpf(w) => w.mode(),
            Setting::NetConf(p) => crate::netconf::mode(p).unwrap_or(0o444),
        }
    }
}

/// `vm.mmap_rnd_bits`: how many bits of a mapping's address are random.
/// Its range is arm64's with 4 KiB pages and the 39-bit address space
/// Android's kernels are built with (`ARCH_MMAP_RND_BITS_MIN`, `_MAX`: 18
/// to 24), and it starts at the least, as a kernel configured without a
/// choice does. Android's init sets it as high as it will go and will not
/// boot unless 24 is taken. **Kept and not applied:** where gex puts a
/// mapping is not random at all, which is said the first time it is set.
/// (There is no `mmap_rnd_compat_bits`: this kernel runs no 32-bit ARM.)
/// Optional remote hooks so multi-worker hosts share integer sysctls through
/// the central kernel module instead of keeping per-worker statics.
pub mod sysctl_host {
    use crate::errno::Errno;
    use std::sync::OnceLock;

    pub const UNPRIV_BPF: u32 = 0;
    pub const KPTR_RESTRICT: u32 = 1;
    pub const BPF_JIT_KALLSYMS: u32 = 2;
    pub const MMAP_RND_BITS: u32 = 3;
    pub const OVERCOMMIT_MEMORY: u32 = 4;
    pub const NET_RMEM_DEFAULT: u32 = 5;
    pub const NET_RMEM_MAX: u32 = 6;
    pub const NET_WMEM_DEFAULT: u32 = 7;
    pub const NET_WMEM_MAX: u32 = 8;

    #[derive(Clone, Copy)]
    pub struct Remote {
        pub get: extern "C" fn(id: u32) -> i64,
        pub set: extern "C" fn(id: u32, value: i64) -> i32,
    }

    static REMOTE: OnceLock<Remote> = OnceLock::new();

    pub fn set_remote(r: Remote) {
        let _ = REMOTE.set(r);
    }

    pub fn get(id: u32) -> Option<u32> {
        let r = REMOTE.get()?;
        let v = (r.get)(id);
        (v >= 0).then_some(v as u32)
    }

    pub fn set(id: u32, value: i64) -> Option<Result<(), Errno>> {
        let r = REMOTE.get()?;
        let rc = (r.set)(id, value);
        Some(if rc == 0 { Ok(()) } else { Err(Errno(-rc)) })
    }
}

pub mod mmap_rnd_bits {
    use super::sysctl_host;
    use std::sync::atomic::{AtomicU32, Ordering};

    pub const MIN: i64 = 18;
    pub const MAX: i64 = 24;
    static BITS: AtomicU32 = AtomicU32::new(MIN as u32);

    pub fn get() -> u32 {
        if let Some(v) = sysctl_host::get(sysctl_host::MMAP_RND_BITS) {
            return v;
        }
        BITS.load(Ordering::Relaxed)
    }

    pub fn set(value: i64) -> Result<(), crate::errno::Errno> {
        if let Some(res) = sysctl_host::set(sysctl_host::MMAP_RND_BITS, value) {
            return res;
        }
        if !(MIN..=MAX).contains(&value) {
            return Err(crate::errno::Errno::EINVAL);
        }
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| eprintln!("[gex] vm.mmap_rnd_bits is kept and not applied: mappings are not placed at random"));
        BITS.store(value as u32, Ordering::Relaxed);
        Ok(())
    }
}

/// `vm.overcommit_memory`: 0 (the kernel's guess, as it starts), 1
/// (always) or 2 (never), `proc_dointvec_minmax`'s range, anything else
/// `EINVAL`. Android's init sets 1. **Kept and not applied:** this kernel
/// keeps no commit charge and refuses no mapping for one, which is policy
/// 1's behaviour whatever is set; 2 is said once.
pub mod overcommit {
    use super::sysctl_host;
    use std::sync::atomic::{AtomicU32, Ordering};

    static POLICY: AtomicU32 = AtomicU32::new(0);

    pub fn get() -> u32 {
        if let Some(v) = sysctl_host::get(sysctl_host::OVERCOMMIT_MEMORY) {
            return v;
        }
        POLICY.load(Ordering::Relaxed)
    }

    pub fn set(value: i64) -> Result<(), crate::errno::Errno> {
        if let Some(res) = sysctl_host::set(sysctl_host::OVERCOMMIT_MEMORY, value) {
            return res;
        }
        if !(0..=2).contains(&value) {
            return Err(crate::errno::Errno::EINVAL);
        }
        if value == 2 {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| eprintln!("[gex] vm.overcommit_memory 2 is kept and not applied: no commit charge is kept, and no mapping refused for one"));
        }
        POLICY.store(value as u32, Ordering::Relaxed);
        Ok(())
    }
}

/// The settings for BPF, as Linux has them built with
/// `CONFIG_BPF_JIT_ALWAYS_ON` and `CONFIG_BPF_UNPRIV_DEFAULT_OFF` (GKI's
/// configuration, and the oracle's): `kernel.unprivileged_bpf_disabled`
/// 0 to 2, starting at 2, and once 1 never anything else
/// (`bpf_unpriv_handler`: `EPERM`); `net.core.bpf_jit_enable` only 1
/// (`proc_dointvec_minmax_bpf_enable`); `net.core.bpf_jit_kallsyms` 0 or 1,
/// starting at 1. Android's network BPF loader writes all three and stops
/// the boot if it cannot. Programs are compiled at load into gex's own form
/// ([`crate::bpfjit`]), so the JIT is on as the setting says.
///
/// And `kernel.kptr_restrict` (0 to 2, starting at 0), which says who may
/// see kernel addresses, and with them a BPF program's image
/// (`bpf_dump_raw_ok`). Android's init sets it to 2. (Linux asks
/// `CAP_SYS_ADMIN` of a write to it; here who may write a setting is its
/// file's mode, root's.)
pub mod bpf_sysctl {
    use super::sysctl_host;
    use crate::errno::Errno;
    use std::sync::atomic::{AtomicU32, Ordering};

    static UNPRIV: AtomicU32 = AtomicU32::new(2);
    static KPTR: AtomicU32 = AtomicU32::new(0);
    static KALLSYMS: AtomicU32 = AtomicU32::new(1);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Which {
        UnprivDisabled,
        JitEnable,
        JitKallsyms,
        KptrRestrict,
    }

    /// `kallsyms_show_value`: whether a caller with `CAP_SYSLOG` or
    /// without may see kernel addresses. (Under setting 0 Linux shows them
    /// to anyone when `perf_event_paranoid` is 1 or less; here it is 2, as
    /// Linux starts it, and there is no perf to change it.)
    pub fn addresses_shown(syslog: bool) -> bool {
        match Which::KptrRestrict.get() {
            0 | 1 => syslog,
            _ => false,
        }
    }

    impl Which {
        pub fn at(path: &str) -> Option<Which> {
            Some(match path {
                "sys/kernel/unprivileged_bpf_disabled" => Which::UnprivDisabled,
                "sys/net/core/bpf_jit_enable" => Which::JitEnable,
                "sys/net/core/bpf_jit_kallsyms" => Which::JitKallsyms,
                "sys/kernel/kptr_restrict" => Which::KptrRestrict,
                _ => return None,
            })
        }

        pub fn get(self) -> u32 {
            match self {
                Which::UnprivDisabled => sysctl_host::get(sysctl_host::UNPRIV_BPF).unwrap_or_else(|| UNPRIV.load(Ordering::Relaxed)),
                Which::JitEnable => 1,
                Which::JitKallsyms => sysctl_host::get(sysctl_host::BPF_JIT_KALLSYMS).unwrap_or_else(|| KALLSYMS.load(Ordering::Relaxed)),
                Which::KptrRestrict => sysctl_host::get(sysctl_host::KPTR_RESTRICT).unwrap_or_else(|| KPTR.load(Ordering::Relaxed)),
            }
        }

        /// As Linux 7.0's files show them: the JIT's own settings root's
        /// alone, the others anyone's to read.
        pub fn mode(self) -> u32 {
            match self {
                Which::JitKallsyms => 0o600,
                _ => 0o644,
            }
        }

        pub fn set(self, value: i64) -> Result<(), Errno> {
            match self {
                Which::UnprivDisabled => {
                    if let Some(res) = sysctl_host::set(sysctl_host::UNPRIV_BPF, value) {
                        return res;
                    }
                    if !(0..=2).contains(&value) {
                        return Err(Errno::EINVAL);
                    }
                    if UNPRIV.load(Ordering::Relaxed) == 1 && value != 1 {
                        return Err(Errno::EPERM);
                    }
                    UNPRIV.store(value as u32, Ordering::Relaxed);
                }
                Which::JitEnable if value != 1 => return Err(Errno::EINVAL),
                Which::JitEnable => {}
                Which::JitKallsyms => {
                    if let Some(res) = sysctl_host::set(sysctl_host::BPF_JIT_KALLSYMS, value) {
                        return res;
                    }
                    if !(0..=1).contains(&value) {
                        return Err(Errno::EINVAL);
                    }
                    KALLSYMS.store(value as u32, Ordering::Relaxed);
                }
                Which::KptrRestrict => {
                    if let Some(res) = sysctl_host::set(sysctl_host::KPTR_RESTRICT, value) {
                        return res;
                    }
                    if !(0..=2).contains(&value) {
                        return Err(Errno::EINVAL);
                    }
                    KPTR.store(value as u32, Ordering::Relaxed);
                }
            }
            Ok(())
        }
    }
}

/// The number a write to a setting gives, and how much of the write that
/// was (`proc_get_long`, `__do_proc_dointvec`): space before it, a minus
/// sign, then digits in the base their beginning says (`0x` sixteen, `0`
/// eight, else ten), ended by the end, a NUL or more space. The space
/// after it is taken with it and what follows is left: a write of two
/// numbers is a short write of the first. `EINVAL` for anything else.
pub(crate) fn sysctl_number_pub(buf: &[u8]) -> Result<(i64, usize), Errno> {
    sysctl_number(buf)
}

fn sysctl_number(buf: &[u8]) -> Result<(i64, usize), Errno> {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n');
    let mut at = buf.iter().take_while(|b| space(b)).count();
    let negative = buf.get(at) == Some(&b'-');
    at += negative as usize;
    let rest = &buf[at..];
    let (base, skip) = if rest.len() > 1 && rest[0] == b'0' && (rest[1] | 0x20) == b'x' {
        (16, 2)
    } else if rest.len() > 1 && rest[0] == b'0' && rest[1].is_ascii_digit() {
        (8, 1)
    } else {
        (10, 0)
    };
    at += skip;
    let digits = buf[at..].iter().take_while(|b| (**b as char).is_digit(base)).count();
    let end = at + digits;
    if digits == 0 || !buf.get(end).is_none_or(|b| space(b) || *b == 0) {
        return Err(Errno::EINVAL);
    }
    let text = std::str::from_utf8(&buf[at..end]).map_err(|_| Errno::EINVAL)?;
    let value = i64::from_str_radix(text, base).map_err(|_| Errno::EINVAL)?;
    let after = buf[end..].iter().take_while(|b| space(b)).count();
    Ok((if negative { -value } else { value }, end + after))
}

impl FileHandle for Sysctl {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        if let Setting::NetConf(p) = &self.which {
            let data = crate::netconf::read(p).ok_or(Errno::ENOENT)??;
            return Generated { data }.read_at(offset, buf);
        }
        Generated { data: self.which.text() }.read_at(offset, buf)
    }
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        if let Setting::NetConf(p) = &self.which {
            return crate::netconf::write(p, buf).ok_or(Errno::ENOENT)?;
        }
        let (value, taken) = sysctl_number(buf)?;
        match &self.which {
            Setting::NetCore(name) => crate::netlink::sysctl::set(name, u32::try_from(value).map_err(|_| Errno::EINVAL)?)?,
            Setting::MmapRndBits => mmap_rnd_bits::set(value)?,
            Setting::Overcommit => overcommit::set(value)?,
            Setting::Bpf(w) => w.set(value)?,
            Setting::NetConf(_) => unreachable!("written above"),
            Setting::XtQuota(name) => crate::xtables::quota_set(name, u64::try_from(value).map_err(|_| Errno::EINVAL)?)?,
        }
        Ok(taken as u64)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata { mode: self.which.mode(), ..Generated { data: Vec::new() }.metadata()? })
    }
}

/// `/proc/self/mountinfo` as opened: the table then, and, as Linux's, a
/// wakeup at each later change of the mount table, which a wait reports
/// as `POLLPRI` (with `POLLERR`) once. libmount's monitor waits on it,
/// edge-triggered, for mounts that come and go.
struct MountInfo {
    file: Generated,
    source: Arc<dyn ProcSource>,
    /// The change count this reader last had reported to it.
    seen: AtomicU64,
}

impl std::fmt::Debug for MountInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountInfo").field("seen", &self.seen).finish()
    }
}

impl FileHandle for MountInfo {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        self.file.read_at(offset, buf)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        self.file.metadata()
    }
    fn wait_queue(&self) -> u32 {
        self.source.mount_changes().1
    }
    fn wakes(&self) -> Option<u64> {
        Some(self.source.mount_changes().0)
    }
    fn poll_pri(&self) -> bool {
        self.source.mount_changes().0 != self.seen.load(Ordering::SeqCst)
    }
    fn poll_reported(&self, revents: u16) {
        const POLLPRI: u16 = 0x002;
        if revents & POLLPRI != 0 {
            self.seen.store(self.source.mount_changes().0, Ordering::SeqCst);
        }
    }
}

/// `/proc/self/comm` or `/proc/self/task/<tid>/comm` opened for writing: a
/// write names task `tid` (at most 15 bytes, up to a NUL), as Linux's
/// `comm_write` does.
struct CommFile {
    file: Generated,
    source: Arc<dyn ProcSource>,
    tid: i32,
}

impl std::fmt::Debug for CommFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommFile").field("tid", &self.tid).finish()
    }
}

impl FileHandle for CommFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        self.file.read_at(offset, buf)
    }
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        if !self.source.set_task_name(self.tid, &buf[..buf.len().min(15)]) {
            return Err(Errno::EINVAL);
        }
        Ok(buf.len() as u64)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata { mode: 0o644, ..self.file.metadata()? })
    }
}

impl FileHandle for Generated {
    /// Made again by its path ([`crate::snap::KIND_REOPEN`]).
    fn snap(&self, _w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        Ok(crate::snap::KIND_REOPEN)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        let start = (offset as usize).min(self.data.len());
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n as u64)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        // Linux reports size 0 for most of /proc; programs are expected to
        // read until EOF rather than trust it, and some break if a stale
        // size disagrees with the contents.
        Ok(Metadata {
            file_type: FileType::Regular,
            size: 0,
            mode: 0o444,
            ino: 1,
            mtime: 0,
            nlink: 1,
            rdev: 0,
            dev: 0,
            times: Default::default(),
            owner: None,
        })
    }
}

#[derive(Debug)]
struct GenDir {
    entries: Vec<DirEntry>,
}

impl FileHandle for GenDir {
    /// Made again by its path ([`crate::snap::KIND_REOPEN`]).
    fn snap(&self, _w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        Ok(crate::snap::KIND_REOPEN)
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> SysResult {
        Err(Errno::EISDIR)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata::dir())
    }
    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        Ok(self.entries.clone())
    }
}

/// The `/proc` filesystem.
pub struct ProcFs {
    source: Arc<dyn ProcSource>,
}

impl ProcFs {
    pub fn new(source: Arc<dyn ProcSource>) -> ProcFs {
        ProcFs { source }
    }

    /// Rewrite a `<pid>/…` path to `self/…` so both spellings share one
    /// implementation, as they do on Linux for the current process, and say
    /// which task it is about: 0 for the process (its first thread), or a
    /// thread's id. A thread's files are under `<pid>/task/<tid>`, and under
    /// `/proc/<tid>` too, which Linux serves though it does not list it;
    /// `ENOENT` for a `task/<tid>` that is not one of the process's.
    fn canonical(&self, path: &str) -> Result<(String, i32), Errno> {
        let (first, rest) = path.split_at(path.find('/').unwrap_or(path.len()));
        let mut tid = 0;
        let mut path = match first.parse::<i32>().ok().and_then(|id| Some(id).zip(self.source.task_owner(id))) {
            Some((id, owner)) if owner != id => {
                tid = id;
                format!("{owner}{rest}")
            }
            _ => path.to_string(),
        };
        let pid = self.source.pid().to_string();
        if let Some(rest) = path.strip_prefix(&pid).filter(|r| r.is_empty() || r.starts_with('/')) {
            path = format!("self{rest}");
        }
        let parts: Vec<&str> = path.splitn(4, '/').collect();
        if parts.len() >= 3 && parts[1] == "task" {
            let t: i32 = parts[2].parse().map_err(|_| Errno::ENOENT)?;
            if !self.tasks_of(parts[0]).contains(&t) {
                return Err(Errno::ENOENT);
            }
            tid = t;
            path = match parts.get(3) {
                Some(r) => format!("{}/{r}", parts[0]),
                None => parts[0].to_string(),
            };
        }
        Ok((path, tid))
    }

    /// For a path in a process's `attr` (canonical: `self/…` for the
    /// source's own): whose it is, `None` for the source's own, and the
    /// file's name, empty for the directory. `None` for any other path, a
    /// process that is not there, and a source with no process.
    fn attr_of<'a>(&self, path: &'a str) -> Option<(Option<i32>, &'a str)> {
        let (first, rest) = path.split_once('/')?;
        let name = if rest == "attr" { "" } else { rest.strip_prefix("attr/")? };
        if first == "self" {
            self.source.attr_ids()?;
            return Some((None, name));
        }
        let pid: i32 = first.parse().ok()?;
        let e = self.source.others().into_iter().find(|e| e.pid == pid)?;
        crate::syscalls::Creds::sec_of_saved(&e.creds)?;
        Some((Some(pid), name))
    }

    /// The tasks of `self` or of process `<pid>`: its first thread, then the
    /// others. Just the first where the table does not list it.
    fn tasks_of(&self, who: &str) -> Vec<i32> {
        let pid = if who == "self" { self.source.pid() } else { who.parse().unwrap_or(0) };
        let tasks = self.source.others().into_iter().find(|e| e.pid == pid).map_or_else(|| vec![pid], |e| e.tasks());
        // `GEX_TRACE_TASKS=1`: a process's own task list, when it has more
        // than its first thread, at most every 10 s a process (the zygote
        // reads it in a loop until only it is left, before it forks).
        static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if who == "self" && tasks.len() > 1 && *TRACE.get_or_init(|| std::env::var_os("GEX_TRACE_TASKS").is_some()) {
            static SAID: std::sync::Mutex<Vec<(i32, std::time::Instant)>> = std::sync::Mutex::new(Vec::new());
            let mut said = SAID.lock().unwrap();
            let due = said.iter().find(|(p, _)| *p == pid).is_none_or(|(_, at)| at.elapsed() >= std::time::Duration::from_secs(10));
            if due {
                said.retain(|(p, _)| *p != pid);
                said.push((pid, std::time::Instant::now()));
                eprintln!("gex: /proc/{pid}/task lists {tasks:?}");
            }
        }
        tasks
    }

    /// Whether the opener may read `e`'s memory through its `maps` and
    /// `environ` (`mm_access` with `PTRACE_MODE_READ_FSCREDS`, as
    /// `__ptrace_may_access` decides it): itself; one whose ids are all the
    /// opener's (real, effective and saved user and group ids) and that is
    /// dumpable; or an
    /// opener with `CAP_SYS_PTRACE` (a target that is not dumpable, only
    /// to that). Not here: the security module's say.
    fn may_read_mm(&self, e: &crate::proc::ProcEntry) -> bool {
        const CAP_SYS_PTRACE: u64 = 19;
        let me = self.source.pid();
        if e.pid == me {
            return true;
        }
        let ids = |b: &[u8]| -> Option<([u32; 6], u64)> {
            let w = |i: usize| b.get(i * 4..i * 4 + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()));
            let ids = [w(0)?, w(1)?, w(2)?, w(3)?, w(4)?, w(5)?];
            let caps = u64::from_le_bytes(b.get(24..32)?.try_into().unwrap());
            Some((ids, caps))
        };
        let Some(mine) = self.source.others().into_iter().find(|o| o.pid == me) else {
            return false;
        };
        let (Some((my_ids, my_caps)), Some((its_ids, _))) = (ids(&mine.creds), ids(&e.creds)) else {
            return false;
        };
        // The filesystem ids are the effective ones here.
        let (fsuid, fsgid) = (my_ids[1], my_ids[4]);
        // `__ptrace_may_access`: all of its ids the opener's, and it
        // dumpable; or the opener has CAP_SYS_PTRACE.
        let same = its_ids[..3].iter().all(|&u| u == fsuid) && its_ids[3..].iter().all(|&g| g == fsgid);
        (same && !e.undumpable) || my_caps >> CAP_SYS_PTRACE & 1 != 0
    }

    /// Whether the opener may write a file of `e`'s directory whose mode is
    /// 0644: its owner (the process's effective user, root's while it is
    /// not dumpable) by the opener's filesystem user, or `CAP_DAC_OVERRIDE`.
    fn may_write_owned(&self, e: &crate::proc::ProcEntry) -> bool {
        const CAP_DAC_OVERRIDE: u64 = 1;
        let me = self.source.pid();
        if e.pid == me {
            return true;
        }
        let ids = |b: &[u8]| -> Option<(u32, u64)> {
            let euid = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?);
            let caps = u64::from_le_bytes(b.get(24..32)?.try_into().ok()?);
            Some((euid, caps))
        };
        let Some(mine) = self.source.others().into_iter().find(|o| o.pid == me) else {
            return false;
        };
        let (Some((my_uid, my_caps)), Some((its_uid, _))) = (ids(&mine.creds), ids(&e.creds)) else {
            return false;
        };
        let owner = if e.undumpable { 0 } else { its_uid };
        my_uid == owner || my_caps >> CAP_DAC_OVERRIDE & 1 != 0
    }

    /// Another process's `/proc/<pid>/…`: its entry and the rest of the path.
    fn other(&self, path: &str) -> Option<(crate::proc::ProcEntry, String)> {
        let (first, rest) = path.split_once('/').unwrap_or((path, ""));
        let pid: i32 = first.parse().ok()?;
        let e = self.source.others().into_iter().find(|e| e.pid == pid)?;
        Some((e, rest.to_string()))
    }

    fn generate_other(&self, e: &crate::proc::ProcEntry, rest: &str, tid: i32) -> Option<Vec<u8>> {
        let state = if e.zombie {
            'Z'
        } else if e.stopped {
            'T'
        } else {
            'S'
        };
        let (id, threads) = (if tid != 0 { tid } else { e.pid }, e.tasks().len());
        // a task's own name and time; the process's for `/proc/<pid>/…`
        let (comm, usage) = if tid != 0 {
            (e.task_comm(tid), Usage { cpu_ns: e.task(tid).cpu_ns, child_cpu_ns: 0, ..e.usage })
        } else {
            (e.comm(), e.usage)
        };
        Some(match rest {
            "stat" => stat_line(id, &comm, state, e.ppid, e.pgid, e.sid, self.source.tty_of(e.sid), threads, &usage, crate::sched::Sched::from_word(e.task(id).sched)).into_bytes(),
            "status" => status_text(id, e.pid, &comm, state, e.ppid, threads, &e.creds, &usage, self.source.umask_of(e.pid)).into_bytes(),
            "cgroup" => crate::cgroup::proc_file(e.pid),
            "statm" => statm_text(&e.usage).into_bytes(),
            "limits" => limits_text(&self.source.rlimits_of(e.pid)?).into_bytes(),
            "cmdline" => self.source.cmdline_of(e.pid).unwrap_or_else(|| e.cmdline().to_vec()),
            "comm" => format!("{comm}\n").into_bytes(),
            // Who may open these is `may_read_mm`'s to say.
            "maps" => self.source.maps_of(e.pid).unwrap_or_default().into_bytes(),
            "environ" => self.source.environ_of(e.pid).unwrap_or_default(),
            _ => return None,
        })
    }

    fn generate(&self, path: &str, tid: i32) -> Option<Vec<u8>> {
        let s = &self.source;
        let id = if tid != 0 { tid } else { s.pid() };
        // `task/<tid>/…`: the task's own time and name, as the table has them
        let task = || (tid != 0).then(|| s.others().into_iter().find(|e| e.pid == s.pid()).map(|e| e.task(tid)).unwrap_or_default());
        Some(match path {
            "self/maps" => s.maps().into_bytes(),
            "self/cgroup" => crate::cgroup::proc_file(s.pid()),
            "self/cmdline" => s.cmdline_of(s.pid()).unwrap_or_else(|| s.cmdline()),
            "self/environ" => s.environ(),
            "self/auxv" => s.auxv(),
            "self/oom_score_adj" => format!("{}\n", s.oom_score_adj()?).into_bytes(),
            "self/stat" => s.stat(id, self.tasks_of("self").len(), task().as_ref()).into_bytes(),
            "self/status" => s.status(id, self.tasks_of("self").len(), task().as_ref()).into_bytes(),
            "self/statm" => statm_text(&s.usage()).into_bytes(),
            "self/limits" => limits_text(&s.rlimits()?).into_bytes(),
            "self/mountinfo" => mountinfo(&s.mount_table()).into_bytes(),
            "self/mounts" | "mounts" => mounts(&s.mount_table()).into_bytes(),
            p if p.starts_with("self/fdinfo/") => s.fd_info(p["self/fdinfo/".len()..].parse().ok()?)?.into_bytes(),
            "loadavg" => match s.system() {
                Some(sys) => loadavg_text(&sys).into_bytes(),
                None => {
                    let n = s.others().len().max(1);
                    format!("0.00 0.00 0.00 1/{n} {}\n", s.pid()).into_bytes()
                }
            },
            "self/comm" => {
                if let Some(name) = task().and_then(|t| t.own_name()) {
                    return Some(format!("{name}\n").into_bytes());
                }
                let exe = s.exe();
                let name = exe.rsplit('/').next().unwrap_or("gex").to_string();
                format!("{name}\n").into_bytes()
            }
            "meminfo" => match s.system() {
                // A fixed 4 GiB total: the browser does not say how much
                // the machine has. In use: what the processes have mapped
                // and accessible, summed.
                // Shmem: what the kernel's file system holds in memory, as
                // Linux counts tmpfs's pages there.
                Some(sys) => {
                    let free = (4u64 << 30).saturating_sub(sys.rss) >> 10;
                    let shmem = super::tmpfs::TMPFS_BYTES.load(core::sync::atomic::Ordering::Relaxed) >> 10;
                    format!(
                        "MemTotal:        4194304 kB\nMemFree:        {free:8} kB\nMemAvailable:   {free:8} kB\n\
                         Buffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\n\
                         SwapFree:              0 kB\nShmem:          {shmem:8} kB\n"
                    )
                    .into_bytes()
                }
                None => format!(
                    "MemTotal:        4194304 kB\nMemFree:         2097152 kB\nMemAvailable:    3145728 kB\n\
                     Buffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\n\
                     SwapFree:              0 kB\nShmem:          {:8} kB\n",
                    super::tmpfs::TMPFS_BYTES.load(core::sync::atomic::Ordering::Relaxed) >> 10
                )
                .into_bytes(),
            },
            "cpuinfo" if gex_abi::X86 => crate::cpus::proc_cpuinfo(crate::x86::CPUINFO).into_bytes(),
            "cpuinfo" => crate::cpus::proc_cpuinfo(concat!(
                "processor\t: 0\n",
                "BogoMIPS\t: 100.00\n",
                "Features\t: fp asimd aes pmull sha1 sha2 crc32 atomics cpuid\n",
                "CPU implementer\t: 0x41\n",
                "CPU architecture: 8\n",
                "CPU variant\t: 0x0\n",
                "CPU part\t: 0xd08\n",
                "CPU revision\t: 3\n\n",
            ))
            .into_bytes(),
            "version" => format!("Linux version {} (gex@puter) #1 SMP\n", crate::syscalls::KERNEL_RELEASE).into_bytes(),
            p if p.strip_prefix("net/xt_quota/").is_some_and(|n| crate::xtables::quota_get(n).is_some()) => format!("{}\n", crate::xtables::quota_get(&p["net/xt_quota/".len()..]).unwrap_or(0)).into_bytes(),
            // The kernel's configuration (`CONFIG_IKCONFIG_PROC`), gzipped:
            // Android reads it (`Debug.isVmapStack`, from ActivityManager's
            // memory report) and aborts where it cannot be fetched.
            "config.gz" if gex_abi::X86 => gzip_stored(KERNEL_CONFIG.replace("CONFIG_ARM64=y", "CONFIG_X86_64=y").as_bytes()),
            "config.gz" => gzip_stored(KERNEL_CONFIG.as_bytes()),
            "uptime" => match s.system() {
                Some(sys) => uptime_text(&sys, crate::cpus::count() as u64).into_bytes(),
                None => b"1000.00 1000.00\n".to_vec(),
            },
            // One cpu line per processor (`crate::cpus`). Boehm's GC counts
            // the cpu lines to size its markers, and glibc's get_nprocs falls
            // back to them when there is no sysfs.
            "stat" => match s.system() {
                Some(sys) => stat_text(&sys, crate::cpus::count() as u64, s.wall_secs()).into_bytes(),
                None => crate::cpus::proc_stat().into_bytes(),
            },
            "filesystems" => b"nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tdevtmpfs\nnodev\tbinder\nnodev\tselinuxfs\nnodev\ttracefs\n\text4\n".to_vec(),
            // What the kernel was started with: nothing, unless the host
            // says (Android reads its `androidboot.` settings from these).
            "cmdline" => format!("{}\n", KERNEL_CMDLINE.get().map_or("", String::as_str)).into_bytes(),
            "bootconfig" => BOOTCONFIG.get()?.clone().into_bytes(),
            "sys/kernel/osrelease" => format!("{}\n", crate::syscalls::KERNEL_RELEASE).into_bytes(),
            "sys/kernel/pid_max" => b"32768\n".to_vec(),
            // The pool's size and fill, which are both 256 since Linux 5.18.
            // (`boot_id` and `uuid` are handled fallibly in `open` and `metadata`.)
            "sys/kernel/random/entropy_avail" | "sys/kernel/random/poolsize" => b"256\n".to_vec(),
            // What a socket's buffers start as and the most a process may
            // ask for without privilege (crate::netlink keeps to them).
            p if crate::netconf::mode(p).is_some() => crate::netconf::read(p).and_then(|r| r.ok()).unwrap_or_default(),
            p if p.strip_prefix("sys/net/core/").is_some_and(|n| crate::netlink::sysctl::get(n).is_some()) => format!("{}\n", crate::netlink::sysctl::get(&p["sys/net/core/".len()..]).unwrap()).into_bytes(),
            // glibc and musl both consult this before using large mappings.
            "sys/vm/mmap_rnd_bits" => format!("{}\n", mmap_rnd_bits::get()).into_bytes(),
            p if Pressure::at(p) => Pressure::text(p == "pressure/irq").as_bytes().to_vec(),
            "cgroups" => crate::cgroup1::proc_cgroups(),
            // The limit `F_SETPIPE_SZ` holds an unprivileged caller to.
            "sys/fs/nr_open" => format!("{}\n", crate::file::NR_OPEN).into_bytes(),
            "sys/fs/pipe-max-size" => format!("{}\n", crate::pipe::PIPE_MAX_SIZE).into_bytes(),
            _ => return None,
        })
    }
}

impl FileSystem for ProcFs {
    fn fs_type(&self) -> &'static str {
        "proc"
    }

    /// `/proc/kmsg` keeps its mode (`proc_notify_change`); the rest accept
    /// it and keep nothing, as before.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), Errno> {
        if self.canonical(path).map(|(p, _)| p).as_deref() == Ok("kmsg") {
            super::kmsg::proc_attrs().lock().unwrap_or_else(|e| e.into_inner()).0 = mode & 0o7777;
        }
        Ok(())
    }

    /// And its owner.
    fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        if self.canonical(path).map(|(p, _)| p).as_deref() == Ok("kmsg") {
            let mut a = super::kmsg::proc_attrs().lock().unwrap_or_else(|e| e.into_inner());
            a.1 = uid.unwrap_or(a.1);
            a.2 = gid.unwrap_or(a.2);
            return Ok(());
        }
        self.metadata_nofollow(path).map(|_| ())
    }

    /// One number: each process has a view of its own of the one proc
    /// that is mounted, at `/proc`. (On Linux every mount of proc is a
    /// filesystem of its own, with its own number; no second one can be
    /// mounted here.)
    fn dev(&self) -> u64 {
        super::anon_dev(super::DevKey::Kind("proc"))
    }
    fn open(&self, path: &str, flags: u64, _mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        // A directory opens for reading only.
        if super::writes(flags) && self.metadata(path).is_ok_and(|md| md.file_type == FileType::Directory) {
            return Err(Errno::EISDIR);
        }
        let (path, tid) = self.canonical(path)?;
        // A task of this process renamed (`CommFile`): only its own tasks'
        // names are this process's to write, as on Linux without ptrace.
        if path == "self/comm" && super::writes(flags) {
            let data = self.generate(&path, tid).unwrap_or_default();
            let tid = if tid != 0 { tid } else { self.source.pid() };
            return Ok(Arc::new(CommFile { file: Generated { data }, source: Arc::clone(&self.source), tid }));
        }
        if path == "self/mountinfo" {
            // The count before the table: a change after it is one this
            // reader has not seen.
            let (seen, _) = self.source.mount_changes();
            let data = mountinfo(&self.source.mount_table()).into_bytes();
            return Ok(Arc::new(MountInfo {
                file: Generated { data },
                source: Arc::clone(&self.source),
                seen: AtomicU64::new(seen),
            }));
        }
        if let Some((who, name)) = self.attr_of(&path) {
            if name.is_empty() {
                let mut out = base_entries();
                out.extend(procattr::NAMES.iter().map(|n| DirEntry { name: n.to_string(), file_type: FileType::Regular, ino: 1 }));
                return Ok(Arc::new(GenDir { entries: out }));
            }
            let which = procattr::which(name).ok_or(Errno::ENOENT)?;
            if super::writes(flags) {
                // Who writes it is the kernel's to know from now.
                crate::signalfd::note_running();
            }
            return Ok(Arc::new(Attr { source: Arc::clone(&self.source), who, which }));
        }
        // A setting that can be set: the socket buffers' limits, the
        // address space's randomness.
        if let Some(which) = Setting::at(&path) {
            return Ok(Arc::new(Sysctl { which }));
        }
        if Pressure::at(&path) {
            return Ok(Arc::new(Pressure::new(path == "pressure/irq")));
        }
        if path == "self/oom_score_adj" && self.source.oom_score_adj().is_some() {
            return Ok(Arc::new(OomScoreAdj { source: Arc::clone(&self.source), pid: None }));
        }
        // The kernel's log, read once (`super::kmsg::ProcKmsg`): who may
        // is its mode's to say.
        if path == "kmsg" {
            let md = super::kmsg::proc_metadata();
            if let Some((uid, gid)) = super::Maker::current().filter(|&(u, _)| u != 0) {
                let (ou, og) = md.owner.unwrap_or((0, 0));
                let bits = if uid == ou { md.mode >> 6 } else if gid == og { md.mode >> 3 } else { md.mode } & 7;
                let acc = flags & crate::fs::oflags::ACCMODE;
                if (acc != crate::fs::oflags::O_WRONLY && bits & 4 == 0) || (acc != crate::fs::oflags::O_RDONLY && bits & 2 == 0) {
                    return Err(Errno::EACCES);
                }
            }
            return Ok(Arc::new(super::kmsg::ProcKmsg));
        }
        if path == "sys/kernel/random/boot_id" {
            let data = format!("{}\n", uuid_text(boot_id()?)).into_bytes();
            return Ok(Arc::new(Generated { data }));
        }
        if path == "sys/kernel/random/uuid" {
            let data = format!("{}\n", uuid_text(random_uuid()?)).into_bytes();
            return Ok(Arc::new(Generated { data }));
        }
        if let Some(data) = self.generate(&path, tid) {
            return Ok(Arc::new(Generated { data }));
        }
        if let Some((e, rest)) = self.other(&path) {
            if matches!(rest.as_str(), "maps" | "environ") && !self.may_read_mm(&e) {
                return Err(Errno::EACCES);
            }
            if rest == "oom_score_adj" && self.source.oom_score_adj_of(e.pid).is_some() {
                // Mode 0644, the process's (root's while it is not
                // dumpable): a write is its owner's, or one who may pass
                // over a file's mode (`CAP_DAC_OVERRIDE`).
                if super::writes(flags) && !self.may_write_owned(&e) {
                    return Err(Errno::EACCES);
                }
                return Ok(Arc::new(OomScoreAdj { source: Arc::clone(&self.source), pid: Some(e.pid) }));
            }
            if let Some(data) = self.generate_other(&e, &rest, tid) {
                return Ok(Arc::new(Generated { data }));
            }
            let mut out = base_entries();
            let names: &[&str] = match rest.as_str() {
                "" => &["stat", "status", "statm", "cmdline", "comm", "environ", "maps", "task", "attr", "cgroup", "oom_score_adj"],
                "task" => {
                    for t in e.tasks() {
                        out.push(DirEntry { name: t.to_string(), file_type: FileType::Directory, ino: 1 });
                    }
                    &[]
                }
                _ => return Err(Errno::ENOENT),
            };
            for name in names {
                let file_type = if matches!(*name, "task" | "attr") { FileType::Directory } else { FileType::Regular };
                out.push(DirEntry { name: name.to_string(), file_type, ino: 1 });
            }
            return Ok(Arc::new(GenDir { entries: out }));
        }
        if path == "self/task" {
            let mut out = base_entries();
            for t in self.tasks_of("self") {
                out.push(DirEntry { name: t.to_string(), file_type: FileType::Directory, ino: 1 });
            }
            return Ok(Arc::new(GenDir { entries: out }));
        }
        let entries = match path.as_str() {
            "" => {
                // Every process, as Linux lists them: what `ps` and `htop`
                // scan for. This one too, under its number as well as `self`.
                let mut out = base_entries();
                let mut pids: Vec<i32> = self.source.others().iter().map(|e| e.pid).collect();
                if !pids.contains(&self.source.pid()) {
                    pids.push(self.source.pid());
                }
                pids.sort_unstable();
                for pid in pids {
                    out.push(DirEntry { name: pid.to_string(), file_type: FileType::Directory, ino: 1 });
                }
                for name in ["self", "meminfo", "cpuinfo", "version", "config.gz", "uptime", "stat", "loadavg", "mounts", "net", "sys", "pressure", "cmdline", "filesystems", "cgroups", "kmsg"].into_iter().chain(BOOTCONFIG.get().map(|_| "bootconfig")) {
                    let file_type = match name {
                        "self" => FileType::Symlink,
                        "sys" | "pressure" => FileType::Directory,
                        _ => FileType::Regular,
                    };
                    out.push(DirEntry { name: name.to_string(), file_type, ino: 1 });
                }
                return Ok(Arc::new(GenDir { entries: out }));
            }
            "self" => vec![
                "maps", "cmdline", "environ", "auxv", "stat", "status", "statm", "comm", "exe", "cwd", "fd",
                "fdinfo", "task", "mountinfo", "mounts", "attr", "oom_score_adj", "cgroup", "limits",
            ],
            "self/fd" => {
                let mut out = base_entries();
                for (fd, _) in self.source.fds() {
                    out.push(DirEntry {
                        name: fd.to_string(),
                        file_type: FileType::Symlink,
                        ino: 1,
                    });
                }
                return Ok(Arc::new(GenDir { entries: out }));
            }
            "self/fdinfo" => {
                let mut out = base_entries();
                for (fd, _) in self.source.fds() {
                    out.push(DirEntry { name: fd.to_string(), file_type: FileType::Regular, ino: 1 });
                }
                return Ok(Arc::new(GenDir { entries: out }));
            }
            "self/ns" if self.source.mount_ns_id().is_some() => {
                let mut out = base_entries();
                out.push(DirEntry { name: "mnt".to_string(), file_type: FileType::Symlink, ino: 1 });
                return Ok(Arc::new(GenDir { entries: out }));
            }
            "sys" => vec!["fs", "kernel", "net", "vm"],
            "net" => vec!["xt_quota"],
            "net/xt_quota" => {
                let mut out = base_entries();
                for name in crate::xtables::quota_names() {
                    out.push(DirEntry { name, file_type: FileType::Regular, ino: 1 });
                }
                return Ok(Arc::new(GenDir { entries: out }));
            }
            "sys/net" => vec!["core", "ipv4", "ipv6"],
            p if crate::netconf::is_dir(p) => {
                let mut out = base_entries();
                for (name, dir) in crate::netconf::list(p).unwrap_or_default() {
                    out.push(DirEntry { name, file_type: if dir { FileType::Directory } else { FileType::Regular }, ino: 1 });
                }
                return Ok(Arc::new(GenDir { entries: out }));
            }
            "sys/net/core" => vec!["bpf_jit_enable", "bpf_jit_kallsyms", "rmem_default", "rmem_max", "wmem_default", "wmem_max"],
            "sys/fs" => vec!["nr_open", "pipe-max-size"],
            "sys/kernel" => vec!["kptr_restrict", "osrelease", "pid_max", "random", "unprivileged_bpf_disabled"],
            "sys/kernel/random" => vec!["boot_id", "entropy_avail", "poolsize", "uuid"],
            "sys/vm" => vec!["mmap_rnd_bits", "overcommit_memory"],
            "pressure" => vec!["cpu", "io", "irq", "memory"],
            _ => return Err(Errno::ENOENT),
        };
        // `sys` holds directories, the directories under it files (and
        // `sys/kernel` one directory more).
        let file_type = if path == "sys" { FileType::Directory } else { FileType::Regular };
        let is_dir = |name: &str| (path == "self" && name == "attr") || (path == "sys/kernel" && name == "random") || (path == "sys/net" && matches!(name, "core" | "ipv4" | "ipv6"));
        let mut out = base_entries();
        for name in entries {
            out.push(DirEntry {
                name: name.to_string(),
                file_type: if is_dir(name) { FileType::Directory } else { file_type },
                ino: 1,
            });
        }
        Ok(Arc::new(GenDir { entries: out }))
    }

    fn metadata(&self, path: &str) -> Result<Metadata, Errno> {
        let (path, tid) = self.canonical(path)?;
        if path == "kmsg" {
            return Ok(super::kmsg::proc_metadata());
        }
        if let Some((_, name)) = self.attr_of(&path) {
            if name.is_empty() {
                return Ok(Metadata { mode: 0o555, ..Metadata::dir() });
            }
            let which = procattr::which(name).ok_or(Errno::ENOENT)?;
            return Ok(attr_metadata(which));
        }
        if matches!(path.as_str(), "sys/kernel/random/boot_id" | "sys/kernel/random/uuid") {
            return Ok(Metadata {
                file_type: FileType::Regular,
                size: 0,
                mode: 0o444,
                ino: 1,
                mtime: 0,
                nlink: 1,
                rdev: 0,
                dev: 0,
                times: Default::default(),
                owner: None,
            });
        }
        if self.generate(&path, tid).is_some() {
            // The settings that can be set say so.
            let settable = Setting::at(&path);
            return Ok(Metadata {
                file_type: FileType::Regular,
                size: 0,
                // (a task's name is its process's to write: `CommFile`)
                mode: settable.map_or(if path == "self/oom_score_adj" || path == "self/comm" { 0o644 } else if Pressure::at(&path) { 0o666 } else { 0o444 }, |s| s.mode()),
                ino: 1,
                mtime: 0,
                nlink: 1,
                rdev: 0,
                dev: 0,
                times: Default::default(),
                owner: None,
            });
        }
        if let Some((e, rest)) = self.other(&path) {
            return match rest.as_str() {
                "" | "task" => Ok(Metadata::dir()),
                "oom_score_adj" if self.source.oom_score_adj_of(e.pid).is_some() => {
                    let id = |i: usize| e.creds.get(i * 4..i * 4 + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
                    let owner = if e.undumpable { (0, 0) } else { (id(1), id(4)) };
                    Ok(Metadata { mode: 0o644, owner: Some(owner), ..Generated { data: Vec::new() }.metadata()? })
                }
                r if self.generate_other(&e, r, tid).is_some() => Ok(Metadata {
                    file_type: FileType::Regular,
                    size: 0,
                    mode: 0o444,
                    ino: 1,
                    mtime: 0,
                    nlink: 1,
                    rdev: 0,
                    dev: 0,
                    times: Default::default(),
                    owner: None,
                }),
                _ => Err(Errno::ENOENT),
            };
        }
        match path.as_str() {
            "" | "self" | "self/fd" | "self/fdinfo" | "self/task" | "sys" | "sys/fs" | "sys/kernel" | "sys/kernel/random" | "sys/net" | "sys/net/core" | "sys/vm" | "pressure" | "net" | "net/xt_quota" => Ok(Metadata::dir()),
            p if crate::netconf::is_dir(p) => Ok(Metadata::dir()),
            "self/ns" if self.source.mount_ns_id().is_some() => Ok(Metadata { mode: 0o511, ..Metadata::dir() }),
            "self/exe" | "self/cwd" | "self/ns/mnt" => Ok(Metadata {
                file_type: FileType::Symlink,
                size: 0,
                mode: 0o777,
                ino: 1,
                mtime: 0,
                nlink: 1,
                rdev: 0,
                dev: 0,
                times: Default::default(),
                owner: None,
            }),
            _ => Err(Errno::ENOENT),
        }
    }

    fn read_link(&self, path: &str) -> Result<String, Errno> {
        // `/proc/self` is a link to the caller's own directory, by name
        // (fs/proc/self.c). Paths through it are resolved here all the same.
        if path.trim_matches('/') == "self" {
            return Ok(self.source.pid().to_string());
        }
        let (path, _) = self.canonical(path)?;
        match path.as_str() {
            "self/exe" => Ok(self.source.exe()),
            "self/ns/mnt" => self.source.mount_ns_id().map(|n| format!("mnt:[{n}]")).ok_or(Errno::ENOENT),
            "self/cwd" => Ok(self.source.cwd()),
            other => {
                if let Some(n) = other.strip_prefix("self/fd/") {
                    let fd: i32 = n.parse().map_err(|_| Errno::ENOENT)?;
                    return self.source.fd_link(fd).ok_or(Errno::ENOENT);
                }
                self.metadata(other)?;
                Err(Errno::EINVAL)
            }
        }
    }
}

/// The kernel's command line (`/proc/cmdline`) and boot configuration
/// (`/proc/bootconfig`, there only when one was given), as the host that
/// starts this kernel says they are.
static KERNEL_CMDLINE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static BOOTCONFIG: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Say what `/proc/cmdline` reads (without its newline). The first call
/// wins: a kernel is started once.
pub fn set_kernel_cmdline(line: String) {
    let _ = KERNEL_CMDLINE.set(line);
}

/// Say what `/proc/bootconfig` reads: `key = "value"` lines, as Linux
/// prints the boot configuration it was given.
pub fn set_bootconfig(text: String) {
    let _ = BOOTCONFIG.set(text);
}

/// A random UUID as the kernel makes one (`generate_random_uuid`):
/// sixteen random bytes, marked version 4 of the DCE variant.
fn random_uuid() -> Result<[u8; 16], Errno> {
    let mut id = [0u8; 16];
    super::devfs::try_fill_random(&mut id)?;
    id[6] = id[6] & 0x0f | 0x40;
    id[8] = id[8] & 0x3f | 0x80;
    Ok(id)
}

static BOOT_ID: std::sync::Mutex<Option<[u8; 16]>> = std::sync::Mutex::new(None);

/// `/proc/sys/kernel/random/boot_id`: one id for as long as the kernel
/// runs, made when first asked for. It is this kernel's: natively that is
/// every process's, as it has to be; a host whose processes are each a
/// kernel of their own (the page's) would give each its own, and has to
/// hand one down instead before anything there compares them.
fn boot_id() -> Result<[u8; 16], Errno> {
    let mut guard = BOOT_ID.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(id) = *guard {
        return Ok(id);
    }
    let id = random_uuid()?;
    *guard = Some(id);
    Ok(id)
}

/// An id as `%pU` prints it: 8-4-4-4-12 hex digits.
fn uuid_text(id: [u8; 16]) -> String {
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("{}-{}-{}-{}-{}", hex(&id[..4]), hex(&id[4..6]), hex(&id[6..8]), hex(&id[8..10]), hex(&id[10..]))
}

fn attr_metadata(which: usize) -> Metadata {
    Metadata { file_type: FileType::Regular, size: 0, mode: procattr::mode(which), ino: 1, mtime: 0, nlink: 1, rdev: 0, dev: 0, times: Default::default(), owner: None }
}

/// A file of a process's `attr`, open: its SELinux context, or one it has
/// asked for ([`crate::selinux::procattr`]). It reads what is so when it
/// is read, and only the process itself writes it.
struct Attr {
    source: Arc<dyn ProcSource>,
    /// Another process's, by its pid; `None` for the source's own.
    who: Option<i32>,
    which: usize,
}

impl std::fmt::Debug for Attr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "proc attr/{}", procattr::NAMES[self.which])
    }
}

impl FileHandle for Attr {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> SysResult {
        let ids = match self.who {
            None => self.source.attr_ids(),
            Some(pid) => self.source.others().into_iter().find(|e| e.pid == pid).and_then(|e| crate::syscalls::Creds::sec_of_saved(&e.creds)),
        }
        .ok_or(Errno::ESRCH)?;
        let server = crate::selinux::kernel_server();
        let all = procattr::read(&server.lock().unwrap_or_else(|e| e.into_inner()), ids[self.which])?;
        let from = offset.min(all.len() as u64) as usize;
        let n = buf.len().min(all.len() - from);
        buf[..n].copy_from_slice(&all[from..from + n]);
        Ok(n as u64)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> SysResult {
        // A task writes only its own, and from the file's start.
        if self.who.is_some() {
            return Err(Errno::EPERM);
        }
        let mac_admin = self.source.attr_writer()?;
        if offset != 0 {
            return Err(Errno::EINVAL);
        }
        let buf = &buf[..buf.len().min(4096)];
        let server = crate::selinux::kernel_server();
        let (sid, n) = {
            let mut s = server.lock().unwrap_or_else(|e| e.into_inner());
            procattr::written(&mut s, self.which, buf, mac_admin)?
        };
        self.source.set_attr_id(self.which, sid);
        Ok(n)
    }
    fn write_keeps_position(&self) -> bool {
        true
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(attr_metadata(self.which))
    }
}

fn base_entries() -> Vec<DirEntry> {
    vec![
        DirEntry {
            name: ".".into(),
            file_type: FileType::Directory,
            ino: 1,
        },
        DirEntry {
            name: "..".into(),
            file_type: FileType::Directory,
            ino: 1,
        },
    ]
}

#[cfg(test)]
mod tests {
    /// A named quota2 quota's file, /proc/net/xt_quota/<name>: what is left,
    /// as a number and a newline; a write sets it (netd writes its alert
    /// quota so); a name no rule made has no file.
    #[test]
    fn a_named_quota_has_its_file() {
        use super::{FileHandle, Setting, Sysctl};
        crate::xtables::quota_make("gexQuotaTest", 2_097_152);
        let which = Setting::at("net/xt_quota/gexQuotaTest").expect("its file");
        assert_eq!(which, Setting::XtQuota("gexQuotaTest".into()));
        let f = Sysctl { which };
        let mut buf = [0u8; 32];
        let n = f.read_at(0, &mut buf).unwrap() as usize;
        assert_eq!(&buf[..n], b"2097152\n");
        assert_eq!(f.write_at(0, b"1000\n").unwrap(), 5);
        assert_eq!(crate::xtables::quota_get("gexQuotaTest"), Some(1000));
        assert_eq!(Setting::at("net/xt_quota/noSuchQuota"), None);
        assert_eq!(f.metadata().unwrap().mode & 0o777, 0o644);
    }

    /// `vm.overcommit_memory`: 0 to start, 0 to 2 taken, anything else
    /// `EINVAL` and the value kept.
    #[test]
    fn overcommit_takes_its_three_policies() {
        assert_eq!(super::Setting::at("sys/vm/overcommit_memory"), Some(super::Setting::Overcommit));
        assert_eq!(super::overcommit::set(3), Err(Errno::EINVAL));
        assert_eq!(super::overcommit::set(-1), Err(Errno::EINVAL));
        super::overcommit::set(1).unwrap();
        assert_eq!(super::overcommit::get(), 1);
        super::overcommit::set(0).unwrap();
    }

    use super::*;

    struct Fake;
    impl ProcSource for Fake {
        fn pid(&self) -> i32 {
            42
        }
        fn maps(&self) -> String {
            "00400000-00401000 r-xp 00000000 00:00 0 [image]\n".into()
        }
        fn cmdline(&self) -> Vec<u8> {
            b"/bin/prog\0arg\0".to_vec()
        }
        fn environ(&self) -> Vec<u8> {
            b"PATH=/bin\0".to_vec()
        }
        fn auxv(&self) -> Vec<u8> {
            vec![0; 16]
        }
        fn exe(&self) -> String {
            "/bin/prog".into()
        }
        fn cwd(&self) -> String {
            "/tmp".into()
        }
        fn fds(&self) -> Vec<(i32, String)> {
            vec![(0, "/dev/tty".into()), (3, "/tmp/x".into())]
        }
        fn stat(&self, tid: i32, threads: usize, _task: Option<&TaskUsage>) -> String {
            stat_line(tid, "prog", 'R', 7, 42, 1, None, threads, &Usage::default(), Default::default())
        }
        fn status(&self, tid: i32, threads: usize, _task: Option<&TaskUsage>) -> String {
            status_text(tid, 42, "prog", 'R', 7, threads, &[], &Usage::default(), None)
        }
        fn task_owner(&self, id: i32) -> Option<i32> {
            self.others().into_iter().find(|e| e.tasks().contains(&id)).map(|e| e.pid)
        }
        fn others(&self) -> Vec<crate::proc::ProcEntry> {
            let e = |pid, ppid, info: &[u8], tids: &[i32]| crate::proc::ProcEntry {
                pid,
                ppid,
                pgid: pid,
                sid: 1,
                zombie: false,
                stopped: false, undumpable: false,
                info: info.to_vec(),
                tids: tids.to_vec(),
                creds: crate::syscalls::Creds::new(0, 0).save(),
                usage: Usage::default(),
                task_usage: Vec::new(),
            };
            let mut io = [0u8; 16];
            io[..2].copy_from_slice(b"io");
            let mut xterm = e(7, 1, b"xterm\nxterm\0-e\0bash\0", &[8, 9]);
            xterm.usage.cpu_ns = 4_000_000_000;
            xterm.task_usage = vec![TaskUsage::default(), TaskUsage { cpu_ns: 2_500_000_000, name: io, sched: 0 }, TaskUsage { cpu_ns: 1_500_000_000, name: [0; 16], sched: 0 }];
            vec![e(1, 0, b"bash\n/bin/bash\0/etc/session\0", &[]), xterm, e(42, 7, b"prog\n", &[43])]
        }
    }

    /// A source whose writes of a task's name are kept, for the comm test.
    struct Named(std::sync::Mutex<Vec<(i32, Vec<u8>)>>);
    impl ProcSource for Named {
        fn pid(&self) -> i32 {
            42
        }
        fn maps(&self) -> String {
            String::new()
        }
        fn auxv(&self) -> Vec<u8> {
            Vec::new()
        }
        fn cmdline(&self) -> Vec<u8> {
            Vec::new()
        }
        fn environ(&self) -> Vec<u8> {
            Vec::new()
        }
        fn exe(&self) -> String {
            "/bin/prog".into()
        }
        fn cwd(&self) -> String {
            "/".into()
        }
        fn fds(&self) -> Vec<(i32, String)> {
            Vec::new()
        }
        fn stat(&self, tid: i32, threads: usize, _task: Option<&TaskUsage>) -> String {
            stat_line(tid, "prog", 'R', 1, 42, 1, None, threads, &Usage::default(), crate::sched::Sched::from_word(0))
        }
        fn status(&self, tid: i32, threads: usize, _task: Option<&TaskUsage>) -> String {
            status_text(tid, 42, "prog", 'R', 1, threads, &[], &Usage::default(), None)
        }
        fn task_owner(&self, id: i32) -> Option<i32> {
            (id == 43).then_some(42)
        }
        fn others(&self) -> Vec<crate::proc::ProcEntry> {
            vec![crate::proc::ProcEntry {
                pid: 42,
                ppid: 1,
                pgid: 42,
                sid: 1,
                zombie: false,
                info: b"prog\n".to_vec(),
                tids: vec![43],
                creds: Vec::new(),
                usage: Usage::default(),
                task_usage: Vec::new(),
                stopped: false, undumpable: false,
            }]
        }
        fn set_task_name(&self, tid: i32, name: &[u8]) -> bool {
            self.0.lock().unwrap().push((tid, name.to_vec()));
            true
        }
    }

    #[test]
    fn a_write_of_comm_names_the_task() {
        let src = Arc::new(Named(std::sync::Mutex::new(Vec::new())));
        let f = ProcFs::new(src.clone());
        const O_WRONLY: u64 = 1;
        // what Wine's set_native_thread_name writes: a thread of its own process
        f.open("42/task/43/comm", O_WRONLY, 0).unwrap().write_at(0, b"Socket Thread").unwrap();
        // the process's own, through self; and a name past 15 bytes cut there
        f.open("self/comm", O_WRONLY, 0).unwrap().write_at(0, b"a name longer than fifteen").unwrap();
        assert_eq!(*src.0.lock().unwrap(), vec![(43, b"Socket Thread".to_vec()), (42, b"a name longer t".to_vec())]);
        assert_eq!(f.metadata("self/comm").unwrap().mode, 0o644);
        // still read-only where it is not ours to write
        assert!(f.open("self/stat", O_WRONLY, 0).unwrap().write_at(0, b"x").is_err());
    }

    fn read(f: &ProcFs, path: &str) -> String {
        let h = f.open(path, 0, 0).unwrap();
        let mut buf = [0u8; 4096];
        let n = h.read_at(0, &mut buf).unwrap() as usize;
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[test]
    fn the_root_lists_every_process() {
        let names: Vec<String> = fs().open("", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        for pid in ["1", "7", "42", "self", "loadavg"] {
            assert!(names.iter().any(|n| n == pid), "{pid} missing from {names:?}");
        }
    }

    /// With nothing said by the host: the kernel's command line is an
    /// empty line, as a kernel started with none has it, and there is no
    /// boot configuration.
    #[test]
    fn a_kernel_started_with_nothing_has_an_empty_command_line() {
        let f = fs();
        assert_eq!(read(&f, "cmdline"), "\n");
        assert_eq!(f.open("bootconfig", 0, 0).err(), Some(Errno::ENOENT));
        let names: Vec<String> = f.open("", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"cmdline".to_string()) && names.contains(&"filesystems".to_string()) && !names.contains(&"bootconfig".to_string()));
    }

    /// The kernel's random ids: `boot_id` the same for as long as the
    /// kernel runs, `uuid` new at every read, each a version 4 UUID in
    /// 36 characters and a newline (libbinder dies of a `boot_id` of any
    /// other length).
    #[test]
    fn the_boot_has_an_id_and_every_read_a_new_one() {
        let _boot_lock = BOOT_ID_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let f = fs();
        let boot = read(&f, "sys/kernel/random/boot_id");
        assert_eq!(boot, read(&f, "sys/kernel/random/boot_id"));
        let one = read(&f, "sys/kernel/random/uuid");
        assert_ne!(one, read(&f, "sys/kernel/random/uuid"));
        for id in [&boot, &one] {
            let b = id.as_bytes();
            assert_eq!((b.len(), b[36], b[14]), (37, b'\n', b'4'), "{id}");
            assert!(matches!(b[19], b'8' | b'9' | b'a' | b'b'), "{id}");
            assert!(b[..36].iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() && !c.is_ascii_uppercase() }), "{id}");
        }
        assert_eq!((read(&f, "sys/kernel/random/entropy_avail"), read(&f, "sys/kernel/random/poolsize")), ("256\n".to_string(), "256\n".to_string()));
        let names: Vec<(String, FileType)> = f.open("sys/kernel", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| (e.name, e.file_type)).collect();
        assert!(names.contains(&("random".to_string(), FileType::Directory)) && names.contains(&("osrelease".to_string(), FileType::Regular)));
        assert_eq!(f.metadata("sys/kernel/random").unwrap().file_type, FileType::Directory);
        assert_eq!(f.open("sys/kernel/random", 0, 0).unwrap().read_dir().unwrap().len(), 6);
    }

    static BOOT_ID_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn random_proc_files_propagate_eio_and_boot_id_retries() {
        let _entropy_lock = crate::entropy::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _boot_lock = BOOT_ID_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        fn failing(_buf: &mut [u8]) -> bool {
            false
        }
        fn fixed_host(buf: &mut [u8]) -> bool {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(11).wrapping_add(3);
            }
            true
        }
        let prev_boot = BOOT_ID.lock().unwrap_or_else(|e| e.into_inner()).take();
        struct Reset(Option<[u8; 16]>);
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::vfs::devfs::set_test_host_random(None);
                *BOOT_ID.lock().unwrap_or_else(|e| e.into_inner()) = self.0;
            }
        }
        let _reset = Reset(prev_boot);

        let f = fs();
        // `generate` must not return a silent empty vector for boot_id/uuid,
        // while `metadata` still reports them as regular 0444 files.
        assert!(f.generate("sys/kernel/random/uuid", 0).is_none());
        assert!(f.generate("sys/kernel/random/boot_id", 0).is_none());
        assert_eq!(f.metadata("sys/kernel/random/uuid").unwrap().file_type, FileType::Regular);
        assert_eq!(f.metadata("sys/kernel/random/boot_id").unwrap().file_type, FileType::Regular);

        // Host CSPRNG failure returns EIO and does not cache a failed boot_id.
        crate::vfs::devfs::set_test_host_random(Some(failing));
        assert_eq!(f.open("sys/kernel/random/uuid", 0, 0).unwrap_err(), Errno::EIO);
        assert_eq!(f.open("sys/kernel/random/boot_id", 0, 0).unwrap_err(), Errno::EIO);
        assert!(BOOT_ID.lock().unwrap_or_else(|e| e.into_inner()).is_none());

        // Once the host CSPRNG recovers, both succeed and boot_id caches cleanly.
        crate::vfs::devfs::set_test_host_random(Some(fixed_host));
        let u = read(&f, "sys/kernel/random/uuid");
        let b1 = read(&f, "sys/kernel/random/boot_id");
        let b2 = read(&f, "sys/kernel/random/boot_id");
        assert_eq!(u.len(), 37);
        assert_eq!(b1.len(), 37);
        assert_eq!(b1, b2);
    }

    #[test]
    fn another_process_has_its_stat_and_cmdline() {
        let f = fs();
        let stat = read(&f, "7/stat");
        assert!(stat.starts_with("7 (xterm) S 1 7 1 "), "{stat}");
        // htop and procps parse by position after the ')': all 52 fields.
        assert_eq!(stat.split_whitespace().count(), 52, "{stat}");
        assert_eq!(read(&f, "7/cmdline"), "xterm\0-e\0bash\0");
        assert_eq!(read(&f, "1/comm"), "bash\n");
        assert!(read(&f, "1/status").contains("PPid:\t0\n"));
        // Its first thread's directory is the process's, with the first
        // thread's own time.
        assert_eq!(read(&f, "7/task/7/stat").replace(" 0 0 0 0 20 ", " 400 0 0 0 20 "), stat);
        let task: Vec<String> = f.open("7/task", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(task, [".", "..", "7", "8", "9"]);
        assert!(f.metadata("7").unwrap().file_type == FileType::Directory);
        assert_eq!(f.open("99/stat", 0, 0).err().map(|_| ()), Some(()));
    }

    #[test]
    fn this_process_keeps_its_own_view() {
        // Its own pid is `self`, served from its own state, not the table's.
        assert_eq!(read(&fs(), "42/cmdline"), "/bin/prog\0arg\0");
        assert_eq!(stat_line(1, "x", 'R', 0, 1, 1, None, 1, &Usage::default(), Default::default()).split_whitespace().count(), 52);
        // startstack is the 28th field.
        assert_eq!(stat_line_at(1, "x", 'R', 0, 1, 1, None, 1, &Usage::default(), 0x57f_f000, Default::default()).split_whitespace().nth(27), Some("92270592"));
        let f: Vec<String> = stat_line(5, "sh", 'S', 1, 5, 5, Some((3, 7)), 1, &Usage::default(), Default::default()).split_whitespace().map(String::from).collect();
        assert_eq!((f[6].as_str(), f[7].as_str()), ("34819", "7"), "tty_nr is 136:3, tpgid the foreground group");
        // priority and nice (18, 19), rt_priority and policy (40, 41), as
        // `do_task_stat` writes them: a real-time task's priority is
        // -1 - rt_priority, another's 20 + nice
        let rr = crate::sched::Sched { nice: -3, policy: 2, rt_priority: 5, reset_on_fork: false, ioprio: 0 };
        let f: Vec<String> = stat_line(5, "sh", 'S', 1, 5, 5, None, 1, &Usage::default(), rr).split_whitespace().map(String::from).collect();
        assert_eq!([&f[17], &f[18], &f[39], &f[40]], ["-6", "-3", "5", "2"]);
        let batch = crate::sched::Sched { nice: 7, policy: 3, rt_priority: 0, reset_on_fork: false, ioprio: 0 };
        let f: Vec<String> = stat_line(5, "sh", 'S', 1, 5, 5, None, 1, &Usage::default(), batch).split_whitespace().map(String::from).collect();
        assert_eq!([&f[17], &f[18], &f[39], &f[40]], ["27", "7", "0", "3"]);
    }

    #[test]
    fn the_times_and_sizes_are_the_processes_own() {
        let u = Usage { cpu_ns: 2_340_000_000, child_cpu_ns: 50_000_000, rss: 8 << 20, vsize: 64 << 20, start_ns: 12_000_000_000 };
        let f: Vec<String> = stat_line(9, "btop", 'R', 1, 9, 1, None, 2, &u, Default::default()).split_whitespace().map(String::from).collect();
        assert_eq!(f.len(), 52);
        // utime stime cutime cstime (14-17), starttime (22), vsize, rss (pages)
        assert_eq!(&f[13..17], ["234", "0", "5", "0"]);
        assert_eq!(&f[21..24], ["1200", "67108864", "2048"]);
        assert_eq!(statm_text(&u), "16384 2048 0 0 0 0 0\n");
        assert!(status_text(9, 9, "btop", 'R', 1, 2, &[], &u, None).contains("VmRSS:\t    8192 kB\n"));
    }

    #[test]
    fn the_system_is_its_clock_and_its_processes_time() {
        let sys = System { uptime_ns: 100_000_000_000, cpu_ns: 30_000_000_000, load: [125, 50, 3], rss: 1 << 30, procs: 12, last_pid: 77 };
        // two processors for 100 s, 30 s of them busy
        assert_eq!(uptime_text(&sys, 2), "100.00 170.00\n");
        let st = stat_text(&sys, 2, 1_700_000_100);
        let lines: Vec<&str> = st.lines().collect();
        assert_eq!(lines[0], "cpu  3000 0 0 17000 0 0 0 0 0 0");
        assert_eq!(lines[1], "cpu0 1500 0 0 8500 0 0 0 0 0 0");
        assert_eq!(lines[2], "cpu1 1500 0 0 8500 0 0 0 0 0 0");
        assert!(st.contains("btime 1700000000\n"), "{st}");
        assert_eq!(loadavg_text(&sys), "1.25 0.50 0.03 1/12 77\n");
    }

    #[test]
    fn each_thread_is_a_task() {
        let f = fs();
        let field = |s: String, i: usize| s.split_whitespace().nth(i).unwrap().to_string();
        // Another process's threads: each its own stat and status, all
        // counting the process's three.
        let t = read(&f, "7/task/9/stat");
        assert!(t.starts_with("9 (xterm) S 1 7 1 "), "{t}");
        assert_eq!(field(t, 19), "3");
        let st = read(&f, "7/task/8/status");
        assert!(st.contains("Tgid:\t7\n") && st.contains("Pid:\t8\n") && st.contains("Threads:\t3\n"), "{st}");
        assert!(read(&f, "7/status").contains("Pid:\t7\n"));
        // `/proc/<tid>` is the thread's, though `/proc` does not list it.
        assert!(read(&f, "8/status").contains("Pid:\t8\n"));
        let root: Vec<String> = f.open("", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        assert!(!root.contains(&"8".to_string()));
        // Not a thread of that process.
        assert_eq!(f.open("7/task/43/stat", 0, 0).err(), Some(Errno::ENOENT));
        assert_eq!(f.metadata("1/task/8").err(), Some(Errno::ENOENT));
        // This process's own, from its own state.
        let task: Vec<String> = f.open("self/task", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(task, [".", "..", "42", "43"]);
        assert_eq!(field(read(&f, "self/stat"), 19), "2");
        assert!(read(&f, "self/task/43/stat").starts_with("43 (prog) "));
        assert!(read(&f, "43/status").contains("Pid:\t43\n"));
        assert!(read(&f, "self/status").contains("Threads:\t2\n"));
        assert_eq!(read(&f, "self/task/43/cmdline"), "/bin/prog\0arg\0");
    }

    #[test]
    fn a_task_has_its_own_name_and_time() {
        let f = fs();
        let field = |s: &str, i: usize| s.split_whitespace().nth(i).unwrap().to_string();
        // the process: all of its time, its name
        let p = read(&f, "7/stat");
        assert_eq!((field(&p, 1), field(&p, 13)), ("(xterm)".into(), "400".into()));
        // a thread that named itself: its name and its time, in stat, comm
        // and status, and under /proc/<tid> as well
        let t = read(&f, "7/task/8/stat");
        assert_eq!((field(&t, 0), field(&t, 1), field(&t, 13)), ("8".into(), "(io)".into(), "250".into()));
        assert_eq!(read(&f, "7/task/8/comm"), "io\n");
        assert!(read(&f, "8/status").starts_with("Name:\tio\n"));
        // one that did not: the process's name, its own time
        let t = read(&f, "7/task/9/stat");
        assert_eq!((field(&t, 1), field(&t, 13)), ("(xterm)".into(), "150".into()));
        assert_eq!(read(&f, "7/task/9/comm"), "xterm\n");
    }

    fn fs() -> ProcFs {
        ProcFs::new(Arc::new(Fake))
    }

    #[test]
    fn maps_comes_from_live_state() {
        let f = fs().open("self/maps", 0, 0).unwrap();
        let mut buf = [0u8; 128];
        let n = f.read_at(0, &mut buf).unwrap() as usize;
        assert!(String::from_utf8_lossy(&buf[..n]).contains("[image]"));
    }

    #[test]
    fn numeric_pid_paths_alias_self() {
        let f = fs().open("42/cmdline", 0, 0).unwrap();
        let mut buf = [0u8; 32];
        let n = f.read_at(0, &mut buf).unwrap() as usize;
        assert_eq!(&buf[..n], b"/bin/prog\0arg\0");
    }

    #[test]
    fn exe_and_fd_links_resolve() {
        assert_eq!(fs().read_link("self/exe").unwrap(), "/bin/prog");
        assert_eq!(fs().read_link("self/fd/3").unwrap(), "/tmp/x");
        assert_eq!(fs().read_link("self/fd/9").err(), Some(Errno::ENOENT));
    }

    #[test]
    fn reads_resume_from_an_offset() {
        let f = fs().open("self/maps", 0, 0).unwrap();
        let mut buf = [0u8; 4];
        f.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"0040");
        f.read_at(4, &mut buf).unwrap();
        assert_eq!(&buf, b"0000");
    }
}

/// `/sys/devices/system/cpu`, for the processors `crate::cpus` reports: the
/// `online`, `possible` and `present` lists, and each `cpuN/topology` as one
/// package where every processor is a core of its own. glibc's `get_nprocs`
/// reads `online` first. Wine's `GetLogicalProcessorInformation` needs
/// `online` and reads the topology (it is `STATUS_NOT_IMPLEMENTED` without
/// them), and engines size their thread pools from that.
///
/// And `cpufreq`, as a virtual machine's kernel shows it (Linux's
/// `virtual-cpufreq`, which Android's VMs run): a policy a processor
/// (`cpufreq/policyN`, each `cpuN/cpufreq` a link to it) at one fixed
/// frequency, [`CPU_KHZ`], under the `performance` governor, since gex's
/// host says none. Android's CpuMonitorService reads it (`CpuInfoReader`),
/// and without it reported a WTF before DropBox was up, and each failed
/// DropBox lookup of the report was a WTF of its own, without end.
pub struct SysCpuFs;

/// The frequency each processor's policy reports, in kHz.
pub const CPU_KHZ: u64 = 2_000_000;

/// A policy's files, read-only here: a fixed frequency has nothing to set.
const POLICY_FILES: [&str; 10] = [
    "affected_cpus",
    "related_cpus",
    "cpuinfo_max_freq",
    "cpuinfo_min_freq",
    "scaling_cur_freq",
    "scaling_max_freq",
    "scaling_min_freq",
    "scaling_driver",
    "scaling_governor",
    "scaling_available_governors",
];

impl SysCpuFs {
    fn list(n: u32) -> String {
        if n == 1 { "0\n".into() } else { format!("0-{}\n", n - 1) }
    }

    /// The processor a `cpuN...` path names, and what follows it.
    fn cpu(path: &str) -> Option<(u32, &str)> {
        let rest = path.strip_prefix("cpu")?;
        let end = rest.find('/').unwrap_or(rest.len());
        let i: u32 = rest[..end].parse().ok()?;
        (i < crate::cpus::count()).then_some((i, &rest[end..]))
    }

    /// The processor a `cpufreq/policyN...` path names, and what follows.
    fn policy(path: &str) -> Option<(u32, &str)> {
        let rest = path.strip_prefix("cpufreq/policy")?;
        let end = rest.find('/').unwrap_or(rest.len());
        let i: u32 = rest[..end].parse().ok()?;
        (i < crate::cpus::count()).then_some((i, &rest[end..]))
    }

    fn generate(path: &str) -> Option<Vec<u8>> {
        let n = crate::cpus::count();
        if matches!(path, "online" | "possible" | "present") {
            return Some(Self::list(n).into_bytes());
        }
        if let Some((i, rest)) = Self::policy(path) {
            let file = rest.strip_prefix('/')?;
            return Some(
                match file {
                    "affected_cpus" | "related_cpus" => format!("{i}\n"),
                    "cpuinfo_max_freq" | "cpuinfo_min_freq" | "scaling_cur_freq" | "scaling_max_freq" | "scaling_min_freq" => format!("{CPU_KHZ}\n"),
                    "scaling_driver" => "virtual-cpufreq\n".to_string(),
                    "scaling_governor" | "scaling_available_governors" => "performance\n".to_string(),
                    _ => return None,
                }
                .into_bytes(),
            );
        }
        let (i, rest) = Self::cpu(path)?;
        let all = crate::cpus::mask();
        Some(
            match rest {
                "/online" => "1\n".to_string(),
                "/topology/physical_package_id" | "/topology/die_id" => "0\n".to_string(),
                "/topology/core_id" | "/topology/cluster_id" => format!("{i}\n"),
                "/topology/thread_siblings" | "/topology/core_cpus" => format!("{:x}\n", 1u64 << i),
                "/topology/thread_siblings_list" | "/topology/core_cpus_list" => format!("{i}\n"),
                "/topology/core_siblings" | "/topology/package_cpus" => format!("{all:x}\n"),
                "/topology/core_siblings_list" | "/topology/package_cpus_list" => Self::list(n),
                _ => return None,
            }
            .into_bytes(),
        )
    }

    fn dir(path: &str) -> Option<Vec<(String, FileType)>> {
        let f = |names: &[&str]| names.iter().map(|s| (s.to_string(), FileType::Regular)).collect::<Vec<_>>();
        if path.is_empty() {
            let mut v = f(&["online", "possible", "present"]);
            for i in 0..crate::cpus::count() {
                v.push((format!("cpu{i}"), FileType::Directory));
            }
            v.push(("cpufreq".into(), FileType::Directory));
            return Some(v);
        }
        if path == "cpufreq" {
            return Some((0..crate::cpus::count()).map(|i| (format!("policy{i}"), FileType::Directory)).collect());
        }
        if let Some((_, rest)) = Self::policy(path) {
            return rest.is_empty().then(|| f(&POLICY_FILES));
        }
        match Self::cpu(path)?.1 {
            "" => Some(vec![("online".into(), FileType::Regular), ("topology".into(), FileType::Directory), ("cpufreq".into(), FileType::Symlink)]),
            "/topology" => Some(f(&[
                "physical_package_id", "die_id", "core_id", "cluster_id", "thread_siblings",
                "thread_siblings_list", "core_cpus", "core_cpus_list", "core_siblings",
                "core_siblings_list", "package_cpus", "package_cpus_list",
            ])),
            _ => None,
        }
    }
}

impl FileSystem for SysCpuFs {
    fn fs_type(&self) -> &'static str {
        "sysfs"
    }

    /// `cpuN/cpufreq`, a link to its policy, as Linux's cpufreq makes it.
    fn keeps_links(&self) -> bool {
        true
    }

    fn read_link(&self, path: &str) -> Result<String, Errno> {
        let path = path.trim_matches('/');
        match Self::cpu(path) {
            Some((i, "/cpufreq")) => Ok(format!("../cpufreq/policy{i}")),
            _ => {
                self.metadata(path)?;
                Err(Errno::EINVAL)
            }
        }
    }

    /// A part of sysfs: sysfs's number.
    fn dev(&self) -> u64 {
        super::anon_dev(super::DevKey::Kind("sysfs"))
    }
    fn open(&self, path: &str, flags: u64, _mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let path = path.trim_matches('/');
        if let Some(data) = Self::generate(path) {
            if super::writes(flags) {
                return Err(Errno::EACCES);
            }
            return Ok(Arc::new(Generated { data }));
        }
        let names = Self::dir(path).ok_or(Errno::ENOENT)?;
        if super::writes(flags) {
            return Err(Errno::EISDIR);
        }
        let mut entries = base_entries();
        entries.extend(names.into_iter().map(|(name, file_type)| DirEntry { name, file_type, ino: 1 }));
        Ok(Arc::new(GenDir { entries }))
    }

    fn metadata(&self, path: &str) -> Result<Metadata, Errno> {
        let path = path.trim_matches('/');
        if Self::generate(path).is_some() {
            return Ok(Metadata {
                file_type: FileType::Regular,
                size: 4096,
                mode: 0o444,
                ino: 1,
                mtime: 0,
                nlink: 1,
                rdev: 0,
                dev: 0,
                times: Default::default(),
                owner: None,
            });
        }
        Self::dir(path).map(|_| Metadata::dir()).ok_or(Errno::ENOENT)
    }
}

#[cfg(test)]
mod syscpu_tests {
    use super::*;

    fn read(p: &str) -> String {
        let h = SysCpuFs.open(p, 0, 0).unwrap();
        let mut b = vec![0u8; 256];
        let n = h.read_at(0, &mut b).unwrap() as usize;
        String::from_utf8(b[..n].to_vec()).unwrap()
    }

    #[test]
    fn lists_and_topology_follow_the_count() {
        let _g = crate::cpus::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::cpus::set(4);
        assert_eq!(read("online"), "0-3\n");
        assert_eq!(read("/present"), "0-3\n");
        assert_eq!(read("cpu2/topology/thread_siblings"), "4\n");
        assert_eq!(read("cpu2/topology/thread_siblings_list"), "2\n");
        assert_eq!(read("cpu3/topology/core_siblings"), "f\n");
        assert_eq!(read("cpu0/topology/physical_package_id"), "0\n");
        assert!(SysCpuFs.metadata("cpu3/topology").is_ok());
        assert_eq!(SysCpuFs.metadata("cpu4").unwrap_err(), Errno::ENOENT);
        // A filesystem without links: lstat and readlink, each the other's
        // default, answer without asking each other round.
        assert_eq!(SysCpuFs.metadata_nofollow("cpu3/topology").unwrap().file_type, FileType::Directory);
        assert_eq!(SysCpuFs.read_link("cpu3/topology"), Err(Errno::EINVAL));
        assert_eq!(SysCpuFs.read_link("cpu4"), Err(Errno::ENOENT));
        assert!(SysCpuFs.open("cpu9/topology/core_id", 0, 0).is_err());
    }

    /// cpufreq as a VM's kernel shows it: a policy a processor at one
    /// frequency, and each processor's link to its policy.
    #[test]
    fn a_policy_a_processor_at_one_frequency() {
        let _g = crate::cpus::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::cpus::set(4);
        assert_eq!(read("cpufreq/policy2/related_cpus"), "2\n");
        assert_eq!(read("cpufreq/policy2/affected_cpus"), "2\n");
        assert_eq!(read("cpufreq/policy0/scaling_cur_freq"), format!("{CPU_KHZ}\n"));
        assert_eq!(read("cpufreq/policy3/scaling_max_freq"), read("cpufreq/policy3/cpuinfo_max_freq"));
        assert_eq!(read("cpufreq/policy1/scaling_governor"), "performance\n");
        assert_eq!(SysCpuFs.metadata("cpufreq/policy4").unwrap_err(), Errno::ENOENT);
        assert!(SysCpuFs.open("cpufreq/policy1/scaling_max_freq", 1, 0).is_err());
        assert_eq!(SysCpuFs.read_link("cpu1/cpufreq"), Ok("../cpufreq/policy1".to_string()));
        assert_eq!(SysCpuFs.metadata_nofollow("cpu1/cpufreq").unwrap().file_type, FileType::Symlink);
    }
}
