//! SELinux, the kernel's side of it: what Android's userland will not
//! start without. Its init loads a policy before anything else runs,
//! `servicemanager` asks who each caller is, and every label on a file or
//! a process is this module's to give.
//!
//! So far the policy, what follows from it, and what is loaded:
//! [`policy::Policy`] reads the binary form a program writes to
//! `/sys/fs/selinux/load`, reads and writes contexts as text, and makes
//! the computations everything else rests on, what one context may do to
//! another, what context something new gets and whether a relabel is one
//! the policy lets be made (security/selinux/ss/services.c).
//! [`server::Server`] is the policy that is loaded: the SIDs it has given
//! out, its booleans, and what becomes of both when another policy takes
//! its place. It also says what selinuxfs's files hold: what each that
//! only reads its state reads, the words of the status page, and the
//! answer to a question written to `context`, `access`, `create`,
//! `member`, `relabel` or `validatetrans`. Their answers are checked
//! against a Linux kernel's.
//!
//! [`crate::vfs::SelinuxFs`] is the filesystem that serves them, which a
//! program mounts by its type.
//!
//! [`procattr`] is a process's own context and what it asks for, and
//! [`labels`] what a file's label is and may become.
//!
//! Still to come, and nothing here pretends otherwise: the system calls
//! that read and set a file's label, the transition an `execve` makes by
//! it, and the hooks that ask. No host mounts selinuxfs
//! of itself, so a program that looks for SELinux and has not mounted it
//! finds it absent.

pub mod labels;
pub mod policy;
pub mod procattr;
pub mod server;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// Cross-Worker SELinux security server bridge (backed by `hosts/kernel`).
#[derive(Clone, Copy)]
pub struct Remote {
    pub gen: extern "C" fn() -> u32,
    pub set: extern "C" fn(crate::PAddr, u32) -> u32,
    pub get: extern "C" fn(crate::PAddr, u32) -> i32,
    pub intern: extern "C" fn(crate::PAddr, u32, u32) -> u32,
    pub lookup: extern "C" fn(u32, u32, crate::PAddr, u32) -> i32,
}

static REMOTE: OnceLock<Remote> = OnceLock::new();
static REMOTE_GEN: AtomicU32 = AtomicU32::new(0);

/// Install the remote SELinux security server bridge (called once by wasm hosts).
pub fn set_remote(r: Remote) {
    let _ = REMOTE.set(r);
}

/// Raw handle to the local security server without pulling from remote.
pub fn raw_kernel_server() -> Arc<Mutex<server::Server>> {
    static SERVER: OnceLock<Arc<Mutex<server::Server>>> = OnceLock::new();
    Arc::clone(SERVER.get_or_init(Default::default))
}

/// Pull the latest SELinux security server state from the global kernel when
/// another Worker has updated it.
pub fn sync_from_remote() {
    let Some(r) = REMOTE.get() else { return };
    let rgen = (r.gen)();
    if rgen == 0 || rgen == REMOTE_GEN.load(Ordering::Acquire) {
        return;
    }
    let mut cap = 65536usize;
    let bytes = loop {
        let mut buf = vec![0u8; cap];
        let n = (r.get)(buf.as_mut_ptr() as crate::PAddr, cap as u32);
        if n <= 0 {
            return;
        }
        let n = n as usize;
        if n <= cap {
            buf.truncate(n);
            break buf;
        }
        cap = n;
    };
    let srv = raw_kernel_server();
    let mut guard = srv.lock().unwrap_or_else(|e| e.into_inner());
    let mut reader = crate::snap::R::new(&bytes);
    if guard.unsnap(&mut reader).is_ok() {
        REMOTE_GEN.store(rgen, Ordering::Release);
    }
}

/// Push the local security server snapshot to the global kernel so other
/// Workers observe policy loads, boolean changes, enforce flips, and new SIDs.
pub fn push_to_remote(s: &server::Server) {
    let Some(r) = REMOTE.get() else { return };
    let mut w = crate::snap::W::new();
    s.snap(&mut w);
    let bytes = w.into_bytes();
    let new_gen = (r.set)(bytes.as_ptr() as crate::PAddr, bytes.len() as u32);
    REMOTE_GEN.store(new_gen, Ordering::Release);
}

/// Intern a context string in the global kernel's authoritative SID table so
/// every Worker assigns the exact same numeric SID to a given context.
pub(crate) fn remote_intern(text: &str, force: bool) -> Option<u32> {
    let r = REMOTE.get()?;
    let sid = (r.intern)(text.as_ptr() as crate::PAddr, text.len() as u32, force as u32);
    if sid != 0 { Some(sid) } else { None }
}

/// Resolve a globally interned SID from the global kernel when it is not yet
/// cached in this Worker's local SID table.
pub(crate) fn remote_lookup(sid: u32, force: bool) -> Option<String> {
    let r = REMOTE.get()?;
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = (r.lookup)(sid, force as u32, buf.as_mut_ptr() as crate::PAddr, cap as u32);
        if n < 0 {
            return None;
        }
        let n = n as usize;
        if n <= cap {
            buf.truncate(n);
            return String::from_utf8(buf).ok();
        }
        cap = n;
    }
}

/// `security_secid_to_secctx`: a SID's context as the loaded policy
/// writes it, with the NUL that ends it; before a policy, a kernel SID's
/// name.
pub fn secid_to_secctx(sid: u32) -> Result<Vec<u8>, crate::errno::Errno> {
    let server = kernel_server();
    let text = server.lock().unwrap_or_else(|e| e.into_inner()).sid_to_context(sid, false).map_err(|_| crate::errno::Errno::EINVAL)?;
    Ok([text.as_bytes(), b"\0"].concat())
}

/// Whether the kernel's security server has a policy: before one, no
/// file has a label and nothing is asked of it.
pub fn loaded() -> bool {
    kernel_server().lock().unwrap_or_else(|e| e.into_inner()).policy().is_some()
}

/// Whether a mount of a filesystem of type `fstype` shows `seclabel`
/// among its options (`selinux_is_sblabel_mnt`): once a policy is loaded,
/// one whose files the policy labels by attribute, transition or task,
/// and of those it labels by `genfscon` the few whose files can be
/// relabelled all the same.
pub fn shows_seclabel(fstype: &str) -> bool {
    let server = kernel_server();
    let server = server.lock().unwrap_or_else(|e| e.into_inner());
    let Some(policy) = server.policy() else {
        return false;
    };
    match policy.fs_use(fstype).0 {
        policy::fs_use::XATTR | policy::fs_use::TRANS | policy::fs_use::TASK => true,
        policy::fs_use::GENFS => matches!(fstype, "sysfs" | "pstore" | "debugfs" | "tracefs" | "rootfs") || (matches!(fstype, "cgroup" | "cgroup2") && policy::POLICY_CAPABILITIES.iter().position(|c| *c == "cgroup_seclabel").is_some_and(|bit| policy.policycaps.get(bit as u32))),
        _ => false,
    }
}

/// The kernel's security server: the one every mount of selinuxfs is
/// over, as Linux has one for the machine.
pub fn kernel_server() -> Arc<Mutex<server::Server>> {
    sync_from_remote();
    raw_kernel_server()
}
