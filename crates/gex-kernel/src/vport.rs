//! The emulator's virtio-serial ports (`drivers/char/virtio_console.c` at
//! android17-6.18, its multiport side): character devices `vport0pN`, each
//! with the name the host gave it in sysfs (`/sys/class/virtio-ports/
//! vport0pN/name`), where `qemu-props` finds them and sets
//! `vendor.qemu.vport.<name>` to the node's path. The goldfish radio HAL
//! opens the one named `modem` and talks AT commands to the emulator's modem
//! simulator through it.
//!
//! The host side is the host's ([`set_backend`]): a port is connected when
//! the guest opens it and let go when the guest closes it, as a host
//! character device behind a port is. The driver's rules for a port: one
//! open at a time (`EBUSY`), a read with nothing there waits while the host
//! is connected and is end of file when it is not, a write waits while the
//! host is not connected (`EAGAIN` without blocking), at most 32 KiB a
//! write, and `POLLHUP` while the host is away.

use crate::errno::{Errno, SysResult};
use crate::vfs::{FileHandle, FileType, Metadata};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// `virtio-portsdev`'s major: `register_chrdev(0, ...)` takes one from the
/// dynamic range, from 254 down, as the device probes.
pub const MAJOR: u32 = 243;
/// The virtio device's index in the port names (`vport%up%u`).
const DEVICE: u32 = 0;
/// `port_fops_write`'s most a write sends.
const WRITE_MAX: usize = 32 * 1024;

/// A connection to the host's end of a port.
pub trait Link: Send + Sync {
    /// Sends what it can of `data`. `Err(Errno::EAGAIN)` means the outgoing
    /// buffer is temporarily full while the host remains connected; `Ok(0)`
    /// or any other `Err` means the host end closed.
    fn send(&self, data: &[u8]) -> Result<usize, Errno>;
    /// Takes what has arrived, without waiting: `Ok(None)` for nothing yet,
    /// `Ok(Some(0))` once the host has closed its end.
    fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, Errno>;
    /// Whether unread bytes stay in a shared host-side buffer (e.g. the
    /// browser bridge) rather than being drained into a per-`Port` inbox.
    fn shares_host_buffer(&self) -> bool {
        false
    }
    /// Optional non-destructive host-side status `(buffered_bytes, writable, host_gone)`.
    /// Called when [`Link::shares_host_buffer`] is `true`.
    fn status(&self) -> Option<(usize, bool, bool)> {
        None
    }
    /// Optional host-side handle identifier for cross-process fd handoff.
    fn host_handle(&self) -> Option<u32> {
        None
    }
}

/// The host's ports.
pub trait Backend: Send + Sync {
    /// The ports' names, in port order (the first is port 1: port 0 of a
    /// multiport device is its console).
    fn names(&self) -> Vec<String>;
    /// Connects to the host's end of the port `name`; `None` when nothing
    /// is there to connect to.
    fn connect(&self, name: &str) -> Option<Box<dyn Link>>;
    /// Optional cross-process exclusivity claim for `minor`. Returning `None`
    /// falls back to the per-process `OPEN` bitmap; `Some(Ok(()))` marks the
    /// port globally claimed and pairs with [`Backend::release`] on drop.
    fn claim(&self, _minor: u32) -> Option<Result<(), Errno>> {
        None
    }
    /// Called after a globally claimed port connects with a host handle so the
    /// global holder table can reap that handle if all holders die abnormally.
    fn note_handle(&self, _minor: u32, _host_handle: u32) {}
    /// Pairs with a successful [`Backend::claim`]: releases one holder of
    /// `minor` and closes `host_handle` when the last holder drops it.
    fn release(&self, _minor: u32, _host_handle: Option<u32>) {}
}

/// Cross-process exclusivity and holder tracking for virtio-serial ports,
/// used by the browser global kernel so abnormal exits, unstarted forks, and
/// dropped `SCM_RIGHTS` / Binder tokens never leave a port permanently `EBUSY`
/// or leak its host socket handle.
#[derive(Default)]
pub struct HolderTable {
    open: std::collections::HashMap<u32, HolderEntry>,
    dead_handles: Vec<u32>,
}

struct HolderEntry {
    handle: u32,
    holders: Vec<i32>,
}

impl HolderTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Claim `minor` for an initial open by `pid`. Returns `Err(Errno::EBUSY)`
    /// if any process or in-flight fd currently holds `minor`.
    pub fn claim(&mut self, minor: u32, pid: i32) -> Result<(), Errno> {
        if self.open.contains_key(&minor) {
            return Err(Errno::EBUSY);
        }
        self.open.insert(minor, HolderEntry { handle: 0, holders: vec![pid] });
        Ok(())
    }

    /// Record the host bridge handle for an already-claimed `minor`.
    pub fn set_handle(&mut self, minor: u32, handle: u32) {
        if let Some(e) = self.open.get_mut(&minor) {
            e.handle = handle;
        }
    }

    /// Add one reference to an already-open `minor` for `holder` (a child pid
    /// or an in-flight sentinel such as `-1`).
    pub fn dup(&mut self, minor: u32, holder: i32) -> Result<(), Errno> {
        let Some(e) = self.open.get_mut(&minor) else {
            return Err(Errno::EBADF);
        };
        e.holders.push(holder);
        Ok(())
    }

    /// Move one reference on `minor` from `from_holder` to `to_holder` (e.g.
    /// when a receiver claims an `IN_FLIGHT` `SCM_RIGHTS` or Binder fd).
    pub fn transfer(&mut self, minor: u32, from_holder: i32, to_holder: i32) -> bool {
        let Some(e) = self.open.get_mut(&minor) else {
            return false;
        };
        if let Some(pos) = e.holders.iter().position(|&h| h == from_holder) {
            e.holders[pos] = to_holder;
            true
        } else {
            false
        }
    }

    /// Release one reference on `minor` held by `holder`.
    /// Returns `None` if `minor` is unknown or `holder` does not hold it
    /// (preventing a double release from closing another holder's handle).
    /// Returns `Some(0)` when the final reference is dropped (caller closes
    /// the handle) or `Some(rem)` when other holders remain.
    pub fn release(&mut self, minor: u32, holder: i32) -> Option<u32> {
        let e = self.open.get_mut(&minor)?;
        let pos = e.holders.iter().position(|&h| h == holder)?;
        e.holders.swap_remove(pos);
        let rem = e.holders.len() as u32;
        if rem == 0 {
            self.open.remove(&minor);
        }
        Some(rem)
    }

    /// Release an in-flight reference whose owning token was dropped without
    /// a browser shim caller; queues the host handle in `dead_handles` if it
    /// was the final reference.
    pub fn release_in_flight(&mut self, minor: u32, in_flight: i32) {
        let dead = if let Some(e) = self.open.get_mut(&minor) {
            if let Some(pos) = e.holders.iter().position(|&h| h == in_flight) {
                e.holders.swap_remove(pos);
                if e.holders.is_empty() {
                    let h = e.handle;
                    self.open.remove(&minor);
                    (h != 0).then_some(h)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(h) = dead {
            self.dead_handles.push(h);
        }
    }

    /// Drop every reference held by `pid` (process trap / abnormal exit /
    /// unstarted fork). Any port whose last reference disappears is freed and
    /// its host handle (if non-zero) is queued for [`HolderTable::pop_dead`].
    pub fn forget(&mut self, pid: i32) -> u32 {
        let mut released = 0u32;
        let mut emptied = Vec::new();
        for (&minor, e) in self.open.iter_mut() {
            let before = e.holders.len();
            e.holders.retain(|&h| h != pid);
            released += (before - e.holders.len()) as u32;
            if e.holders.is_empty() {
                emptied.push((minor, e.handle));
            }
        }
        for (minor, handle) in emptied {
            self.open.remove(&minor);
            if handle != 0 {
                self.dead_handles.push(handle);
            }
        }
        released
    }

    /// Pop one orphaned host handle queued by [`HolderTable::forget`] or
    /// [`HolderTable::release_in_flight`].
    pub fn pop_dead(&mut self) -> Option<u32> {
        self.dead_handles.pop()
    }
}

static BACKEND: OnceLock<Box<dyn Backend>> = OnceLock::new();
static OPEN: OnceLock<Vec<AtomicBool>> = OnceLock::new();

/// The host's ports, given once, before the kernel's devices are listed.
pub fn set_backend(b: Box<dyn Backend>) -> bool {
    BACKEND.set(b).is_ok()
}

/// The ports, as (minor, node name, port name).
pub fn ports() -> Vec<(u32, String, String)> {
    let Some(b) = BACKEND.get() else {
        return Vec::new();
    };
    b.names().into_iter().enumerate().map(|(i, n)| (i as u32 + 1, format!("vport{DEVICE}p{}", i + 1), n)).collect()
}

fn open_flags() -> &'static [AtomicBool] {
    OPEN.get_or_init(|| (0..ports().len()).map(|_| AtomicBool::new(false)).collect())
}

/// `port_fops_open`: the port of minor `minor`, once at a time.
pub fn open(minor: u32, node: crate::vfs::devices::NodeMeta) -> Result<Arc<dyn FileHandle>, Errno> {
    Ok(Arc::new(open_port(minor, node)?))
}

fn open_port(minor: u32, node: crate::vfs::devices::NodeMeta) -> Result<Port, Errno> {
    let ports = ports();
    let Some((_, _, name)) = ports.iter().find(|p| p.0 == minor) else {
        return Err(Errno::ENXIO);
    };
    let global_claimed = match BACKEND.get().and_then(|b| b.claim(minor)) {
        Some(Ok(())) => true,
        Some(Err(e)) => return Err(e),
        None => {
            let flag = &open_flags()[minor as usize - 1];
            if flag.swap(true, Ordering::SeqCst) {
                return Err(Errno::EBUSY);
            }
            false
        }
    };
    let link = BACKEND.get().and_then(|b| b.connect(name));
    if global_claimed {
        if let Some(h) = link.as_ref().and_then(|l| l.host_handle()) {
            if let Some(b) = BACKEND.get() {
                b.note_handle(minor, h);
            }
        }
    }
    if link.is_none() {
        eprintln!("[gex] virtio port {name}: nothing on the host's end (reads are end of file)");
    }
    Ok(Port {
        minor,
        name: name.clone(),
        node,
        link,
        inbox: Mutex::new(Vec::new()),
        host_gone: AtomicBool::new(false),
        global_claimed,
    })
}

/// Adopt an already-claimed port across process handoff (`fork`, `SCM_RIGHTS`,
/// Binder), sharing the host handle under a global reference count.
pub fn adopt(
    minor: u32,
    name: String,
    node: crate::vfs::devices::NodeMeta,
    link: Option<Box<dyn Link>>,
    host_gone: bool,
) -> Arc<dyn FileHandle> {
    Arc::new(Port {
        minor,
        name,
        node,
        link,
        inbox: Mutex::new(Vec::new()),
        host_gone: AtomicBool::new(host_gone),
        global_claimed: true,
    })
}

/// An open port.
pub struct Port {
    minor: u32,
    name: String,
    node: crate::vfs::devices::NodeMeta,
    link: Option<Box<dyn Link>>,
    /// What the host has sent that the guest has not read.
    inbox: Mutex<Vec<u8>>,
    host_gone: AtomicBool,
    global_claimed: bool,
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "virtio port {}", self.name)
    }
}

impl Port {
    pub fn minor(&self) -> u32 {
        self.minor
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn host_handle(&self) -> Option<u32> {
        self.link.as_ref().and_then(|l| l.host_handle())
    }

    pub fn is_host_gone(&self) -> bool {
        self.host_gone.load(Ordering::SeqCst)
    }

    /// Whether the host's end is there (`port->host_connected`).
    fn host_connected(&self) -> bool {
        self.link.is_some() && !self.host_gone.load(Ordering::SeqCst)
    }

    /// Non-destructive status when the link owns a shared host inbox.
    fn link_status(&self) -> Option<(usize, bool, bool)> {
        let link = self.link.as_ref()?;
        if !link.shares_host_buffer() {
            return None;
        }
        if self.host_gone.load(Ordering::SeqCst) {
            return Some((0, false, true));
        }
        link.status()
    }

    /// Takes in what the host has sent (only for links without a shared host
    /// status buffer, such as native host sockets).
    fn pull(&self) {
        let Some(link) = &self.link else {
            return;
        };
        if self.host_gone.load(Ordering::SeqCst) || link.shares_host_buffer() {
            return;
        }
        let mut buf = [0u8; 4096];
        loop {
            match link.try_recv(&mut buf) {
                Ok(Some(0)) | Err(_) => {
                    self.host_gone.store(true, Ordering::SeqCst);
                    return;
                }
                Ok(Some(n)) => self.inbox.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&buf[..n]),
                Ok(None) => return,
            }
        }
    }

    fn has_data(&self) -> bool {
        if !self.inbox.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            return true;
        }
        if let Some((buffered, _, gone)) = self.link_status() {
            if gone && buffered == 0 {
                self.host_gone.store(true, Ordering::SeqCst);
            }
            return buffered > 0;
        }
        self.pull();
        !self.inbox.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
}

impl Drop for Port {
    /// `port_fops_release`: the port is free to open again once the last
    /// holder drops it.
    fn drop(&mut self) {
        if self.global_claimed {
            if let Some(b) = BACKEND.get() {
                let h = self.link.as_ref().and_then(|l| l.host_handle());
                b.release(self.minor, h);
            }
        } else if let Some(f) = open_flags().get(self.minor as usize - 1) {
            f.store(false, Ordering::SeqCst);
        }
    }
}

/// A port from its snapshot ([`crate::snap::KIND_VPORT`]): opened again
/// (the host's end connected anew), with what it had not yet given the
/// guest. A host that had gone stays gone.
pub fn unsnap(r: &mut crate::snap::R<'_>) -> Result<Arc<dyn FileHandle>, crate::snap::Refused> {
    let minor = r.u32()?;
    let meta = Metadata::unsnap(r)?;
    let inbox = r.bytes()?.to_vec();
    let gone = r.bool()?;
    let port = open_port(minor, Arc::new(move || meta.clone())).map_err(|e| crate::snap::Refused::new(format!("virtio port {minor}: {e:?}")))?;
    *port.inbox.lock().unwrap_or_else(|e| e.into_inner()) = inbox;
    if gone {
        port.host_gone.store(true, Ordering::SeqCst);
    }
    Ok(Arc::new(port))
}

impl FileHandle for Port {
    fn as_vport(self: Arc<Self>) -> Option<Arc<Self>> {
        Some(self)
    }

    /// Its number, node and unread bytes ([`unsnap`]).
    fn snap(&self, w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        if self.link.as_ref().is_some_and(|l| l.shares_host_buffer()) {
            return Err(crate::snap::Refused::new("shared host-buffered virtio port"));
        }
        self.pull();
        w.u32(self.minor);
        (self.node)().snap(w);
        w.bytes(&self.inbox.lock().unwrap_or_else(|e| e.into_inner()));
        w.bool(self.host_gone.load(Ordering::SeqCst));
        Ok(crate::snap::KIND_VPORT)
    }

    /// `port_fops_read`.
    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> SysResult {
        if buf.is_empty() {
            return Ok(0);
        }
        {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            if !inbox.is_empty() {
                let n = buf.len().min(inbox.len());
                buf[..n].copy_from_slice(&inbox[..n]);
                inbox.drain(..n);
                return Ok(n as u64);
            }
        }
        // Links with a shared host buffer (browser bridge) read directly from
        // the host so `poll`/`available` never steal bytes into a private inbox.
        if let Some(link) = &self.link {
            if link.shares_host_buffer() {
                if self.host_gone.load(Ordering::SeqCst) {
                    return Ok(0);
                }
                return match link.try_recv(buf) {
                    Ok(Some(0)) | Err(_) => {
                        self.host_gone.store(true, Ordering::SeqCst);
                        Ok(0)
                    }
                    Ok(Some(n)) => Ok(n as u64),
                    Ok(None) => Err(Errno::EAGAIN),
                };
            }
        }
        if !self.has_data() {
            if !self.host_connected() {
                return Ok(0);
            }
            return Err(Errno::EAGAIN);
        }
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        let n = buf.len().min(inbox.len());
        buf[..n].copy_from_slice(&inbox[..n]);
        inbox.drain(..n);
        Ok(n as u64)
    }

    /// `port_fops_write`: at most 32 KiB, once the host is there.
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        if buf.is_empty() {
            return Ok(0);
        }
        let shared = self.link.as_ref().is_some_and(|l| l.shares_host_buffer());
        if !shared {
            self.pull();
        }
        if !self.host_connected() {
            return Err(Errno::EAGAIN);
        }
        let Some(link) = &self.link else {
            return Err(Errno::EAGAIN);
        };
        let data = &buf[..buf.len().min(WRITE_MAX)];
        let mut sent = 0;
        while sent < data.len() {
            match link.send(&data[sent..]) {
                Err(Errno::EAGAIN) => break,
                Ok(0) | Err(_) => {
                    // For shared host buffers, keep `host_gone` unset until
                    // `read_at` / `status` observes the host inbox empty so
                    // buffered final bytes are never discarded on write error.
                    if !shared {
                        self.host_gone.store(true, Ordering::SeqCst);
                    }
                    break;
                }
                Ok(n) => sent += n,
            }
        }
        if sent == 0 {
            return Err(Errno::EAGAIN);
        }
        Ok(sent as u64)
    }

    fn is_stream(&self) -> bool {
        true
    }

    /// `will_read_block`: data, or no host to wait for.
    fn poll_readable(&self) -> bool {
        if !self.inbox.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            return true;
        }
        if let Some((buffered, _, gone)) = self.link_status() {
            if gone && buffered == 0 {
                self.host_gone.store(true, Ordering::SeqCst);
            }
            return buffered > 0 || gone;
        }
        self.has_data() || !self.host_connected()
    }

    fn available(&self) -> Option<u64> {
        let local = self.inbox.lock().unwrap_or_else(|e| e.into_inner()).len();
        if let Some((buffered, _, gone)) = self.link_status() {
            if gone && buffered == 0 {
                self.host_gone.store(true, Ordering::SeqCst);
            }
            return Some((local + buffered) as u64);
        }
        self.pull();
        Some(self.inbox.lock().unwrap_or_else(|e| e.into_inner()).len() as u64)
    }

    /// `will_write_block`: a write waits for the host (or send-buffer drain).
    fn poll_writable(&self) -> bool {
        if !self.host_connected() {
            return false;
        }
        if let Some((buffered, writable, gone)) = self.link_status() {
            if gone && buffered == 0 {
                self.host_gone.store(true, Ordering::SeqCst);
            }
            return !gone && writable;
        }
        true
    }

    fn poll_hup(&self) -> bool {
        if let Some((buffered, _, gone)) = self.link_status() {
            if gone && buffered == 0 {
                self.host_gone.store(true, Ordering::SeqCst);
            }
            return gone;
        }
        !self.host_connected()
    }

    fn ready_in_ns(&self) -> Option<u64> {
        // Host-backed virtio-serial sockets deliver bytes outside kernel wait
        // queues. While the host end is connected, wake parked readers/pollers
        // at ~2 ms wall-clock cadence (waitq::soonest_of scales by time_scale).
        self.host_connected().then(|| {
            let scale = crate::syscalls::time_scale().max(1) as u64;
            (2_000_000 / scale).max(250_000)
        })
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok((self.node)())
    }
}

/// A port's attributes in sysfs: its `name` (`show_port_name`).
#[derive(Debug)]
pub struct Attrs(pub String);

impl crate::vfs::sysfs::Attributes for Attrs {
    fn vars(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    fn list(&self, dir: &str) -> Option<Vec<(String, FileType)>> {
        dir.is_empty().then(|| vec![("name".to_string(), FileType::Regular)])
    }

    fn read(&self, path: &str) -> Option<(u32, String)> {
        (path == "name").then(|| (0o444, format!("{}\n", self.0)))
    }

    fn write(&self, _path: &str, _data: &[u8]) -> Result<(), Errno> {
        Err(Errno::EACCES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A host end that answers each line with "OK\r" and can hang up.
    struct Echo {
        out: Mutex<VecDeque<u8>>,
        gone: Arc<AtomicBool>,
    }

    impl Link for Echo {
        fn send(&self, data: &[u8]) -> Result<usize, Errno> {
            let mut out = self.out.lock().unwrap();
            for &b in data {
                if b == b'\r' {
                    out.extend(b"OK\r");
                }
            }
            Ok(data.len())
        }
        fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
            let mut out = self.out.lock().unwrap();
            if out.is_empty() {
                return Ok(if self.gone.load(Ordering::SeqCst) { Some(0) } else { None });
            }
            let n = buf.len().min(out.len());
            for b in buf.iter_mut().take(n) {
                *b = out.pop_front().unwrap();
            }
            Ok(Some(n))
        }
    }

    struct Host(Arc<AtomicBool>);

    impl Backend for Host {
        fn names(&self) -> Vec<String> {
            vec!["modem".to_string(), "nothing".to_string()]
        }
        fn connect(&self, name: &str) -> Option<Box<dyn Link>> {
            (name == "modem").then(|| Box::new(Echo { out: Mutex::new(VecDeque::new()), gone: Arc::clone(&self.0) }) as Box<dyn Link>)
        }
    }

    /// The driver's rules, in one test since the backend is the kernel's
    /// one: names and minors, one open at a time, a read that waits while
    /// the host is there and ends when it goes, a write the host must be
    /// there for.
    #[test]
    fn a_port_is_the_hosts_end_while_it_is_open() {
        let gone = Arc::new(AtomicBool::new(false));
        assert!(set_backend(Box::new(Host(Arc::clone(&gone)))));
        assert_eq!(ports(), vec![(1, "vport0p1".into(), "modem".into()), (2, "vport0p2".into(), "nothing".into())]);
        let node: crate::vfs::devices::NodeMeta = Arc::new(|| Metadata { file_type: FileType::CharDevice, size: 0, mode: 0o666, ino: 1, mtime: 0, nlink: 1, rdev: 0, dev: 0, times: Default::default(), owner: None });
        let p = open(1, Arc::clone(&node)).unwrap();
        assert_eq!(open(1, Arc::clone(&node)).err(), Some(Errno::EBUSY));
        assert_eq!(open(3, Arc::clone(&node)).err(), Some(Errno::ENXIO));
        let mut buf = [0u8; 16];
        assert_eq!(p.read_at(0, &mut buf), Err(Errno::EAGAIN));
        assert!(!p.poll_readable() && p.poll_writable() && !p.poll_hup());
        assert!(p.ready_in_ns().is_some());
        assert_eq!(p.write_at(0, b"ATE0Q0V1\r"), Ok(9));
        assert!(p.poll_readable());
        assert_eq!(p.read_at(0, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"OK\r");
        gone.store(true, Ordering::SeqCst);
        assert_eq!(p.read_at(0, &mut buf), Ok(0));
        assert!(p.poll_readable() && !p.poll_writable() && p.poll_hup());
        assert!(p.ready_in_ns().is_none());
        assert_eq!(p.write_at(0, b"AT\r"), Err(Errno::EAGAIN));
        drop(p);
        let p = open(1, Arc::clone(&node)).unwrap();
        drop(p);
        // A snapshot keeps what the guest has not read, and its restore
        // holds the port again.
        gone.store(false, Ordering::SeqCst);
        let p = open(1, Arc::clone(&node)).unwrap();
        assert_eq!(p.write_at(0, b"AT\rAT\r"), Ok(6));
        let mut w = crate::snap::W::new();
        assert_eq!(p.snap(&mut w, &mut crate::snap::Ids::default()).ok(), Some(crate::snap::KIND_VPORT));
        drop(p);
        let bytes = w.into_bytes();
        let p = unsnap(&mut crate::snap::R::new(&bytes)).unwrap();
        assert_eq!(open(1, Arc::clone(&node)).err(), Some(Errno::EBUSY));
        assert_eq!(p.read_at(0, &mut buf), Ok(6));
        assert_eq!(&buf[..6], b"OK\rOK\r");
        drop(p);
        // Nothing on the host's end: end of file, and writes wait.
        let q = open(2, Arc::clone(&node)).unwrap();
        assert_eq!(q.read_at(0, &mut buf), Ok(0));
        assert_eq!(q.write_at(0, b"x"), Err(Errno::EAGAIN));
        assert!(q.poll_hup());
        assert!(q.ready_in_ns().is_none());
        let vp = Arc::clone(&q).as_vport().expect("as_vport downcast");
        assert_eq!(vp.minor(), 2);
        assert_eq!(vp.name(), "nothing");
        assert_eq!(vp.host_handle(), None);
        drop(vp);
        drop(q);
        // Adopted port preserves minor/name/link and downcasts via as_vport.
        let adopted = adopt(1, "modem".into(), node, Some(Box::new(Echo { out: Mutex::new(VecDeque::new()), gone: Arc::clone(&gone) })), false);
        assert_eq!(adopted.write_at(0, b"AT\r"), Ok(3));
        assert_eq!(adopted.read_at(0, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"OK\r");
        let avp = Arc::clone(&adopted).as_vport().expect("adopted as_vport");
        assert_eq!(avp.minor(), 1);
        assert_eq!(avp.name(), "modem");
        assert!(!avp.is_host_gone());
        drop(avp);
        drop(adopted);
        assert_eq!(crate::vfs::sysfs::Attributes::read(&Attrs("modem".into()), "name"), Some((0o444, "modem\n".to_string())));
    }

    #[test]
    fn holder_table_tracks_claim_dup_transfer_release_and_abnormal_exit() {
        const IN_FLIGHT: i32 = -1;
        let mut t = HolderTable::new();
        assert_eq!(t.claim(1, 100), Ok(()));
        assert_eq!(t.claim(1, 200), Err(Errno::EBUSY));
        t.set_handle(1, 42);
        // Fork child 101 + SCM_RIGHTS in flight.
        assert_eq!(t.dup(1, 101), Ok(()));
        assert_eq!(t.dup(1, IN_FLIGHT), Ok(()));
        // Parent releases normally: 2 holders remain, not closed.
        assert_eq!(t.release(1, 100), Some(2));
        // Double release or unknown minor must return None (never Some(0)).
        assert_eq!(t.release(1, 100), None);
        assert_eq!(t.release(99, 100), None);
        // Receiver 200 claims the in-flight fd; child 101 traps (`forget`).
        assert!(t.transfer(1, IN_FLIGHT, 200));
        assert_eq!(t.forget(101), 1);
        assert_eq!(t.pop_dead(), None);
        assert_eq!(t.claim(1, 300), Err(Errno::EBUSY));
        // Receiver 200 traps (`forget`): port is freed and handle 42 queued for close.
        assert_eq!(t.forget(200), 1);
        assert_eq!(t.pop_dead(), Some(42));
        assert_eq!(t.pop_dead(), None);
        // Port 1 can be claimed again cleanly; dropped in-flight token frees it too.
        assert_eq!(t.claim(1, 300), Ok(()));
        t.set_handle(1, 77);
        assert_eq!(t.dup(1, IN_FLIGHT), Ok(()));
        assert_eq!(t.release(1, 300), Some(1));
        t.release_in_flight(1, IN_FLIGHT);
        assert_eq!(t.pop_dead(), Some(77));
        assert_eq!(t.claim(1, 400), Ok(()));
    }

    #[test]
    fn shared_status_port_does_not_steal_on_poll_and_handles_write_backpressure() {
        struct SharedBuf {
            inbox: Mutex<VecDeque<u8>>,
            writable: AtomicBool,
            gone: AtomicBool,
        }
        struct SharedLink(Arc<SharedBuf>);
        impl Link for SharedLink {
            fn send(&self, data: &[u8]) -> Result<usize, Errno> {
                if self.0.gone.load(Ordering::SeqCst) {
                    return Err(Errno::EPIPE);
                }
                if !self.0.writable.load(Ordering::SeqCst) {
                    return Err(Errno::EAGAIN);
                }
                Ok(data.len())
            }
            fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
                let mut q = self.0.inbox.lock().unwrap();
                if q.is_empty() {
                    return Ok(if self.0.gone.load(Ordering::SeqCst) { Some(0) } else { None });
                }
                let n = buf.len().min(q.len());
                for b in buf.iter_mut().take(n) {
                    *b = q.pop_front().unwrap();
                }
                Ok(Some(n))
            }
            fn shares_host_buffer(&self) -> bool {
                true
            }
            fn status(&self) -> Option<(usize, bool, bool)> {
                let n = self.0.inbox.lock().unwrap().len();
                let gone = self.0.gone.load(Ordering::SeqCst);
                let writable = !gone && self.0.writable.load(Ordering::SeqCst);
                Some((n, writable, gone))
            }
            fn host_handle(&self) -> Option<u32> {
                Some(9)
            }
        }

        let shared = Arc::new(SharedBuf {
            inbox: Mutex::new(VecDeque::from(b"HELLO".to_vec())),
            writable: AtomicBool::new(true),
            gone: AtomicBool::new(false),
        });
        let node: crate::vfs::devices::NodeMeta = Arc::new(|| Metadata {
            file_type: FileType::CharDevice,
            size: 0,
            mode: 0o666,
            ino: 5,
            mtime: 0,
            nlink: 1,
            rdev: 0,
            dev: 0,
            times: Default::default(),
            owner: None,
        });
        let parent = adopt(1, "modem".into(), Arc::clone(&node), Some(Box::new(SharedLink(Arc::clone(&shared)))), false);
        let child = adopt(1, "modem".into(), node, Some(Box::new(SharedLink(Arc::clone(&shared)))), false);

        // Parent polling / checking FIONREAD must NOT steal bytes from child's read.
        assert!(parent.poll_readable());
        assert_eq!(parent.available(), Some(5));
        let mut buf = [0u8; 16];
        assert_eq!(child.read_at(0, &mut buf), Ok(5));
        assert_eq!(&buf[..5], b"HELLO");
        assert_eq!(parent.available(), Some(0));

        // Write backpressure returns EAGAIN without marking the host gone.
        shared.writable.store(false, Ordering::SeqCst);
        assert!(!parent.poll_writable());
        assert!(!parent.poll_hup());
        assert_eq!(parent.write_at(0, b"AT\r"), Err(Errno::EAGAIN));
        assert!(!parent.poll_hup());
        assert!(parent.ready_in_ns().is_some());

        // Once drained, writes succeed again.
        shared.writable.store(true, Ordering::SeqCst);
        assert!(parent.poll_writable());
        assert_eq!(parent.write_at(0, b"AT\r"), Ok(3));

        // Host closes while final bytes remain buffered: poll_writable and
        // write_at must NOT drop the buffered bytes before read_at drains them.
        shared.inbox.lock().unwrap().extend(b"FINAL");
        shared.gone.store(true, Ordering::SeqCst);
        assert!(!parent.poll_writable());
        assert_eq!(parent.write_at(0, b"X"), Err(Errno::EAGAIN));
        assert!(parent.poll_hup());
        assert!(parent.poll_readable());
        assert_eq!(parent.available(), Some(5));
        assert_eq!(parent.read_at(0, &mut buf), Ok(5));
        assert_eq!(&buf[..5], b"FINAL");
        assert_eq!(parent.read_at(0, &mut buf), Ok(0));
    }
}
