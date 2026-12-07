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
    /// Sends what it can of `data`.
    fn send(&self, data: &[u8]) -> Result<usize, Errno>;
    /// Takes what has arrived, without waiting: `Ok(None)` for nothing yet,
    /// `Ok(Some(0))` once the host has closed its end.
    fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, Errno>;
}

/// The host's ports.
pub trait Backend: Send + Sync {
    /// The ports' names, in port order (the first is port 1: port 0 of a
    /// multiport device is its console).
    fn names(&self) -> Vec<String>;
    /// Connects to the host's end of the port `name`; `None` when nothing
    /// is there to connect to.
    fn connect(&self, name: &str) -> Option<Box<dyn Link>>;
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
    let flag = &open_flags()[minor as usize - 1];
    if flag.swap(true, Ordering::SeqCst) {
        return Err(Errno::EBUSY);
    }
    let link = BACKEND.get().and_then(|b| b.connect(name));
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
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "virtio port {}", self.name)
    }
}

impl Port {
    /// Whether the host's end is there (`port->host_connected`).
    fn host_connected(&self) -> bool {
        self.link.is_some() && !self.host_gone.load(Ordering::SeqCst)
    }

    /// Takes in what the host has sent.
    fn pull(&self) {
        let Some(link) = &self.link else {
            return;
        };
        if self.host_gone.load(Ordering::SeqCst) {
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
        self.pull();
        !self.inbox.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
}

impl Drop for Port {
    /// `port_fops_release`: the port is free to open again.
    fn drop(&mut self) {
        if let Some(f) = open_flags().get(self.minor as usize - 1) {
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
    /// Its number, node and unread bytes ([`unsnap`]).
    fn snap(&self, w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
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
        self.pull();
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
                Ok(0) | Err(_) => {
                    self.host_gone.store(true, Ordering::SeqCst);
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
        self.has_data() || !self.host_connected()
    }

    fn available(&self) -> Option<u64> {
        self.pull();
        Some(self.inbox.lock().unwrap_or_else(|e| e.into_inner()).len() as u64)
    }

    /// `will_write_block`: a write waits for the host.
    fn poll_writable(&self) -> bool {
        self.host_connected()
    }

    fn poll_hup(&self) -> bool {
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
        let q = open(2, node).unwrap();
        assert_eq!(q.read_at(0, &mut buf), Ok(0));
        assert_eq!(q.write_at(0, b"x"), Err(Errno::EAGAIN));
        assert!(q.poll_hup());
        assert!(q.ready_in_ns().is_none());
        assert_eq!(crate::vfs::sysfs::Attributes::read(&Attrs("modem".into()), "name"), Some((0o444, "modem\n".to_string())));
    }
}
