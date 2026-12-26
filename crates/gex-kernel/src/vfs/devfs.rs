//! The synthetic `/dev`.
//!
//! Only the character devices a userspace program actually opens: the null
//! and zero sinks, the random sources, the standard-stream symlinks and
//! `/dev/tty`. Everything else is absent rather than faked, so a program that
//! needs a real device fails where it would on a container.
//!
//! The host may add its own. That is how the guest gets a graphics device: a
//! node here whose `ioctl` reaches code outside the guest entirely.

use super::{DirEntry, FileHandle, FileSystem, FileType, Metadata};
use crate::errno::{Errno, SysResult};
use std::sync::Arc;

/// Which device a handle refers to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Device {
    Null,
    Zero,
    Full,
    Random,
    Tty,
    /// One of the emulator's virtio consoles (`hvc_console`, with
    /// `virtio_console` behind it), by its minor.
    Hvc(u32),
}

/// The Linux device number (`makedev` encoding) each node reports as
/// `st_rdev`: /dev/null 1:3, zero 1:5, full 1:7, random 1:8, tty 5:0. Distinct
/// on purpose: a program may tell its streams apart by device -- Wine turns
/// all its debug output off when stderr's device is /dev/null's.
fn rdev_of(device: Device) -> u64 {
    match device {
        Device::Null => 0x103,
        Device::Zero => 0x105,
        Device::Full => 0x107,
        Device::Random => 0x108,
        Device::Tty => 0x500,
        Device::Hvc(n) => super::devices::makedev(HVC_MAJOR, n),
    }
}

struct DevHandle {
    device: Device,
    /// The node it was opened through, when that is one a program made
    /// ([`super::devices`]): `fstat` says what the node says.
    node: Option<super::devices::NodeMeta>,
}

impl std::fmt::Debug for DevHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.device)
    }
}

/// `hvc_console`'s major (`HVC_MAJOR`): its driver registers a device for
/// each of its `HVC_ALLOC_TTY_ADAPTERS` (8) minors when it loads.
pub const HVC_MAJOR: u32 = 229;
pub const HVC_MINORS: u32 = 8;
/// The consoles the emulator gives an arm64 guest, with a port behind each
/// (`SetupParameters.cpp`'s virtio consoles): hvc0, the kernel's console and
/// `-shell`'s, and hvc1, where `goldfish-logcat` writes for `-logcat`.
/// Without those options the emulator joins both to a `null` chardev:
/// what is written goes nowhere and nothing is ever there to read.
pub const HVC_PORTS: u32 = 2;

/// Whether the kernel has the emulator's consoles: with the emulator's host
/// side (`GEX_EMULATOR_HOST=1`), as [`crate::vsock`].
pub fn has_hvc() -> bool {
    crate::vsock::enabled()
}

/// The device a node numbered `dev` opens as, of those this module has:
/// the memory devices and the terminals, by Linux's numbers.
pub(super) fn open_numbered(dev: u64, node: super::devices::NodeMeta) -> Option<Arc<dyn FileHandle>> {
    let device = match (super::devices::major(dev), super::devices::minor(dev)) {
        // The kernel's log: each open reads it from its own place.
        (1, 11) => return Some(super::kmsg::Kmsg::open(Some(node))),
        // The loop devices' control, and the device-mapper's.
        (10, 237) => return Some(crate::loopdev::Control::open(Some(node))),
        (10, 236) => return Some(crate::dm::Control::open(Some(node))),
        // TUN and TAP devices' (`tun_miscdev`).
        (10, crate::tun::MISC_MINOR) => return Some(crate::tun::TunFile::open(Some(node))),
        // A DRM device's nodes, when the kernel has one.
        (crate::drm::MAJOR, minor) => return crate::drm::open(minor, node),
        (1, 3) => Device::Null,
        (1, 5) => Device::Zero,
        (1, 7) => Device::Full,
        (1, 8 | 9) => Device::Random,
        (5, 0 | 1) => Device::Tty,
        (HVC_MAJOR, n) if has_hvc() && n < HVC_PORTS => Device::Hvc(n),
        _ => return None,
    };
    Some(Arc::new(DevHandle { device, node: Some(node) }))
}

/// A device as [`DevHandle`]'s snapshot wrote it. Its node's metadata is
/// what it was when the snapshot was taken.
pub fn unsnap_device(r: &mut crate::snap::R<'_>) -> Result<Arc<dyn FileHandle>, crate::snap::Refused> {
    let (code, n) = (r.u8()?, r.u32()?);
    let device = match code {
        0 => Device::Null,
        1 => Device::Zero,
        2 => Device::Full,
        3 => Device::Random,
        4 => Device::Tty,
        5 => Device::Hvc(n),
        other => return Err(crate::snap::Refused::new(format!("a device {other}"))),
    };
    let node: Option<super::devices::NodeMeta> = if r.bool()? {
        let meta = Metadata::unsnap(r)?;
        Some(Arc::new(move || meta.clone()))
    } else {
        None
    };
    Ok(Arc::new(DevHandle { device, node }))
}

impl FileHandle for DevHandle {
    /// The device, and the node it was opened through as it was then
    /// ([`unsnap_device`]): it holds nothing else.
    fn snap(&self, w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        let (code, n) = match self.device {
            Device::Null => (0u8, 0),
            Device::Zero => (1, 0),
            Device::Full => (2, 0),
            Device::Random => (3, 0),
            Device::Tty => (4, 0),
            Device::Hvc(n) => (5, n),
        };
        w.u8(code);
        w.u32(n);
        w.bool(self.node.is_some());
        if let Some(node) = &self.node {
            node().snap(w);
        }
        Ok(crate::snap::KIND_DEVICE)
    }

    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> SysResult {
        match self.device {
            Device::Null => Ok(0),
            Device::Zero | Device::Full => {
                buf.fill(0);
                Ok(buf.len() as u64)
            }
            Device::Random => {
                try_fill_random(buf)?;
                Ok(buf.len() as u64)
            }
            // A terminal read has to come from the host's stdin, which the
            // kernel wires up separately. Through the VFS nothing is ever
            // typed: a reader waits, as it would at a terminal nobody types
            // at (it was end of file, and init's console shell, which init
            // starts again whenever it ends, ended at once, over and over).
            Device::Tty | Device::Hvc(_) => Err(Errno::EAGAIN),
        }
    }

    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        match self.device {
            Device::Full => Err(Errno::ENOSPC),
            _ => Ok(buf.len() as u64),
        }
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        if let Some(node) = &self.node {
            return Ok(node());
        }
        Ok(Metadata {
            file_type: FileType::CharDevice,
            size: 0,
            mode: 0o666,
            ino: 1,
            mtime: 0,
            nlink: 1,
            rdev: rdev_of(self.device),
            dev: 0,
            times: Default::default(),
            owner: None,
        })
    }

    fn is_stream(&self) -> bool {
        true
    }

    /// As Linux's: a seek on null, zero, full or a random source succeeds
    /// and leaves the offset at 0; only the terminal answers `ESPIPE`. (A
    /// Windows program's output to NUL seeks it, and an error there is
    /// "Invalid function.")
    fn seek(&self, _offset: i64, _whence: u32) -> Option<SysResult> {
        (self.device != Device::Tty).then_some(Ok(0))
    }

    fn is_tty(&self) -> bool {
        matches!(self.device, Device::Tty | Device::Hvc(_))
    }

    /// Nothing is ever there to read at a terminal here (`read_at`):
    /// readable said otherwise, a parked read found nothing and was tried
    /// again at once, for ever.
    fn poll_readable(&self) -> bool {
        !matches!(self.device, Device::Tty | Device::Hvc(_))
    }

    /// A terminal read waits here: a queue nothing notifies, since nothing
    /// is ever typed (without one a parked read was tried again and again,
    /// a CPU's worth of it, and the console shell's starved init's other
    /// services).
    fn wait_queue(&self) -> u32 {
        static NOBODY_TYPES: std::sync::OnceLock<crate::wait::Queue> = std::sync::OnceLock::new();
        match self.device {
            Device::Tty | Device::Hvc(_) => NOBODY_TYPES.get_or_init(crate::wait::Queue::new).id(),
            _ => 0,
        }
    }
}

/// The `/dev` filesystem.
pub struct DevFs {
    /// Nodes the host added, by name without a leading slash.
    extra: Vec<(String, Arc<dyn FileHandle>)>,
    /// Nodes the host added whose every open is a handle of its own (an
    /// audio device: each open is a stream with its own format and buffer).
    per_open: Vec<(String, Arc<dyn Fn() -> Arc<dyn FileHandle> + Send + Sync>)>,
    /// The pts numbers in use, when the system has pseudoterminals: `/dev/pts`
    /// lists them and `stat` answers for each (and for `/dev/ptmx`). Opening
    /// one is the kernel's (`open_pty`), not this filesystem's.
    pts: Option<Arc<dyn Fn() -> Vec<u32> + Send + Sync>>,
    /// Links the host added: name and target.
    links: Vec<(String, String)>,
}

impl DevFs {
    pub fn new() -> DevFs {
        let mut dev = DevFs { extra: Vec::new(), per_open: Vec::new(), pts: None, links: Vec::new() };
        // The kernel's log: every open reads it from its own place.
        dev.add_per_open("kmsg", Arc::new(|| super::kmsg::Kmsg::open(None) as Arc<dyn FileHandle>));
        dev
    }

    /// `/dev/ptmx` and `/dev/pts`, with `list` saying which pts numbers exist.
    pub fn add_pts(&mut self, list: Arc<dyn Fn() -> Vec<u32> + Send + Sync>) {
        self.pts = Some(list);
    }

    fn pts_node(&self, path: &str) -> Option<Metadata> {
        let list = self.pts.as_ref()?;
        let (ino, rdev, mode) = if path == "ptmx" {
            (crate::pty::PTMX_INO, crate::pty::PTMX_RDEV, 0o666)
        } else {
            let n: u32 = path.strip_prefix("pts/")?.parse().ok()?;
            if !list().contains(&n) {
                return None;
            }
            (crate::pty::pts_ino(n), crate::pty::pts_rdev(n), 0o620)
        };
        Some(Metadata {
            file_type: FileType::CharDevice,
            size: 0,
            mode,
            ino,
            mtime: 0,
            nlink: 1,
            rdev,
            dev: 0,
            times: Default::default(),
            owner: None,
        })
    }

    /// Add a device the host provides. The handle is shared, not cloned per
    /// open, so a device keeps state (e.g. a graphics context) across opens.
    pub fn add(&mut self, name: &str, handle: Arc<dyn FileHandle>) {
        self.extra.retain(|(n, _)| n != name);
        self.extra.push((name.to_string(), handle));
    }

    /// Add a device whose every open gets a new handle from `open`.
    pub fn add_per_open(&mut self, name: &str, open: Arc<dyn Fn() -> Arc<dyn FileHandle> + Send + Sync>) {
        self.per_open.retain(|(n, _)| n != name);
        self.per_open.push((name.to_string(), open));
    }

    /// The OSS audio devices, `dsp` and `mixer` (`oss`: a null output).
    pub fn add_oss(&mut self) {
        use super::oss::{OssHandle, OssNode};
        self.add_per_open("dsp", Arc::new(|| Arc::new(OssHandle::new(OssNode::Dsp)) as Arc<dyn FileHandle>));
        self.add_per_open("mixer", Arc::new(|| Arc::new(OssHandle::new(OssNode::Mixer)) as Arc<dyn FileHandle>));
    }

    /// A symbolic link `name` to `target`, as an init leaves in `/dev`
    /// (Android's `/dev/binder`, to the device in its binderfs).
    pub fn add_link(&mut self, name: &str, target: &str) {
        self.links.retain(|(n, _)| n != name);
        self.links.push((name.to_string(), target.to_string()));
    }

    fn device_of(path: &str) -> Option<Device> {
        Some(match path {
            "null" => Device::Null,
            "zero" => Device::Zero,
            "full" => Device::Full,
            "random" | "urandom" => Device::Random,
            "tty" | "console" => Device::Tty,
            _ => return None,
        })
    }
}

impl Default for DevFs {
    fn default() -> Self {
        Self::new()
    }
}

impl FileSystem for DevFs {
    /// Nothing of its own, unless the host added nodes (refused: the host
    /// adds them again itself, or not).
    fn snap(&self, _w: &mut crate::snap::W, _ids: &mut crate::snap::Ids) -> Result<crate::snap::Kind, crate::snap::Refused> {
        if !self.extra.is_empty() || !self.per_open.is_empty() || self.pts.is_some() || !self.links.is_empty() {
            return Err(crate::snap::Refused::new("a devtmpfs with nodes the host added"));
        }
        Ok(crate::snap::FS_DEVFS)
    }

    fn fs_type(&self) -> &'static str {
        "devtmpfs"
    }

    /// One number, whichever mount is asked: every mount of it is the one filesystem.
    fn dev(&self) -> u64 {
        super::anon_dev(super::DevKey::Kind("devtmpfs"))
    }
    fn open(&self, path: &str, flags: u64, _mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        // A directory opens for reading only.
        if super::writes(flags) && self.metadata(path).is_ok_and(|md| md.file_type == FileType::Directory) {
            return Err(Errno::EISDIR);
        }
        if let Some(device) = Self::device_of(path) {
            return Ok(Arc::new(DevHandle { device, node: None }));
        }
        if let Some((_, handle)) = self.extra.iter().find(|(n, _)| n == path) {
            return Ok(Arc::clone(handle));
        }
        if let Some((_, open)) = self.per_open.iter().find(|(n, _)| n == path) {
            return Ok(open());
        }
        if path.is_empty() {
            return Ok(Arc::new(DevDir {
                extra: self.extra.iter().map(|(n, _)| n.clone()).chain(self.per_open.iter().map(|(n, _)| n.clone())).collect(),
                pts: self.pts.is_some(),
                links: self.links.iter().map(|(n, _)| n.clone()).collect(),
            }));
        }
        if let (Some(list), "pts") = (self.pts.as_ref(), path) {
            return Ok(Arc::new(PtsDir { numbers: list() }));
        }
        if super::evdev::have_joy() {
            if path == "input" {
                return Ok(Arc::new(InputDir));
            }
            if let Some(pad) = super::evdev::node(path) {
                return super::evdev::open(pad);
            }
        }
        Err(Errno::ENOENT)
    }

    fn metadata(&self, path: &str) -> Result<Metadata, Errno> {
        if path.is_empty() {
            return Ok(Metadata::dir());
        }
        if let Some((_, open)) = self.per_open.iter().find(|(n, _)| n == path) {
            return open().metadata();
        }
        if let Some(device) = Self::device_of(path) {
            return Ok(Metadata {
                file_type: FileType::CharDevice,
                size: 0,
                mode: 0o666,
                ino: 1,
                mtime: 0,
                nlink: 1,
                rdev: rdev_of(device),
                dev: 0,
                times: Default::default(),
                owner: None,
            });
        }
        // A device the host added (`add`): what its handle says, as `fstat`
        // of an open one does. Without this `open` found it and `stat` did
        // not, so `ls /dev/gex-gl` and `access` said there was no GPU.
        if let Some((_, handle)) = self.extra.iter().find(|(n, _)| n == path) {
            return handle.metadata();
        }
        if path == "pts" && self.pts.is_some() {
            return Ok(Metadata::dir());
        }
        if super::evdev::have_joy() {
            if path == "input" {
                return Ok(Metadata { mtime: super::evdev::dir_mtime(), ..Metadata::dir() });
            }
            if let Some(md) = super::evdev::node(path).and_then(super::evdev::metadata) {
                return Ok(md);
            }
        }
        if let Some(md) = self.pts_node(path) {
            return Ok(md);
        }
        if matches!(path, "stdin" | "stdout" | "stderr" | "fd") || self.links.iter().any(|(n, _)| n == path) {
            return Ok(Metadata {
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
            });
        }
        Err(Errno::ENOENT)
    }

    /// No inotify on `/dev/input`: a program without udev then watches
    /// its mtime instead (see `evdev`).
    fn watch_key(&self, path: &str) -> Result<(Option<crate::inotify::Key>, bool), Errno> {
        if super::evdev::is_input_dir(path) {
            return Err(Errno::EACCES);
        }
        self.metadata(path).map(|m| (None, m.file_type == FileType::Directory))
    }

    fn read_link(&self, path: &str) -> Result<String, Errno> {
        Ok(match path {
            "stdin" => "/proc/self/fd/0".to_string(),
            "stdout" => "/proc/self/fd/1".to_string(),
            "stderr" => "/proc/self/fd/2".to_string(),
            "fd" => "/proc/self/fd".to_string(),
            _ => {
                if let Some((_, target)) = self.links.iter().find(|(n, _)| n == path) {
                    return Ok(target.clone());
                }
                self.metadata(path)?;
                return Err(Errno::EINVAL);
            }
        })
    }
}

#[derive(Debug)]
struct DevDir {
    /// Names the host added, so `ls /dev` shows them.
    extra: Vec<String>,
    /// Whether `ptmx` and `pts` exist.
    pts: bool,
    /// The links the host added.
    links: Vec<String>,
}

/// `/dev/input`: the connected game controllers (`evdev`).
#[derive(Debug)]
struct InputDir;

impl FileHandle for InputDir {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> SysResult {
        Err(Errno::EISDIR)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata { mtime: super::evdev::dir_mtime(), ..Metadata::dir() })
    }
    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        let mut out = vec![
            DirEntry { name: ".".into(), file_type: FileType::Directory, ino: 1 },
            DirEntry { name: "..".into(), file_type: FileType::Directory, ino: 1 },
        ];
        for name in super::evdev::names() {
            out.push(DirEntry { name, file_type: FileType::CharDevice, ino: 1 });
        }
        Ok(out)
    }
}

/// `/dev/pts`: one character device per pseudoterminal in use.
#[derive(Debug)]
struct PtsDir {
    numbers: Vec<u32>,
}

impl FileHandle for PtsDir {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> SysResult {
        Err(Errno::EISDIR)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata::dir())
    }
    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        let mut out = vec![
            DirEntry { name: ".".into(), file_type: FileType::Directory, ino: 1 },
            DirEntry { name: "..".into(), file_type: FileType::Directory, ino: 1 },
        ];
        for &n in &self.numbers {
            out.push(DirEntry { name: n.to_string(), file_type: FileType::CharDevice, ino: crate::pty::pts_ino(n) });
        }
        Ok(out)
    }
}

impl FileHandle for DevDir {
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> SysResult {
        Err(Errno::EISDIR)
    }
    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata::dir())
    }
    fn read_dir(&self) -> Result<Vec<DirEntry>, Errno> {
        let mut out = vec![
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
        ];
        for name in [
            "null", "zero", "full", "random", "urandom", "tty", "console",
        ]
        .iter()
        .map(|s| s.to_string())
        .chain(self.extra.iter().cloned())
        {
            out.push(DirEntry {
                name: name.into(),
                file_type: FileType::CharDevice,
                ino: 1,
            });
        }
        if super::evdev::have_joy() {
            out.push(DirEntry { name: "input".into(), file_type: FileType::Directory, ino: 1 });
        }
        if self.pts {
            out.push(DirEntry { name: "ptmx".into(), file_type: FileType::CharDevice, ino: crate::pty::PTMX_INO });
            out.push(DirEntry { name: "pts".into(), file_type: FileType::Directory, ino: 1 });
        }
        for name in ["stdin", "stdout", "stderr", "fd"].into_iter().chain(self.links.iter().map(String::as_str)) {
            out.push(DirEntry {
                name: name.into(),
                file_type: FileType::Symlink,
                ino: 1,
            });
        }
        Ok(out)
    }
}

/// Optional host-provided cryptographic RNG callback (e.g., `crypto.getRandomValues`
/// in browser/Node hosts). When registered, ordinary `/dev/urandom` and `getrandom`
/// reads MUST come from this backend (failing loud with `EIO` rather than silently
/// downgrading to SplitMix64 if the host CSPRNG fails).
static HOST_RANDOM: std::sync::OnceLock<fn(&mut [u8]) -> bool> = std::sync::OnceLock::new();
static RANDOM_WARN_SINK: std::sync::OnceLock<fn(&str)> = std::sync::OnceLock::new();

#[cfg(test)]
thread_local! {
    static TEST_HOST_RANDOM: std::cell::Cell<Option<fn(&mut [u8]) -> bool>> = const { std::cell::Cell::new(None) };
    static TEST_WARN_SINK: std::cell::Cell<Option<fn(&str)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_host_random(f: Option<fn(&mut [u8]) -> bool>) {
    TEST_HOST_RANDOM.with(|c| c.set(f));
}

/// Register the host CSPRNG backend for `/dev/urandom` and `getrandom`.
pub fn set_host_random(f: fn(&mut [u8]) -> bool) {
    let _ = HOST_RANDOM.set(f);
}

/// Register a host diagnostic sink for one-time entropy warnings (used by the
/// WebAssembly browser shim where `eprintln!` is a no-op).
pub fn set_random_warn_sink(f: fn(&str)) {
    let _ = RANDOM_WARN_SINK.set(f);
}

fn fill_splitmix_fallback(buf: &mut [u8]) {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};
    const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
    static SHARED: AtomicU64 = AtomicU64::new(0);
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    thread_local! {
        static STATE: Cell<u64> = const { Cell::new(0) };
    }
    let n = SHARED.fetch_add(1, Ordering::Relaxed);
    STATE.with(|s| {
        let mut x = s.get();
        if x == 0 {
            let local = 0u8;
            x = mix(super::tmpfs::now_ns() ^ mix(crate::sync::me() as u64 ^ (n << 32))
                ^ mix(&local as *const u8 as u64)) | 1;
        }
        x ^= mix(n.wrapping_mul(GOLDEN));
        for chunk in buf.chunks_mut(8) {
            x = x.wrapping_add(GOLDEN);
            let bytes = mix(x).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        s.set(x);
    });
}

/// Fill `buf` for guest-visible random interfaces (`/dev/urandom`, `/dev/random`,
/// `getrandom`, `/dev/hw_random`, `/proc/sys/kernel/random/{uuid,boot_id}`,
/// `QemuMiscPipe get_random`):
/// 1. If deterministic `crate::entropy` applies (explicit `GEX_FIXED_RANDOM` or
///    loader-only dynamic-linker placement draw), serve that stream.
/// 2. If a host CSPRNG backend is registered via [`set_host_random`], fill from
///    it or return `Err(Errno::EIO)` (never silently downgrading to SplitMix64).
/// 3. Only when no host backend is registered (e.g., standalone unit tests),
///    fall back to a per-thread SplitMix64 generator.
pub(crate) fn try_fill_random(buf: &mut [u8]) -> Result<(), Errno> {
    // A run made to repeat reads its own stream (`crate::entropy`).
    if crate::entropy::fill(buf) {
        return Ok(());
    }
    #[cfg(test)]
    if let Some(test_fn) = TEST_HOST_RANDOM.with(|c| c.get()) {
        return if test_fn(buf) { Ok(()) } else { Err(Errno::EIO) };
    }
    if let Some(host_fn) = HOST_RANDOM.get() {
        return if host_fn(buf) { Ok(()) } else { Err(Errno::EIO) };
    }
    fill_splitmix_fallback(buf);
    Ok(())
}

/// Best-effort random fill for internal non-cryptographic kernel callers
/// (virtual MAC addresses, netlink/vsock cookies, etc.); logs once via the
/// registered host diagnostic sink (or `eprintln!` natively) and falls back to
/// SplitMix64 rather than leaving `buf` untouched as zeros if host CSPRNG fails.
pub(crate) fn fill_random(buf: &mut [u8]) {
    if try_fill_random(buf).is_err() {
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        const MSG: &str = "[gex-kernel] host CSPRNG failed for internal non-crypto random caller; using SplitMix64 fallback";
        #[cfg(test)]
        if let Some(sink) = TEST_WARN_SINK.with(|c| c.get()) {
            sink(MSG);
            fill_splitmix_fallback(buf);
            return;
        }
        if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            if let Some(sink) = RANDOM_WARN_SINK.get() {
                sink(MSG);
            } else {
                eprintln!("{MSG}");
            }
        }
        fill_splitmix_fallback(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_differs_between_threads() {
        let read = || {
            let mut b = [0u8; 32];
            fill_random(&mut b);
            b
        };
        let a = read();
        let b = std::thread::spawn(read).join().unwrap();
        let c = std::thread::spawn(read).join().unwrap();
        assert_ne!(a, b, "two threads read the same bytes");
        assert_ne!(b, c, "two threads read the same bytes");
        assert_ne!(read(), a, "one thread read the same bytes twice");
    }

    #[test]
    fn host_random_backend_is_used_and_failure_does_not_downgrade() {
        let _entropy_lock = crate::entropy::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn fake_csprng(buf: &mut [u8]) -> bool {
            let seq = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u8;
            for (i, b) in buf.iter_mut().enumerate() {
                *b = 0xA0u8.wrapping_add(seq.wrapping_mul(37)).wrapping_add(i as u8);
            }
            true
        }
        fn failing_csprng(_buf: &mut [u8]) -> bool {
            false
        }
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_HOST_RANDOM.with(|c| c.set(None));
                TEST_WARN_SINK.with(|c| c.set(None));
            }
        }
        let _reset = Reset;

        // 1. Registered host CSPRNG serves `/dev/urandom` reads.
        TEST_HOST_RANDOM.with(|c| c.set(Some(fake_csprng)));
        let dev = DevFs::new().open("urandom", 0, 0).unwrap();
        let mut out = [0u8; 8];
        assert_eq!(dev.read_at(0, &mut out).unwrap(), 8);
        assert!(CALLS.load(std::sync::atomic::Ordering::Relaxed) >= 1);
        assert_eq!(out[1].wrapping_sub(out[0]), 1);

        // 2. Host CSPRNG failure returns EIO instead of silently falling back to SplitMix64.
        TEST_HOST_RANDOM.with(|c| c.set(Some(failing_csprng)));
        let mut out2 = [0u8; 8];
        assert_eq!(dev.read_at(0, &mut out2), Err(Errno::EIO));
        assert_eq!(out2, [0u8; 8], "buffer must remain untouched on host CSPRNG failure");

        // 3. Internal best-effort `fill_random` (MAC/cookie callers) emits through
        // the host warning sink and still fills non-zero bytes via SplitMix64.
        static WARN_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn count_warn(msg: &str) {
            assert!(msg.contains("SplitMix64 fallback"));
            WARN_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        TEST_WARN_SINK.with(|c| c.set(Some(count_warn)));
        let mut internal = [0u8; 16];
        fill_random(&mut internal);
        assert_ne!(internal, [0u8; 16], "internal best-effort fill_random must populate non-zero bytes");
        assert!(WARN_COUNT.load(std::sync::atomic::Ordering::Relaxed) >= 1, "host diagnostic sink must receive fallback warning");
    }

    #[test]
    fn device_numbers_are_real_and_distinct() {
        let fs = DevFs::new();
        let null = fs.metadata("null").unwrap();
        assert_eq!(null.rdev, 0x103, "/dev/null is 1:3");
        assert_ne!(null.rdev, fs.metadata("tty").unwrap().rdev);
        assert_ne!(null.rdev, fs.metadata("zero").unwrap().rdev);
        // The same number through an open descriptor, which is what `fstat` sees.
        assert_eq!(fs.open("null", 0, 0).unwrap().metadata().unwrap().rdev, 0x103);
    }

    #[test]
    fn null_reads_empty_and_swallows_writes() {
        let f = DevFs::new().open("null", 0, 0).unwrap();
        let mut buf = [0xffu8; 8];
        assert_eq!(f.read_at(0, &mut buf).unwrap(), 0);
        assert_eq!(f.write_at(0, b"discarded").unwrap(), 9);
    }

    #[test]
    fn seeks_as_linux() {
        let fs = DevFs::new();
        for dev in ["null", "zero", "full", "urandom"] {
            let f = fs.open(dev, 0, 0).unwrap();
            assert_eq!(f.seek(0, 2), Some(Ok(0)), "/dev/{dev} seeks to 0");
            assert_eq!(f.seek(100, 0), Some(Ok(0)), "/dev/{dev} stays at 0");
        }
        assert_eq!(fs.open("tty", 0, 0).unwrap().seek(0, 0), None, "/dev/tty is a stream");
    }

    #[test]
    fn zero_reads_zeros() {
        let f = DevFs::new().open("zero", 0, 0).unwrap();
        let mut buf = [0xffu8; 8];
        assert_eq!(f.read_at(0, &mut buf).unwrap(), 8);
        assert_eq!(buf, [0u8; 8]);
    }

    #[test]
    fn full_fails_writes_with_enospc() {
        let f = DevFs::new().open("full", 0, 0).unwrap();
        assert_eq!(f.write_at(0, b"x").err(), Some(Errno::ENOSPC));
    }

    #[test]
    fn standard_stream_names_are_symlinks_into_proc() {
        assert_eq!(DevFs::new().read_link("stdout").unwrap(), "/proc/self/fd/1");
        assert_eq!(
            DevFs::new().metadata("stdout").unwrap().file_type,
            FileType::Symlink
        );
    }

    #[test]
    fn unknown_devices_are_absent_rather_than_faked() {
        assert_eq!(DevFs::new().open("sda1", 0, 0).err(), Some(Errno::ENOENT));
    }

    /// A device the host adds is opened like any other, and the same handle
    /// comes back every time -- which is what lets one keep state across the
    /// several times a program opens it.
    /// `ttyname` compares `fstat` of the descriptor with `stat` of the name
    /// `/proc/self/fd` gives: `/dev/pts/N` must exist, as the same node.
    #[test]
    fn pts_lists_the_pairs_in_use_with_their_device_numbers() {
        let mut fs = DevFs::new();
        assert_eq!(fs.metadata("pts").err(), Some(Errno::ENOENT), "no pseudoterminals, no /dev/pts");
        fs.add_pts(Arc::new(|| vec![0, 3]));
        assert_eq!(fs.metadata("pts").unwrap().file_type, FileType::Directory);
        let names: Vec<String> = fs.open("pts", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, [".", "..", "0", "3"]);
        let md = fs.metadata("pts/3").unwrap();
        assert_eq!((md.file_type, md.rdev, md.ino), (FileType::CharDevice, 0x8803, crate::pty::pts_ino(3)));
        assert_eq!(fs.metadata("pts/1").err(), Some(Errno::ENOENT));
        assert_eq!(fs.metadata("ptmx").unwrap().rdev, (5 << 8) | 2);
        let root: Vec<String> = fs.open("", 0, 0).unwrap().read_dir().unwrap().into_iter().map(|e| e.name).collect();
        assert!(root.iter().any(|n| n == "pts") && root.iter().any(|n| n == "ptmx"));
    }

    #[test]
    fn a_host_device_is_openable_and_shared() {
        #[derive(Debug)]
        struct Counter(std::sync::atomic::AtomicU32);
        impl FileHandle for Counter {
            fn read_at(&self, _o: u64, _b: &mut [u8]) -> SysResult {
                Err(Errno::EINVAL)
            }
            fn metadata(&self) -> Result<Metadata, Errno> {
                Ok(Metadata {
                    file_type: FileType::CharDevice,
                    size: 0,
                    mode: 0o666,
                    ino: 0,
                    mtime: 0,
                    nlink: 1,
                    rdev: 0,
                    dev: 0,
                    times: Default::default(),
                    owner: None,
                })
            }
            fn ioctl(
                &self,
                _m: &mut crate::GuestMem<'_>,
                request: u64,
                _arg: u64,
            ) -> Option<SysResult> {
                if request == 42 {
                    let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Some(Ok(n as u64))
                } else {
                    None
                }
            }
        }
        let device = Arc::new(Counter(std::sync::atomic::AtomicU32::new(0)));
        let mut fs = DevFs::new();
        fs.add("gex-thing", device);
        let a = fs.open("gex-thing", 0, 0).unwrap();
        let b = fs.open("gex-thing", 0, 0).unwrap();
        let mut bytes = [0u8; 16];
        let mut mem = crate::GuestMem::new(&mut bytes);
        assert_eq!(a.ioctl(&mut mem, 42, 0), Some(Ok(0)));
        assert_eq!(b.ioctl(&mut mem, 42, 0), Some(Ok(1)), "the same device");
        assert_eq!(a.ioctl(&mut mem, 7, 0), None, "not its ioctl");
        // And it is listed, so `ls /dev` shows it.
        let names: Vec<String> = fs
            .open("", 0, 0)
            .unwrap()
            .read_dir()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.iter().any(|n| n == "gex-thing"));
        // And stat finds what open does: the name, as the handle describes it.
        assert_eq!(fs.metadata("gex-thing").unwrap().file_type, FileType::CharDevice);
        assert_eq!(fs.metadata("gex-other").err(), Some(Errno::ENOENT));
    }
}
