//! Bluetooth as the Android emulator's guest has it: `/dev/vhci` (a host
//! controller interface whose controller is a program reading and writing
//! H4 frames), `AF_BLUETOOTH` HCI sockets (the management channel and the
//! user channel), and `/dev/rfkill`. After Linux 6.18's
//! `drivers/bluetooth/hci_vhci.c`, `net/bluetooth/hci_core.c`,
//! `hci_sock.c`, `mgmt.c` and `net/rfkill/core.c`; the spec, with every
//! rule's source line, is the oracle directory's `drafts/bt-spec.md`.
//!
//! The emulator's chain: `bt_vhci_forwarder` opens `/dev/vhci` (a device,
//! `hci0`, is made a second later) and passes H4 frames between it and the
//! virtio console the host's controller is on; the default Bluetooth HAL
//! finds `hci0` over the management channel, unblocks its rfkill switch and
//! takes the device whole as a user channel, through which the stack's
//! frames go verbatim.
//!
//! **Not as Linux:** a new device is not put through the kernel's own HCI
//! set-up (`hci_init_sync`'s reset and reads, through the controller): it
//! is announced at once, and is down, as Linux leaves it two seconds after
//! that set-up (`HCI_AUTO_OFF`). The HAL resets the controller itself on
//! the emulator's boards, and takes the device as a user channel, which
//! Linux opens with no traffic either. So the controller sees no
//! kernel-made commands, and the forwarder's first command is the HAL's
//! reset. Management commands other than reading the version, the
//! commands and the index list are refused loudly (`NOT_SUPPORTED`); the
//! raw, monitor and logging channels bind and carry nothing. An rfkill
//! switch is at `devices/virtual/rfkill/rfkillN`, not under its `hci0`.
//! Only with the emulator's devices (`GEX_EMULATOR_HOST=1`).

use crate::errno::{Errno, SysResult};
use crate::vfs::{FileHandle, FileType, Metadata};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

/// `AF_BLUETOOTH`.
pub const AF_BLUETOOTH: u64 = 31;
/// `BTPROTO_HCI`.
pub const BTPROTO_HCI: u64 = 1;
/// `/dev/vhci`'s misc minor (`VHCI_MINOR`).
pub const VHCI_MINOR: u32 = 137;
/// `/dev/rfkill`'s misc minor (`RFKILL_MINOR`).
pub const RFKILL_MINOR: u32 = 242;

/// `HCI_MAX_FRAME_SIZE`: a frame with its type byte.
const MAX_FRAME: usize = 1028;
const HCI_DEV_NONE: u16 = 0xffff;
const CHANNEL_RAW: u16 = 0;
const CHANNEL_USER: u16 = 1;
const CHANNEL_MONITOR: u16 = 2;
const CHANNEL_CONTROL: u16 = 3;
const CHANNEL_LOGGING: u16 = 4;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
const EUSERS: Errno = Errno(87);
const ERFKILL: Errno = Errno(132);

/// Whether the kernel has these devices: the emulator's.
pub fn present() -> bool {
    crate::vsock::enabled()
}

/// One HCI device (`struct hci_dev`), as this kernel keeps it.
struct Hdev {
    id: u16,
    up: bool,
    user: bool,
    rfkilled: bool,
    /// `HCI_UNREGISTER`: its vhci closed; kept until no socket holds it.
    gone: bool,
    /// Sockets bound to it (`hci_dev_hold`), and the registration's own.
    refs: u32,
    /// Frames for the controller, each with its type byte (vhci's `readq`).
    to_ctrl: VecDeque<Vec<u8>>,
    vhci: crate::wait::Queue,
    rfkill: u32,
}

/// An rfkill switch (`struct rfkill`), only HCI's here.
struct Switch {
    idx: u32,
    kind: u8,
    soft: bool,
    hdev: u16,
    /// `soft` as its sysfs directory reads it: sysfs asks for a switch's
    /// variables while the state's lock is held (an announcement made by
    /// `register` or `set_block`), so the directory keeps its own copy.
    shown: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    /// Registered and gone devices, newest first (`hci_dev_list`).
    devs: Vec<Hdev>,
    socks: Vec<Weak<HciSocket>>,
    switches: Vec<Switch>,
    rfkill_no: u32,
    rfkill_fds: Vec<Weak<RfkillFile>>,
    /// `rfkill_global_states[type].cur`, set by `CHANGE_ALL`.
    global_soft: [bool; 9],
    /// Sockets taken from `socks` while the lock is held, let go only after
    /// it (`StateGuard`): a socket whose last other holder closed it then
    /// ends here, and its release takes the lock.
    held: Vec<Arc<HciSocket>>,
}

/// The state, locked; what it took hold of is let go after the lock.
struct StateGuard(Option<MutexGuard<'static, State>>);

impl std::ops::Deref for StateGuard {
    type Target = State;
    fn deref(&self) -> &State {
        self.0.as_ref().expect("held")
    }
}

impl std::ops::DerefMut for StateGuard {
    fn deref_mut(&mut self) -> &mut State {
        self.0.as_mut().expect("held")
    }
}

impl Drop for StateGuard {
    fn drop(&mut self) {
        let held = self.0.as_mut().map(|s| std::mem::take(&mut s.held));
        self.0 = None;
        drop(held);
    }
}

fn state() -> StateGuard {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    StateGuard(Some(S.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())))
}

impl State {
    fn dev(&mut self, id: u16) -> Option<&mut Hdev> {
        self.devs.iter_mut().find(|d| d.id == id)
    }

    fn live(&mut self, id: u16) -> Option<&mut Hdev> {
        self.devs.iter_mut().find(|d| d.id == id && !d.gone)
    }

    /// `hci_dev_put`: the index is free once nothing holds it.
    fn put(&mut self, id: u16) {
        if let Some(d) = self.dev(id) {
            d.refs = d.refs.saturating_sub(1);
        }
        self.devs.retain(|d| !(d.id == id && d.gone && d.refs == 0));
    }

    fn socks(&mut self) -> Vec<Arc<HciSocket>> {
        self.socks.retain(|w| w.strong_count() > 0);
        let live: Vec<_> = self.socks.iter().filter_map(Weak::upgrade).collect();
        self.held.extend(live.iter().cloned());
        live
    }

    /// An index event (`mgmt_index_added`/`removed`) to every bound control
    /// socket but `binding`, a socket whose own lock the caller holds (it is
    /// being bound, so it is not yet a bound control socket).
    fn index_event_but(&mut self, added: bool, id: u16, binding: Option<&HciSocket>) {
        let ev = mgmt_msg(if added { 0x0004 } else { 0x0005 }, id, &[]);
        for s in self.socks() {
            if binding.is_some_and(|b| std::ptr::eq(b, &*s)) {
                continue;
            }
            let mut st = s.st();
            if st.bound && st.channel == CHANNEL_CONTROL {
                st.rx.push_back(ev.clone());
                drop(st);
                s.queue.notify();
            }
        }
    }

    fn index_event(&mut self, added: bool, id: u16) {
        self.index_event_but(added, id, None);
    }

    /// An rfkill event to every open `/dev/rfkill`.
    fn rfkill_event(&mut self, ev: [u8; 9]) {
        self.rfkill_fds.retain(|w| w.strong_count() > 0);
        for f in self.rfkill_fds.iter().filter_map(Weak::upgrade) {
            f.push(ev);
        }
    }

    /// `hci_register_dev`, then what its power-on leaves (see the module's
    /// note): the lowest free index, its rfkill switch, announced.
    fn register(&mut self) -> u16 {
        let mut id = 0u16;
        while self.devs.iter().any(|d| d.id == id) {
            id += 1;
        }
        let idx = self.rfkill_no;
        self.rfkill_no += 1;
        let soft = self.global_soft[2];
        self.devs.insert(0, Hdev { id, up: false, user: false, rfkilled: soft, gone: false, refs: 1, to_ctrl: VecDeque::new(), vhci: crate::wait::Queue::new(), rfkill: idx });
        crate::vfs::sysfs::add(crate::vfs::sysfs::Device { subsystem: "bluetooth".into(), name: format!("hci{id}"), major: 0, minor: 0, mode: None, attrs: Some(Arc::new(HciAttrs)) }, true);
        let shown = Arc::new(AtomicBool::new(soft));
        let sw = Switch { idx, kind: 2, soft, hdev: id, shown: shown.clone() };
        let ev = sw.event(0);
        self.switches.push(sw);
        let attrs = SwitchAttrs { idx, name: format!("hci{id}"), soft: shown };
        crate::vfs::sysfs::add(crate::vfs::sysfs::Device { subsystem: "rfkill".into(), name: format!("rfkill{idx}"), major: 0, minor: 0, mode: None, attrs: Some(Arc::new(attrs)) }, true);
        self.rfkill_event(ev);
        self.index_event(true, id);
        id
    }

    /// `hci_unregister_dev`: off the list, closed, its index removed, its
    /// sockets told (`EPIPE`), its switch and directory gone.
    fn unregister(&mut self, id: u16) {
        let Some(d) = self.dev(id) else { return };
        d.gone = true;
        d.up = false;
        d.to_ctrl.clear();
        let rfkill = d.rfkill;
        self.index_event(false, id);
        for s in self.socks() {
            let mut st = s.st();
            if st.hdev == Some(id) {
                st.err = Some(Errno::EPIPE);
                drop(st);
                s.queue.notify();
            }
        }
        if let Some(i) = self.switches.iter().position(|s| s.idx == rfkill) {
            let sw = self.switches.remove(i);
            crate::vfs::sysfs::remove("rfkill", &format!("rfkill{}", sw.idx));
            self.rfkill_event(sw.event(1));
        }
        crate::vfs::sysfs::remove("bluetooth", &format!("hci{id}"));
        self.put(id);
    }

    /// `rfkill_set_block` with HCI's hook (`hci_rfkill_set_block`): refused
    /// while a user channel holds the device; an event only for a change.
    fn set_block(&mut self, i: usize, blocked: bool) {
        let hdev = self.switches[i].hdev;
        let Some(d) = self.live(hdev) else { return };
        if d.user {
            return;
        }
        d.rfkilled = blocked;
        if blocked && d.up {
            d.up = false;
            d.to_ctrl.clear();
        }
        if self.switches[i].soft != blocked {
            self.switches[i].soft = blocked;
            self.switches[i].shown.store(blocked, Ordering::Relaxed);
            let ev = self.switches[i].event(2);
            let name = format!("rfkill{}", self.switches[i].idx);
            crate::vfs::sysfs::event("rfkill", &name, "change");
            self.rfkill_event(ev);
        }
    }
}

impl Switch {
    /// `struct rfkill_event_ext`, with op `op`.
    fn event(&self, op: u8) -> [u8; 9] {
        let mut e = [0u8; 9];
        e[..4].copy_from_slice(&self.idx.to_le_bytes());
        e[4] = self.kind;
        e[5] = op;
        e[6] = self.soft as u8;
        e
    }
}

/// A management message: header (opcode, index, length) and payload.
fn mgmt_msg(opcode: u16, index: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(6 + payload.len());
    v.extend_from_slice(&opcode.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

fn now_ns() -> u64 {
    let (s, n) = crate::syscalls::system_clock();
    s * 1_000_000_000 + n as u64
}

// -- /dev/vhci -----------------------------------------------------------

/// One open of `/dev/vhci`: at most one device, made by its create packet
/// or a second after the open (`vhci_open_timeout`).
pub struct VhciFile {
    opened: u64,
    st: Mutex<VhciState>,
    /// Woken when this open's device is made (its reply is to be read).
    queue: crate::wait::Queue,
    node: crate::vfs::devices::NodeMeta,
}

struct VhciState {
    hdev: Option<u16>,
    /// The timer is over (fired or cancelled by a create packet).
    timer_done: bool,
}

impl std::fmt::Debug for VhciFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "vhci {:?}", self.st.lock().unwrap_or_else(|e| e.into_inner()).hdev)
    }
}

/// `vhci_open`.
pub fn open_vhci(node: crate::vfs::devices::NodeMeta) -> Result<Arc<dyn FileHandle>, Errno> {
    Ok(Arc::new(VhciFile { opened: now_ns(), st: Mutex::new(VhciState { hdev: None, timer_done: false }), queue: crate::wait::Queue::new(), node }))
}

impl VhciFile {
    fn vst(&self) -> MutexGuard<'_, VhciState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The open timer, run when it is due and someone looks.
    fn timer(&self) {
        let due = {
            let v = self.vst();
            !v.timer_done && now_ns().saturating_sub(self.opened) >= 1_000_000_000
        };
        if due {
            let _ = self.create(0x00);
        }
    }

    /// `__vhci_create_device`: the device and its reply, `ff <opcode> <id>`,
    /// first in line for the controller.
    fn create(&self, opcode: u8) -> Result<(), Errno> {
        let mut v = self.vst();
        v.timer_done = true;
        if v.hdev.is_some() {
            return Err(Errno::EBADFD);
        }
        if opcode & 0x3c != 0 {
            return Err(Errno::EINVAL);
        }
        if opcode & 0xc0 != 0 {
            crate::bpf::say_once("a vhci device made unconfigured or raw (not here)");
            return Err(Errno::EINVAL);
        }
        let mut s = state();
        let id = s.register();
        let mut reply = vec![0xff, opcode];
        reply.extend_from_slice(&id.to_le_bytes());
        if let Some(d) = s.dev(id) {
            d.to_ctrl.push_front(reply);
        }
        v.hdev = Some(id);
        drop(s);
        drop(v);
        self.queue.notify();
        Ok(())
    }
}

impl Drop for VhciFile {
    /// `vhci_release`: the device goes.
    fn drop(&mut self) {
        if let Some(id) = self.vst().hdev {
            state().unregister(id);
        }
    }
}

impl FileHandle for VhciFile {
    /// `vhci_read`: one frame a read, the rest of a short read lost.
    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> SysResult {
        if buf.is_empty() {
            return Ok(0);
        }
        self.timer();
        let Some(id) = self.vst().hdev else { return Err(Errno::EAGAIN) };
        let mut s = state();
        let Some(frame) = s.dev(id).and_then(|d| d.to_ctrl.pop_front()) else { return Err(Errno::EAGAIN) };
        let n = frame.len().min(buf.len());
        buf[..n].copy_from_slice(&frame[..n]);
        Ok(n as u64)
    }

    /// `vhci_write`: a frame from the controller, whole or not at all.
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        if buf.len() < 2 || buf.len() > MAX_FRAME {
            return Err(Errno::EINVAL);
        }
        match buf[0] {
            0xff => {
                if buf.len() != 2 {
                    // The timer is cancelled first, whatever follows.
                    self.vst().timer_done = true;
                    return Err(Errno::EINVAL);
                }
                self.create(buf[1]).map(|_| 2)
            }
            0x04 | 0x02 | 0x03 | 0x05 => {
                self.timer();
                let Some(id) = self.vst().hdev else { return Err(Errno::ENODEV) };
                let mut s = state();
                let d = s.dev(id).ok_or(Errno::ENODEV)?;
                if !d.up {
                    return Err(Errno::ENXIO);
                }
                // `hci_rx_work`: to the user channel; with none, the kernel
                // would take it, and nothing here does.
                if d.user {
                    for sock in s.socks() {
                        let mut st = sock.st();
                        if st.bound && st.channel == CHANNEL_USER && st.hdev == Some(id) {
                            st.rx.push_back(buf.to_vec());
                            drop(st);
                            sock.queue.notify();
                        }
                    }
                }
                Ok(buf.len() as u64)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn keeps_records(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        true
    }

    /// `vhci_poll`: readable or writable, never both.
    fn poll_readable(&self) -> bool {
        self.timer();
        let Some(id) = self.vst().hdev else { return false };
        state().dev(id).is_some_and(|d| !d.to_ctrl.is_empty())
    }

    fn poll_writable(&self) -> bool {
        !self.poll_readable()
    }

    fn ready_in_ns(&self) -> Option<u64> {
        let v = self.vst();
        (!v.timer_done).then(|| (self.opened + 1_000_000_000).saturating_sub(now_ns()))
    }

    /// The device's queue once there is one; this open's until then.
    fn wait_queue(&self) -> u32 {
        match self.vst().hdev {
            Some(id) => state().dev(id).map_or(self.queue.id(), |d| d.vhci.id()),
            None => self.queue.id(),
        }
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok((self.node)())
    }
}

// -- HCI sockets ---------------------------------------------------------

/// `socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI)`.
pub struct HciSocket {
    st: Mutex<Sock>,
    queue: crate::wait::Queue,
}

#[derive(Default)]
struct Sock {
    bound: bool,
    channel: u16,
    hdev: Option<u16>,
    trusted: bool,
    err: Option<Errno>,
    rx: VecDeque<Vec<u8>>,
}

impl std::fmt::Debug for HciSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.st();
        write!(f, "hci socket channel {} hdev {:?}", st.channel, st.hdev)
    }
}

/// `bt_sock_create` and `hci_sock_create`: the protocol, then the type.
pub fn create(kind: u64, protocol: u64) -> Result<Arc<HciSocket>, Errno> {
    const SOCK_RAW: u64 = 3;
    if protocol >= 9 {
        return Err(Errno::EINVAL);
    }
    if protocol != BTPROTO_HCI {
        crate::bpf::say_once(&format!("a Bluetooth socket of protocol {protocol} (only HCI's here)"));
        return Err(Errno::EPROTONOSUPPORT);
    }
    if kind != SOCK_RAW {
        return Err(Errno::ESOCKTNOSUPPORT);
    }
    let s = Arc::new(HciSocket { st: Mutex::new(Sock::default()), queue: crate::wait::Queue::new() });
    state().socks.push(Arc::downgrade(&s));
    Ok(s)
}

impl HciSocket {
    fn st(&self) -> MutexGuard<'_, Sock> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `hci_sock_bind`; `caps` says whether the caller has a capability.
    pub fn bind(&self, addr: &[u8], caps: &dyn Fn(u32) -> bool) -> Result<(), Errno> {
        let mut a = [0u8; 6];
        let n = addr.len().min(6);
        a[..n].copy_from_slice(&addr[..n]);
        let family = u16::from_le_bytes([a[0], a[1]]);
        let dev = u16::from_le_bytes([a[2], a[3]]);
        let channel = u16::from_le_bytes([a[4], a[5]]);
        if family as u64 != AF_BLUETOOTH {
            return Err(Errno::EINVAL);
        }
        let mut s = state();
        let mut st = self.st();
        // Detached from a device that went.
        if let Some(h) = st.hdev {
            if s.dev(h).is_none_or(|d| d.gone) {
                st.hdev = None;
                st.bound = false;
                s.put(h);
            }
        }
        if st.bound {
            return Err(Errno::EALREADY);
        }
        match channel {
            CHANNEL_RAW => {
                if st.hdev.is_some() {
                    return Err(Errno::EALREADY);
                }
                if dev != HCI_DEV_NONE {
                    let d = s.live(dev).ok_or(Errno::ENODEV)?;
                    d.refs += 1;
                    st.hdev = Some(dev);
                }
                st.trusted = caps(CAP_NET_ADMIN);
                crate::bpf::say_once("an HCI raw-channel socket (it carries nothing here)");
            }
            CHANNEL_USER => {
                if st.hdev.is_some() {
                    return Err(Errno::EALREADY);
                }
                if dev == HCI_DEV_NONE {
                    return Err(Errno::EINVAL);
                }
                if !caps(CAP_NET_ADMIN) {
                    return Err(Errno::EPERM);
                }
                let d = s.live(dev).ok_or(Errno::ENODEV)?;
                if d.up {
                    return Err(Errno::EBUSY);
                }
                if d.user {
                    return Err(EUSERS);
                }
                d.user = true;
                s.index_event_but(false, dev, Some(self));
                // `hci_dev_open`: refused while blocked; no traffic.
                let d = s.live(dev).ok_or(Errno::ENODEV)?;
                if d.rfkilled {
                    d.user = false;
                    s.index_event_but(true, dev, Some(self));
                    return Err(ERFKILL);
                }
                d.up = true;
                d.refs += 1;
                st.hdev = Some(dev);
                st.trusted = true;
            }
            CHANNEL_CONTROL => {
                if dev != HCI_DEV_NONE {
                    return Err(Errno::EINVAL);
                }
                st.trusted = caps(CAP_NET_ADMIN);
            }
            CHANNEL_MONITOR | CHANNEL_LOGGING => {
                if dev != HCI_DEV_NONE {
                    return Err(Errno::EINVAL);
                }
                if !caps(if channel == CHANNEL_MONITOR { CAP_NET_RAW } else { CAP_NET_ADMIN }) {
                    return Err(Errno::EPERM);
                }
                crate::bpf::say_once("an HCI monitor or logging socket (it carries nothing here)");
            }
            _ => return Err(Errno::EINVAL),
        }
        st.channel = channel;
        st.bound = true;
        Ok(())
    }

    /// `hci_sock_getname`: `{AF_BLUETOOTH, index, channel}`.
    pub fn name(&self, peer: bool) -> Result<Vec<u8>, Errno> {
        if peer {
            return Err(Errno::EOPNOTSUPP);
        }
        let st = self.st();
        let id = st.hdev.ok_or(Errno::EBADFD)?;
        if state().dev(id).is_none_or(|d| d.gone) {
            return Err(Errno::EPIPE);
        }
        let mut v = (AF_BLUETOOTH as u16).to_le_bytes().to_vec();
        v.extend_from_slice(&id.to_le_bytes());
        v.extend_from_slice(&st.channel.to_le_bytes());
        Ok(v)
    }

    /// `hci_mgmt_cmd`, for the three commands answered here.
    fn mgmt(&self, buf: &[u8], trusted: bool) -> SysResult {
        if buf.len() < 6 {
            return Err(Errno::EINVAL);
        }
        let opcode = u16::from_le_bytes([buf[0], buf[1]]);
        let index = u16::from_le_bytes([buf[2], buf[3]]);
        let len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
        if len != buf.len() - 6 {
            return Err(Errno::EINVAL);
        }
        let status = |st: u8| mgmt_msg(0x0002, index, &[opcode as u8, (opcode >> 8) as u8, st]);
        let s = state();
        let reply = if opcode == 0 || opcode >= 92 {
            status(0x01)
        } else if !(1..=3).contains(&opcode) {
            crate::bpf::say_once(&format!("Bluetooth management command {opcode:#06x} (not here)"));
            status(0x0c)
        } else if index != HCI_DEV_NONE {
            status(0x11)
        } else if len != 0 {
            status(0x0d)
        } else {
            let mut data = vec![opcode as u8, (opcode >> 8) as u8, 0];
            match opcode {
                1 => data.extend_from_slice(&[1, 23, 0]),
                2 => {
                    let (cmds, evs): (Vec<u16>, Vec<u16>) = if trusted {
                        ((0x0003..=0x005b).collect(), (0x0003..=0x0027).chain(0x002a..=0x0030).collect())
                    } else {
                        (vec![0x0003, 0x0004, 0x0036, 0x0037, 0x003c, 0x0042, 0x0048, 0x0049, 0x004b, 0x004d], vec![0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x001d, 0x001e, 0x001f, 0x0020, 0x0021, 0x0025, 0x0027])
                    };
                    data.extend_from_slice(&(cmds.len() as u16).to_le_bytes());
                    data.extend_from_slice(&(evs.len() as u16).to_le_bytes());
                    for o in cmds.iter().chain(&evs) {
                        data.extend_from_slice(&o.to_le_bytes());
                    }
                }
                _ => {
                    let ids: Vec<u16> = s.devs.iter().filter(|d| !d.gone && !d.user).map(|d| d.id).collect();
                    data.extend_from_slice(&(ids.len() as u16).to_le_bytes());
                    for id in ids {
                        data.extend_from_slice(&id.to_le_bytes());
                    }
                }
            }
            let r = mgmt_msg(0x0001, index, &data);
            drop(s);
            self.st().rx.push_back(r);
            self.queue.notify();
            return Ok(buf.len() as u64);
        };
        drop(s);
        self.st().rx.push_back(reply);
        self.queue.notify();
        // A command refused with a status: the write says 0.
        Ok(0)
    }
}

impl Drop for HciSocket {
    /// `hci_sock_release`: a user channel's device is closed and announced
    /// again.
    fn drop(&mut self) {
        let st = self.st.get_mut().unwrap_or_else(|e| e.into_inner());
        let Some(id) = st.hdev else { return };
        let user = st.channel == CHANNEL_USER && st.bound;
        let mut s = state();
        if user {
            if let Some(d) = s.live(id) {
                d.up = false;
                d.to_ctrl.clear();
                d.user = false;
                s.index_event(true, id);
            }
        }
        s.put(id);
    }
}

impl FileHandle for HciSocket {
    /// `hci_sock_recvmsg`: a pending error first, then one datagram.
    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> SysResult {
        let mut st = self.st();
        if let Some(e) = st.err.take() {
            return Err(e);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(frame) = st.rx.pop_front() else { return Err(Errno::EAGAIN) };
        let n = frame.len().min(buf.len());
        buf[..n].copy_from_slice(&frame[..n]);
        Ok(n as u64)
    }

    /// `hci_sock_sendmsg`.
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        let (bound, channel, hdev, trusted) = {
            let mut st = self.st();
            let mtu = if st.bound { MAX_FRAME } else { 0 };
            if buf.len() < 4 || buf.len() > mtu {
                return Err(Errno::EINVAL);
            }
            if let Some(e) = st.err.take() {
                return Err(e);
            }
            (st.bound, st.channel, st.hdev, st.trusted)
        };
        debug_assert!(bound);
        match channel {
            CHANNEL_MONITOR => return Err(Errno::EOPNOTSUPP),
            CHANNEL_LOGGING => return Ok(buf.len() as u64),
            CHANNEL_CONTROL => return self.mgmt(buf, trusted),
            _ => {}
        }
        let id = hdev.ok_or(Errno::EBADFD)?;
        let mut s = state();
        let d = s.dev(id).ok_or(Errno::EPIPE)?;
        if d.gone {
            return Err(Errno::EPIPE);
        }
        if !d.up {
            return Err(Errno::ENETDOWN);
        }
        if channel != CHANNEL_USER {
            crate::bpf::say_once("a frame on an HCI raw-channel socket (not here)");
            return Err(Errno::EOPNOTSUPP);
        }
        if !matches!(buf[0], 0x01 | 0x02 | 0x03 | 0x05 | 0xf1) {
            return Err(Errno::EINVAL);
        }
        if buf[0] == 0xf1 {
            crate::bpf::say_once("an HCI driver command (not here)");
            return Ok(buf.len() as u64);
        }
        d.to_ctrl.push_back(buf.to_vec());
        let q = d.vhci.id();
        drop(s);
        crate::wait::notify(q);
        Ok(buf.len() as u64)
    }

    fn keeps_records(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        true
    }

    fn poll_readable(&self) -> bool {
        let st = self.st();
        !st.rx.is_empty() || st.err.is_some()
    }

    fn poll_in(&self) -> bool {
        !self.st().rx.is_empty()
    }

    fn poll_writable(&self) -> bool {
        true
    }

    fn poll_err(&self) -> bool {
        self.st().err.is_some()
    }

    fn wait_queue(&self) -> u32 {
        self.queue.id()
    }

    fn wakes(&self) -> Option<u64> {
        Some(self.queue.wakes())
    }

    fn as_hci_socket(self: Arc<Self>) -> Option<Arc<HciSocket>> {
        Some(self)
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok(Metadata { file_type: FileType::Socket, size: 0, mode: 0o777, ino: crate::vfs::anon_ino(self as *const Self as *const u8), mtime: 0, nlink: 1, rdev: 0, dev: 0, times: Default::default(), owner: None })
    }
}

// -- /dev/rfkill -----------------------------------------------------------

/// One open of `/dev/rfkill`: its queue of events.
pub struct RfkillFile {
    st: Mutex<(VecDeque<[u8; 9]>, usize)>,
    queue: crate::wait::Queue,
    node: crate::vfs::devices::NodeMeta,
}

impl std::fmt::Debug for RfkillFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rfkill")
    }
}

/// `rfkill_fop_open`: an `ADD` event for each switch, in registration
/// order.
pub fn open_rfkill(node: crate::vfs::devices::NodeMeta) -> Result<Arc<dyn FileHandle>, Errno> {
    let mut s = state();
    let events: VecDeque<[u8; 9]> = s.switches.iter().map(|w| w.event(0)).collect();
    let f = Arc::new(RfkillFile { st: Mutex::new((events, 8)), queue: crate::wait::Queue::new(), node });
    s.rfkill_fds.push(Arc::downgrade(&f));
    Ok(f)
}

impl RfkillFile {
    fn push(&self, ev: [u8; 9]) {
        {
            let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
            if st.0.len() >= 1000 {
                return;
            }
            st.0.push_back(ev);
        }
        self.queue.notify();
    }
}

impl FileHandle for RfkillFile {
    /// `rfkill_fop_read`: one event a read, `max_size` bytes of it at most.
    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> SysResult {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        let max = st.1;
        let Some(ev) = st.0.pop_front() else { return Err(Errno::EAGAIN) };
        let n = buf.len().min(9).min(max);
        buf[..n].copy_from_slice(&ev[..n]);
        Ok(n as u64)
    }

    /// `rfkill_fop_write`: `CHANGE` or `CHANGE_ALL`; the count, whether or
    /// not anything matched.
    fn write_at(&self, _offset: u64, buf: &[u8]) -> SysResult {
        if buf.len() < 7 {
            return Err(Errno::EINVAL);
        }
        let max = self.st.lock().unwrap_or_else(|e| e.into_inner()).1;
        let count = buf.len().min(9).min(max);
        let idx = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let (kind, op, soft) = (buf[4], buf[5], buf[6] != 0);
        if kind >= 9 {
            return Err(Errno::EINVAL);
        }
        let mut s = state();
        match op {
            3 => {
                if kind == 0 {
                    s.global_soft = [soft; 9];
                } else {
                    s.global_soft[kind as usize] = soft;
                }
                for i in 0..s.switches.len() {
                    if kind == 0 || s.switches[i].kind == kind {
                        s.set_block(i, soft);
                    }
                }
            }
            2 => {
                for i in 0..s.switches.len() {
                    if s.switches[i].idx == idx && (kind == 0 || s.switches[i].kind == kind) {
                        s.set_block(i, soft);
                    }
                }
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(count as u64)
    }

    /// `rfkill_fop_ioctl`: `NOINPUT`, and `MAX_SIZE` (8 to 255).
    fn ioctl(&self, m: &mut crate::GuestMem<'_>, request: u64, arg: u64) -> Option<SysResult> {
        if (request >> 8) & 0xff != b'R' as u64 {
            return Some(Err(Errno::ENOTTY));
        }
        Some(match request & 0xff {
            1 => Ok(0),
            2 => (|| {
                let size = m.read_u32(arg)? as usize;
                if !(8..=255).contains(&size) {
                    return Err(Errno::EINVAL);
                }
                self.st.lock().unwrap_or_else(|e| e.into_inner()).1 = size;
                Ok(0)
            })(),
            _ => Err(Errno::ENOTTY),
        })
    }

    fn is_stream(&self) -> bool {
        true
    }

    /// Readable or writable, never both.
    fn poll_readable(&self) -> bool {
        !self.st.lock().unwrap_or_else(|e| e.into_inner()).0.is_empty()
    }

    fn poll_writable(&self) -> bool {
        !self.poll_readable()
    }

    fn wait_queue(&self) -> u32 {
        self.queue.id()
    }

    fn wakes(&self) -> Option<u64> {
        Some(self.queue.wakes())
    }

    fn metadata(&self) -> Result<Metadata, Errno> {
        Ok((self.node)())
    }
}

// -- sysfs -------------------------------------------------------------

/// `hci0`'s directory: `DEVTYPE=host`, and `reset`, which vhci does
/// nothing with.
#[derive(Debug)]
struct HciAttrs;

impl crate::vfs::sysfs::Attributes for HciAttrs {
    fn vars(&self) -> Vec<(String, String)> {
        vec![("DEVTYPE".into(), "host".into())]
    }
    fn list(&self, dir: &str) -> Option<Vec<(String, FileType)>> {
        dir.is_empty().then(|| vec![("reset".into(), FileType::Regular)])
    }
    fn read(&self, _path: &str) -> Option<(u32, String)> {
        None
    }
    fn read_result(&self, path: &str) -> Option<Result<(u32, String), Errno>> {
        (path == "reset").then_some(Err(Errno::EACCES))
    }
    fn refused_mode(&self, _path: &str) -> u32 {
        0o200
    }
    fn write(&self, path: &str, _data: &[u8]) -> Result<(), Errno> {
        if path == "reset" {
            Ok(())
        } else {
            Err(Errno::ENOENT)
        }
    }
}

/// An rfkill switch's directory (`rfkill_dev_attrs`).
#[derive(Debug)]
struct SwitchAttrs {
    idx: u32,
    name: String,
    soft: Arc<AtomicBool>,
}

/// What a switch's directory shows, read without the state's lock.
struct Shown {
    idx: u32,
    name: String,
    soft: bool,
}

impl SwitchAttrs {
    fn with<T>(&self, f: impl FnOnce(&Shown) -> T) -> Option<T> {
        Some(f(&Shown { idx: self.idx, name: self.name.clone(), soft: self.soft.load(Ordering::Relaxed) }))
    }
}

impl crate::vfs::sysfs::Attributes for SwitchAttrs {
    fn vars(&self) -> Vec<(String, String)> {
        self.with(|s| {
            vec![
                ("RFKILL_NAME".into(), s.name.clone()),
                ("RFKILL_TYPE".into(), "bluetooth".into()),
                ("RFKILL_STATE".into(), if s.soft { "0" } else { "1" }.into()),
                ("RFKILL_HW_BLOCK_REASON".into(), "0x0".into()),
            ]
        })
        .unwrap_or_default()
    }
    fn list(&self, dir: &str) -> Option<Vec<(String, FileType)>> {
        dir.is_empty().then(|| ["name", "type", "index", "persistent", "hard", "soft", "state", "hard_block_reasons"].iter().map(|n| (n.to_string(), FileType::Regular)).collect())
    }
    fn read(&self, path: &str) -> Option<(u32, String)> {
        self.with(|s| match path {
            "name" => Some((0o444, format!("{}\n", s.name))),
            "type" => Some((0o444, "bluetooth\n".to_string())),
            "index" => Some((0o444, format!("{}\n", s.idx))),
            "persistent" | "hard" => Some((0o444, "0\n".to_string())),
            "soft" => Some((0o644, format!("{}\n", s.soft as u8))),
            "state" => Some((0o644, format!("{}\n", if s.soft { 0 } else { 1 }))),
            "hard_block_reasons" => Some((0o444, "0x0\n".to_string())),
            _ => None,
        })
        .flatten()
    }
    fn write(&self, _path: &str, _data: &[u8]) -> Result<(), Errno> {
        crate::bpf::say_once("a write to an rfkill switch's sysfs file (not here: /dev/rfkill)");
        Err(Errno::EOPNOTSUPP)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> crate::vfs::devices::NodeMeta {
        Arc::new(|| Metadata { file_type: FileType::CharDevice, size: 0, mode: 0o660, ino: 1, mtime: 0, nlink: 1, rdev: 0, dev: 0, times: Default::default(), owner: None })
    }

    fn read(f: &dyn FileHandle) -> Result<Vec<u8>, Errno> {
        let mut b = [0u8; 2048];
        f.read_at(0, &mut b).map(|n| b[..n as usize].to_vec())
    }

    /// The emulator's flow end to end, in one test since the devices are
    /// the kernel's own: the forwarder's vhci, the HAL's rfkill, index list
    /// and user channel, and frames each way.
    #[test]
    fn the_hal_and_the_forwarder_meet_through_hci0() {
        let all = |_: u32| true;
        let vhci = open_vhci(node()).unwrap();
        // Nothing until the timer: the device is made by a create packet.
        assert_eq!(read(&*vhci), Err(Errno::EAGAIN));
        assert!(vhci.ready_in_ns().is_some());
        let ctl = create(3, 1).unwrap();
        assert_eq!(create(2, 1).err(), Some(Errno::ESOCKTNOSUPPORT));
        assert_eq!(create(3, 9).err(), Some(Errno::EINVAL));
        // Unbound: every write is EINVAL (mtu 0).
        assert_eq!(ctl.write_at(0, &[3, 0, 0xff, 0xff, 0, 0]), Err(Errno::EINVAL));
        ctl.bind(&[31, 0, 0xff, 0xff, 3, 0], &all).unwrap();
        assert_eq!(ctl.bind(&[31, 0, 0xff, 0xff, 3, 0], &all), Err(Errno::EALREADY));
        assert_eq!(ctl.write_at(0, &[3, 0, 0xff, 0xff, 0, 0]), Ok(6));
        assert_eq!(read(&*ctl).unwrap(), vec![1, 0, 0xff, 0xff, 5, 0, 3, 0, 0, 0, 0]);
        // Made by its packet: the reply first, then the index announced.
        assert_eq!(vhci.write_at(0, &[0xff, 0]), Ok(2));
        assert_eq!(vhci.write_at(0, &[0xff, 0]), Err(Errno::EBADFD));
        let id = read(&*vhci).unwrap();
        assert_eq!(&id[..2], &[0xff, 0]);
        let hci = u16::from_le_bytes([id[2], id[3]]);
        assert_eq!(read(&*ctl).unwrap(), mgmt_msg(4, hci, &[]));
        // Down: frames from the controller are refused.
        assert_eq!(vhci.write_at(0, &[4, 0x0e, 4, 1, 3, 0x0c, 0]), Err(Errno::ENXIO));
        // rfkill: its ADD, then a block and an unblock, each an event.
        let rf = open_rfkill(node()).unwrap();
        let ev = loop {
            let e = read(&*rf).unwrap();
            if e[4] == 2 && u32::from_le_bytes([e[0], e[1], e[2], e[3]]) == state().switches.iter().find(|s| s.hdev == hci).unwrap().idx {
                break e;
            }
        };
        assert_eq!(&ev[4..8], &[2, 0, 0, 0]);
        let mut change = ev.clone();
        change[5] = 2;
        change[6] = 1;
        assert_eq!(rf.write_at(0, &change), Ok(8));
        assert_eq!(&read(&*rf).unwrap()[4..7], &[2, 2, 1]);
        // Blocked: the user channel is refused, and the index announced again.
        let user = create(3, 1).unwrap();
        let addr = [31, 0, hci as u8, (hci >> 8) as u8, 1, 0];
        assert_eq!(user.bind(&addr, &|c| c != CAP_NET_ADMIN), Err(Errno::EPERM));
        assert_eq!(user.bind(&addr, &all), Err(ERFKILL));
        assert_eq!(read(&*ctl).unwrap(), mgmt_msg(5, hci, &[]));
        assert_eq!(read(&*ctl).unwrap(), mgmt_msg(4, hci, &[]));
        change[6] = 0;
        assert_eq!(rf.write_at(0, &change), Ok(8));
        assert_eq!(&read(&*rf).unwrap()[4..7], &[2, 2, 0]);
        // Taken: out of the index list; a second taker is EUSERS.
        user.bind(&addr, &all).unwrap();
        assert_eq!(read(&*ctl).unwrap(), mgmt_msg(5, hci, &[]));
        let other = create(3, 1).unwrap();
        assert_eq!(other.bind(&addr, &all), Err(Errno::EBUSY));
        // The HAL's reset reaches the forwarder; the answer comes back.
        assert_eq!(user.write_at(0, &[1, 3, 0x0c, 0]), Ok(4));
        assert_eq!(read(&*vhci).unwrap(), vec![1, 3, 0x0c, 0]);
        assert_eq!(vhci.write_at(0, &[4, 0x0e, 4, 1, 3, 0x0c, 0]), Ok(7));
        assert_eq!(read(&*user).unwrap(), vec![4, 0x0e, 4, 1, 3, 0x0c, 0]);
        assert_eq!(user.write_at(0, &[4, 0, 0, 0]), Err(Errno::EINVAL));
        // Blocking while held is refused, with no event.
        change[6] = 1;
        assert_eq!(rf.write_at(0, &change), Ok(8));
        assert_eq!(read(&*rf), Err(Errno::EAGAIN));
        // The HAL lets go: closed, announced again.
        drop(user);
        assert_eq!(read(&*ctl).unwrap(), mgmt_msg(4, hci, &[]));
        // An unknown command: a status, and the write says 0.
        assert_eq!(ctl.write_at(0, &[0x99, 0, 0xff, 0xff, 0, 0]), Ok(0));
        assert_eq!(read(&*ctl).unwrap(), vec![2, 0, 0xff, 0xff, 3, 0, 0x99, 0, 1]);
        // The forwarder goes: the index is removed, its switch deleted.
        drop(vhci);
        assert_eq!(read(&*ctl).unwrap(), mgmt_msg(5, hci, &[]));
        assert_eq!(read(&*rf).unwrap()[5], 1);
        assert_eq!(ctl.write_at(0, &[3, 0, 0xff, 0xff, 0, 0]), Ok(6));
        assert_eq!(read(&*ctl).unwrap(), vec![1, 0, 0xff, 0xff, 5, 0, 3, 0, 0, 0, 0]);
    }
}
