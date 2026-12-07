//! Android emulator virtio-serial ports (`vport0pN`: `modem`, `bluetooth`)
//! bridged from the wasm shim to host Unix/TCP sockets (`vport-bridge.mjs`).
//!
//! Same `gex_env` import pattern as [`crate::gfxstream`]: pointers are passed
//! as `f64` so wasm64 addresses above 4 GiB reach JS without truncation.

use gex_kernel::errno::Errno;
use gex_kernel::vport::{Backend, Link};

/// Port mask bits passed to [`gex_set_vports`].
const PORT_MODEM: u32 = 1 << 0;
const PORT_BLUETOOTH: u32 = 1 << 1;

#[link(wasm_import_module = "gex_env")]
extern "C" {
    fn vport_open(name: f64, len: u32) -> i32;
    fn vport_write(handle: u32, buf: f64, len: u32) -> i32;
    fn vport_read(handle: u32, buf: f64, len: u32) -> i32;
    fn vport_close(handle: u32);
}

/// Register host-backed virtio-serial ports (`bit 0` = `modem`, `bit 1` = `bluetooth`).
///
/// Must be called after `gex_set_emulator_host(1)` and before the kernel's
/// device tree is built (`gex_load` / `adoptProcess`).
#[no_mangle]
pub extern "C" fn gex_set_vports(mask: i32) {
    let bits = (mask as u32) & (PORT_MODEM | PORT_BLUETOOTH);
    if bits == 0 || !gex_kernel::vsock::enabled() {
        return;
    }
    gex_kernel::vport::set_backend(Box::new(HostPorts { mask: bits }));
}

struct HostPorts {
    mask: u32,
}

impl Backend for HostPorts {
    fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.mask & PORT_MODEM != 0 {
            v.push("modem".to_string());
        }
        if self.mask & PORT_BLUETOOTH != 0 {
            v.push("bluetooth".to_string());
        }
        v
    }

    fn connect(&self, name: &str) -> Option<Box<dyn Link>> {
        let h = unsafe { vport_open(name.as_ptr() as usize as f64, name.len() as u32) };
        if h <= 0 {
            return None;
        }
        Some(Box::new(RemoteLink { handle: h as u32 }))
    }
}

struct RemoteLink {
    handle: u32,
}

impl Link for RemoteLink {
    fn send(&self, data: &[u8]) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        let r = unsafe { vport_write(self.handle, data.as_ptr() as usize as f64, data.len() as u32) };
        if r >= 0 {
            Ok(r as usize)
        } else {
            Err(Errno::EPIPE)
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
        if buf.is_empty() {
            return Ok(None);
        }
        let r = unsafe { vport_read(self.handle, buf.as_mut_ptr() as usize as f64, buf.len() as u32) };
        if r > 0 {
            Ok(Some(r as usize))
        } else if r == -11 {
            Ok(None)
        } else {
            // `0` (EOF) or negative host error -> treat as host disconnected,
            // matching `hosts/native/src/vports.rs`.
            Ok(Some(0))
        }
    }
}

impl Drop for RemoteLink {
    fn drop(&mut self) {
        unsafe { vport_close(self.handle) };
    }
}
