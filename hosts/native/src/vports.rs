//! The emulator's virtio-serial ports on the host (`gex_kernel::vport`):
//! `GEX_EMULATOR_MODEM=<socket>` names a unix socket where the emulator's
//! modem simulator listens (`tests/android/oracle/modem.sh` builds one,
//! Cuttlefish's, which is what the emulator runs), and the port named
//! `modem` connects there each time the guest opens it. Only with the
//! emulator's devices (`GEX_EMULATOR_HOST=1`).

use gex_kernel::errno::Errno;
use gex_kernel::vport::{Backend, Link};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// Give the kernel the ports the environment names.
pub fn install() {
    if !gex_kernel::vsock::enabled() {
        return;
    }
    if let Some(modem) = std::env::var_os("GEX_EMULATOR_MODEM") {
        gex_kernel::vport::set_backend(Box::new(Ports { modem: PathBuf::from(modem) }));
    }
}

struct Ports {
    modem: PathBuf,
}

impl Backend for Ports {
    fn names(&self) -> Vec<String> {
        vec!["modem".to_string()]
    }

    fn connect(&self, name: &str) -> Option<Box<dyn Link>> {
        if name != "modem" {
            return None;
        }
        match UnixStream::connect(&self.modem) {
            Ok(s) if s.set_nonblocking(true).is_ok() => Some(Box::new(Stream(s))),
            Ok(_) => None,
            Err(e) => {
                eprintln!("[gex] virtio port modem: {}: {e}", self.modem.display());
                None
            }
        }
    }
}

struct Stream(UnixStream);

impl Link for Stream {
    fn send(&self, data: &[u8]) -> Result<usize, Errno> {
        loop {
            match (&self.0).write(data) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                // The simulator reads as it can; a full socket is a short wait.
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(1)),
                Err(_) => return Err(Errno::EPIPE),
            }
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
        loop {
            match (&self.0).read(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(_) => return Ok(Some(0)),
            }
        }
    }
}
