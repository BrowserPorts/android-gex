//! The emulator's virtio-serial ports on the host (`gex_kernel::vport`):
//! `GEX_EMULATOR_MODEM=<socket>` names a unix socket where the emulator's
//! modem simulator listens (`tests/android/oracle/modem.sh` builds one,
//! Cuttlefish's, which is what the emulator runs), and the port named
//! `modem` connects there each time the guest opens it.
//! `GEX_EMULATOR_BLUETOOTH=<host:port>` names a Bluetooth controller
//! speaking H4 over TCP (the SDK's `netsimd --hci-port`, what the emulator
//! runs), and the port named `bluetooth` connects there. Only with the
//! emulator's devices (`GEX_EMULATOR_HOST=1`).

use gex_kernel::errno::Errno;
use gex_kernel::vport::{Backend, Link};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// Give the kernel the ports the environment names.
pub fn install() {
    if !gex_kernel::vsock::enabled() {
        return;
    }
    let modem = std::env::var_os("GEX_EMULATOR_MODEM").map(PathBuf::from);
    let bluetooth = std::env::var("GEX_EMULATOR_BLUETOOTH").ok();
    if modem.is_some() || bluetooth.is_some() {
        gex_kernel::vport::set_backend(Box::new(Ports { modem, bluetooth }));
    }
}

/// The ports, in port order: the modem first (`vport0p1`), as before there
/// was a second.
struct Ports {
    modem: Option<PathBuf>,
    bluetooth: Option<String>,
}

impl Backend for Ports {
    fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.modem.is_some() {
            v.push("modem".to_string());
        }
        if self.bluetooth.is_some() {
            v.push("bluetooth".to_string());
        }
        v
    }

    fn connect(&self, name: &str) -> Option<Box<dyn Link>> {
        let made = match (name, &self.modem, &self.bluetooth) {
            ("modem", Some(path), _) => UnixStream::connect(path).and_then(|s| s.set_nonblocking(true).map(|_| Box::new(Stream(s)) as Box<dyn Link>)).map_err(|e| format!("{}: {e}", path.display())),
            ("bluetooth", _, Some(at)) => TcpStream::connect(at.as_str())
                .and_then(|s| {
                    s.set_nodelay(true)?;
                    s.set_nonblocking(true)?;
                    Ok(Box::new(Stream(s)) as Box<dyn Link>)
                })
                .map_err(|e| format!("{at}: {e}")),
            _ => return None,
        };
        match made {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("[gex] virtio port {name}: {e}");
                None
            }
        }
    }
}

struct Stream<S>(S);

impl<S: Send + Sync> Link for Stream<S>
where
    for<'a> &'a S: Read + Write,
{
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
