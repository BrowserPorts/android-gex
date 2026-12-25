//! Android emulator graphics pipes (`goldfish_pipe_dprctd`) and sync fences
//! (`goldfish_sync`) bridged from the wasm shim to the host renderer
//! (`gex_node_gl.node`: Bomberfish's `metalgldrv` on macOS, Mesa on Linux).
//!
//! Same `gex_env` import pattern as [`crate::gl`]: pointers are passed as `f64`
//! so wasm64 addresses above 4 GiB reach JS without truncation.

use gex_kernel::errno::Errno;
use gex_kernel::goldfishpipe::{Service, Services};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[link(wasm_import_module = "gex_env")]
extern "C" {
    fn gfxstream_open(name: f64, len: u32) -> i32;
    fn gfxstream_write(handle: u32, buf: f64, len: u32) -> i32;
    fn gfxstream_read(handle: u32, buf: f64, len: u32) -> i32;
    fn gfxstream_poll(handle: u32) -> u32;
    fn gfxstream_close(handle: u32);
    fn gfxstream_wait_fence(lo: u32, hi: u32);
    fn gfxstream_dma_alloc(size: u32) -> i32;
    fn gfxstream_dma_free(offset: u32);
    fn gfxstream_dma_read(offset: u32, buf: f64, len: u32) -> i32;
    fn gfxstream_dma_write(offset: u32, buf: f64, len: u32) -> i32;
    fn gfxstream_dma_changes() -> u32;
}

static HAVE_GFXSTREAM: AtomicBool = AtomicBool::new(false);
static GFX_PIPES: AtomicU32 = AtomicU32::new(0);
static GFX_DMA: AtomicU32 = AtomicU32::new(0);

/// Number of live gfxstream pipes and address-space DMA blocks owned by this
/// guest process. Checked before allowing a main thread to hibernate to zero
/// Workers. Separate counters prevent a cross-process DMA free from masking a
/// live pipe in the freeing process.
#[no_mangle]
pub extern "C" fn gex_gfx_live() -> u32 {
    GFX_PIPES
        .load(Ordering::Acquire)
        .saturating_add(GFX_DMA.load(Ordering::Acquire))
}

/// Reset the process-wide live gfxstream handle counts in a fork child before
/// its inherited descriptors are adopted (the child inherits a copy of the
/// parent's memory and does not run the parent's `Drop`s).
pub(crate) fn reset_live() {
    GFX_PIPES.store(0, Ordering::Release);
    GFX_DMA.store(0, Ordering::Release);
}

/// Enable or disable the emulator-host devices (`vsock`, `hvc`, `dmaheap`,
/// `goldfish_pipe_dprctd`, `goldfish_address_space`, `goldfish_sync`).
#[no_mangle]
pub extern "C" fn gex_set_emulator_host(on: i32) {
    gex_kernel::vsock::set_enabled(on != 0);
}

/// Register the host gfxstream bridge behind `goldfishpipe` and `goldfishsync`.
#[no_mangle]
pub extern "C" fn gex_set_gfxstream(on: i32) {
    let enabled = on != 0;
    HAVE_GFXSTREAM.store(enabled, Ordering::Release);
    if enabled {
        gex_kernel::goldfishpipe::set_services(Box::new(Host));
        gex_kernel::goldfishsync::set_host(Box::new(SyncHost));
        gex_kernel::goldfishas::set_host(Box::new(DmaHost));
    }
}

struct DmaHost;

impl gex_kernel::goldfishas::Host for DmaHost {
    fn alloc_block(&self, size: u64) -> Option<u64> {
        if size > u32::MAX as u64 {
            return None;
        }
        let r = unsafe { gfxstream_dma_alloc(size as u32) };
        if r >= 0 {
            GFX_DMA.fetch_add(1, Ordering::AcqRel);
            Some(r as u32 as u64)
        } else {
            None
        }
    }

    fn free_block(&self, offset: u64) {
        let _ = GFX_DMA.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
        unsafe { gfxstream_dma_free(offset as u32) };
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        unsafe { gfxstream_dma_read(offset as u32, buf.as_mut_ptr() as usize as f64, buf.len() as u32) != 0 }
    }

    fn write(&self, offset: u64, buf: &[u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        unsafe { gfxstream_dma_write(offset as u32, buf.as_ptr() as usize as f64, buf.len() as u32) != 0 }
    }

    fn changes(&self) -> u64 {
        unsafe { gfxstream_dma_changes() as u64 }
    }
}

struct SyncHost;

impl gex_kernel::goldfishsync::Host for SyncHost {
    fn wait(&self, glsync: u64, _syncthread: u64) {
        if HAVE_GFXSTREAM.load(Ordering::Acquire) {
            unsafe { gfxstream_wait_fence(glsync as u32, (glsync >> 32) as u32) };
        }
    }
}

/// Drain any host DMA blocks or gfxstream pipes orphaned by dropped in-flight
/// Binder / SCM_RIGHTS `FdToken`s in the global kernel.
pub(crate) fn drain_orphans() {
    if !HAVE_GFXSTREAM.load(Ordering::Acquire) {
        return;
    }
    while let Some(off) = crate::gas_pop_orphan() {
        unsafe { gfxstream_dma_free(off as u32) };
    }
    while let Some(h) = crate::gfxpipe_pop_orphan() {
        unsafe { gfxstream_close(h) };
    }
}

struct Host;

impl Services for Host {
    fn open(&self, name: &str, _args: Option<&str>) -> Option<Box<dyn Service>> {
        if !HAVE_GFXSTREAM.load(Ordering::Acquire) {
            return None;
        }
        drain_orphans();
        match name {
            "opengles" | "GLProcessPipe" | "refcount" => {}
            _ => return None,
        }
        let h = unsafe { gfxstream_open(name.as_ptr() as usize as f64, name.len() as u32) };
        if h <= 0 {
            return None;
        }
        crate::gfxpipe_ref(h as u32);
        GFX_PIPES.fetch_add(1, Ordering::AcqRel);
        Some(Box::new(RemotePipe { handle: h as u32 }))
    }
}

/// Adopt an already-referenced host gfxstream pipe handle (received over Binder
/// or inherited across fork).
pub fn adopt_pipe(handle: u32) -> Box<dyn Service> {
    GFX_PIPES.fetch_add(1, Ordering::AcqRel);
    Box::new(RemotePipe { handle })
}

struct RemotePipe {
    handle: u32,
}

impl Service for RemotePipe {
    fn send(&mut self, buf: &[u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        let r = unsafe { gfxstream_write(self.handle, buf.as_ptr() as usize as f64, buf.len() as u32) };
        if r >= 0 {
            Ok(r as usize)
        } else if r == -11 {
            Err(Errno::EAGAIN)
        } else {
            Err(Errno::EIO)
        }
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        let r = unsafe { gfxstream_read(self.handle, buf.as_mut_ptr() as usize as f64, buf.len() as u32) };
        if r >= 0 {
            Ok(r as usize)
        } else if r == -11 {
            Err(Errno::EAGAIN)
        } else {
            Err(Errno::EIO)
        }
    }

    fn readable(&self) -> bool {
        unsafe { gfxstream_poll(self.handle) & 1 != 0 }
    }

    fn hung_up(&self) -> bool {
        unsafe { gfxstream_poll(self.handle) & 2 != 0 }
    }

    fn recv_waits(&self) -> bool {
        unsafe { gfxstream_poll(self.handle) & 4 != 0 }
    }

    fn host_handle(&self) -> Option<u32> {
        Some(self.handle)
    }
}

impl Drop for RemotePipe {
    fn drop(&mut self) {
        let _ = GFX_PIPES.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| Some(n.saturating_sub(1)));
        if crate::gfxpipe_unref(self.handle) == 0 {
            unsafe { gfxstream_close(self.handle) };
        }
        drain_orphans();
    }
}
