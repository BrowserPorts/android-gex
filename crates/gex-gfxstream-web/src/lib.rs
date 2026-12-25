#![cfg(target_arch = "wasm32")]

//! Browser `wasm32` host for Android `gex-gfxstream` pipes, goldfish DMA, and
//! `gfxstream.bin` replay over a single `OffscreenCanvas` WebGL2 context.
//!
//! Exports a thin C ABI consumed by `hosts/browser/js/gfxstream-web-worker.mjs`
//! so guest Workers speak the exact same `gfxstream-bridge.mjs` protocol in the
//! browser as under Node's `gex_node_gl.node`.

use gex_gfxstream::host::{DisplaySize, Dma, Features, FeedOutcome, FenceWait, Renderer, Thread as GfxThread};
use std::alloc::{alloc, dealloc, Layout};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const DMA_AREA_BASE: u64 = 0x40_0000_0000;
const DMA_AREA_SIZE: u64 = 16 << 30;
const MAX_DMA_BLOCK: u64 = 512 << 20;

/// Sentinel returned by `gfx_write` / `gfx_write_resume` when the stream paused
/// on an unsignaled WebGL2 fence and the Worker must yield to the event loop.
const GFX_BLOCKED: i32 = -1000;

#[derive(Default)]
struct DmaArea {
    blocks: BTreeMap<u64, Vec<u8>>,
}

static DMA_CHANGES: AtomicU64 = AtomicU64::new(1);

fn dma_area() -> &'static Mutex<DmaArea> {
    static A: OnceLock<Mutex<DmaArea>> = OnceLock::new();
    A.get_or_init(Default::default)
}

impl DmaArea {
    fn place(&self, size: u64) -> Option<u64> {
        let mut at = 0u64;
        for (&off, b) in &self.blocks {
            if off >= at + size {
                break;
            }
            at = off + b.len() as u64;
        }
        (at + size <= DMA_AREA_SIZE).then_some(at)
    }

    fn read_off(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Some((&start, b)) = self.blocks.range(..=offset).next_back() else {
            return false;
        };
        let at = (offset - start) as usize;
        if at.checked_add(buf.len()).is_none_or(|end| end > b.len()) {
            return false;
        }
        buf.copy_from_slice(&b[at..at + buf.len()]);
        true
    }

    fn write_off(&mut self, offset: u64, buf: &[u8]) -> bool {
        let Some((&start, b)) = self.blocks.range_mut(..=offset).next_back() else {
            return false;
        };
        let at = (offset - start) as usize;
        if at.checked_add(buf.len()).is_none_or(|end| end > b.len()) {
            return false;
        }
        b[at..at + buf.len()].copy_from_slice(buf);
        DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
        true
    }
}

struct WebDma;

impl Dma for WebDma {
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some(off) = addr.checked_sub(DMA_AREA_BASE) else { return false };
        dma_area().lock().unwrap_or_else(|e| e.into_inner()).read_off(off, buf)
    }

    fn write(&self, addr: u64, buf: &[u8]) -> bool {
        let Some(off) = addr.checked_sub(DMA_AREA_BASE) else { return false };
        dma_area().lock().unwrap_or_else(|e| e.into_inner()).write_off(off, buf)
    }
}

enum GfxPipe {
    OpenGles {
        thread: GfxThread,
        out: VecDeque<u8>,
        pending_write_len: i32,
        blocked: Option<FenceWait>,
    },
    ProcessPipe {
        renderer: Arc<Mutex<Renderer>>,
        id: u64,
        has_data: bool,
    },
    Refcount {
        renderer: Arc<Mutex<Renderer>>,
        handle: u32,
    },
}

impl Drop for GfxPipe {
    fn drop(&mut self) {
        match self {
            GfxPipe::OpenGles { .. } => {}
            GfxPipe::ProcessPipe { renderer, id, .. } => {
                renderer.lock().unwrap_or_else(|e| e.into_inner()).process_ended(*id);
            }
            GfxPipe::Refcount { renderer, handle } => {
                if *handle != 0 {
                    renderer.lock().unwrap_or_else(|e| e.into_inner()).release_color_buffer(*handle);
                }
            }
        }
    }
}

struct State {
    renderer: Option<Arc<Mutex<Renderer>>>,
    pipes: HashMap<u32, GfxPipe>,
    last_blocked: Option<FenceWait>,
}

fn state() -> &'static Mutex<State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(State { renderer: None, pipes: HashMap::new(), last_blocked: None }))
}

static PIPE_ID: AtomicU32 = AtomicU32::new(1);
static PROC_ID: AtomicU64 = AtomicU64::new(0);

#[no_mangle]
pub extern "C" fn gfx_alloc(len: u32) -> *mut u8 {
    let n = (len as usize).max(1);
    let Ok(layout) = Layout::from_size_align(n, 8) else {
        return std::ptr::null_mut();
    };
    unsafe { alloc(layout) }
}

#[no_mangle]
pub extern "C" fn gfx_free(ptr: *mut u8, len: u32) {
    if ptr.is_null() {
        return;
    }
    let n = (len as usize).max(1);
    if let Ok(layout) = Layout::from_size_align(n, 8) {
        unsafe { dealloc(ptr, layout) };
    }
}

/// Copy the wire function name for `opcode` into `out_ptr[..cap]` (not NUL-terminated).
/// Returns byte length, or 0 if `opcode` is unknown.
#[no_mangle]
pub extern "C" fn gfx_opcode_name(opcode: u32, out_ptr: *mut u8, cap: u32) -> u32 {
    let Some((_, entry)) = gex_gfxstream::entry(opcode) else {
        return 0;
    };
    let bytes = entry.name.as_bytes();
    let n = bytes.len().min(cap as usize);
    if n > 0 && !out_ptr.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, n) };
    }
    n as u32
}

#[no_mangle]
pub extern "C" fn gfx_init(width: u32, height: u32, dpi: u32) -> i32 {
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    let size = DisplaySize {
        width: width.max(1) as i32,
        height: height.max(1) as i32,
        dpi_x: dpi.max(1) as i32,
        dpi_y: dpi.max(1) as i32,
    };
    match Renderer::new(Features::default(), size) {
        Ok(mut r) => {
            r.set_dma(Box::new(WebDma));
            st.renderer = Some(Arc::new(Mutex::new(r)));
            st.pipes.clear();
            st.last_blocked = None;
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn gfx_open(name_ptr: *const u8, name_len: u32) -> i32 {
    let name_bytes = if name_ptr.is_null() || name_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(name_ptr, name_len as usize) }
    };
    let Ok(name) = std::str::from_utf8(name_bytes) else {
        return -5;
    };
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = st.renderer.clone() else {
        return -5;
    };
    let pipe = match name {
        "opengles" => GfxPipe::OpenGles {
            thread: GfxThread::new(r),
            out: VecDeque::new(),
            pending_write_len: 0,
            blocked: None,
        },
        "GLProcessPipe" => {
            let id = PROC_ID.fetch_add(1, Ordering::SeqCst) + 1;
            GfxPipe::ProcessPipe { renderer: r, id, has_data: false }
        }
        "refcount" => GfxPipe::Refcount { renderer: r, handle: 0 },
        _ => return -5,
    };
    let h = PIPE_ID.fetch_add(1, Ordering::SeqCst);
    st.pipes.insert(h, pipe);
    h as i32
}

#[no_mangle]
pub extern "C" fn gfx_open_with_handle(handle: u32, name_ptr: *const u8, name_len: u32, proc_id_lo: u32, proc_id_hi: u32) -> i32 {
    let name_bytes = if name_ptr.is_null() || name_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(name_ptr, name_len as usize) }
    };
    let Ok(name) = std::str::from_utf8(name_bytes) else {
        return -5;
    };
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = st.renderer.clone() else {
        return -5;
    };
    let proc_id = (proc_id_lo as u64) | ((proc_id_hi as u64) << 32);
    let pipe = match name {
        "opengles" => GfxPipe::OpenGles {
            thread: GfxThread::new(r),
            out: VecDeque::new(),
            pending_write_len: 0,
            blocked: None,
        },
        "GLProcessPipe" => {
            let id = if proc_id != 0 {
                proc_id
            } else {
                PROC_ID.fetch_add(1, Ordering::SeqCst) + 1
            };
            GfxPipe::ProcessPipe { renderer: r, id, has_data: false }
        }
        "refcount" => GfxPipe::Refcount { renderer: r, handle: 0 },
        _ => return -5,
    };
    st.pipes.insert(handle, pipe);
    handle as i32
}

#[no_mangle]
pub extern "C" fn gfx_write(handle: u32, ptr: *const u8, len: u32) -> i32 {
    let data = if ptr.is_null() || len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.last_blocked = None;
    let Some(pipe) = st.pipes.get_mut(&handle) else {
        return -5;
    };
    match pipe {
        GfxPipe::OpenGles { thread, out, pending_write_len, blocked } => {
            if thread.broken.is_some() {
                return -5;
            }
            match thread.feed_resumable(data, false) {
                FeedOutcome::Done(answer) => {
                    out.extend(answer);
                    *pending_write_len = 0;
                    *blocked = None;
                    if thread.broken.is_some() { -5 } else { data.len() as i32 }
                }
                FeedOutcome::Blocked { out: partial, wait } => {
                    out.extend(partial);
                    *pending_write_len = data.len() as i32;
                    *blocked = Some(wait);
                    st.last_blocked = Some(wait);
                    GFX_BLOCKED
                }
            }
        }
        GfxPipe::ProcessPipe { has_data, .. } => {
            *has_data = true;
            data.len() as i32
        }
        GfxPipe::Refcount { handle: cb, .. } => {
            if data.len() > 4 {
                0
            } else {
                if data.len() == 4 {
                    *cb = u32::from_le_bytes(data[..4].try_into().unwrap());
                }
                data.len() as i32
            }
        }
    }
}

/// Resume an `opengles` write that returned `GFX_BLOCKED` (`-1000`) after the
/// Worker yielded to the event loop and polled the fence.
#[no_mangle]
pub extern "C" fn gfx_write_resume(handle: u32, timed_out: u32) -> i32 {
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.last_blocked = None;
    let Some(pipe) = st.pipes.get_mut(&handle) else {
        return -5;
    };
    match pipe {
        GfxPipe::OpenGles { thread, out, pending_write_len, blocked } => {
            if thread.broken.is_some() {
                return -5;
            }
            match thread.feed_resumable(&[], timed_out != 0) {
                FeedOutcome::Done(answer) => {
                    out.extend(answer);
                    let total = *pending_write_len;
                    *pending_write_len = 0;
                    *blocked = None;
                    if thread.broken.is_some() { -5 } else { total }
                }
                FeedOutcome::Blocked { out: partial, wait } => {
                    out.extend(partial);
                    *blocked = Some(wait);
                    st.last_blocked = Some(wait);
                    GFX_BLOCKED
                }
            }
        }
        _ => -5,
    }
}

/// Inspect the fence that caused the last `GFX_BLOCKED` return:
/// 0 = none, 1 = EglSync, 2 = GlSync.
#[no_mangle]
pub extern "C" fn gfx_blocked_kind() -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    match st.last_blocked {
        None => 0,
        Some(FenceWait::EglSync { .. }) => 1,
        Some(FenceWait::GlSync { .. }) => 2,
    }
}

#[no_mangle]
pub extern "C" fn gfx_blocked_handle_lo() -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    match st.last_blocked {
        Some(FenceWait::EglSync { handle, .. }) | Some(FenceWait::GlSync { handle, .. }) => handle as u32,
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn gfx_blocked_handle_hi() -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    match st.last_blocked {
        Some(FenceWait::EglSync { handle, .. }) | Some(FenceWait::GlSync { handle, .. }) => (handle >> 32) as u32,
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn gfx_blocked_timeout_ms() -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    match st.last_blocked {
        Some(FenceWait::EglSync { timeout_ns, .. }) | Some(FenceWait::GlSync { timeout_ns, .. }) => {
            if timeout_ns == u64::MAX {
                u32::MAX
            } else {
                (timeout_ns / 1_000_000).min(u32::MAX as u64) as u32
            }
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn gfx_read(handle: u32, out_ptr: *mut u8, cap: u32) -> i32 {
    let buf = if out_ptr.is_null() || cap == 0 {
        &mut [][..]
    } else {
        unsafe { std::slice::from_raw_parts_mut(out_ptr, cap as usize) }
    };
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(pipe) = st.pipes.get_mut(&handle) else {
        return -5;
    };
    match pipe {
        GfxPipe::OpenGles { thread, out, .. } => {
            if out.is_empty() {
                if thread.broken.is_some() { -5 } else { -11 }
            } else {
                let n = buf.len().min(out.len());
                for (b, o) in buf.iter_mut().zip(out.drain(..n)) {
                    *b = o;
                }
                n as i32
            }
        }
        GfxPipe::ProcessPipe { id, has_data, .. } => {
            if !*has_data || buf.len() < 8 {
                0
            } else {
                *has_data = false;
                buf[..8].copy_from_slice(&id.to_le_bytes());
                8
            }
        }
        GfxPipe::Refcount { .. } => -5,
    }
}

#[no_mangle]
pub extern "C" fn gfx_poll(handle: u32) -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    match st.pipes.get(&handle) {
        Some(GfxPipe::OpenGles { thread, out, .. }) => {
            let readable = !out.is_empty();
            let hup = thread.broken.is_some();
            let waits = !readable && !hup;
            (readable as u32) | ((hup as u32) << 1) | ((waits as u32) << 2)
        }
        Some(GfxPipe::ProcessPipe { has_data, .. }) => (*has_data) as u32,
        Some(GfxPipe::Refcount { .. }) => 0,
        None => 2,
    }
}

#[no_mangle]
pub extern "C" fn gfx_close(handle: u32) {
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.pipes.remove(&handle);
}

#[no_mangle]
pub extern "C" fn gfx_poll_fence(lo: u32, hi: u32) -> u32 {
    let handle = (lo as u64) | ((hi as u64) << 32);
    let r = {
        let st = state().lock().unwrap_or_else(|e| e.into_inner());
        st.renderer.clone()
    };
    let Some(r) = r else { return 1 };
    Renderer::poll_fence(&r, handle) as u32
}

#[no_mangle]
pub extern "C" fn gfx_dma_alloc(size: u32) -> i32 {
    let sz = (size as u64 + 4095) & !4095;
    if sz == 0 || sz > MAX_DMA_BLOCK {
        return -1;
    }
    let mut dma = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    let Some(off) = dma.place(sz) else {
        return -1;
    };
    dma.blocks.insert(off, vec![0u8; sz as usize]);
    DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
    off as i32
}

#[no_mangle]
pub extern "C" fn gfx_dma_alloc_at(offset: u32, size: u32) -> i32 {
    let sz = (size as u64 + 4095) & !4095;
    if sz == 0 || sz > MAX_DMA_BLOCK {
        return -1;
    }
    let mut dma = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    dma.blocks.insert(offset as u64, vec![0u8; sz as usize]);
    DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
    offset as i32
}

#[no_mangle]
pub extern "C" fn gfx_dma_free(offset: u32) {
    let mut dma = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    if dma.blocks.remove(&(offset as u64)).is_some() {
        DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
    }
}

#[no_mangle]
pub extern "C" fn gfx_dma_read(offset: u32, out_ptr: *mut u8, len: u32) -> i32 {
    let buf = if out_ptr.is_null() || len == 0 {
        return 1;
    } else {
        unsafe { std::slice::from_raw_parts_mut(out_ptr, len as usize) }
    };
    dma_area().lock().unwrap_or_else(|e| e.into_inner()).read_off(offset as u64, buf) as i32
}

#[no_mangle]
pub extern "C" fn gfx_dma_write(offset: u32, ptr: *const u8, len: u32) -> i32 {
    let buf = if ptr.is_null() || len == 0 {
        return 1;
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    dma_area().lock().unwrap_or_else(|e| e.into_inner()).write_off(offset as u64, buf) as i32
}

#[no_mangle]
pub extern "C" fn gfx_dma_changes() -> u32 {
    DMA_CHANGES.load(Ordering::Relaxed) as u32
}

#[no_mangle]
pub extern "C" fn gfx_posts() -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.renderer.as_ref().map(|r| r.lock().unwrap_or_else(|e| e.into_inner()).posts() as u32).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn gfx_color_buffer_count() -> u32 {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.renderer.as_ref().map(|r| r.lock().unwrap_or_else(|e| e.into_inner()).color_buffer_count() as u32).unwrap_or(0)
}
