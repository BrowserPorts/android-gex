//! Node-API native addon bridging `run-node.mjs` to host OpenGL ES:
//!
//! - On macOS: Bomberfish's patched `metalgldrv` + `gles_shim` (OpenGL ES 3.0 ->
//!   OpenGL 4.6 -> Metal), loaded via `DYLD_LIBRARY_PATH`.
//! - On Linux: system / Mesa `libEGL.so.1` and `libGLESv2.so.2` (surfaceless).
//!
//! Exposes both:
//! - `/dev/gex-gl` ring submission (`glSubmit`, `glDescribe`, `glDestroy`),
//!   plugging directly into `hosts/browser/js/gl-bridge.mjs`'s `serveGl`.
//! - Android `gex-gfxstream` pipes (`gfxstreamInit`, `gfxstreamOpen`,
//!   `gfxstreamWrite`, `gfxstreamRead`, `gfxstreamClose`, `gfxstreamWaitFence`)
//!   matching `hosts/native/src/gfxstream.rs`.

use gex_gfxstream::host::compose::Frame as GfxFrame;
use gex_gfxstream::host::{DisplaySize, Dma, Features, Renderer, Thread as GfxThread};
use gex_gl::host::{read_header, Gl};
use gex_gl::proto::{error, Header, MAGIC};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

// --- Minimal Node-API (N-API v8) C ABI bindings ---

#[cfg(not(test))]
mod napi {
    use super::*;

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    pub struct NapiEnv(pub *mut c_void);

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    pub struct NapiValue(pub *mut c_void);

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    pub struct NapiCallbackInfo(pub *mut c_void);

    pub type NapiStatus = i32;
    pub const NAPI_OK: NapiStatus = 0;

    pub type NapiCallback = unsafe extern "C" fn(NapiEnv, NapiCallbackInfo) -> NapiValue;

    extern "C" {
        pub fn napi_get_cb_info(
            env: NapiEnv,
            cbinfo: NapiCallbackInfo,
            argc: *mut usize,
            argv: *mut NapiValue,
            this_arg: *mut NapiValue,
            data: *mut *mut c_void,
        ) -> NapiStatus;
        pub fn napi_is_typedarray(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
        pub fn napi_get_typedarray_info(
            env: NapiEnv,
            typedarray: NapiValue,
            ty: *mut i32,
            length: *mut usize,
            data: *mut *mut c_void,
            arraybuffer: *mut NapiValue,
            byte_offset: *mut usize,
        ) -> NapiStatus;
        pub fn napi_is_arraybuffer(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
        pub fn napi_get_arraybuffer_info(
            env: NapiEnv,
            arraybuffer: NapiValue,
            data: *mut *mut c_void,
            byte_length: *mut usize,
        ) -> NapiStatus;
        pub fn napi_get_value_uint32(env: NapiEnv, value: NapiValue, result: *mut u32) -> NapiStatus;
        pub fn napi_get_value_int32(env: NapiEnv, value: NapiValue, result: *mut i32) -> NapiStatus;
        pub fn napi_get_value_double(env: NapiEnv, value: NapiValue, result: *mut f64) -> NapiStatus;
        pub fn napi_get_value_string_utf8(
            env: NapiEnv,
            value: NapiValue,
            buf: *mut c_char,
            bufsize: usize,
            result: *mut usize,
        ) -> NapiStatus;
        pub fn napi_create_int32(env: NapiEnv, value: i32, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_create_uint32(env: NapiEnv, value: u32, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_create_double(env: NapiEnv, value: f64, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_create_string_utf8(
            env: NapiEnv,
            str: *const c_char,
            length: usize,
            result: *mut NapiValue,
        ) -> NapiStatus;
        pub fn napi_create_function(
            env: NapiEnv,
            utf8name: *const c_char,
            length: usize,
            cb: NapiCallback,
            data: *mut c_void,
            result: *mut NapiValue,
        ) -> NapiStatus;
        pub fn napi_set_named_property(
            env: NapiEnv,
            object: NapiValue,
            utf8name: *const c_char,
            value: NapiValue,
        ) -> NapiStatus;
        pub fn napi_get_undefined(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_throw_error(env: NapiEnv, code: *const c_char, msg: *const c_char) -> NapiStatus;
    }

    pub unsafe fn js_undefined(env: NapiEnv) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_get_undefined(env, &mut out);
        out
    }

    pub unsafe fn js_i32(env: NapiEnv, v: i32) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_create_int32(env, v, &mut out);
        out
    }

    pub unsafe fn js_u32(env: NapiEnv, v: u32) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_create_uint32(env, v, &mut out);
        out
    }

    pub unsafe fn js_f64(env: NapiEnv, v: f64) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_create_double(env, v, &mut out);
        out
    }

    pub unsafe fn js_string(env: NapiEnv, s: &str) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_create_string_utf8(env, s.as_ptr() as *const c_char, s.len(), &mut out);
        out
    }

    pub unsafe fn throw_msg(env: NapiEnv, msg: &str) -> NapiValue {
        let c = std::ffi::CString::new(msg).unwrap_or_else(|_| std::ffi::CString::new("error").unwrap());
        napi_throw_error(env, std::ptr::null(), c.as_ptr());
        js_undefined(env)
    }

    pub unsafe fn arg_u32(env: NapiEnv, v: NapiValue) -> Option<u32> {
        let mut out = 0u32;
        (napi_get_value_uint32(env, v, &mut out) == NAPI_OK).then_some(out)
    }

    pub unsafe fn arg_i32(env: NapiEnv, v: NapiValue) -> Option<i32> {
        let mut out = 0i32;
        (napi_get_value_int32(env, v, &mut out) == NAPI_OK).then_some(out)
    }

    pub unsafe fn arg_u64_exact(env: NapiEnv, v: NapiValue) -> Option<u64> {
        let mut out = 0.0f64;
        if napi_get_value_double(env, v, &mut out) != NAPI_OK {
            return None;
        }
        if !out.is_finite() || out < 0.0 || out > 9_007_199_254_740_991.0 || out.fract() != 0.0 {
            return None;
        }
        Some(out as u64)
    }

    /// Extract raw pointer and byte length from a TypedArray (including one over
    /// a SharedArrayBuffer) or an ArrayBuffer without creating a Rust slice over
    /// concurrently-mutated memory.
    pub unsafe fn arg_raw_range(env: NapiEnv, v: NapiValue) -> Option<(*mut u8, usize)> {
        let mut is_ta = false;
        if napi_is_typedarray(env, v, &mut is_ta) == NAPI_OK && is_ta {
            let mut ty = 0i32;
            let mut len = 0usize;
            let mut data = std::ptr::null_mut();
            let mut ab = NapiValue(std::ptr::null_mut());
            let mut byte_off = 0usize;
            if napi_get_typedarray_info(env, v, &mut ty, &mut len, &mut data, &mut ab, &mut byte_off) != NAPI_OK {
                return None;
            }
            let elem = match ty {
                0 | 1 | 2 => 1usize,
                3 | 4 => 2,
                5 | 6 | 7 => 4,
                8 | 9 | 10 => 8,
                _ => return None,
            };
            let byte_len = len.checked_mul(elem)?;
            if byte_len == 0 {
                return Some((std::ptr::null_mut(), 0));
            }
            if data.is_null() {
                return None;
            }
            return Some((data as *mut u8, byte_len));
        }
        let mut is_ab = false;
        if napi_is_arraybuffer(env, v, &mut is_ab) == NAPI_OK && is_ab {
            let mut data = std::ptr::null_mut();
            let mut byte_len = 0usize;
            if napi_get_arraybuffer_info(env, v, &mut data, &mut byte_len) != NAPI_OK {
                return None;
            }
            if byte_len == 0 {
                return Some((std::ptr::null_mut(), 0));
            }
            if data.is_null() {
                return None;
            }
            return Some((data as *mut u8, byte_len));
        }
        None
    }

    pub unsafe fn arg_string(env: NapiEnv, v: NapiValue) -> Option<String> {
        let mut len = 0usize;
        if napi_get_value_string_utf8(env, v, std::ptr::null_mut(), 0, &mut len) != NAPI_OK {
            return None;
        }
        let mut buf = vec![0u8; len + 1];
        let mut copied = 0usize;
        if napi_get_value_string_utf8(env, v, buf.as_mut_ptr() as *mut c_char, buf.len(), &mut copied) != NAPI_OK {
            return None;
        }
        buf.truncate(copied);
        String::from_utf8(buf).ok()
    }

    /// Extract raw mutable bytes from a TypedArray (works over both ArrayBuffer and
    /// SharedArrayBuffer) or an ArrayBuffer.
    pub unsafe fn arg_bytes_mut<'a>(env: NapiEnv, v: NapiValue) -> Option<&'a mut [u8]> {
        let mut is_ta = false;
        if napi_is_typedarray(env, v, &mut is_ta) == NAPI_OK && is_ta {
            let mut ty = 0i32;
            let mut len = 0usize;
            let mut data = std::ptr::null_mut();
            let mut ab = NapiValue(std::ptr::null_mut());
            let mut byte_off = 0usize;
            if napi_get_typedarray_info(env, v, &mut ty, &mut len, &mut data, &mut ab, &mut byte_off) != NAPI_OK {
                return None;
            }
            let elem = match ty {
                0 | 1 | 2 => 1usize,
                3 | 4 => 2,
                5 | 6 | 7 => 4,
                8 | 9 | 10 => 8,
                _ => return None,
            };
            let byte_len = len.checked_mul(elem)?;
            if byte_len == 0 {
                return Some(&mut []);
            }
            if data.is_null() {
                return None;
            }
            return Some(std::slice::from_raw_parts_mut(data as *mut u8, byte_len));
        }
        let mut is_ab = false;
        if napi_is_arraybuffer(env, v, &mut is_ab) == NAPI_OK && is_ab {
            let mut data = std::ptr::null_mut();
            let mut byte_len = 0usize;
            if napi_get_arraybuffer_info(env, v, &mut data, &mut byte_len) != NAPI_OK {
                return None;
            }
            if byte_len == 0 {
                return Some(&mut []);
            }
            if data.is_null() {
                return None;
            }
            return Some(std::slice::from_raw_parts_mut(data as *mut u8, byte_len));
        }
        None
    }
}

#[cfg(not(test))]
use napi::*;

// --- Part 1: /dev/gex-gl ring bridge ---

const MAX_BATCH: u32 = 32 * 1024 * 1024;

struct GlState {
    clients: HashMap<u32, Result<Gl, String>>,
    size: (i32, i32),
    frame_path: Option<std::path::PathBuf>,
}

fn gl_state() -> &'static Mutex<GlState> {
    static STATE: OnceLock<Mutex<GlState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let frame_path = std::env::var_os("GEX_GL_FRAME").filter(|s| !s.is_empty()).map(std::path::PathBuf::from);
        Mutex::new(GlState {
            clients: HashMap::new(),
            size: (640, 480),
            frame_path,
        })
    })
}

fn write_u32_le(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[cfg(not(test))]
/// `glSubmit(ringView: Uint8Array, offset: number, clientId: number) -> number`
/// Compatible with `hosts/browser/js/gl-bridge.mjs`'s `serveGl`.
unsafe extern "C" fn napi_gl_submit(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 3usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 3];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 3 {
        return js_i32(env, -1);
    }
    let Some(mem) = arg_bytes_mut(env, argv[0]) else { return js_i32(env, -1) };
    let Some(offset) = arg_u32(env, argv[1]).map(|v| v as usize) else { return js_i32(env, -1) };
    let Some(client) = arg_u32(env, argv[2]) else { return js_i32(env, -1) };

    if offset.checked_add(Header::SIZE).is_none_or(|e| e > mem.len()) {
        return js_i32(env, -1);
    }
    let Some(header) = read_header(&mem[offset..offset + Header::SIZE]) else {
        return js_i32(env, -1);
    };
    if header.magic != MAGIC || header.capacity > MAX_BATCH || header.tail > header.capacity {
        return js_i32(env, -1);
    }
    let cmd_start = offset + Header::SIZE;
    let Some(cmd_end) = cmd_start.checked_add(header.tail as usize) else { return js_i32(env, -1) };
    let Some(reply_start) = cmd_start.checked_add(header.capacity as usize) else { return js_i32(env, -1) };
    let Some(reply_end) = reply_start.checked_add(header.reply_capacity as usize) else { return js_i32(env, -1) };
    if cmd_end > mem.len() || reply_end > mem.len() {
        return js_i32(env, -1);
    }
    let batch = mem[cmd_start..cmd_end].to_vec();

    let (reply_bytes, status, executed) = {
        let mut st = gl_state().lock().unwrap_or_else(|e| e.into_inner());
        let (w, h) = st.size;
        let frame_path = st.frame_path.clone();
        let entry = st.clients.entry(client).or_insert_with(|| Gl::new(w, h));
        match entry {
            Ok(gl) => {
                gl.keep_frames(frame_path.is_some());
                let (reply, status, executed) = gl.run(&batch);
                if let (Some(path), Some(frame)) = (frame_path, gl.take_frame()) {
                    let mut out = format!("P6\n{} {}\n255\n", frame.width, frame.height).into_bytes();
                    for px in frame.rgba.chunks_exact(4) {
                        out.extend_from_slice(&px[..3]);
                    }
                    let _ = std::fs::write(&path, out);
                }
                (reply.bytes().to_vec(), status, executed)
            }
            Err(e) => {
                eprintln!("[gex-node-gl] no host GL context for client {client}: {e}");
                (Vec::new(), error::NO_CONTEXT, 0)
            }
        }
    };

    let n = reply_bytes.len().min(header.reply_capacity as usize);
    if n > 0 {
        mem[reply_start..reply_start + n].copy_from_slice(&reply_bytes[..n]);
    }
    write_u32_le(mem, offset + 8, 0);
    write_u32_le(mem, offset + 16, n as u32);
    write_u32_le(mem, offset + 20, status);
    write_u32_le(mem, offset + 24, executed);
    js_i32(env, 0)
}

#[cfg(not(test))]
/// `glDescribe(clientId: number) -> string`
unsafe extern "C" fn napi_gl_describe(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    let client = if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        arg_u32(env, argv[0]).unwrap_or(0)
    } else {
        0
    };
    let mut st = gl_state().lock().unwrap_or_else(|e| e.into_inner());
    let (w, h) = st.size;
    let desc = match st.clients.entry(client).or_insert_with(|| Gl::new(w, h)) {
        Ok(gl) => format!("{} / {}", gl.renderer, gl.version),
        Err(e) => format!("unavailable: {e}"),
    };
    js_string(env, &desc)
}

#[cfg(not(test))]
/// `glDestroy(clientId: number)`
unsafe extern "C" fn napi_gl_destroy(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        if let Some(client) = arg_u32(env, argv[0]) {
            gl_state().lock().unwrap_or_else(|e| e.into_inner()).clients.remove(&client);
        }
    }
    js_undefined(env)
}

// --- Part 2: Android gex-gfxstream pipe host ---

enum GfxPipe {
    OpenGles {
        to: Option<std::sync::mpsc::Sender<Vec<u8>>>,
        from: std::sync::mpsc::Receiver<(Vec<u8>, Option<String>)>,
        out: VecDeque<u8>,
        broken: Option<String>,
        join: Option<std::thread::JoinHandle<()>>,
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
            GfxPipe::OpenGles { to, join, .. } => {
                *to = None;
                if let Some(j) = join.take() {
                    let _ = j.join();
                }
            }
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

struct GfxState {
    renderer: Option<Arc<Mutex<Renderer>>>,
    display: Option<(u32, u32, u32)>,
    pipes: HashMap<u32, GfxPipe>,
}

fn gfx_state() -> &'static Mutex<GfxState> {
    static STATE: OnceLock<Mutex<GfxState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(GfxState { renderer: None, display: None, pipes: HashMap::new() }))
}

static PIPE_ID: AtomicU32 = AtomicU32::new(1);
static PROC_ID: AtomicU64 = AtomicU64::new(0);

// --- Gfxstream / DMA snapshot journal ---

const GFX_SNAP_MAGIC: &[u8; 8] = b"GXGX1\0\0\0";
const JOP_INIT: u8 = 1;
const JOP_OPEN: u8 = 2;
const JOP_WRITE: u8 = 3;
const JOP_CLOSE: u8 = 4;
const JOP_DMA_ALLOC: u8 = 5;
const JOP_DMA_FREE: u8 = 6;
const JOP_DMA_WRITE: u8 = 7;

static JOURNAL_ON: AtomicBool = AtomicBool::new(false);

fn journal() -> &'static Mutex<Vec<u8>> {
    static J: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    J.get_or_init(|| Mutex::new(Vec::new()))
}

fn j_record_init(w: u32, h: u32, dpi: u32) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_INIT);
    j.extend_from_slice(&w.to_le_bytes());
    j.extend_from_slice(&h.to_le_bytes());
    j.extend_from_slice(&dpi.to_le_bytes());
}

fn j_record_open(handle: u32, proc_id: u64, name: &str) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_OPEN);
    j.extend_from_slice(&handle.to_le_bytes());
    j.extend_from_slice(&proc_id.to_le_bytes());
    j.extend_from_slice(&(name.len() as u32).to_le_bytes());
    j.extend_from_slice(name.as_bytes());
}

fn j_record_write(handle: u32, data: &[u8]) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_WRITE);
    j.extend_from_slice(&handle.to_le_bytes());
    j.extend_from_slice(&(data.len() as u32).to_le_bytes());
    j.extend_from_slice(data);
}

fn j_record_close(handle: u32) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_CLOSE);
    j.extend_from_slice(&handle.to_le_bytes());
}

fn j_record_dma_alloc(offset: u64, size: u64) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_DMA_ALLOC);
    j.extend_from_slice(&offset.to_le_bytes());
    j.extend_from_slice(&size.to_le_bytes());
}

fn j_record_dma_free(offset: u64) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_DMA_FREE);
    j.extend_from_slice(&offset.to_le_bytes());
}

fn j_record_dma_write(offset: u64, data: &[u8]) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.push(JOP_DMA_WRITE);
    j.extend_from_slice(&offset.to_le_bytes());
    j.extend_from_slice(&(data.len() as u32).to_le_bytes());
    j.extend_from_slice(data);
}

const DMA_AREA_BASE: u64 = 0x40_0000_0000;
const DMA_AREA_SIZE: u64 = 16 << 30;
const MAX_DMA_BLOCK: u64 = 512 << 20;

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
        let Some((&start, b)) = self.blocks.range(..=offset).next_back() else { return false };
        let at = (offset - start) as usize;
        if at.checked_add(buf.len()).is_none_or(|end| end > b.len()) {
            return false;
        }
        buf.copy_from_slice(&b[at..at + buf.len()]);
        true
    }

    fn write_off(&mut self, offset: u64, buf: &[u8]) -> bool {
        let Some((&start, b)) = self.blocks.range_mut(..=offset).next_back() else { return false };
        let at = (offset - start) as usize;
        if at.checked_add(buf.len()).is_none_or(|end| end > b.len()) {
            return false;
        }
        b[at..at + buf.len()].copy_from_slice(buf);
        DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
        true
    }
}

struct NodeDma;

impl Dma for NodeDma {
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some(off) = addr.checked_sub(DMA_AREA_BASE) else { return false };
        dma_area().lock().unwrap_or_else(|e| e.into_inner()).read_off(off, buf)
    }

    fn write(&self, addr: u64, buf: &[u8]) -> bool {
        let Some(off) = addr.checked_sub(DMA_AREA_BASE) else { return false };
        dma_area().lock().unwrap_or_else(|e| e.into_inner()).write_off(off, buf)
    }
}

fn ensure_gfx_renderer(width: u32, height: u32, dpi: u32, frame_path: Option<String>) -> Result<Arc<Mutex<Renderer>>, String> {
    let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = &st.renderer {
        return Ok(Arc::clone(r));
    }
    let mut r = Renderer::new(
        Features::default(),
        DisplaySize {
            width: width as i32,
            height: height as i32,
            dpi_x: dpi as i32,
            dpi_y: dpi as i32,
        },
    )?;
    r.set_dma(Box::new(NodeDma));
    let frame_path = frame_path.or_else(|| std::env::var("GEX_GFXSTREAM_FRAME").ok());
    if let Some(path) = frame_path.filter(|s| !s.is_empty()) {
        let path = std::path::PathBuf::from(path);
        let mut last: Option<std::time::Instant> = None;
        r.set_sink(Box::new(move |f: &GfxFrame| {
            if last.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(1)) {
                return;
            }
            last = Some(std::time::Instant::now());
            let mut out = format!("P6\n{} {}\n255\n", f.width, f.height).into_bytes();
            for px in f.rgba.chunks_exact(4) {
                out.extend_from_slice(&px[..3]);
            }
            let _ = std::fs::write(&path, out);
        }));
    }
    let arc = Arc::new(Mutex::new(r));
    st.renderer = Some(Arc::clone(&arc));
    st.display = Some((width, height, dpi));
    j_record_init(width, height, dpi);
    Ok(arc)
}

fn make_gfx_pipe(r: Arc<Mutex<Renderer>>, name: &str, proc_id: Option<u64>) -> Option<(GfxPipe, u64)> {
    match name {
        "opengles" => {
            let (to, input) = std::sync::mpsc::channel::<Vec<u8>>();
            let (answers, from) = std::sync::mpsc::channel();
            let rr = Arc::clone(&r);
            let join = std::thread::Builder::new()
                .name("gex-node-render".into())
                .stack_size(8 << 20)
                .spawn(move || {
                    let mut thread = GfxThread::new(rr);
                    while let Ok(buf) = input.recv() {
                        let answer = thread.feed(&buf);
                        let broken = thread.broken.as_ref().map(|e| format!("{e:?}"));
                        if answers.send((answer, broken)).is_err() {
                            break;
                        }
                    }
                })
                .ok()?;
            Some((
                GfxPipe::OpenGles {
                    to: Some(to),
                    from,
                    out: VecDeque::new(),
                    broken: None,
                    join: Some(join),
                },
                0,
            ))
        }
        "GLProcessPipe" => {
            let id = proc_id.unwrap_or_else(|| PROC_ID.fetch_add(1, Ordering::SeqCst) + 1);
            Some((GfxPipe::ProcessPipe { renderer: r, id, has_data: false }, id))
        }
        "refcount" => Some((GfxPipe::Refcount { renderer: r, handle: 0 }, 0)),
        _ => None,
    }
}

fn pipe_write(pipe: &mut GfxPipe, data: &[u8], keep_reply: bool) -> i32 {
    match pipe {
        GfxPipe::OpenGles { to, from, out, broken, .. } => {
            if broken.is_some() {
                -5
            } else if let Some((answer, err)) = to.as_ref().and_then(|t| t.send(data.to_vec()).ok()).and_then(|()| from.recv().ok()) {
                if keep_reply {
                    out.extend(answer);
                }
                if let Some(e) = err {
                    *broken = Some(e);
                }
                data.len() as i32
            } else {
                *broken = Some("render thread ended".into());
                -5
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

fn write_counted<W: std::io::Write>(out: &mut W, total: &mut u64, bytes: &[u8]) -> std::io::Result<()> {
    out.write_all(bytes)?;
    *total += bytes.len() as u64;
    Ok(())
}

fn gfxstream_snapshot_to_writer<W: std::io::Write>(out: &mut W) -> std::io::Result<u64> {
    // Lock order: gfx_state -> dma_area -> journal.
    let st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    let dma = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    let j = journal().lock().unwrap_or_else(|e| e.into_inner());
    let mut total = 0u64;
    write_counted(out, &mut total, GFX_SNAP_MAGIC)?;
    match st.display {
        Some((w, h, dpi)) => {
            write_counted(out, &mut total, &[1])?;
            write_counted(out, &mut total, &w.to_le_bytes())?;
            write_counted(out, &mut total, &h.to_le_bytes())?;
            write_counted(out, &mut total, &dpi.to_le_bytes())?;
        }
        None => {
            write_counted(out, &mut total, &[0u8; 13])?;
        }
    }
    write_counted(out, &mut total, &PIPE_ID.load(Ordering::SeqCst).to_le_bytes())?;
    write_counted(out, &mut total, &PROC_ID.load(Ordering::SeqCst).to_le_bytes())?;
    write_counted(out, &mut total, &DMA_CHANGES.load(Ordering::Relaxed).to_le_bytes())?;
    write_counted(out, &mut total, &(j.len() as u64).to_le_bytes())?;
    write_counted(out, &mut total, &j)?;
    write_counted(out, &mut total, &(dma.blocks.len() as u32).to_le_bytes())?;
    for (&off, bytes) in &dma.blocks {
        write_counted(out, &mut total, &off.to_le_bytes())?;
        write_counted(out, &mut total, &(bytes.len() as u64).to_le_bytes())?;
        write_counted(out, &mut total, bytes)?;
    }
    let mut handles: Vec<u32> = st.pipes.keys().copied().collect();
    handles.sort_unstable();
    write_counted(out, &mut total, &(handles.len() as u32).to_le_bytes())?;
    for h in handles {
        write_counted(out, &mut total, &h.to_le_bytes())?;
        match &st.pipes[&h] {
            GfxPipe::OpenGles { out: unread, broken, .. } => {
                write_counted(out, &mut total, &[1])?;
                write_counted(out, &mut total, &(unread.len() as u32).to_le_bytes())?;
                let (a, b) = unread.as_slices();
                write_counted(out, &mut total, a)?;
                write_counted(out, &mut total, b)?;
                match broken {
                    Some(msg) => {
                        write_counted(out, &mut total, &[1])?;
                        write_counted(out, &mut total, &(msg.len() as u32).to_le_bytes())?;
                        write_counted(out, &mut total, msg.as_bytes())?;
                    }
                    None => write_counted(out, &mut total, &[0])?,
                }
            }
            GfxPipe::ProcessPipe { id, has_data, .. } => {
                write_counted(out, &mut total, &[2])?;
                write_counted(out, &mut total, &id.to_le_bytes())?;
                write_counted(out, &mut total, &[*has_data as u8])?;
            }
            GfxPipe::Refcount { handle, .. } => {
                write_counted(out, &mut total, &[3])?;
                write_counted(out, &mut total, &handle.to_le_bytes())?;
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
fn gfxstream_snapshot_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    let n = gfxstream_snapshot_to_writer(&mut out).expect("in-memory snapshot write");
    assert_eq!(n as usize, out.len());
    out
}

fn read_u8(b: &[u8], at: &mut usize) -> Result<u8, String> {
    let v = *b.get(*at).ok_or_else(|| "truncated gfxstream snapshot".to_string())?;
    *at += 1;
    Ok(v)
}

fn read_u32(b: &[u8], at: &mut usize) -> Result<u32, String> {
    let s = b.get(*at..*at + 4).ok_or_else(|| "truncated gfxstream snapshot".to_string())?;
    *at += 4;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn read_u64(b: &[u8], at: &mut usize) -> Result<u64, String> {
    let s = b.get(*at..*at + 8).ok_or_else(|| "truncated gfxstream snapshot".to_string())?;
    *at += 8;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn read_slice<'a>(b: &'a [u8], at: &mut usize, len: usize) -> Result<&'a [u8], String> {
    let end = at.checked_add(len).ok_or_else(|| "gfxstream snapshot length overflow".to_string())?;
    let s = b.get(*at..end).ok_or_else(|| "truncated gfxstream snapshot".to_string())?;
    *at = end;
    Ok(s)
}

fn gfxstream_restore_bytes(raw: &[u8]) -> Result<(), String> {
    let mut at = 0usize;
    let magic = read_slice(raw, &mut at, 8)?;
    if magic != GFX_SNAP_MAGIC {
        return Err("invalid gfxstream snapshot magic".into());
    }
    let has_renderer = read_u8(raw, &mut at)? != 0;
    let width = read_u32(raw, &mut at)?;
    let height = read_u32(raw, &mut at)?;
    let dpi = read_u32(raw, &mut at)?;
    let pipe_id_next = read_u32(raw, &mut at)?;
    let proc_id_next = read_u64(raw, &mut at)?;
    let dma_changes = read_u64(raw, &mut at)?;
    let jlen = usize::try_from(read_u64(raw, &mut at)?)
        .map_err(|_| "gfxstream journal length overflow".to_string())?;
    let jbytes = read_slice(raw, &mut at, jlen)?;

    // Reset live host state before replaying. Drop removed pipes outside
    // gfx_state so render threads join cleanly before teardown finishes.
    let was_recording = JOURNAL_ON.swap(false, Ordering::SeqCst);
    let old_pipes: Vec<GfxPipe> = {
        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
        let old = st.pipes.drain().map(|(_, p)| p).collect();
        st.renderer = None;
        st.display = None;
        old
    };
    drop(old_pipes);
    dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.clear();

    let res = (|| -> Result<(), String> {
        if has_renderer {
            ensure_gfx_renderer(width, height, dpi, None)?;
        }
        // Replay every journaled op in exact serial order so host EGL/GLES
        // contexts, surfaces, color buffers, shaders, textures, and handle IDs
        // match the snapshotted guest state.
        let mut jp = 0usize;
        while jp < jbytes.len() {
            match read_u8(jbytes, &mut jp)? {
                JOP_INIT => {
                    let w = read_u32(jbytes, &mut jp)?;
                    let h = read_u32(jbytes, &mut jp)?;
                    let d = read_u32(jbytes, &mut jp)?;
                    ensure_gfx_renderer(w, h, d, None)?;
                }
                JOP_OPEN => {
                    let handle = read_u32(jbytes, &mut jp)?;
                    let pid = read_u64(jbytes, &mut jp)?;
                    let nlen = read_u32(jbytes, &mut jp)? as usize;
                    let name = std::str::from_utf8(read_slice(jbytes, &mut jp, nlen)?)
                        .map_err(|_| "invalid utf-8 pipe name".to_string())?;
                    let r = ensure_gfx_renderer(if width > 0 { width } else { 1080 }, if height > 0 { height } else { 1920 }, if dpi > 0 { dpi } else { 480 }, None)?;
                    let (pipe, _) = make_gfx_pipe(r, name, Some(pid))
                        .ok_or_else(|| format!("gfxstream restore: cannot reopen pipe {name}"))?;
                    let prev = {
                        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                        st.pipes.insert(handle, pipe)
                    };
                    drop(prev);
                }
                JOP_WRITE => {
                    let handle = read_u32(jbytes, &mut jp)?;
                    let dlen = read_u32(jbytes, &mut jp)? as usize;
                    let data = read_slice(jbytes, &mut jp, dlen)?;
                    let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(pipe) = st.pipes.get_mut(&handle) {
                        pipe_write(pipe, data, false);
                    }
                }
                JOP_CLOSE => {
                    let handle = read_u32(jbytes, &mut jp)?;
                    let removed = {
                        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                        st.pipes.remove(&handle)
                    };
                    drop(removed);
                }
                JOP_DMA_ALLOC => {
                    let off = read_u64(jbytes, &mut jp)?;
                    let size = read_u64(jbytes, &mut jp)?;
                    if size == 0 || size > MAX_DMA_BLOCK {
                        return Err(format!("invalid gfxstream journal DMA block size {size}"));
                    }
                    dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.insert(off, vec![0u8; size as usize]);
                }
                JOP_DMA_FREE => {
                    let off = read_u64(jbytes, &mut jp)?;
                    dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.remove(&off);
                }
                JOP_DMA_WRITE => {
                    let off = read_u64(jbytes, &mut jp)?;
                    let dlen = read_u32(jbytes, &mut jp)? as usize;
                    let data = read_slice(jbytes, &mut jp, dlen)?;
                    dma_area().lock().unwrap_or_else(|e| e.into_inner()).write_off(off, data);
                }
                other => return Err(format!("unknown gfxstream journal op {other}")),
            }
        }

        // Restore exact final DMA blocks and change counter.
        let nblocks = read_u32(raw, &mut at)?;
        {
            let mut dma = dma_area().lock().unwrap_or_else(|e| e.into_inner());
            dma.blocks.clear();
            for _ in 0..nblocks {
                let off = read_u64(raw, &mut at)?;
                let len = read_u64(raw, &mut at)?;
                if len > MAX_DMA_BLOCK {
                    return Err(format!("invalid gfxstream snapshot DMA block size {len}"));
                }
                let data = read_slice(raw, &mut at, len as usize)?;
                dma.blocks.insert(off, data.to_vec());
            }
        }
        DMA_CHANGES.store(dma_changes, Ordering::Relaxed);
        PIPE_ID.store(pipe_id_next, Ordering::SeqCst);
        PROC_ID.store(proc_id_next, Ordering::SeqCst);

        // Restore exact unread output tails / pipe state for every live pipe.
        let npipes = read_u32(raw, &mut at)?;
        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..npipes {
            let handle = read_u32(raw, &mut at)?;
            let kind = read_u8(raw, &mut at)?;
            match kind {
                1 => {
                    let ulen = read_u32(raw, &mut at)? as usize;
                    let unread = read_slice(raw, &mut at, ulen)?;
                    let has_broken = read_u8(raw, &mut at)? != 0;
                    let bmsg = if has_broken {
                        let blen = read_u32(raw, &mut at)? as usize;
                        Some(String::from_utf8_lossy(read_slice(raw, &mut at, blen)?).into_owned())
                    } else {
                        None
                    };
                    match st.pipes.get_mut(&handle) {
                        Some(GfxPipe::OpenGles { out, broken, .. }) => {
                            out.clear();
                            out.extend(unread);
                            *broken = bmsg;
                        }
                        Some(_) => return Err(format!("gfxstream restore: pipe handle {handle} kind mismatch (expected opengles)")),
                        None => return Err(format!("gfxstream restore: live opengles pipe handle {handle} missing after replay")),
                    }
                }
                2 => {
                    let id = read_u64(raw, &mut at)?;
                    let has_data = read_u8(raw, &mut at)? != 0;
                    match st.pipes.get_mut(&handle) {
                        Some(GfxPipe::ProcessPipe { id: pid, has_data: hd, .. }) => {
                            *pid = id;
                            *hd = has_data;
                        }
                        Some(_) => return Err(format!("gfxstream restore: pipe handle {handle} kind mismatch (expected GLProcessPipe)")),
                        None => return Err(format!("gfxstream restore: live GLProcessPipe handle {handle} missing after replay")),
                    }
                }
                3 => {
                    let cb = read_u32(raw, &mut at)?;
                    match st.pipes.get_mut(&handle) {
                        Some(GfxPipe::Refcount { handle: h, .. }) => {
                            *h = cb;
                        }
                        Some(_) => return Err(format!("gfxstream restore: pipe handle {handle} kind mismatch (expected refcount)")),
                        None => return Err(format!("gfxstream restore: live refcount pipe handle {handle} missing after replay")),
                    }
                }
                other => return Err(format!("unknown gfxstream pipe kind {other}")),
            }
        }
        Ok(())
    })();

    if res.is_ok() {
        let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
        j.clear();
        if was_recording {
            j.extend_from_slice(jbytes);
        }
    }
    JOURNAL_ON.store(was_recording, Ordering::SeqCst);
    res
}

#[cfg(not(test))]
/// `gfxstreamRecordStart()` — enable journaling for snapshot/restore.
unsafe extern "C" fn napi_gfxstream_record_start(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    JOURNAL_ON.store(true, Ordering::SeqCst);
    js_undefined(env)
}

#[cfg(not(test))]
/// `gfxstreamSnapshot(path: string) -> number` (bytes written, or throws on I/O error)
unsafe extern "C" fn napi_gfxstream_snapshot(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return throw_msg(env, "gfxstreamSnapshot: missing path");
    }
    let Some(path) = arg_string(env, argv[0]) else {
        return throw_msg(env, "gfxstreamSnapshot: invalid path");
    };
    let file = match std::fs::File::create(&path) {
        Ok(f) => f,
        Err(e) => return throw_msg(env, &format!("gfxstreamSnapshot: {path}: {e}")),
    };
    let mut writer = std::io::BufWriter::with_capacity(256 * 1024, file);
    match gfxstream_snapshot_to_writer(&mut writer).and_then(|n| {
        std::io::Write::flush(&mut writer)?;
        Ok(n)
    }) {
        Ok(n) => js_f64(env, n as f64),
        Err(e) => throw_msg(env, &format!("gfxstreamSnapshot: {path}: {e}")),
    }
}

#[cfg(not(test))]
/// `gfxstreamRestore(path: string) -> number` (0 on success, throws on error)
unsafe extern "C" fn napi_gfxstream_restore(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return throw_msg(env, "gfxstreamRestore: missing path");
    }
    let Some(path) = arg_string(env, argv[0]) else {
        return throw_msg(env, "gfxstreamRestore: invalid path");
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return throw_msg(env, &format!("gfxstreamRestore: {path}: {e}")),
    };
    match gfxstream_restore_bytes(&bytes) {
        Ok(()) => js_i32(env, 0),
        Err(e) => throw_msg(env, &format!("gfxstreamRestore: {e}")),
    }
}

#[cfg(not(test))]
/// `gfxstreamInit(width, height, dpi, framePath?) -> string`
unsafe extern "C" fn napi_gfxstream_init(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 4usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 4];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK {
        return throw_msg(env, "gfxstreamInit: invalid arguments");
    }
    let width = if argc >= 1 { arg_u32(env, argv[0]).unwrap_or(1080) } else { 1080 };
    let height = if argc >= 2 { arg_u32(env, argv[1]).unwrap_or(1920) } else { 1920 };
    let dpi = if argc >= 3 { arg_u32(env, argv[2]).unwrap_or(480) } else { 480 };
    let frame_path = if argc >= 4 { arg_string(env, argv[3]) } else { None };
    match ensure_gfx_renderer(width, height, dpi, frame_path) {
        Ok(_) => js_string(env, "ok"),
        Err(e) => throw_msg(env, &format!("gfxstreamInit: {e}")),
    }
}

#[cfg(not(test))]
/// `gfxstreamOpen(name: string) -> number` (pipe handle, or 0 on error)
unsafe extern "C" fn napi_gfxstream_open(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return js_u32(env, 0);
    }
    let Some(name) = arg_string(env, argv[0]) else { return js_u32(env, 0) };
    let Ok(r) = ensure_gfx_renderer(1080, 1920, 480, None) else { return js_u32(env, 0) };
    let Some((pipe, proc_id)) = make_gfx_pipe(r, &name, None) else { return js_u32(env, 0) };
    let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    let handle = PIPE_ID.fetch_add(1, Ordering::SeqCst);
    st.pipes.insert(handle, pipe);
    j_record_open(handle, proc_id, &name);
    drop(st);
    js_u32(env, handle)
}

#[cfg(not(test))]
/// `gfxstreamWrite(handle: number, data: Uint8Array) -> number`
/// Returns bytes written (>= 0), or -5 (EIO) on error.
unsafe extern "C" fn napi_gfxstream_write(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 2usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 2];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 2 {
        return js_i32(env, -5);
    }
    let Some(handle) = arg_u32(env, argv[0]) else { return js_i32(env, -5) };
    let Some(buf) = arg_bytes_mut(env, argv[1]) else { return js_i32(env, -5) };
    let data = buf.to_vec();
    let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(pipe) = st.pipes.get_mut(&handle) else { return js_i32(env, -5) };
    let r = pipe_write(pipe, &data, true);
    if r >= 0 {
        j_record_write(handle, &data);
    }
    js_i32(env, r)
}

#[cfg(not(test))]
/// `gfxstreamRead(handle: number, out: Uint8Array) -> number`
/// Returns bytes read (> 0), 0 on EOF, -11 on EAGAIN, or -5 on EIO.
unsafe extern "C" fn napi_gfxstream_read(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 2usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 2];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 2 {
        return js_i32(env, -5);
    }
    let Some(handle) = arg_u32(env, argv[0]) else { return js_i32(env, -5) };
    let Some(buf) = arg_bytes_mut(env, argv[1]) else { return js_i32(env, -5) };
    let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    let Some(pipe) = st.pipes.get_mut(&handle) else { return js_i32(env, -5) };
    let r = match pipe {
        GfxPipe::OpenGles { out, broken, .. } => {
            if out.is_empty() {
                if broken.is_some() { -5 } else { -11 }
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
    };
    js_i32(env, r)
}

#[cfg(not(test))]
/// `gfxstreamPoll(handle: number) -> number`
/// Bit 0: readable, bit 1: hung_up, bit 2: recv_waits.
unsafe extern "C" fn napi_gfxstream_poll(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return js_u32(env, 2);
    }
    let Some(handle) = arg_u32(env, argv[0]) else { return js_u32(env, 2) };
    let st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    let bits = match st.pipes.get(&handle) {
        Some(GfxPipe::OpenGles { out, broken, .. }) => {
            let readable = !out.is_empty();
            let hup = broken.is_some();
            let waits = !readable && !hup;
            (readable as u32) | ((hup as u32) << 1) | ((waits as u32) << 2)
        }
        Some(GfxPipe::ProcessPipe { .. }) => 1,
        Some(GfxPipe::Refcount { .. }) => 0,
        None => 2,
    };
    js_u32(env, bits)
}

#[cfg(not(test))]
/// `gfxstreamClose(handle: number)`
unsafe extern "C" fn napi_gfxstream_close(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        if let Some(handle) = arg_u32(env, argv[0]) {
            let removed = {
                let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                let p = st.pipes.remove(&handle);
                if p.is_some() {
                    j_record_close(handle);
                }
                p
            };
            drop(removed);
        }
    }
    js_undefined(env)
}

#[cfg(not(test))]
/// `gfxstreamWaitFence(glsyncLo: number, glsyncHi: number)`
unsafe extern "C" fn napi_gfxstream_wait_fence(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 2usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 2];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 2 {
        let lo = arg_u32(env, argv[0]).unwrap_or(0) as u64;
        let hi = arg_u32(env, argv[1]).unwrap_or(0) as u64;
        let glsync = lo | (hi << 32);
        let r = gfx_state().lock().unwrap_or_else(|e| e.into_inner()).renderer.clone();
        if let Some(r) = r {
            Renderer::wait_fence(&r, glsync);
        }
    }
    js_undefined(env)
}

#[cfg(not(test))]
/// `gfxstreamDmaAlloc(size: number) -> number` (offset in DMA area, or -1)
unsafe extern "C" fn napi_gfxstream_dma_alloc(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return js_i32(env, -1);
    }
    let Some(size) = arg_u32(env, argv[0]).map(|v| v as u64) else { return js_i32(env, -1) };
    if size == 0 || size > MAX_DMA_BLOCK {
        return js_i32(env, -1);
    }
    let mut a = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    let Some(off) = a.place(size) else { return js_i32(env, -1) };
    if off > i32::MAX as u64 {
        return js_i32(env, -1);
    }
    a.blocks.insert(off, vec![0u8; size as usize]);
    j_record_dma_alloc(off, size);
    js_i32(env, off as i32)
}

#[cfg(not(test))]
/// `gfxstreamDmaFree(offset: number)`
unsafe extern "C" fn napi_gfxstream_dma_free(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        if let Some(off) = arg_u32(env, argv[0]) {
            let mut a = dma_area().lock().unwrap_or_else(|e| e.into_inner());
            if a.blocks.remove(&(off as u64)).is_some() {
                j_record_dma_free(off as u64);
            }
        }
    }
    js_undefined(env)
}

#[cfg(not(test))]
/// `gfxstreamDmaRead(offset: number, out: Uint8Array) -> number` (1 if ok, 0 if unmapped)
unsafe extern "C" fn napi_gfxstream_dma_read(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 2usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 2];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 2 {
        return js_i32(env, 0);
    }
    let Some(off) = arg_u32(env, argv[0]) else { return js_i32(env, 0) };
    let Some(buf) = arg_bytes_mut(env, argv[1]) else { return js_i32(env, 0) };
    let ok = dma_area().lock().unwrap_or_else(|e| e.into_inner()).read_off(off as u64, buf);
    js_i32(env, if ok { 1 } else { 0 })
}

#[cfg(not(test))]
/// `gfxstreamDmaWrite(offset: number, data: Uint8Array) -> number` (1 if ok, 0 if unmapped)
unsafe extern "C" fn napi_gfxstream_dma_write(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 2usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 2];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 2 {
        return js_i32(env, 0);
    }
    let Some(off) = arg_u32(env, argv[0]) else { return js_i32(env, 0) };
    let Some(buf) = arg_bytes_mut(env, argv[1]) else { return js_i32(env, 0) };
    let mut a = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    let ok = a.write_off(off as u64, buf);
    if ok {
        j_record_dma_write(off as u64, buf);
    }
    drop(a);
    js_i32(env, if ok { 1 } else { 0 })
}

#[cfg(not(test))]
/// `gfxstreamDmaChanges() -> number`
unsafe extern "C" fn napi_gfxstream_dma_changes(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    js_u32(env, DMA_CHANGES.load(Ordering::Relaxed) as u32)
}

#[cfg(target_os = "linux")]
extern "C" {
    fn lgetxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize) -> isize;
}

#[cfg(target_os = "macos")]
extern "C" {
    fn getxattr(
        path: *const c_char,
        name: *const c_char,
        value: *mut c_void,
        size: usize,
        position: u32,
        options: i32,
    ) -> isize;
}

#[cfg(not(test))]
/// `fsLgetxattr(path: string, name: string, out: Uint8Array) -> i32`
/// Returns bytes read (>= 0) or negated Linux errno (-61 ENODATA, -2 ENOENT, -34 ERANGE).
unsafe extern "C" fn napi_fs_lgetxattr(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 3usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 3];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 3 {
        return js_i32(env, -22);
    }
    let (Some(path), Some(name), Some(out)) = (arg_string(env, argv[0]), arg_string(env, argv[1]), arg_bytes_mut(env, argv[2])) else {
        return js_i32(env, -22);
    };
    let (Ok(cp), Ok(cn)) = (std::ffi::CString::new(path), std::ffi::CString::new(name)) else {
        return js_i32(env, -22);
    };
    #[cfg(target_os = "linux")]
    let r = lgetxattr(cp.as_ptr(), cn.as_ptr(), out.as_mut_ptr() as *mut c_void, out.len());
    #[cfg(target_os = "macos")]
    let r = getxattr(cp.as_ptr(), cn.as_ptr(), out.as_mut_ptr() as *mut c_void, out.len(), 0, 1 /* XATTR_NOFOLLOW */);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return js_i32(env, -95); // EOPNOTSUPP
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if r >= 0 {
            return js_i32(env, r as i32);
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
        let linux_err = match err {
            #[cfg(target_os = "macos")]
            45 => 95, // ENOTSUP -> EOPNOTSUPP
            #[cfg(target_os = "macos")]
            62 => 40, // ELOOP
            #[cfg(target_os = "macos")]
            63 => 36, // ENAMETOOLONG
            #[cfg(target_os = "macos")]
            93 => 61, // ENOATTR -> ENODATA
            #[cfg(target_os = "macos")]
            102 => 95, // EOPNOTSUPP
            e => e,
        };
        js_i32(env, -linux_err)
    }
}

/// Host virtual-memory page size where `mem_discard_raw` / `mem_resident_raw`
/// are supported, or 0 otherwise.
fn mem_page_size() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        extern "C" {
            fn sysconf(name: i32) -> i64;
        }
        #[cfg(target_os = "macos")]
        const SC_PAGESIZE: i32 = 29;
        #[cfg(target_os = "linux")]
        const SC_PAGESIZE: i32 = 30;
        // SAFETY: querying constant OS page size.
        let p = unsafe { sysconf(SC_PAGESIZE) };
        if p > 0 && (p as u64).is_power_of_two() {
            return p as u64;
        }
    }
    0
}

/// Give `[start, start + len)` inside `[base, base + total)` back to the OS as
/// fresh zero pages.
///
/// - On Linux: uses `madvise(MADV_DONTNEED)`, which zeroes private anonymous
///   pages immediately without splitting VMAs.
/// - On macOS: `madvise(MADV_DONTNEED)` does not zero, so uses atomic
///   `mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANON)` matching
///   `gex-mem`.
///
/// SAFETY: `base..base + total` must be a valid private anonymous mapping owned
/// by the caller (e.g. a V8 WebAssembly.Memory backing store).
unsafe fn mem_discard_raw(base: *mut u8, total: usize, start: u64, len: u64) -> bool {
    let page = mem_page_size();
    if page == 0 || len == 0 || base.is_null() {
        return false;
    }
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    if end > total as u64 || (start & (page - 1)) != 0 || (len & (page - 1)) != 0 {
        return false;
    }
    if ((base as usize) & (page as usize - 1)) != 0 {
        return false;
    }
    let Ok(start_usize) = usize::try_from(start) else {
        return false;
    };
    let Ok(len_usize) = usize::try_from(len) else {
        return false;
    };
    let at = base.add(start_usize) as *mut c_void;
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
        }
        const MADV_DONTNEED: i32 = 4;
        madvise(at, len_usize, MADV_DONTNEED) == 0
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
        }
        const PROT_RW: i32 = 1 | 2;
        const MAP_PRIVATE: i32 = 2;
        const MAP_FIXED: i32 = 0x10;
        const MAP_ANON: i32 = 0x1000;
        mmap(at, len_usize, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0) == at
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (at, len_usize);
        false
    }
}

/// Count host-backed bytes in `[start, end)` inside `[base, base + total)`
/// via `mincore` on macOS without faulting pages in, counting both resident
/// (`MINCORE_INCORE = 0x1`) and compressed/swapped (`MINCORE_PAGED_OUT = 0x20`)
/// pages so `mremap` never treats paged-out data as zero.
///
/// On Linux, `mincore` reports 0 for swapped/zram pages not in the swap cache,
/// while scanning untouched private anonymous pages maps the shared zero page
/// without adding RSS, so return `None` to use the exact scan.
///
/// SAFETY: `base..base + total` must be a valid mapping owned by the caller.
unsafe fn mem_resident_raw(base: *const u8, total: usize, start: u64, end: u64) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn mincore(addr: *mut c_void, len: usize, vec: *mut u8) -> i32;
        }
        // From macOS <sys/mman.h>: count in-core and paged-out/compressed pages
        // so callers that treat non-resident as zero (`MemoryMap::holds_any` /
        // `mremap`) never drop compressed or swapped data.
        const MINCORE_INCORE: u8 = 0x1;
        const MINCORE_PAGED_OUT: u8 = 0x20;
        const MINCORE_HAS_DATA: u8 = MINCORE_INCORE | MINCORE_PAGED_OUT;

        let page = mem_page_size();
        if page == 0 || base.is_null() || ((base as usize) & (page as usize - 1)) != 0 {
            return None;
        }
        let len = total as u64;
        let (start, end) = (start.min(len), end.min(len));
        if start >= end {
            return Some(0);
        }
        const CHUNK: u64 = 1 << 16;
        let base_addr = base as u64;
        let (lo, hi) = ((base_addr + start) & !(page - 1), base_addr + end);
        let mut vec = vec![0u8; CHUNK.min((hi - lo).div_ceil(page)) as usize];
        let mut n = 0u64;
        let mut at = lo;
        while at < hi {
            let to = hi.min(at + CHUNK * page);
            let pages = (to - at).div_ceil(page) as usize;
            if mincore(at as *mut c_void, (to - at) as usize, vec.as_mut_ptr()) != 0 {
                return None;
            }
            for (i, v) in vec[..pages].iter().enumerate() {
                if (v & MINCORE_HAS_DATA) != 0 {
                    let a = (at + i as u64 * page).max(base_addr + start);
                    let b = (at + (i as u64 + 1) * page).min(hi);
                    n += b - a;
                }
            }
            at = to;
        }
        Some(n)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (base, total, start, end);
        None
    }
}

#[cfg(not(test))]
/// `memPage() -> u32` (host OS page size for `memDiscard`/`memResident`, or 0)
unsafe extern "C" fn napi_mem_page(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    js_u32(env, mem_page_size() as u32)
}

#[cfg(not(test))]
/// `memDiscard(u8, start, len) -> i32` (1 on success, 0 on failure)
unsafe extern "C" fn napi_mem_discard(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 3usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 3];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 3 {
        return js_i32(env, 0);
    }
    let Some((base, total)) = arg_raw_range(env, argv[0]) else {
        return js_i32(env, 0);
    };
    let (Some(start), Some(len)) = (arg_u64_exact(env, argv[1]), arg_u64_exact(env, argv[2])) else {
        return js_i32(env, 0);
    };
    js_i32(env, if mem_discard_raw(base, total, start, len) { 1 } else { 0 })
}

#[cfg(not(test))]
/// `memResident(u8, start, end) -> f64` (resident byte count, or -1 on error)
unsafe extern "C" fn napi_mem_resident(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 3usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 3];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 3 {
        return js_f64(env, -1.0);
    }
    let Some((base, total)) = arg_raw_range(env, argv[0]) else {
        return js_f64(env, -1.0);
    };
    let (Some(start), Some(end)) = (arg_u64_exact(env, argv[1]), arg_u64_exact(env, argv[2])) else {
        return js_f64(env, -1.0);
    };
    match mem_resident_raw(base as *const u8, total, start, end) {
        Some(n) => js_f64(env, n as f64),
        None => js_f64(env, -1.0),
    }
}

#[cfg(not(test))]
/// `gfxstreamStats() -> i32` (placeholder sanity check: returns open pipe count)
unsafe extern "C" fn napi_gfxstream_pipe_count(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    let n = gfx_state().lock().unwrap_or_else(|e| e.into_inner()).pipes.len() as i32;
    js_i32(env, n)
}

#[cfg(not(test))]
unsafe fn export_fn(env: NapiEnv, exports: NapiValue, name: &std::ffi::CStr, cb: NapiCallback) {
    let mut f = NapiValue(std::ptr::null_mut());
    if napi_create_function(env, name.as_ptr(), usize::MAX, cb, std::ptr::null_mut(), &mut f) == NAPI_OK {
        napi_set_named_property(env, exports, name.as_ptr(), f);
    }
}

#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "C" fn napi_register_module_v1(env: NapiEnv, exports: NapiValue) -> NapiValue {
    // Verify ABI int32 helper unused warning free
    let _ = arg_i32;
    export_fn(env, exports, c"glSubmit", napi_gl_submit);
    export_fn(env, exports, c"glDescribe", napi_gl_describe);
    export_fn(env, exports, c"glDestroy", napi_gl_destroy);
    export_fn(env, exports, c"gfxstreamInit", napi_gfxstream_init);
    export_fn(env, exports, c"gfxstreamOpen", napi_gfxstream_open);
    export_fn(env, exports, c"gfxstreamWrite", napi_gfxstream_write);
    export_fn(env, exports, c"gfxstreamRead", napi_gfxstream_read);
    export_fn(env, exports, c"gfxstreamPoll", napi_gfxstream_poll);
    export_fn(env, exports, c"gfxstreamClose", napi_gfxstream_close);
    export_fn(env, exports, c"gfxstreamWaitFence", napi_gfxstream_wait_fence);
    export_fn(env, exports, c"gfxstreamDmaAlloc", napi_gfxstream_dma_alloc);
    export_fn(env, exports, c"gfxstreamDmaFree", napi_gfxstream_dma_free);
    export_fn(env, exports, c"gfxstreamDmaRead", napi_gfxstream_dma_read);
    export_fn(env, exports, c"gfxstreamDmaWrite", napi_gfxstream_dma_write);
    export_fn(env, exports, c"gfxstreamDmaChanges", napi_gfxstream_dma_changes);
    export_fn(env, exports, c"gfxstreamPipeCount", napi_gfxstream_pipe_count);
    export_fn(env, exports, c"gfxstreamRecordStart", napi_gfxstream_record_start);
    export_fn(env, exports, c"gfxstreamSnapshot", napi_gfxstream_snapshot);
    export_fn(env, exports, c"gfxstreamRestore", napi_gfxstream_restore);
    export_fn(env, exports, c"fsLgetxattr", napi_fs_lgetxattr);
    export_fn(env, exports, c"memPage", napi_mem_page);
    export_fn(env, exports, c"memDiscard", napi_mem_discard);
    export_fn(env, exports, c"memResident", napi_mem_resident);
    exports
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        static L: OnceLock<Mutex<()>> = OnceLock::new();
        L.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn dma_and_journal_snapshot_roundtrip() {
        let _guard = test_lock();
        JOURNAL_ON.store(true, Ordering::SeqCst);
        journal().lock().unwrap().clear();
        {
            let mut st = gfx_state().lock().unwrap();
            st.pipes.clear();
            st.renderer = None;
            st.display = None;
        }
        {
            let mut a = dma_area().lock().unwrap();
            a.blocks.clear();
            let off0 = a.place(4096).unwrap();
            a.blocks.insert(off0, vec![0u8; 4096]);
            j_record_dma_alloc(off0, 4096);
            assert!(a.write_off(off0 + 16, b"hello-dma"));
            j_record_dma_write(off0 + 16, b"hello-dma");
            let off1 = a.place(8192).unwrap();
            a.blocks.insert(off1, vec![0u8; 8192]);
            j_record_dma_alloc(off1, 8192);
            assert!(a.write_off(off1 + 100, &[0xde, 0xad, 0xbe, 0xef]));
            j_record_dma_write(off1 + 100, &[0xde, 0xad, 0xbe, 0xef]);
        }
        PIPE_ID.store(7, Ordering::SeqCst);
        PROC_ID.store(3, Ordering::SeqCst);
        let changes_before = DMA_CHANGES.load(Ordering::Relaxed);

        let snap = gfxstream_snapshot_bytes();
        assert_eq!(&snap[..8], GFX_SNAP_MAGIC);

        // Wipe and mutate state before restore.
        dma_area().lock().unwrap().blocks.clear();
        PIPE_ID.store(1, Ordering::SeqCst);
        PROC_ID.store(0, Ordering::SeqCst);
        DMA_CHANGES.store(999, Ordering::Relaxed);

        gfxstream_restore_bytes(&snap).expect("restore dma snapshot");
        assert_eq!(PIPE_ID.load(Ordering::SeqCst), 7);
        assert_eq!(PROC_ID.load(Ordering::SeqCst), 3);
        assert_eq!(DMA_CHANGES.load(Ordering::Relaxed), changes_before);
        let mut buf = [0u8; 9];
        assert!(dma_area().lock().unwrap().read_off(16, &mut buf));
        assert_eq!(&buf, b"hello-dma");
        let mut buf2 = [0u8; 4];
        assert!(dma_area().lock().unwrap().read_off(4096 + 100, &mut buf2));
        assert_eq!(&buf2, &[0xde, 0xad, 0xbe, 0xef]);
        JOURNAL_ON.store(false, Ordering::SeqCst);
    }

    #[test]
    fn reject_bad_snapshot_magic() {
        assert!(gfxstream_restore_bytes(b"NOTVALID").is_err());
    }

    #[test]
    fn reject_oversized_journal_dma_alloc() {
        let _guard = test_lock();
        let mut snap = Vec::new();
        snap.extend_from_slice(GFX_SNAP_MAGIC);
        snap.extend_from_slice(&[0u8; 13]); // no renderer
        snap.extend_from_slice(&1u32.to_le_bytes()); // pipe_id
        snap.extend_from_slice(&0u64.to_le_bytes()); // proc_id
        snap.extend_from_slice(&1u64.to_le_bytes()); // dma_changes
        let mut j = Vec::new();
        j.push(JOP_DMA_ALLOC);
        j.extend_from_slice(&0u64.to_le_bytes());
        j.extend_from_slice(&(MAX_DMA_BLOCK + 1).to_le_bytes());
        snap.extend_from_slice(&(j.len() as u64).to_le_bytes());
        snap.extend_from_slice(&j);
        snap.extend_from_slice(&0u32.to_le_bytes()); // nblocks
        snap.extend_from_slice(&0u32.to_le_bytes()); // npipes
        let err = gfxstream_restore_bytes(&snap).unwrap_err();
        assert!(err.contains("DMA block size"), "unexpected error: {err}");
    }

    #[test]
    fn reject_missing_live_pipe_after_replay() {
        let _guard = test_lock();
        let mut snap = Vec::new();
        snap.extend_from_slice(GFX_SNAP_MAGIC);
        snap.extend_from_slice(&[0u8; 13]); // no renderer
        snap.extend_from_slice(&2u32.to_le_bytes()); // pipe_id
        snap.extend_from_slice(&0u64.to_le_bytes()); // proc_id
        snap.extend_from_slice(&1u64.to_le_bytes()); // dma_changes
        snap.extend_from_slice(&0u64.to_le_bytes()); // empty journal
        snap.extend_from_slice(&0u32.to_le_bytes()); // nblocks
        snap.extend_from_slice(&1u32.to_le_bytes()); // 1 live pipe missing from journal
        snap.extend_from_slice(&1u32.to_le_bytes()); // handle = 1
        snap.push(3); // Refcount
        snap.extend_from_slice(&42u32.to_le_bytes());
        let err = gfxstream_restore_bytes(&snap).unwrap_err();
        assert!(err.contains("missing after replay"), "unexpected error: {err}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn mem_discard_zeroes_and_preserves_neighbors_and_resident_tracks_it() {
        extern "C" {
            fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
            fn munmap(addr: *mut c_void, len: usize) -> i32;
        }
        const PROT_RW: i32 = 1 | 2;
        const MAP_PRIVATE: i32 = 2;
        #[cfg(target_os = "macos")]
        const MAP_ANON: i32 = 0x1000;
        #[cfg(target_os = "linux")]
        const MAP_ANON: i32 = 0x20;

        let page = mem_page_size() as usize;
        assert!(page >= 4096 && page.is_power_of_two());
        let total = 4 * page;
        let ptr = unsafe { mmap(std::ptr::null_mut(), total, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0) };
        assert_ne!(ptr, usize::MAX as *mut c_void);
        let base = ptr as *mut u8;

        // Fresh untouched region reports 0 resident bytes on macOS without faulting
        // pages in (and None on Linux, where the caller uses the exact scan).
        #[cfg(target_os = "macos")]
        assert_eq!(unsafe { mem_resident_raw(base, total, 0, total as u64) }, Some(0));
        #[cfg(target_os = "linux")]
        assert_eq!(unsafe { mem_resident_raw(base, total, 0, total as u64) }, None);

        // Write pattern across all 4 pages.
        unsafe {
            std::ptr::write_bytes(base, 0xA5, page);
            std::ptr::write_bytes(base.add(page), 0x5A, 2 * page);
            std::ptr::write_bytes(base.add(3 * page), 0xA5, page);
        }
        #[cfg(target_os = "macos")]
        assert_eq!(unsafe { mem_resident_raw(base, total, 0, total as u64) }, Some(total as u64));

        // Reject unaligned or out-of-bounds discards.
        assert!(!unsafe { mem_discard_raw(base, total, 1, page as u64) });
        assert!(!unsafe { mem_discard_raw(base, total, page as u64, (page - 1) as u64) });
        assert!(!unsafe { mem_discard_raw(base, total, page as u64, (4 * page) as u64) });
        assert!(!unsafe { mem_discard_raw(base, total, page as u64, 0) });

        // Discard middle 2 pages: resident drops, neighbors untouched, middle reads zeros.
        assert!(unsafe { mem_discard_raw(base, total, page as u64, (2 * page) as u64) });
        #[cfg(target_os = "macos")]
        {
            assert_eq!(unsafe { mem_resident_raw(base, total, page as u64, (3 * page) as u64) }, Some(0));
            assert_eq!(unsafe { mem_resident_raw(base, total, 0, page as u64) }, Some(page as u64));
            assert_eq!(unsafe { mem_resident_raw(base, total, (3 * page) as u64, total as u64) }, Some(page as u64));
        }

        unsafe {
            for i in 0..page {
                assert_eq!(std::ptr::read_volatile(base.add(i)), 0xA5);
                assert_eq!(std::ptr::read_volatile(base.add(3 * page + i)), 0xA5);
            }
            for i in 0..(2 * page) {
                assert_eq!(std::ptr::read_volatile(base.add(page + i)), 0);
            }
            assert_eq!(munmap(ptr, total), 0);
        }
    }
}
