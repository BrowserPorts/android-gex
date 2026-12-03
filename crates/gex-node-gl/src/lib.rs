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
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

// --- Minimal Node-API (N-API v8) C ABI bindings ---

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct NapiEnv(*mut c_void);

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct NapiValue(*mut c_void);

#[repr(transparent)]
#[derive(Clone, Copy)]
struct NapiCallbackInfo(*mut c_void);

type NapiStatus = i32;
const NAPI_OK: NapiStatus = 0;

type NapiCallback = unsafe extern "C" fn(NapiEnv, NapiCallbackInfo) -> NapiValue;

extern "C" {
    fn napi_get_cb_info(
        env: NapiEnv,
        cbinfo: NapiCallbackInfo,
        argc: *mut usize,
        argv: *mut NapiValue,
        this_arg: *mut NapiValue,
        data: *mut *mut c_void,
    ) -> NapiStatus;
    fn napi_is_typedarray(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
    fn napi_get_typedarray_info(
        env: NapiEnv,
        typedarray: NapiValue,
        ty: *mut i32,
        length: *mut usize,
        data: *mut *mut c_void,
        arraybuffer: *mut NapiValue,
        byte_offset: *mut usize,
    ) -> NapiStatus;
    fn napi_is_arraybuffer(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
    fn napi_get_arraybuffer_info(
        env: NapiEnv,
        arraybuffer: NapiValue,
        data: *mut *mut c_void,
        byte_length: *mut usize,
    ) -> NapiStatus;
    fn napi_get_value_uint32(env: NapiEnv, value: NapiValue, result: *mut u32) -> NapiStatus;
    fn napi_get_value_int32(env: NapiEnv, value: NapiValue, result: *mut i32) -> NapiStatus;
    fn napi_get_value_string_utf8(
        env: NapiEnv,
        value: NapiValue,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    ) -> NapiStatus;
    fn napi_create_int32(env: NapiEnv, value: i32, result: *mut NapiValue) -> NapiStatus;
    fn napi_create_uint32(env: NapiEnv, value: u32, result: *mut NapiValue) -> NapiStatus;
    fn napi_create_string_utf8(
        env: NapiEnv,
        str: *const c_char,
        length: usize,
        result: *mut NapiValue,
    ) -> NapiStatus;
    fn napi_create_function(
        env: NapiEnv,
        utf8name: *const c_char,
        length: usize,
        cb: NapiCallback,
        data: *mut c_void,
        result: *mut NapiValue,
    ) -> NapiStatus;
    fn napi_set_named_property(
        env: NapiEnv,
        object: NapiValue,
        utf8name: *const c_char,
        value: NapiValue,
    ) -> NapiStatus;
    fn napi_get_undefined(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
    fn napi_throw_error(env: NapiEnv, code: *const c_char, msg: *const c_char) -> NapiStatus;
}

unsafe fn js_undefined(env: NapiEnv) -> NapiValue {
    let mut out = NapiValue(std::ptr::null_mut());
    napi_get_undefined(env, &mut out);
    out
}

unsafe fn js_i32(env: NapiEnv, v: i32) -> NapiValue {
    let mut out = NapiValue(std::ptr::null_mut());
    napi_create_int32(env, v, &mut out);
    out
}

unsafe fn js_u32(env: NapiEnv, v: u32) -> NapiValue {
    let mut out = NapiValue(std::ptr::null_mut());
    napi_create_uint32(env, v, &mut out);
    out
}

unsafe fn js_string(env: NapiEnv, s: &str) -> NapiValue {
    let mut out = NapiValue(std::ptr::null_mut());
    napi_create_string_utf8(env, s.as_ptr() as *const c_char, s.len(), &mut out);
    out
}

unsafe fn throw_msg(env: NapiEnv, msg: &str) -> NapiValue {
    let c = std::ffi::CString::new(msg).unwrap_or_else(|_| std::ffi::CString::new("error").unwrap());
    napi_throw_error(env, std::ptr::null(), c.as_ptr());
    js_undefined(env)
}

unsafe fn arg_u32(env: NapiEnv, v: NapiValue) -> Option<u32> {
    let mut out = 0u32;
    (napi_get_value_uint32(env, v, &mut out) == NAPI_OK).then_some(out)
}

unsafe fn arg_i32(env: NapiEnv, v: NapiValue) -> Option<i32> {
    let mut out = 0i32;
    (napi_get_value_int32(env, v, &mut out) == NAPI_OK).then_some(out)
}

unsafe fn arg_string(env: NapiEnv, v: NapiValue) -> Option<String> {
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
unsafe fn arg_bytes_mut<'a>(env: NapiEnv, v: NapiValue) -> Option<&'a mut [u8]> {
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
        // Only byte-sized typed arrays (Int8=0, Uint8=1, Uint8Clamped=2) have byte_len == len.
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
            GfxPipe::OpenGles { to, .. } => {
                *to = None;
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
    pipes: HashMap<u32, GfxPipe>,
}

fn gfx_state() -> &'static Mutex<GfxState> {
    static STATE: OnceLock<Mutex<GfxState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(GfxState { renderer: None, pipes: HashMap::new() }))
}

const DMA_AREA_BASE: u64 = 0x40_0000_0000;
const DMA_AREA_SIZE: u64 = 16 << 30;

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
    Ok(arc)
}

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

/// `gfxstreamOpen(name: string) -> number` (pipe handle, or 0 on error)
unsafe extern "C" fn napi_gfxstream_open(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return js_u32(env, 0);
    }
    let Some(name) = arg_string(env, argv[0]) else { return js_u32(env, 0) };
    let Ok(r) = ensure_gfx_renderer(1080, 1920, 480, None) else { return js_u32(env, 0) };
    let pipe = match name.as_str() {
        "opengles" => {
            let (to, input) = std::sync::mpsc::channel::<Vec<u8>>();
            let (answers, from) = std::sync::mpsc::channel();
            let rr = Arc::clone(&r);
            let Ok(_) = std::thread::Builder::new()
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
            else {
                return js_u32(env, 0);
            };
            GfxPipe::OpenGles { to: Some(to), from, out: VecDeque::new(), broken: None }
        }
        "GLProcessPipe" => {
            static PROC_ID: AtomicU64 = AtomicU64::new(0);
            let id = PROC_ID.fetch_add(1, Ordering::SeqCst) + 1;
            GfxPipe::ProcessPipe { renderer: r, id, has_data: false }
        }
        "refcount" => GfxPipe::Refcount { renderer: r, handle: 0 },
        _ => return js_u32(env, 0),
    };
    static PIPE_ID: AtomicU32 = AtomicU32::new(1);
    let handle = PIPE_ID.fetch_add(1, Ordering::SeqCst);
    gfx_state().lock().unwrap_or_else(|e| e.into_inner()).pipes.insert(handle, pipe);
    js_u32(env, handle)
}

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
    let r = match pipe {
        GfxPipe::OpenGles { to, from, out, broken } => {
            if broken.is_some() {
                -5
            } else if let Some((answer, err)) = to.as_ref().and_then(|t| t.send(data.clone()).ok()).and_then(|()| from.recv().ok()) {
                out.extend(answer);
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
    };
    js_i32(env, r)
}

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

/// `gfxstreamClose(handle: number)`
unsafe extern "C" fn napi_gfxstream_close(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        if let Some(handle) = arg_u32(env, argv[0]) {
            gfx_state().lock().unwrap_or_else(|e| e.into_inner()).pipes.remove(&handle);
        }
    }
    js_undefined(env)
}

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

/// `gfxstreamDmaAlloc(size: number) -> number` (offset in DMA area, or -1)
unsafe extern "C" fn napi_gfxstream_dma_alloc(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return js_i32(env, -1);
    }
    let Some(size) = arg_u32(env, argv[0]).map(|v| v as u64) else { return js_i32(env, -1) };
    if size == 0 || size > (512 << 20) {
        return js_i32(env, -1);
    }
    let mut a = dma_area().lock().unwrap_or_else(|e| e.into_inner());
    let Some(off) = a.place(size) else { return js_i32(env, -1) };
    if off > i32::MAX as u64 {
        return js_i32(env, -1);
    }
    a.blocks.insert(off, vec![0u8; size as usize]);
    js_i32(env, off as i32)
}

/// `gfxstreamDmaFree(offset: number)`
unsafe extern "C" fn napi_gfxstream_dma_free(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        if let Some(off) = arg_u32(env, argv[0]) {
            dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.remove(&(off as u64));
        }
    }
    js_undefined(env)
}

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

/// `gfxstreamDmaWrite(offset: number, data: Uint8Array) -> number` (1 if ok, 0 if unmapped)
unsafe extern "C" fn napi_gfxstream_dma_write(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 2usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 2];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 2 {
        return js_i32(env, 0);
    }
    let Some(off) = arg_u32(env, argv[0]) else { return js_i32(env, 0) };
    let Some(buf) = arg_bytes_mut(env, argv[1]) else { return js_i32(env, 0) };
    let ok = dma_area().lock().unwrap_or_else(|e| e.into_inner()).write_off(off as u64, buf);
    js_i32(env, if ok { 1 } else { 0 })
}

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

/// `gfxstreamStats() -> i32` (placeholder sanity check: returns open pipe count)
unsafe extern "C" fn napi_gfxstream_pipe_count(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    let n = gfx_state().lock().unwrap_or_else(|e| e.into_inner()).pipes.len() as i32;
    js_i32(env, n)
}

unsafe fn export_fn(env: NapiEnv, exports: NapiValue, name: &std::ffi::CStr, cb: NapiCallback) {
    let mut f = NapiValue(std::ptr::null_mut());
    if napi_create_function(env, name.as_ptr(), usize::MAX, cb, std::ptr::null_mut(), &mut f) == NAPI_OK {
        napi_set_named_property(env, exports, name.as_ptr(), f);
    }
}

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
    export_fn(env, exports, c"fsLgetxattr", napi_fs_lgetxattr);
    exports
}
