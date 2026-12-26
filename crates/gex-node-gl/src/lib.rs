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
        pub fn napi_create_bigint_uint64(env: NapiEnv, value: u64, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_get_value_bigint_uint64(
            env: NapiEnv,
            value: NapiValue,
            result: *mut u64,
            lossless: *mut bool,
        ) -> NapiStatus;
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
        pub fn napi_create_object(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_set_named_property(
            env: NapiEnv,
            object: NapiValue,
            utf8name: *const c_char,
            value: NapiValue,
        ) -> NapiStatus;
        pub fn napi_get_undefined(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_get_null(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
        pub fn napi_throw_error(env: NapiEnv, code: *const c_char, msg: *const c_char) -> NapiStatus;
    }

    pub unsafe fn js_undefined(env: NapiEnv) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_get_undefined(env, &mut out);
        out
    }

    pub unsafe fn js_null(env: NapiEnv) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_get_null(env, &mut out);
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

    pub unsafe fn js_u64_bigint(env: NapiEnv, v: u64) -> NapiValue {
        let mut out = NapiValue(std::ptr::null_mut());
        napi_create_bigint_uint64(env, v, &mut out);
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

    pub unsafe fn arg_u64_any(env: NapiEnv, v: NapiValue) -> Option<u64> {
        let mut out = 0u64;
        let mut lossless = false;
        if napi_get_value_bigint_uint64(env, v, &mut out, &mut lossless) == NAPI_OK && lossless {
            return Some(out);
        }
        arg_u64_exact(env, v)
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

enum GfxMsg {
    Live(Vec<u8>),
    Replay { buf: Vec<u8>, ends: Vec<usize> },
    Finish,
}

enum GfxPipe {
    OpenGles {
        to: Option<std::sync::mpsc::Sender<GfxMsg>>,
        from: std::sync::mpsc::Receiver<(Vec<u8>, Option<String>, bool)>,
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

const JOURNAL_ADVISE_CHUNK: u64 = 16 << 20;

static JOURNAL_ON: AtomicBool = AtomicBool::new(false);
static JOURNAL_LEN: AtomicU64 = AtomicU64::new(0);
static JOURNAL_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
fn advise_dontneed(file: &std::fs::File, offset: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    }
    const POSIX_FADV_DONTNEED: i32 = 4;
    if len > 0 {
        unsafe {
            posix_fadvise(file.as_raw_fd(), offset as i64, len as i64, POSIX_FADV_DONTNEED);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn advise_dontneed(_file: &std::fs::File, _offset: u64, _len: u64) {}

enum JournalBacking {
    Mem(Vec<u8>),
    File {
        writer: std::io::BufWriter<std::fs::File>,
        advised: u64,
    },
}

struct JournalStore {
    backing: JournalBacking,
    len: u64,
    failed: Option<String>,
    spill_dir: Option<String>,
}

impl JournalStore {
    fn new_mem() -> Self {
        Self {
            backing: JournalBacking::Mem(Vec::new()),
            len: 0,
            failed: None,
            spill_dir: None,
        }
    }

    fn open_unlinked_file(dir: &str) -> Result<std::fs::File, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = JOURNAL_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::path::Path::new(dir).join(format!(".gex-gfx-journal-{pid}-{seq}.tmp"));
            match std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    if let Err(e) = std::fs::remove_file(&path) {
                        drop(file);
                        return Err(format!("unlink spill file {}: {e}", path.display()));
                    }
                    return Ok(file);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create spill file in {dir}: {e}")),
            }
        }
        Err(format!("could not allocate unique spill file in {dir}"))
    }

    fn new_file(dir: &str) -> Result<Self, String> {
        let file = Self::open_unlinked_file(dir)?;
        Ok(Self {
            backing: JournalBacking::File {
                writer: std::io::BufWriter::with_capacity(256 * 1024, file),
                advised: 0,
            },
            len: 0,
            failed: None,
            spill_dir: Some(dir.to_string()),
        })
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn clear_to_mem(&mut self) {
        *self = Self::new_mem();
        JOURNAL_LEN.store(0, Ordering::Relaxed);
    }

    fn reset_preserving_mode(&mut self) -> Result<(), String> {
        let dir = self.spill_dir.clone();
        *self = match dir.as_deref() {
            Some(d) => Self::new_file(d)?,
            None => Self::new_mem(),
        };
        JOURNAL_LEN.store(0, Ordering::Relaxed);
        Ok(())
    }

    fn mark_failed(&mut self, msg: String) {
        if self.failed.is_none() {
            eprintln!("[gex] gfxstream journal write failed (disabling recording): {msg}");
            self.failed = Some(msg);
        }
        // Drop any open unlinked spill file immediately so disk space is reclaimed
        // on ENOSPC rather than staying pinned until process exit.
        self.backing = JournalBacking::Mem(Vec::new());
        JOURNAL_ON.store(false, Ordering::SeqCst);
    }

    fn append_slices(&mut self, slices: &[&[u8]]) {
        if self.failed.is_some() {
            return;
        }
        let mut added = 0u64;
        for s in slices {
            added += s.len() as u64;
        }
        match &mut self.backing {
            JournalBacking::Mem(v) => {
                v.reserve(added as usize);
                for s in slices {
                    v.extend_from_slice(s);
                }
                self.len += added;
                JOURNAL_LEN.store(self.len, Ordering::Relaxed);
            }
            JournalBacking::File { writer, advised } => {
                use std::io::Write;
                for s in slices {
                    if let Err(e) = writer.write_all(s) {
                        self.mark_failed(e.to_string());
                        return;
                    }
                }
                self.len += added;
                JOURNAL_LEN.store(self.len, Ordering::Relaxed);
                if self.len.saturating_sub(*advised) >= JOURNAL_ADVISE_CHUNK {
                    if let Err(e) = writer.flush() {
                        self.mark_failed(e.to_string());
                        return;
                    }
                    advise_dontneed(writer.get_ref(), 0, self.len);
                    *advised = self.len;
                }
            }
        }
    }

    fn flush_and_check(&mut self) -> std::io::Result<u64> {
        if let Some(err) = &self.failed {
            return Err(std::io::Error::other(format!("gfxstream journal failed: {err}")));
        }
        if let JournalBacking::File { writer, .. } = &mut self.backing {
            use std::io::Write;
            if let Err(e) = writer.flush() {
                let msg = e.to_string();
                self.mark_failed(msg);
                return Err(e);
            }
        }
        Ok(self.len)
    }

    fn copy_to_writer<W: std::io::Write>(&mut self, out: &mut W) -> std::io::Result<u64> {
        let expected = self.flush_and_check()?;
        match &self.backing {
            JournalBacking::Mem(v) => {
                if v.len() as u64 != expected {
                    return Err(std::io::Error::other(format!(
                        "gfxstream memory journal length mismatch: expected {expected}, have {}",
                        v.len()
                    )));
                }
                out.write_all(v)?;
                Ok(expected)
            }
            JournalBacking::File { writer, .. } => {
                use std::os::unix::fs::FileExt;
                let file = writer.get_ref();
                let mut buf = vec![0u8; 256 * 1024];
                let mut off = 0u64;
                let mut advised_at = 0u64;
                while off < expected {
                    let want = ((expected - off) as usize).min(buf.len());
                    let n = file.read_at(&mut buf[..want], off)?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            format!("gfxstream journal spill truncated at {off} of {expected} bytes"),
                        ));
                    }
                    out.write_all(&buf[..n])?;
                    off += n as u64;
                    if off.saturating_sub(advised_at) >= JOURNAL_ADVISE_CHUNK {
                        advise_dontneed(file, advised_at, off - advised_at);
                        advised_at = off;
                    }
                }
                if off > advised_at {
                    advise_dontneed(file, advised_at, off - advised_at);
                }
                Ok(off)
            }
        }
    }
}

fn journal() -> &'static Mutex<JournalStore> {
    static J: OnceLock<Mutex<JournalStore>> = OnceLock::new();
    J.get_or_init(|| Mutex::new(JournalStore::new_mem()))
}

fn journal_record_start(spill_dir: Option<&str>) -> Result<(), String> {
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(err) = &j.failed {
        return Err(format!("gfxstream journal already failed: {err}"));
    }
    if JOURNAL_ON.load(Ordering::SeqCst) || j.len() > 0 {
        JOURNAL_ON.store(true, Ordering::SeqCst);
        return Ok(());
    }
    if let Some(dir) = spill_dir.filter(|s| !s.is_empty()) {
        *j = JournalStore::new_file(dir)?;
    }
    JOURNAL_LEN.store(j.len(), Ordering::Relaxed);
    JOURNAL_ON.store(true, Ordering::SeqCst);
    Ok(())
}

fn j_record_init(w: u32, h: u32, dpi: u32) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[&[JOP_INIT], &w.to_le_bytes(), &h.to_le_bytes(), &dpi.to_le_bytes()]);
}

fn j_record_open(handle: u32, proc_id: u64, name: &str) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[
        &[JOP_OPEN],
        &handle.to_le_bytes(),
        &proc_id.to_le_bytes(),
        &(name.len() as u32).to_le_bytes(),
        name.as_bytes(),
    ]);
}

fn j_record_write(handle: u32, data: &[u8]) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[&[JOP_WRITE], &handle.to_le_bytes(), &(data.len() as u32).to_le_bytes(), data]);
}

fn j_record_close(handle: u32) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[&[JOP_CLOSE], &handle.to_le_bytes()]);
}

fn j_record_dma_alloc(offset: u64, size: u64) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[&[JOP_DMA_ALLOC], &offset.to_le_bytes(), &size.to_le_bytes()]);
}

fn j_record_dma_free(offset: u64) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[&[JOP_DMA_FREE], &offset.to_le_bytes()]);
}

fn j_record_dma_write(offset: u64, data: &[u8]) {
    if !JOURNAL_ON.load(Ordering::Relaxed) {
        return;
    }
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    j.append_slices(&[&[JOP_DMA_WRITE], &offset.to_le_bytes(), &(data.len() as u32).to_le_bytes(), data]);
}

const DMA_AREA_BASE: u64 = 0x40_0000_0000;
const DMA_AREA_SIZE: u64 = 16 << 30;
const MAX_DMA_BLOCK: u64 = 512 << 20;
/// `CbExternalMetadata::kMagicValue` from ranchu gralloc5 (`mapper.ranchu.so`).
const CB_EXTERNAL_METADATA_MAGIC: u64 = 0x2474_39a8_7e42_e932;
const DMA_TOMBSTONE_CAP: usize = 256;

#[derive(Default)]
struct DmaArea {
    blocks: BTreeMap<u64, Vec<u8>>,
    /// Recent freed `(offset, size, seq)` records so a failed read/write can
    /// report whether a block was freed underneath it.
    freed: std::collections::VecDeque<(u64, u64, u64)>,
    free_seq: u64,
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

    fn note_free(&mut self, offset: u64, size: u64) {
        self.free_seq = self.free_seq.wrapping_add(1);
        if self.freed.len() >= DMA_TOMBSTONE_CAP {
            self.freed.pop_front();
        }
        self.freed.push_back((offset, size, self.free_seq));
    }

    fn tombstone_in(freed: &std::collections::VecDeque<(u64, u64, u64)>, offset: u64) -> Option<(u64, u64, u64)> {
        freed
            .iter()
            .rev()
            .copied()
            .find(|&(start, size, _)| offset >= start && offset < start.saturating_add(size))
    }

    fn read_off(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Some((&start, b)) = self.blocks.range(..=offset).next_back() else {
            eprintln!(
                "[gex] gfxstream DMA: read failed at offset {offset:#x} len {:#x} (blocks={}, tombstone={:?})",
                buf.len(),
                self.blocks.len(),
                Self::tombstone_in(&self.freed, offset)
            );
            return false;
        };
        let at = (offset - start) as usize;
        if at.checked_add(buf.len()).is_none_or(|end| end > b.len()) {
            eprintln!(
                "[gex] gfxstream DMA: read out-of-bounds at offset {offset:#x} len {:#x} (block={start:#x} size={:#x}, tombstone={:?})",
                buf.len(),
                b.len(),
                Self::tombstone_in(&self.freed, offset)
            );
            return false;
        }
        buf.copy_from_slice(&b[at..at + buf.len()]);
        true
    }

    fn write_off(&mut self, offset: u64, buf: &[u8]) -> bool {
        let block_count = self.blocks.len();
        let Some((&start, b)) = self.blocks.range_mut(..=offset).next_back() else {
            eprintln!(
                "[gex] gfxstream DMA: write failed at offset {offset:#x} len {:#x} (blocks={block_count}, tombstone={:?})",
                buf.len(),
                Self::tombstone_in(&self.freed, offset)
            );
            return false;
        };
        let at = (offset - start) as usize;
        if at.checked_add(buf.len()).is_none_or(|end| end > b.len()) {
            let b_len = b.len();
            eprintln!(
                "[gex] gfxstream DMA: write out-of-bounds at offset {offset:#x} len {:#x} (block={start:#x} size={b_len:#x}, tombstone={:?})",
                buf.len(),
                Self::tombstone_in(&self.freed, offset)
            );
            return false;
        }
        // Detect if a page-aligned CbExternalMetadata magic header is ever
        // overwritten with a non-magic value (catches whole-page write-back
        // clobbering across processes).
        let mut p = (at + 4095) & !4095;
        let end = at + buf.len();
        while p + 8 <= end {
            let old = u64::from_le_bytes(b[p..p + 8].try_into().unwrap());
            if old == CB_EXTERNAL_METADATA_MAGIC {
                let rel = p - at;
                let new = u64::from_le_bytes(buf[rel..rel + 8].try_into().unwrap());
                if new != CB_EXTERNAL_METADATA_MAGIC {
                    eprintln!(
                        "[gex] gfxstream DMA: CbExternalMetadata magic overwritten at offset {:#x} (block={start:#x}+{p:#x}, write_off={offset:#x}, write_len={:#x}, new={new:#x})",
                        start + p as u64,
                        buf.len()
                    );
                }
            }
            p += 4096;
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

#[cfg(test)]
static SINK_EMIT_COUNT: AtomicU64 = AtomicU64::new(0);

fn attach_frame_sink(r: &mut Renderer, frame_path: Option<String>) {
    let frame_path = frame_path.or_else(|| std::env::var("GEX_GFXSTREAM_FRAME").ok());
    if let Some(path) = frame_path.filter(|s| !s.is_empty()) {
        let path = std::path::PathBuf::from(path);
        r.set_sink_throttled(std::time::Duration::from_secs(1), Box::new(move |f: &GfxFrame| {
            #[cfg(test)]
            SINK_EMIT_COUNT.fetch_add(1, Ordering::SeqCst);
            let mut out = format!("P6\n{} {}\n255\n", f.width, f.height).into_bytes();
            for px in f.rgba.chunks_exact(4) {
                out.extend_from_slice(&px[..3]);
            }
            let _ = std::fs::write(&path, out);
        }));
    }
}

fn ensure_gfx_renderer(width: u32, height: u32, dpi: u32, frame_path: Option<String>) -> Result<Arc<Mutex<Renderer>>, String> {
    ensure_gfx_renderer_opts(width, height, dpi, frame_path, true)
}

fn ensure_gfx_renderer_opts(width: u32, height: u32, dpi: u32, frame_path: Option<String>, install_sink: bool) -> Result<Arc<Mutex<Renderer>>, String> {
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
    if install_sink {
        attach_frame_sink(&mut r, frame_path);
    }
    let arc = Arc::new(Mutex::new(r));
    st.renderer = Some(Arc::clone(&arc));
    st.display = Some((width, height, dpi));
    j_record_init(width, height, dpi);
    Ok(arc)
}

type CallStatsMap = HashMap<&'static str, (u64, u64)>;

#[derive(Clone, Copy, Debug)]
struct ReplayOpts {
    batch: bool,
    fast: bool,
}

#[derive(Default)]
struct ReplayOpStats {
    ops: [(u64, u64, u64); 8], // indexed by JOP_* (1..=7): (count, bytes, ns)
    write_runs: u64,
    write_runs_ge2: u64,
    max_write_run: u64,
    cur_write_handle: Option<u32>,
    cur_write_run: u64,
    prescan_ns: u64,
    io_ns: u64,
    drain_ns: u64,
    tail_ns: u64,
    fallbacks: u32,
    fast_summary: Option<gex_gfxstream::host::ReplayFastSummary>,
}

impl ReplayOpStats {
    fn end_write_run(&mut self) {
        if self.cur_write_run > 0 {
            self.write_runs += 1;
            if self.cur_write_run >= 2 {
                self.write_runs_ge2 += 1;
            }
            if self.cur_write_run > self.max_write_run {
                self.max_write_run = self.cur_write_run;
            }
            self.cur_write_run = 0;
            self.cur_write_handle = None;
        }
    }

    fn note_op(&mut self, op: u8, handle_if_write: Option<u32>, bytes: usize, ns: u64) {
        if let Some(h) = handle_if_write {
            if self.cur_write_handle == Some(h) {
                self.cur_write_run += 1;
            } else {
                self.end_write_run();
                self.cur_write_handle = Some(h);
                self.cur_write_run = 1;
            }
        } else {
            self.end_write_run();
        }
        if let Some(slot) = self.ops.get_mut(op as usize) {
            slot.0 += 1;
            slot.1 = slot.1.saturating_add(bytes as u64);
            slot.2 = slot.2.saturating_add(ns);
        }
    }

    fn print(&mut self, total_ns: u64, posts: u64, cbs: usize, calls: &CallStatsMap) {
        self.end_write_run();
        const NAMES: [&str; 8] = ["?", "init", "open", "write", "close", "dma_alloc", "dma_free", "dma_write"];
        let all_calls_ns: u64 = calls.values().map(|&(_, ns)| ns).fold(0u64, u64::saturating_add);
        let all_calls_cnt: u64 = calls.values().map(|&(c, _)| c).fold(0u64, u64::saturating_add);
        let accounted_ns = self
            .prescan_ns
            .saturating_add(self.io_ns)
            .saturating_add(all_calls_ns)
            .saturating_add(self.tail_ns)
            .saturating_add(self.drain_ns);
        let overhead_ns = total_ns.saturating_sub(accounted_ns);
        eprintln!(
            "[gex] gfxstream replay stats: total={:.1}ms prescan={:.1}ms io={:.1}ms calls={:.1}ms({}) overhead={:.1}ms tail={:.1}ms drain={:.1}ms posts={posts} cbs={cbs} write_runs={} (ge2={}, max={}) fallbacks={}",
            total_ns as f64 / 1e6,
            self.prescan_ns as f64 / 1e6,
            self.io_ns as f64 / 1e6,
            all_calls_ns as f64 / 1e6,
            all_calls_cnt,
            overhead_ns as f64 / 1e6,
            self.tail_ns as f64 / 1e6,
            self.drain_ns as f64 / 1e6,
            self.write_runs,
            self.write_runs_ge2,
            self.max_write_run,
            self.fallbacks,
        );
        if let Some(fs) = &self.fast_summary {
            eprintln!(
                "  fast-path: compose_skip={}/{} flush_skip={}/{} finish_elide={}/{} sticky_ctx={} imaged_cbs={}",
                fs.skipped_compose,
                fs.total_compose,
                fs.skipped_flush,
                fs.total_flush,
                fs.elided_finish,
                fs.total_finish,
                fs.sticky_contexts,
                fs.imaged_cbs,
            );
        }
        for op in 1..=7 {
            let (cnt, bytes, ns) = self.ops[op];
            if cnt > 0 {
                eprintln!(
                    "  op {:<10} count={:<8} bytes={:<11} time={:.1}ms",
                    NAMES[op],
                    cnt,
                    bytes,
                    ns as f64 / 1e6,
                );
            }
        }
        let mut ranked: Vec<(&'static str, u64, u64)> = calls.iter().map(|(&k, &(c, ns))| (k, c, ns)).collect();
        ranked.sort_by(|a, b| b.2.cmp(&a.2));
        let mut top_ns = 0u64;
        let mut top_cnt = 0u64;
        for (name, cnt, ns) in ranked.iter().take(15) {
            top_ns = top_ns.saturating_add(*ns);
            top_cnt = top_cnt.saturating_add(*cnt);
            eprintln!("  call {:<38} count={:<8} time={:.1}ms", name, cnt, *ns as f64 / 1e6);
        }
        if ranked.len() > 15 {
            eprintln!(
                "  call {:<38} count={:<8} time={:.1}ms",
                format!("(other {} distinct calls)", ranked.len() - 15),
                all_calls_cnt.saturating_sub(top_cnt),
                all_calls_ns.saturating_sub(top_ns) as f64 / 1e6,
            );
        }
    }
}

fn make_gfx_pipe(r: Arc<Mutex<Renderer>>, name: &str, proc_id: Option<u64>) -> Option<(GfxPipe, u64)> {
    make_gfx_pipe_with_stats(r, name, proc_id, None)
}

fn make_gfx_pipe_with_stats(
    r: Arc<Mutex<Renderer>>,
    name: &str,
    proc_id: Option<u64>,
    call_stats: Option<Arc<Mutex<CallStatsMap>>>,
) -> Option<(GfxPipe, u64)> {
    match name {
        "opengles" => {
            let (to, input) = std::sync::mpsc::channel::<GfxMsg>();
            let (answers, from) = std::sync::mpsc::channel();
            let rr = Arc::clone(&r);
            let join = std::thread::Builder::new()
                .name("gex-node-render".into())
                .stack_size(8 << 20)
                .spawn(move || {
                    let mut thread = GfxThread::new(rr);
                    let mut local_stats: Option<CallStatsMap> = call_stats.as_ref().map(|_| HashMap::new());
                    let flush_stats = |local: &mut Option<CallStatsMap>| {
                        if let (Some(shared), Some(map)) = (call_stats.as_ref(), local.as_mut()) {
                            if !map.is_empty() {
                                let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                                for (k, (c, ns)) in map.drain() {
                                    let e = g.entry(k).or_insert((0, 0));
                                    e.0 += c;
                                    e.1 = e.1.saturating_add(ns);
                                }
                            }
                        }
                    };
                    while let Ok(msg) = input.recv() {
                        let mut failed_after_break = false;
                        let answer = match msg {
                            GfxMsg::Live(buf) => thread.feed_with_stats(&buf, local_stats.as_mut()),
                            GfxMsg::Replay { buf, ends } => {
                                let mut prev = 0usize;
                                for end in ends {
                                    if thread.broken.is_some() {
                                        failed_after_break = true;
                                        break;
                                    }
                                    let _ = thread.feed_with_stats(&buf[prev..end], local_stats.as_mut());
                                    prev = end;
                                }
                                Vec::new()
                            }
                            GfxMsg::Finish => {
                                thread.finish();
                                flush_stats(&mut local_stats);
                                Vec::new()
                            }
                        };
                        let broken = thread.broken.as_ref().map(|e| format!("{e:?}"));
                        if answers.send((answer, broken, failed_after_break)).is_err() {
                            break;
                        }
                    }
                    flush_stats(&mut local_stats);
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
            } else if let Some((answer, err, _)) = to.as_ref().and_then(|t| t.send(GfxMsg::Live(data.to_vec())).ok()).and_then(|()| from.recv().ok()) {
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
    let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
    let jlen = j.flush_and_check()?;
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
    write_counted(out, &mut total, &jlen.to_le_bytes())?;
    let copied = j.copy_to_writer(out)?;
    if copied != jlen {
        return Err(std::io::Error::other(format!(
            "gfxstream journal copy length mismatch: expected {jlen}, wrote {copied}"
        )));
    }
    total += copied;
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

fn r_exact<R: std::io::Read>(r: &mut R, buf: &mut [u8]) -> Result<(), String> {
    r.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            "truncated gfxstream snapshot".to_string()
        } else {
            format!("gfxstream snapshot read error: {e}")
        }
    })
}

fn r_u8<R: std::io::Read>(r: &mut R) -> Result<u8, String> {
    let mut b = [0u8; 1];
    r_exact(r, &mut b)?;
    Ok(b[0])
}

fn r_u32<R: std::io::Read>(r: &mut R) -> Result<u32, String> {
    let mut b = [0u8; 4];
    r_exact(r, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn r_u64<R: std::io::Read>(r: &mut R) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r_exact(r, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn r_skip<R: std::io::Seek>(r: &mut R, total_len: u64, n: u64) -> Result<u64, String> {
    let cur = r.stream_position().map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
    let end = cur.checked_add(n).ok_or_else(|| "gfxstream snapshot length overflow".to_string())?;
    if end > total_len {
        return Err("truncated gfxstream snapshot".into());
    }
    r.seek(std::io::SeekFrom::Start(end))
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
    Ok(end)
}

fn j_take(rem: &mut u64, n: u64) -> Result<(), String> {
    if n > *rem {
        return Err("truncated gfxstream snapshot".into());
    }
    *rem -= n;
    Ok(())
}

fn j_u8<R: std::io::Read>(r: &mut R, rem: &mut u64) -> Result<u8, String> {
    j_take(rem, 1)?;
    r_u8(r)
}

fn j_u32<R: std::io::Read>(r: &mut R, rem: &mut u64) -> Result<u32, String> {
    j_take(rem, 4)?;
    r_u32(r)
}

fn j_u64<R: std::io::Read>(r: &mut R, rem: &mut u64) -> Result<u64, String> {
    j_take(rem, 8)?;
    r_u64(r)
}

fn j_bytes_into<R: std::io::Read>(r: &mut R, rem: &mut u64, scratch: &mut Vec<u8>, len: usize) -> Result<(), String> {
    j_take(rem, len as u64)?;
    scratch.resize(len, 0);
    r_exact(r, scratch)
}

fn clear_live_gfx_and_dma() {
    let old_pipes: Vec<GfxPipe> = {
        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
        let old = st.pipes.drain().map(|(_, p)| p).collect();
        st.renderer = None;
        st.display = None;
        old
    };
    drop(old_pipes);
    dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.clear();
}

#[cfg(test)]
fn gfxstream_restore_bytes(raw: &[u8]) -> Result<(), String> {
    let mut cursor = std::io::Cursor::new(raw);
    gfxstream_restore_from_reader(&mut cursor, None)
}

fn gfxstream_restore_from_file(file: std::fs::File) -> Result<(), String> {
    let advise_fd = file.try_clone().ok();
    let mut reader = std::io::BufReader::with_capacity(256 * 1024, file);
    gfxstream_restore_from_reader(&mut reader, advise_fd.as_ref())
}

const REPLAY_BATCH_CAP: usize = 4 << 20;

fn flush_replay_batch(
    pending: &mut Option<(u32, Vec<u8>, Vec<usize>)>,
    op_stats: &mut Option<ReplayOpStats>,
) -> Result<(), String> {
    let Some((handle, buf, ends)) = pending.take() else {
        return Ok(());
    };
    let t0 = op_stats.is_some().then(std::time::Instant::now);
    let total_bytes = buf.len();
    let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
    let pipe = st
        .pipes
        .get_mut(&handle)
        .ok_or_else(|| format!("gfxstream restore: write to missing pipe handle {handle}"))?;
    let GfxPipe::OpenGles { to, from, broken, .. } = pipe else {
        return Err(format!("gfxstream restore: replay batch targeted non-opengles handle {handle}"));
    };
    if let Some(msg) = broken.as_deref() {
        return Err(format!(
            "gfxstream restore: pipe_write failed on handle {handle} (wrote -5 of {total_bytes} bytes) ({msg})"
        ));
    }
    let Some((_, err, failed_after_break)) = to
        .as_ref()
        .and_then(|t| t.send(GfxMsg::Replay { buf, ends }).ok())
        .and_then(|()| from.recv().ok())
    else {
        *broken = Some("render thread ended".into());
        return Err(format!(
            "gfxstream restore: pipe_write failed on handle {handle} (wrote -5 of {total_bytes} bytes) (render thread ended)"
        ));
    };
    if let Some(e) = err {
        *broken = Some(e);
    }
    if failed_after_break {
        let detail = broken.as_deref().map(|m| format!(" ({m})")).unwrap_or_default();
        return Err(format!(
            "gfxstream restore: pipe_write failed on handle {handle} (wrote -5 of {total_bytes} bytes){detail}"
        ));
    }
    if let (Some(s), Some(t0)) = (op_stats.as_mut(), t0) {
        s.ops[JOP_WRITE as usize].2 = s.ops[JOP_WRITE as usize].2.saturating_add(t0.elapsed().as_nanos() as u64);
    }
    Ok(())
}

struct ScanOpcodes {
    create_ctx: u32,
    make_current: u32,
    make_current_async: u32,
    create_img: u32,
    set_win_cb: u32,
    destroy_win: u32,
    flush_sync: u32,
    flush_async: u32,
    flush_async_fn: u32,
    compose: u32,
    compose_no_post: u32,
    compose_async: u32,
    compose_async_no_post: u32,
    bind_tex: u32,
    bind_rb: u32,
    read_cb: u32,
    read_cb_dma: u32,
    update_cb: u32,
    update_cb_dma: u32,
}

fn scan_opcodes() -> &'static ScanOpcodes {
    static OPS: OnceLock<ScanOpcodes> = OnceLock::new();
    OPS.get_or_init(|| {
        let rc = |name: &str| -> u32 {
            gex_gfxstream::RENDER_CONTROL
                .entries
                .iter()
                .position(|e| e.name == name)
                .map(|i| gex_gfxstream::RENDER_CONTROL.base + i as u32)
                .unwrap_or(u32::MAX)
        };
        ScanOpcodes {
            create_ctx: rc("rcCreateContext"),
            make_current: rc("rcMakeCurrent"),
            make_current_async: rc("rcMakeCurrentAsync"),
            create_img: rc("rcCreateClientImage"),
            set_win_cb: rc("rcSetWindowColorBuffer"),
            destroy_win: rc("rcDestroyWindowSurface"),
            flush_sync: rc("rcFlushWindowColorBuffer"),
            flush_async: rc("rcFlushWindowColorBufferAsync"),
            flush_async_fn: rc("rcFlushWindowColorBufferAsyncWithFrameNumber"),
            compose: rc("rcCompose"),
            compose_no_post: rc("rcComposeWithoutPost"),
            compose_async: rc("rcComposeAsync"),
            compose_async_no_post: rc("rcComposeAsyncWithoutPost"),
            bind_tex: rc("rcBindTexture"),
            bind_rb: rc("rcBindRenderbuffer"),
            read_cb: rc("rcReadColorBuffer"),
            read_cb_dma: rc("rcReadColorBufferDMA"),
            update_cb: rc("rcUpdateColorBuffer"),
            update_cb_dma: rc("rcUpdateColorBufferDMA"),
        }
    })
}

enum ScanEvent {
    Compose {
        seq: usize,
        valid_display0: bool,
        target: u32,
        layers: Vec<u32>,
    },
    Flush {
        seq: usize,
        cb: u32,
    },
    ReadCb(u32),
    /// A sticky (EGLImage-using or share-group) pipe executed a GLES call;
    /// conservatively treat all imaged ColorBuffers as live at this point.
    UseImagedCbs,
}

fn parse_compose_target_and_layers(buf: &[u8]) -> Option<(u32, u32, Vec<u32>)> {
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(buf.get(o..o + 4)?.try_into().ok()?))
    };
    let version = u32_at(0)?;
    let (display, target, count, at) = match version {
        1 => (0, u32_at(4)?, u32_at(8)?, 12usize),
        2 => (u32_at(4)?, u32_at(8)?, u32_at(12)?, 16usize),
        _ => return None,
    };
    let mut layers = Vec::new();
    for i in 0..count as usize {
        let base = at.checked_add(i.checked_mul(56)?)?;
        let l = buf.get(base..base + 56)?;
        let cb = u32::from_le_bytes(l[0..4].try_into().ok()?);
        let mode = u32::from_le_bytes(l[4..8].try_into().ok()?);
        if mode == 2 {
            // HWC2_COMPOSITION_DEVICE
            layers.push(cb);
        }
    }
    Some((display, target, layers))
}

/// Fast header-only pre-scan over `journal_start..journal_end` producing
/// conservative dead-frame skip hints. Returns `None` on any malformed stream
/// or unexpected EOF so existing replay error paths stay unchanged.
fn prescan_replay_fast_plan<R: std::io::BufRead + std::io::Seek>(
    reader: &mut R,
    journal_start: u64,
    jlen: u64,
    advise_file: Option<&std::fs::File>,
) -> Option<gex_gfxstream::host::ReplayFastPlan> {
    use std::collections::HashSet;
    use std::io::SeekFrom;
    if jlen == 0 {
        return Some(gex_gfxstream::host::ReplayFastPlan::default());
    }
    reader.seek(SeekFrom::Start(journal_start)).ok()?;
    let ops = scan_opcodes();
    let mut pipes: HashMap<u32, (usize, Vec<u8>)> = HashMap::new();
    let mut win_cb: HashMap<u32, u32> = HashMap::new();
    let mut pipe_ctx: HashMap<u32, u32> = HashMap::new();
    let mut imaged_cbs: HashSet<u32> = HashSet::new();
    let mut sticky_pipes: HashSet<u32> = HashSet::new();
    let mut sticky_ctxs: HashSet<u32> = HashSet::new();
    let mut any_shared_ctx = false;
    let mut events: Vec<ScanEvent> = Vec::new();
    let mut compose_seq = 0usize;
    let mut flush_seq = 0usize;
    let mut rem = jlen;
    let journal_end = journal_start.checked_add(jlen)?;
    let mut advised_at = journal_start;
    let mut scratch: Vec<u8> = Vec::new();

    while rem > 0 {
        let op = j_u8(reader, &mut rem).ok()?;
        match op {
            JOP_INIT => {
                j_take(&mut rem, 12).ok()?;
                r_skip(reader, journal_end, 12).ok()?;
            }
            JOP_OPEN => {
                let handle = j_u32(reader, &mut rem).ok()?;
                let _pid = j_u64(reader, &mut rem).ok()?;
                let nlen = j_u32(reader, &mut rem).ok()? as usize;
                j_bytes_into(reader, &mut rem, &mut scratch, nlen).ok()?;
                if scratch.as_slice() == b"opengles" {
                    pipes.insert(handle, (4, Vec::new()));
                } else {
                    pipes.remove(&handle);
                }
            }
            JOP_WRITE => {
                let handle = j_u32(reader, &mut rem).ok()?;
                let dlen = j_u32(reader, &mut rem).ok()? as usize;
                if let Some((flags_left, pending)) = pipes.get_mut(&handle) {
                    j_bytes_into(reader, &mut rem, &mut scratch, dlen).ok()?;
                    let mut slice = scratch.as_slice();
                    if *flags_left > 0 {
                        let n = (*flags_left).min(slice.len());
                        *flags_left -= n;
                        slice = &slice[n..];
                    }
                    pending.extend_from_slice(slice);
                    let mut at = 0usize;
                    while pending.len().saturating_sub(at) >= 8 {
                        let opcode = u32::from_le_bytes(pending[at..at + 4].try_into().ok()?);
                        let pkt_len = u32::from_le_bytes(pending[at + 4..at + 8].try_into().ok()?) as usize;
                        if pkt_len < 8 {
                            return None;
                        }
                        if pending.len().saturating_sub(at) < pkt_len {
                            break;
                        }
                        let pkt = &pending[at..at + pkt_len];
                        if opcode == ops.create_ctx {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            if matches!(call.args.get(1), Some(gex_gfxstream::Arg::Value(share)) if *share != 0) {
                                any_shared_ctx = true;
                            }
                        } else if opcode == ops.make_current || opcode == ops.make_current_async {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            if let Some(gex_gfxstream::Arg::Value(ctx)) = call.args.first() {
                                let ctx = *ctx as u32;
                                if ctx == 0 {
                                    pipe_ctx.remove(&handle);
                                } else {
                                    pipe_ctx.insert(handle, ctx);
                                    if sticky_ctxs.contains(&ctx) {
                                        sticky_pipes.insert(handle);
                                    }
                                }
                            }
                        } else if opcode == ops.create_img {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            sticky_pipes.insert(handle);
                            if let Some(&ctx) = pipe_ctx.get(&handle) {
                                sticky_ctxs.insert(ctx);
                            }
                            if let Some(gex_gfxstream::Arg::Value(ctx_arg)) = call.args.first() {
                                if *ctx_arg != 0 {
                                    sticky_ctxs.insert(*ctx_arg as u32);
                                }
                            }
                        } else if opcode == ops.set_win_cb {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            if let (Some(gex_gfxstream::Arg::Value(win)), Some(gex_gfxstream::Arg::Value(cb))) = (call.args.first(), call.args.get(1)) {
                                win_cb.insert(*win as u32, *cb as u32);
                            }
                        } else if opcode == ops.destroy_win {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            if let Some(gex_gfxstream::Arg::Value(win)) = call.args.first() {
                                win_cb.remove(&(*win as u32));
                            }
                        } else if opcode == ops.bind_tex || opcode == ops.bind_rb {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            sticky_pipes.insert(handle);
                            if let Some(&ctx) = pipe_ctx.get(&handle) {
                                sticky_ctxs.insert(ctx);
                            }
                            if let Some(gex_gfxstream::Arg::Value(cb)) = call.args.first() {
                                let cb = *cb as u32;
                                imaged_cbs.insert(cb);
                                events.push(ScanEvent::ReadCb(cb));
                            }
                        } else if opcode == ops.read_cb || opcode == ops.read_cb_dma || opcode == ops.update_cb || opcode == ops.update_cb_dma {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            if let Some(gex_gfxstream::Arg::Value(cb)) = call.args.first() {
                                events.push(ScanEvent::ReadCb(*cb as u32));
                            }
                        } else if opcode == ops.compose || opcode == ops.compose_no_post || opcode == ops.compose_async || opcode == ops.compose_async_no_post {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            let seq = compose_seq;
                            compose_seq += 1;
                            let buf = match call.args.get(1) {
                                Some(gex_gfxstream::Arg::In(d)) => *d,
                                _ => &[],
                            };
                            if let Some((display, target, layers)) = parse_compose_target_and_layers(buf) {
                                events.push(ScanEvent::Compose {
                                    seq,
                                    valid_display0: display == 0,
                                    target,
                                    layers,
                                });
                            } else {
                                events.push(ScanEvent::Compose {
                                    seq,
                                    valid_display0: false,
                                    target: 0,
                                    layers: Vec::new(),
                                });
                            }
                        } else if opcode == ops.flush_sync || opcode == ops.flush_async || opcode == ops.flush_async_fn {
                            let (call, _) = gex_gfxstream::next_call(pkt).ok()??;
                            let seq = flush_seq;
                            flush_seq += 1;
                            let cb = match call.args.first() {
                                Some(gex_gfxstream::Arg::Value(win)) => win_cb.get(&(*win as u32)).copied().unwrap_or(0),
                                _ => 0,
                            };
                            events.push(ScanEvent::Flush { seq, cb });
                        } else {
                            let Some((api, entry)) = gex_gfxstream::entry(opcode) else {
                                return None;
                            };
                            if matches!(
                                entry.name,
                                "glEGLImageTargetTexture2DOES" | "glEGLImageTargetRenderbufferStorageOES"
                            ) {
                                sticky_pipes.insert(handle);
                                if let Some(&ctx) = pipe_ctx.get(&handle) {
                                    sticky_ctxs.insert(ctx);
                                }
                            }
                            if api.name != "renderControl"
                                && !imaged_cbs.is_empty()
                                && (any_shared_ctx || sticky_pipes.contains(&handle))
                                && !matches!(events.last(), Some(ScanEvent::UseImagedCbs))
                            {
                                events.push(ScanEvent::UseImagedCbs);
                            }
                        }
                        at += pkt_len;
                    }
                    if at == pending.len() {
                        pending.clear();
                    } else if at > 0 {
                        pending.drain(..at);
                    }
                } else {
                    j_take(&mut rem, dlen as u64).ok()?;
                    r_skip(reader, journal_end, dlen as u64).ok()?;
                }
            }
            JOP_CLOSE => {
                let handle = j_u32(reader, &mut rem).ok()?;
                pipes.remove(&handle);
                pipe_ctx.remove(&handle);
            }
            JOP_DMA_ALLOC => {
                j_take(&mut rem, 16).ok()?;
                r_skip(reader, journal_end, 16).ok()?;
            }
            JOP_DMA_FREE => {
                j_take(&mut rem, 8).ok()?;
                r_skip(reader, journal_end, 8).ok()?;
            }
            JOP_DMA_WRITE => {
                let _off = j_u64(reader, &mut rem).ok()?;
                let dlen = j_u32(reader, &mut rem).ok()? as u64;
                j_take(&mut rem, dlen).ok()?;
                r_skip(reader, journal_end, dlen).ok()?;
            }
            _ => return None,
        }
        if let Some(f) = advise_file {
            let pos = journal_end - rem;
            if pos.saturating_sub(advised_at) >= JOURNAL_ADVISE_CHUNK {
                advise_dontneed(f, advised_at, pos - advised_at);
                advised_at = pos;
            }
        }
    }
    if let Some(f) = advise_file {
        if journal_end > advised_at {
            advise_dontneed(f, advised_at, journal_end - advised_at);
        }
    }

    // Backward liveness pass: every color buffer is conservatively live at end
    // of journal (`overwritten_cbs` starts empty).
    let mut overwritten_cbs: HashSet<u32> = HashSet::new();
    let mut skip_compose = vec![false; compose_seq];
    let mut skip_flush = vec![false; flush_seq];
    for ev in events.iter().rev() {
        match ev {
            ScanEvent::ReadCb(cb) => {
                overwritten_cbs.remove(cb);
            }
            ScanEvent::UseImagedCbs => {
                for cb in &imaged_cbs {
                    overwritten_cbs.remove(cb);
                }
            }
            ScanEvent::Compose { seq, valid_display0, target, layers } => {
                if !*valid_display0 || *target == 0 {
                    for l in layers {
                        overwritten_cbs.remove(l);
                    }
                } else if overwritten_cbs.contains(target) {
                    skip_compose[*seq] = true;
                } else {
                    overwritten_cbs.insert(*target);
                    for l in layers {
                        overwritten_cbs.remove(l);
                    }
                }
            }
            ScanEvent::Flush { seq, cb } => {
                if *cb == 0 {
                    continue;
                }
                if overwritten_cbs.contains(cb) {
                    skip_flush[*seq] = true;
                } else {
                    overwritten_cbs.insert(*cb);
                }
            }
        }
    }
    Some(gex_gfxstream::host::ReplayFastPlan { skip_compose, skip_flush })
}

fn gfxstream_restore_from_reader<R: std::io::BufRead + std::io::Seek>(
    reader: &mut R,
    advise_file: Option<&std::fs::File>,
) -> Result<(), String> {
    let batch = std::env::var("GEX_GFX_REPLAY_BATCH").as_deref() != Ok("0");
    let fast = std::env::var("GEX_GFX_REPLAY_FAST").as_deref() != Ok("0");
    gfxstream_restore_from_reader_opts(reader, advise_file, ReplayOpts { batch, fast })
}

fn gfxstream_restore_from_reader_opts<R: std::io::BufRead + std::io::Seek>(
    reader: &mut R,
    advise_file: Option<&std::fs::File>,
    opts: ReplayOpts,
) -> Result<(), String> {
    gfxstream_restore_from_reader_inner(reader, advise_file, opts, None)
}

fn gfxstream_restore_from_reader_inner<R: std::io::BufRead + std::io::Seek>(
    reader: &mut R,
    advise_file: Option<&std::fs::File>,
    opts: ReplayOpts,
    plan_override: Option<gex_gfxstream::host::ReplayFastPlan>,
) -> Result<(), String> {
    use std::io::SeekFrom;
    // Preflight: validate header, journal bounds, and the entire DMA/pipe tail
    // BEFORE tearing down any live host state.
    let total_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;

    let mut magic = [0u8; 8];
    r_exact(reader, &mut magic)?;
    if &magic != GFX_SNAP_MAGIC {
        return Err("invalid gfxstream snapshot magic".into());
    }
    let has_renderer = r_u8(reader)? != 0;
    let width = r_u32(reader)?;
    let height = r_u32(reader)?;
    let dpi = r_u32(reader)?;
    let pipe_id_next = r_u32(reader)?;
    let proc_id_next = r_u64(reader)?;
    let dma_changes = r_u64(reader)?;
    let jlen = r_u64(reader)?;
    let journal_start = reader
        .stream_position()
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
    let journal_end = journal_start
        .checked_add(jlen)
        .ok_or_else(|| "gfxstream journal length overflow".to_string())?;
    if journal_end > total_len {
        return Err("truncated gfxstream snapshot".into());
    }

    // Preflight-walk the tail (DMA blocks + live pipes) so header/tail truncation,
    // trailing bytes, or out-of-range DMA blocks fail before tearing down live state.
    // (Journal body ops are validated as they stream during replay.)
    reader
        .seek(SeekFrom::Start(journal_end))
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
    let nblocks_pre = r_u32(reader)?;
    for _ in 0..nblocks_pre {
        let off = r_u64(reader)?;
        let len = r_u64(reader)?;
        if len > MAX_DMA_BLOCK || off.checked_add(len).is_none_or(|e| e > DMA_AREA_SIZE) {
            return Err(format!("invalid gfxstream snapshot DMA block {off:#x}+{len:#x}"));
        }
        r_skip(reader, total_len, len)?;
    }
    let npipes_pre = r_u32(reader)?;
    for _ in 0..npipes_pre {
        let _handle = r_u32(reader)?;
        match r_u8(reader)? {
            1 => {
                let ulen = r_u32(reader)? as u64;
                r_skip(reader, total_len, ulen)?;
                let has_broken = r_u8(reader)? != 0;
                if has_broken {
                    let blen = r_u32(reader)? as u64;
                    r_skip(reader, total_len, blen)?;
                }
            }
            2 => {
                r_skip(reader, total_len, 9)?;
            }
            3 => {
                r_skip(reader, total_len, 4)?;
            }
            other => return Err(format!("unknown gfxstream pipe kind {other}")),
        }
    }
    let tail_end = reader
        .stream_position()
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
    if tail_end != total_len {
        return Err(format!(
            "trailing bytes in gfxstream snapshot ({} extra bytes)",
            total_len.saturating_sub(tail_end)
        ));
    }
    reader
        .seek(SeekFrom::Start(journal_start))
        .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;

    // Reset live host state before replaying. Drop removed pipes outside
    // gfx_state so render threads join cleanly before teardown finishes.
    let was_recording = JOURNAL_ON.swap(false, Ordering::SeqCst);
    clear_live_gfx_and_dma();

    let stats_on = std::env::var("GEX_GFX_REPLAY_STATS").as_deref() == Ok("1");
    let digest_on = stats_on || std::env::var("GEX_GFX_REPLAY_DIGEST").as_deref() == Ok("1");
    let replay_t0 = stats_on.then(std::time::Instant::now);
    let mut op_stats = stats_on.then(ReplayOpStats::default);
    let call_stats: Option<Arc<Mutex<CallStatsMap>>> = stats_on.then(|| Arc::new(Mutex::new(HashMap::new())));

    let fast_plan = if opts.fast {
        if let Some(p) = plan_override {
            Some(p)
        } else {
            let ps_t0 = op_stats.is_some().then(std::time::Instant::now);
            let p = prescan_replay_fast_plan(reader, journal_start, jlen, advise_file);
            if let (Some(s), Some(t0)) = (op_stats.as_mut(), ps_t0) {
                s.prescan_ns = t0.elapsed().as_nanos() as u64;
            }
            p
        }
    } else {
        None
    };

    let run_pass = |reader: &mut R,
                    batch_on: bool,
                    plan: Option<gex_gfxstream::host::ReplayFastPlan>,
                    op_stats: &mut Option<ReplayOpStats>,
                    call_stats: &Option<Arc<Mutex<CallStatsMap>>>|
     -> Result<(Option<gex_gfxstream::host::ReplayFastSummary>, u64, usize), String> {
        reader
            .seek(SeekFrom::Start(journal_start))
            .map_err(|e| format!("gfxstream snapshot seek error: {e}"))?;
        let mut plan_cell = plan;
        let mut installed_plan = false;
        let install_plan = |r: &Arc<Mutex<Renderer>>, plan_cell: &mut Option<gex_gfxstream::host::ReplayFastPlan>, installed: &mut bool| {
            if !*installed {
                if let Some(p) = plan_cell.take() {
                    r.lock().unwrap_or_else(|e| e.into_inner()).begin_replay_fast(p);
                }
                *installed = true;
            }
        };
        if has_renderer {
            let r = ensure_gfx_renderer_opts(width, height, dpi, None, false)?;
            install_plan(&r, &mut plan_cell, &mut installed_plan);
        }
        // Replay every journaled op in exact serial order so host EGL/GLES
        // contexts, surfaces, color buffers, shaders, textures, and handle IDs
        // match the snapshotted guest state.
        let mut rem = jlen;
        let mut advised_at = journal_start;
        let mut scratch: Vec<u8> = Vec::new();
        let mut pending_batch: Option<(u32, Vec<u8>, Vec<usize>)> = None;
        while rem > 0 {
            let io_t0 = op_stats.is_some().then(std::time::Instant::now);
            let op = j_u8(reader, &mut rem)?;
            if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
            }
            if op != JOP_WRITE {
                flush_replay_batch(&mut pending_batch, op_stats)?;
            }
            let mut op_t0 = op_stats.is_some().then(std::time::Instant::now);
            match op {
                JOP_INIT => {
                    let io_t0 = op_stats.is_some().then(std::time::Instant::now);
                    let w = j_u32(reader, &mut rem)?;
                    let h = j_u32(reader, &mut rem)?;
                    let d = j_u32(reader, &mut rem)?;
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                        s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
                    }
                    let r = ensure_gfx_renderer_opts(w, h, d, None, false)?;
                    install_plan(&r, &mut plan_cell, &mut installed_plan);
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                        s.note_op(op, None, 12, t0.elapsed().as_nanos() as u64);
                    }
                }
                JOP_OPEN => {
                    let io_t0 = op_stats.is_some().then(std::time::Instant::now);
                    let handle = j_u32(reader, &mut rem)?;
                    let pid = j_u64(reader, &mut rem)?;
                    let nlen = j_u32(reader, &mut rem)? as usize;
                    j_bytes_into(reader, &mut rem, &mut scratch, nlen)?;
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                        s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
                    }
                    let name = std::str::from_utf8(&scratch)
                        .map_err(|_| "invalid utf-8 pipe name".to_string())?;
                    let r = ensure_gfx_renderer_opts(if width > 0 { width } else { 1080 }, if height > 0 { height } else { 1920 }, if dpi > 0 { dpi } else { 480 }, None, false)?;
                    install_plan(&r, &mut plan_cell, &mut installed_plan);
                    let (pipe, _) = make_gfx_pipe_with_stats(r, name, Some(pid), call_stats.clone())
                        .ok_or_else(|| format!("gfxstream restore: cannot reopen pipe {name}"))?;
                    let prev = {
                        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                        st.pipes.insert(handle, pipe)
                    };
                    drop(prev);
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                        s.note_op(op, None, 16 + nlen, t0.elapsed().as_nanos() as u64);
                    }
                }
                JOP_WRITE => {
                    let io_t0 = op_stats.is_some().then(std::time::Instant::now);
                    let handle = j_u32(reader, &mut rem)?;
                    let dlen = j_u32(reader, &mut rem)? as usize;
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                        s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
                    }
                    let same_batch = batch_on && pending_batch.as_ref().is_some_and(|(h, _, _)| *h == handle);
                    if !same_batch {
                        flush_replay_batch(&mut pending_batch, op_stats)?;
                        op_t0 = op_stats.is_some().then(std::time::Instant::now);
                    }
                    let is_opengles = if same_batch {
                        true
                    } else if batch_on {
                        let st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                        matches!(st.pipes.get(&handle), Some(GfxPipe::OpenGles { .. }))
                    } else {
                        false
                    };
                    if is_opengles {
                        j_take(&mut rem, dlen as u64)?;
                        let (_, buf, ends) = pending_batch.get_or_insert_with(|| (handle, Vec::new(), Vec::new()));
                        let start = buf.len();
                        buf.resize(start + dlen, 0);
                        let io_t0 = op_stats.is_some().then(std::time::Instant::now);
                        r_exact(reader, &mut buf[start..start + dlen])?;
                        if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                            s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
                        }
                        ends.push(buf.len());
                        if let Some(s) = op_stats.as_mut() {
                            s.note_op(op, Some(handle), dlen, 0);
                        }
                        if buf.len() >= REPLAY_BATCH_CAP {
                            flush_replay_batch(&mut pending_batch, op_stats)?;
                        }
                    } else {
                        let io_t0 = op_stats.is_some().then(std::time::Instant::now);
                        j_bytes_into(reader, &mut rem, &mut scratch, dlen)?;
                        if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                            s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
                        }
                        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                        let pipe = st
                            .pipes
                            .get_mut(&handle)
                            .ok_or_else(|| format!("gfxstream restore: write to missing pipe handle {handle}"))?;
                        let r = pipe_write(pipe, &scratch, false);
                        let refcount_noop = matches!(pipe, GfxPipe::Refcount { .. }) && scratch.len() > 4 && r == 0;
                        if !refcount_noop && (r < 0 || (r as usize) != scratch.len()) {
                            let detail = match pipe {
                                GfxPipe::OpenGles { broken: Some(msg), .. } => format!(" ({msg})"),
                                _ => String::new(),
                            };
                            return Err(format!(
                                "gfxstream restore: pipe_write failed on handle {handle} (wrote {r} of {} bytes){detail}",
                                scratch.len()
                            ));
                        }
                        if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                            s.note_op(op, Some(handle), dlen, t0.elapsed().as_nanos() as u64);
                        }
                    }
                }
                JOP_CLOSE => {
                    let handle = j_u32(reader, &mut rem)?;
                    let removed = {
                        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
                        st.pipes.remove(&handle)
                    };
                    drop(removed);
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                        s.note_op(op, None, 4, t0.elapsed().as_nanos() as u64);
                    }
                }
                JOP_DMA_ALLOC => {
                    let off = j_u64(reader, &mut rem)?;
                    let size = j_u64(reader, &mut rem)?;
                    if size == 0 || size > MAX_DMA_BLOCK {
                        return Err(format!("invalid gfxstream journal DMA block size {size}"));
                    }
                    dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.insert(off, vec![0u8; size as usize]);
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                        s.note_op(op, None, 16, t0.elapsed().as_nanos() as u64);
                    }
                }
                JOP_DMA_FREE => {
                    let off = j_u64(reader, &mut rem)?;
                    dma_area().lock().unwrap_or_else(|e| e.into_inner()).blocks.remove(&off);
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                        s.note_op(op, None, 8, t0.elapsed().as_nanos() as u64);
                    }
                }
                JOP_DMA_WRITE => {
                    let io_t0 = op_stats.is_some().then(std::time::Instant::now);
                    let off = j_u64(reader, &mut rem)?;
                    let dlen = j_u32(reader, &mut rem)? as usize;
                    j_bytes_into(reader, &mut rem, &mut scratch, dlen)?;
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), io_t0) {
                        s.io_ns = s.io_ns.saturating_add(t0.elapsed().as_nanos() as u64);
                    }
                    if !dma_area().lock().unwrap_or_else(|e| e.into_inner()).write_off(off, &scratch) {
                        return Err(format!(
                            "gfxstream restore: DMA write failed at offset {off:#x} len {dlen:#x}"
                        ));
                    }
                    if let (Some(s), Some(t0)) = (op_stats.as_mut(), op_t0) {
                        s.note_op(op, None, dlen, t0.elapsed().as_nanos() as u64);
                    }
                }
                other => return Err(format!("unknown gfxstream journal op {other}")),
            }
            if let Some(f) = advise_file {
                let pos = journal_end - rem;
                if pos.saturating_sub(advised_at) >= JOURNAL_ADVISE_CHUNK {
                    advise_dontneed(f, advised_at, pos - advised_at);
                    advised_at = pos;
                }
            }
        }
        flush_replay_batch(&mut pending_batch, op_stats)?;
        if let Some(f) = advise_file {
            if journal_end > advised_at {
                advise_dontneed(f, advised_at, journal_end - advised_at);
            }
        }

        // Restore exact final DMA blocks and change counter.
        let tail_t0 = op_stats.is_some().then(std::time::Instant::now);
        let nblocks = r_u32(reader)?;
        {
            let mut dma = dma_area().lock().unwrap_or_else(|e| e.into_inner());
            dma.blocks.clear();
            for _ in 0..nblocks {
                let off = r_u64(reader)?;
                let len = r_u64(reader)?;
                if len > MAX_DMA_BLOCK {
                    return Err(format!("invalid gfxstream snapshot DMA block size {len}"));
                }
                let mut data = vec![0u8; len as usize];
                r_exact(reader, &mut data)?;
                dma.blocks.insert(off, data);
            }
        }
        DMA_CHANGES.store(dma_changes, Ordering::Relaxed);
        PIPE_ID.store(pipe_id_next, Ordering::SeqCst);
        PROC_ID.store(proc_id_next, Ordering::SeqCst);

        // Restore exact unread output tails / pipe state for every live pipe.
        let npipes = r_u32(reader)?;
        let mut st = gfx_state().lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..npipes {
            let handle = r_u32(reader)?;
            let kind = r_u8(reader)?;
            match kind {
                1 => {
                    let ulen = r_u32(reader)? as usize;
                    scratch.resize(ulen, 0);
                    r_exact(reader, &mut scratch)?;
                    let unread = scratch.clone();
                    let has_broken = r_u8(reader)? != 0;
                    let bmsg = if has_broken {
                        let blen = r_u32(reader)? as usize;
                        scratch.resize(blen, 0);
                        r_exact(reader, &mut scratch)?;
                        Some(String::from_utf8_lossy(&scratch).into_owned())
                    } else {
                        None
                    };
                    match st.pipes.get_mut(&handle) {
                        Some(GfxPipe::OpenGles { out, broken, .. }) => {
                            if let (Some(msg), None) = (broken.as_deref(), bmsg.as_deref()) {
                                return Err(format!("gfxstream restore: opengles pipe handle {handle} broke during replay: {msg}"));
                            }
                            out.clear();
                            out.extend(unread);
                            *broken = bmsg;
                        }
                        Some(_) => return Err(format!("gfxstream restore: pipe handle {handle} kind mismatch (expected opengles)")),
                        None => return Err(format!("gfxstream restore: live opengles pipe handle {handle} missing after replay")),
                    }
                }
                2 => {
                    let id = r_u64(reader)?;
                    let has_data = r_u8(reader)? != 0;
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
                    let cb = r_u32(reader)?;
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
        if let (Some(s), Some(t0)) = (op_stats.as_mut(), tail_t0) {
            s.tail_ns = t0.elapsed().as_nanos() as u64;
        }
        // Drain every live render thread before finalizing host state so queued
        // GL work from replay completes even without journaled waitFence ops.
        let drain_t0 = op_stats.is_some().then(std::time::Instant::now);
        for pipe in st.pipes.values() {
            if let GfxPipe::OpenGles { to: Some(tx), from, broken: None, .. } = pipe {
                if tx.send(GfxMsg::Finish).is_ok() {
                    let _ = from.recv();
                }
            }
        }
        let renderer = st.renderer.clone();
        drop(st);
        let mut final_posts = 0u64;
        let mut final_cbs = 0usize;
        let mut fast_summary = None;
        if let Some(r) = renderer {
            let mut r = r.lock().unwrap_or_else(|e| e.into_inner());
            r.finish_root();
            r.drop_signaled_destroy_fences();
            if installed_plan {
                match r.finish_replay_fast() {
                    Ok(summary) => fast_summary = Some(summary),
                    Err(reason) => return Err(format!("REPLAY_FAST_DIVERGED: {reason}")),
                }
            }
            if let (Some(s), Some(t0)) = (op_stats.as_mut(), drain_t0) {
                s.drain_ns = t0.elapsed().as_nanos() as u64;
            }
            final_posts = r.posts();
            final_cbs = r.color_buffer_count();
            if digest_on {
                let d = r.state_digest();
                eprintln!("[gex] gfxstream replay digest: 0x{d:016x} (posts={final_posts}, cbs={final_cbs})");
            }
            attach_frame_sink(&mut r, None);
            r.emit_shown();
        } else if let (Some(s), Some(t0)) = (op_stats.as_mut(), drain_t0) {
            s.drain_ns = t0.elapsed().as_nanos() as u64;
        }
        Ok((fast_summary, final_posts, final_cbs))
    };

    let res: Result<(), String> = match run_pass(reader, opts.batch, fast_plan, &mut op_stats, &call_stats) {
        Ok((fast_summary, final_posts, final_cbs)) => {
            let total_ns = replay_t0.map(|t0| t0.elapsed().as_nanos() as u64).unwrap_or(0);
            if let Some(s) = op_stats.as_mut() {
                s.fast_summary = fast_summary;
            }
            if let (Some(mut s), Some(cs)) = (op_stats, call_stats) {
                let calls = cs.lock().unwrap_or_else(|e| e.into_inner());
                s.print(total_ns, final_posts, final_cbs, &calls);
            }
            Ok(())
        }
        Err(e) if e.starts_with("REPLAY_FAST_DIVERGED: ") => {
            eprintln!("[gex] gfxstream replay fast-path diverged ({e}); falling back to full replay");
            clear_live_gfx_and_dma();
            if let Some(s) = op_stats.as_mut() {
                s.fallbacks += 1;
            }
            if let Some(cs) = call_stats.as_ref() {
                cs.lock().unwrap_or_else(|e| e.into_inner()).clear();
            }
            match run_pass(reader, opts.batch, None, &mut op_stats, &call_stats) {
                Ok((_, final_posts, final_cbs)) => {
                    let total_ns = replay_t0.map(|t0| t0.elapsed().as_nanos() as u64).unwrap_or(0);
                    if let (Some(mut s), Some(cs)) = (op_stats, call_stats) {
                        let calls = cs.lock().unwrap_or_else(|e| e.into_inner());
                        s.print(total_ns, final_posts, final_cbs, &calls);
                    }
                    Ok(())
                }
                Err(e2) => Err(e2),
            }
        }
        Err(e) => Err(e),
    };

    if res.is_ok() {
        let mut j = journal().lock().unwrap_or_else(|e| e.into_inner());
        if !was_recording {
            j.clear_to_mem();
        } else if let Err(e) = j.reset_preserving_mode() {
            j.mark_failed(e);
        } else if jlen > 0 {
            if let Err(e) = reader.seek(SeekFrom::Start(journal_start)) {
                j.mark_failed(format!("seek journal for copy-back: {e}"));
            } else {
                let mut left = jlen;
                let mut copy_buf = vec![0u8; 256 * 1024];
                while left > 0 {
                    let want = (left as usize).min(copy_buf.len());
                    if let Err(e) = r_exact(reader, &mut copy_buf[..want]) {
                        j.mark_failed(e);
                        break;
                    }
                    j.append_slices(&[&copy_buf[..want]]);
                    if j.failed.is_some() {
                        break;
                    }
                    left -= want as u64;
                }
            }
        }
        if j.failed.is_none() {
            JOURNAL_ON.store(was_recording, Ordering::SeqCst);
        }
    } else {
        // Mid-replay failure after live state was torn down: leave everything
        // cleanly empty rather than preserving a journal for torn-down state.
        clear_live_gfx_and_dma();
        journal().lock().unwrap_or_else(|e| e.into_inner()).clear_to_mem();
        JOURNAL_ON.store(false, Ordering::SeqCst);
    }
    res
}

#[cfg(not(test))]
/// `gfxstreamRecordStart(spillDir?: string)` — enable journaling for snapshot/restore.
/// Idempotent when already recording or when a non-empty journal is present.
/// When `spillDir` is provided on a fresh start, creates an unlinked temp file in
/// `spillDir` and throws immediately if creation fails (no silent RAM fallback).
unsafe extern "C" fn napi_gfxstream_record_start(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    let spill_dir = if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        arg_string(env, argv[0])
    } else {
        None
    };
    match journal_record_start(spill_dir.as_deref()) {
        Ok(()) => js_undefined(env),
        Err(e) => throw_msg(env, &format!("gfxstreamRecordStart: {e}")),
    }
}

#[cfg(not(test))]
/// `gfxstreamJournalBytes() -> number` — current recorded journal size in bytes.
unsafe extern "C" fn napi_gfxstream_journal_bytes(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    let n = JOURNAL_LEN.load(Ordering::Relaxed);
    js_f64(env, n as f64)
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
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => return throw_msg(env, &format!("gfxstreamRestore: {path}: {e}")),
    };
    match gfxstream_restore_from_file(file) {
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
    if r >= 0 && (r as usize) == data.len() {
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
    DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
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
            if let Some(blk) = a.blocks.remove(&(off as u64)) {
                a.note_free(off as u64, blk.len() as u64);
                DMA_CHANGES.fetch_add(1, Ordering::Relaxed);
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

static NEXT_MEM_ID: AtomicU64 = AtomicU64::new(1);

fn next_mem_id() -> u64 {
    NEXT_MEM_ID.fetch_add(1, Ordering::Relaxed)
}

#[cfg(target_os = "linux")]
mod linux_cow {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, Weak};

    struct SnapFile {
        file: std::fs::File,
        nonzero_bits: Vec<u64>,
    }

    impl SnapFile {
        #[inline]
        fn is_nonzero(&self, page_idx: usize) -> bool {
            let w = page_idx >> 6;
            w < self.nonzero_bits.len() && ((self.nonzero_bits[w] >> (page_idx & 63)) & 1) != 0
        }
    }

    /// Child virtual-address -> `(end_va, Arc<SnapFile>, file_offset, owner_mem_id)`.
    /// Owning `Arc<SnapFile>` here guarantees that once every child using a
    /// `memfd` has discarded, exec'd, or exited, the `memfd` is closed and all
    /// its shmem pages are immediately reclaimed by Linux. Tagging each entry
    /// with `owner_mem_id` ensures a delayed host-side `memForgetAddr` for an
    /// exited process can never wipe a new process's entries at a reused VA.
    type ChildSnaps = BTreeMap<usize, (usize, Arc<SnapFile>, u64, u64)>;

    /// `(parent_mem_id, guest_offset)` -> `(guest_end, Weak<SnapFile>, file_offset)`.
    /// Keyed by monotonic `parent_mem_id` (never VA) so V8 VA reuse can never
    /// match a dead process's snapshot, and holding only a `Weak` so short-lived
    /// forks never pin dead `memfd`s in RAM.
    type ParentSnaps = BTreeMap<(u64, usize), (usize, Weak<SnapFile>, u64)>;

    fn child_snaps() -> &'static Mutex<ChildSnaps> {
        static S: OnceLock<Mutex<ChildSnaps>> = OnceLock::new();
        S.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    fn parent_snaps() -> &'static Mutex<ParentSnaps> {
        static S: OnceLock<Mutex<ParentSnaps>> = OnceLock::new();
        S.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    extern "C" {
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
    }

    const PROT_READ: i32 = 1;
    const PROT_RW: i32 = 1 | 2;
    const MAP_SHARED: i32 = 1;
    const MAP_PRIVATE: i32 = 2;
    const MAP_FIXED: i32 = 0x10;
    const MAP_ANON: i32 = 0x20;
    const MFD_CLOEXEC: u32 = 1;
    const GAP_SNAPSHOT_MIN: usize = 256 * 1024;
    const MAX_SNAP_CHUNK: usize = 64 * 1024 * 1024;
    /// Minimum contiguous zero-hole run (in pages) left anonymous rather than
    /// mapped from a `memfd` (64 KiB on 4 KiB pages), avoiding `shmem_fault`
    /// allocations on large zero holes while avoiding excessive VMA splits.
    const ZERO_HOLE_MIN_PAGES: usize = 16;

    /// Guard against exhausting Linux `vm.max_map_count` across all guest
    /// processes and V8 in this Node process.
    pub fn vma_budget_ok() -> bool {
        static MAX_MAPS: OnceLock<usize> = OnceLock::new();
        static OPS: AtomicUsize = AtomicUsize::new(0);
        static THROTTLED: AtomicBool = AtomicBool::new(false);

        let max_maps = *MAX_MAPS.get_or_init(|| {
            std::fs::read_to_string("/proc/sys/vm/max_map_count")
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .filter(|&n| n >= 4096)
                .unwrap_or(65530)
        });
        let op = OPS.fetch_add(1, Ordering::Relaxed);
        let throttled = THROTTLED.load(Ordering::Relaxed);
        let interval = if throttled { 64 } else { 256 };
        if op % interval == 0 {
            if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
                let count = maps.as_bytes().iter().filter(|&&b| b == b'\n').count();
                if count >= max_maps * 70 / 100 {
                    THROTTLED.store(true, Ordering::Relaxed);
                    return false;
                } else if count <= max_maps * 60 / 100 {
                    THROTTLED.store(false, Ordering::Relaxed);
                    return true;
                }
            }
        }
        !throttled
    }

    fn map_private(at: usize, len: usize, file: &std::fs::File, offset: u64) -> bool {
        let r = unsafe { mmap(at as *mut c_void, len, PROT_RW, MAP_PRIVATE | MAP_FIXED, file.as_raw_fd(), offset as i64) };
        r as usize == at
    }

    fn discard_anon(at: usize, len: usize) -> bool {
        let r = unsafe { mmap(at as *mut c_void, len, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0) };
        r as usize == at
    }

    fn has_snapshot_locked(m: &ChildSnaps, addr: usize, len: usize) -> bool {
        m.range(..addr.saturating_add(len)).next_back().is_some_and(|(_, (e, _, _, _))| *e > addr)
    }

    pub fn has_snapshot(addr: usize, len: usize) -> bool {
        has_snapshot_locked(&child_snaps().lock().unwrap_or_else(|e| e.into_inner()), addr, len)
    }

    /// Remove or split child snapshot records overlapping `[addr, addr + len)`.
    /// When `match_id != 0`, only entries owned by `match_id` are removed so a
    /// delayed exit cleanup can never wipe a newer process's entries at a
    /// reused VA. When `match_id == 0` (direct `mmap(MAP_FIXED|MAP_ANON)`
    /// discard/rollback), all overlapping entries are removed.
    fn forget_child_locked(m: &mut ChildSnaps, addr: usize, len: usize, match_id: u64) {
        let hi = addr.saturating_add(len);
        let hits: Vec<usize> = m
            .range(..hi)
            .rev()
            .take_while(|(_, (e, _, _, _))| *e > addr)
            .filter(|(_, (_, _, _, id))| match_id == 0 || *id == match_id)
            .map(|(&s, _)| s)
            .collect();
        for s in hits {
            let (e, f, off, id) = m.remove(&s).expect("listed");
            if s < addr {
                m.insert(s, (addr, Arc::clone(&f), off, id));
            }
            if e > hi {
                m.insert(hi, (e, f, off + (hi - s) as u64, id));
            }
        }
    }

    pub fn forget_snapshots(addr: usize, len: usize) {
        if len == 0 {
            return;
        }
        forget_child_locked(&mut child_snaps().lock().unwrap_or_else(|e| e.into_inner()), addr, len, 0);
    }

    pub fn forget_snapshots_for(addr: usize, len: usize, mem_id: u64) {
        if len == 0 {
            return;
        }
        forget_child_locked(&mut child_snaps().lock().unwrap_or_else(|e| e.into_inner()), addr, len, mem_id);
    }

    /// Roll back `[at, at + len)` in `child_base` to fresh anonymous zeros; if
    /// `mmap(MAP_FIXED|MAP_ANON)` fails, zero in place as a backstop so no
    /// stale snapshot bytes survive after returning `false`.
    unsafe fn reset_child_range(child_base: *mut u8, at: usize, len: usize) {
        let ca = child_base as usize + at;
        if !discard_anon(ca, len) {
            std::ptr::write_bytes(child_base.add(at), 0, len);
        }
        forget_snapshots(ca, len);
    }

    /// Map only the non-zero page runs of `sf` covering `file_off_pages..file_off_pages + total_pages`
    /// into `[dst_base, dst_base + total_pages * page)`, leaving large zero
    /// holes (>= `ZERO_HOLE_MIN_PAGES`) as fresh anonymous zero pages so
    /// guest reads/writes on zero holes never allocate shmem pages in `sf`.
    fn map_nonzero_runs(
        dst_base: usize,
        total_pages: usize,
        sf: &Arc<SnapFile>,
        file_off_pages: usize,
        page: usize,
        child_id: u64,
    ) -> bool {
        let mut mapped: Vec<(usize, usize, u64)> = Vec::new();
        let mut i = 0usize;
        while i < total_pages {
            while i < total_pages && !sf.is_nonzero(file_off_pages + i) {
                i += 1;
            }
            if i >= total_pages {
                break;
            }
            let run_start = i;
            let mut run_end = i + 1;
            i += 1;
            while i < total_pages {
                if sf.is_nonzero(file_off_pages + i) {
                    run_end = i + 1;
                    i += 1;
                } else {
                    let gap_start = i;
                    while i < total_pages && !sf.is_nonzero(file_off_pages + i) {
                        i += 1;
                    }
                    if i < total_pages && (i - gap_start) < ZERO_HOLE_MIN_PAGES {
                        run_end = i + 1;
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            if !vma_budget_ok() {
                return false;
            }
            let va = dst_base + run_start * page;
            let sz = (run_end - run_start) * page;
            let foff = ((file_off_pages + run_start) * page) as u64;
            if !map_private(va, sz, &sf.file, foff) {
                return false;
            }
            mapped.push((va, va + sz, foff));
        }
        if !mapped.is_empty() {
            let mut cs = child_snaps().lock().unwrap_or_else(|e| e.into_inner());
            forget_child_locked(&mut cs, dst_base, total_pages * page, 0);
            for (va, va_end, foff) in mapped {
                cs.insert(va, (va_end, Arc::clone(sf), foff, child_id));
            }
        }
        true
    }

    pub fn forget_parent(mem_id: u64) {
        if mem_id == 0 {
            return;
        }
        let mut ps = parent_snaps().lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<(u64, usize)> = ps.range((mem_id, 0)..=(mem_id, usize::MAX)).map(|(&k, _)| k).collect();
        for k in keys {
            ps.remove(&k);
        }
    }

    fn pagemap_raw(at: usize, len: usize, page: usize) -> Option<Vec<u8>> {
        let mut f = std::fs::File::open("/proc/self/pagemap").ok()?;
        f.seek(SeekFrom::Start((at / page * 8) as u64)).ok()?;
        let mut raw = vec![0u8; len / page * 8];
        f.read_exact(&mut raw).ok()?;
        Some(raw)
    }

    #[inline]
    fn pagemap_present_or_swapped(raw: &[u8], page_idx: usize) -> bool {
        let o = page_idx * 8;
        let v = u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
        ((v >> 63) & 1) != 0 || ((v >> 62) & 1) != 0
    }

    /// Snapshot child-snap entries overlapping `[pa, pa + len)` so we can check
    /// whether an unfaulted page in a parent that was itself COW-forked holds
    /// non-zero bytes in its backing `SnapFile`.
    fn parent_child_snaps(pa: usize, len: usize) -> Vec<(usize, usize, Arc<SnapFile>, u64)> {
        let hi = pa.saturating_add(len);
        let cs = child_snaps().lock().unwrap_or_else(|e| e.into_inner());
        if !has_snapshot_locked(&cs, pa, len) {
            return Vec::new();
        }
        let mut parts: Vec<(usize, usize, Arc<SnapFile>, u64)> = cs
            .range(..hi)
            .rev()
            .take_while(|(_, (e, _, _, _))| *e > pa)
            .map(|(&s, (e, f, off, _))| {
                let (a, b) = (s.max(pa), (*e).min(hi));
                (a, b, Arc::clone(f), off + (a - s) as u64)
            })
            .collect();
        parts.reverse();
        parts
    }

    #[inline]
    fn backed_nonzero(parts: &[(usize, usize, Arc<SnapFile>, u64)], paddr: usize, page: usize) -> bool {
        for (a, b, sf, off) in parts {
            if paddr >= *a && paddr < *b {
                let file_page = (*off as usize + (paddr - *a)) / page;
                return sf.is_nonzero(file_page);
            }
        }
        false
    }

    fn chunk_non_zero(chunk: &[u8]) -> bool {
        let mut words = chunk.chunks_exact(8);
        for w in &mut words {
            if u64::from_ne_bytes(w.try_into().unwrap()) != 0 {
                return true;
            }
        }
        words.remainder().iter().any(|&b| b != 0)
    }

    /// Create a fresh `memfd` snapshot of `[at, at + len)` from `parent_base`
    /// and map it `MAP_PRIVATE | MAP_FIXED` **only into `child_base`** — the
    /// parent's memory is never remapped or written to. Returns `true` on success.
    unsafe fn snapshot_fresh_child_only(
        child_base: *mut u8,
        parent_base: *const u8,
        at: usize,
        len: usize,
        page: usize,
        parent_id: u64,
        child_id: u64,
    ) -> bool {
        if !vma_budget_ok() {
            return false;
        }
        let pa = parent_base as usize + at;
        let ca = child_base as usize + at;
        let num_pages = len / page;
        let pmap = pagemap_raw(pa, len, page);
        let p_snaps = parent_child_snaps(pa, len);

        let fd = memfd_create(c"gex-fork".as_ptr(), MFD_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let file = std::fs::File::from_raw_fd(fd);
        if file.set_len(len as u64).is_err() {
            return false;
        }
        let mut nonzero_bits = vec![0u64; (num_pages + 63) / 64];
        let mut any_nonzero = false;
        for i in 0..num_pages {
            let off = i * page;
            if let Some(ref raw) = pmap {
                if !pagemap_present_or_swapped(raw, i) && !backed_nonzero(&p_snaps, pa + off, page) {
                    continue;
                }
            }
            let chunk = std::slice::from_raw_parts(parent_base.add(at + off), page);
            if chunk_non_zero(chunk) {
                if file.write_all_at(chunk, off as u64).is_err() {
                    return false;
                }
                nonzero_bits[i >> 6] |= 1u64 << (i & 63);
                any_nonzero = true;
            }
        }
        if !any_nonzero {
            // Range is all zeros; child already has fresh anonymous zero pages.
            return true;
        }
        let sf = Arc::new(SnapFile { file, nonzero_bits });
        if !map_nonzero_runs(ca, num_pages, &sf, 0, page, child_id) {
            reset_child_range(child_base, at, len);
            return false;
        }
        if parent_id != 0 {
            let mut ps = parent_snaps().lock().unwrap_or_else(|e| e.into_inner());
            let end = at + len;
            let hits: Vec<(u64, usize)> = ps
                .range((parent_id, 0)..(parent_id, end))
                .rev()
                .take_while(|(_, (e, _, _))| *e > at)
                .map(|(&k, _)| k)
                .collect();
            for k in hits {
                let (e, w, off) = ps.remove(&k).expect("listed");
                if k.1 < at {
                    ps.insert(k, (at, Weak::clone(&w), off));
                }
                if e > end {
                    ps.insert((parent_id, end), (e, w, off + (end - k.1) as u64));
                }
            }
            ps.insert((parent_id, at), (end, Arc::downgrade(&sf), 0));
        }
        true
    }

    /// Share `[at, at + len)` from `parent_base` into `child_base` via
    /// `MAP_PRIVATE` memfd snapshots mapped **only into children** (parent
    /// memory is never remapped). Reuses live `Weak<SnapFile>` snapshots across
    /// repeated forks (e.g. zygote -> app children) by comparing against a
    /// temporary `MAP_SHARED` read-only view, copying only pages the parent
    /// changed since the snapshot.
    pub unsafe fn cow_from(
        child_base: *mut u8,
        parent_base: *const u8,
        at: usize,
        len: usize,
        page: usize,
        parent_id: u64,
        child_id: u64,
    ) -> bool {
        if !vma_budget_ok() {
            return false;
        }
        let pa = parent_base as usize + at;
        let ca = child_base as usize + at;
        let end = at + len;

        // Collect live parent snapshot parts covering `[at, end)` and prune dead Weaks.
        let mut live_parts: Vec<(usize, usize, Arc<SnapFile>, u64)> = Vec::new();
        if parent_id != 0 {
            let mut ps = parent_snaps().lock().unwrap_or_else(|e| e.into_inner());
            let mut dead: Vec<(u64, usize)> = Vec::new();
            for (&(pid, s), (e, w, off)) in ps.range((parent_id, 0)..(parent_id, end)).rev() {
                if pid != parent_id || *e <= at {
                    break;
                }
                if let Some(sf) = w.upgrade() {
                    let (a, b) = (s.max(at), (*e).min(end));
                    live_parts.push((a, b, sf, *off + (a - s) as u64));
                } else {
                    dead.push((pid, s));
                }
            }
            for k in dead {
                ps.remove(&k);
            }
            live_parts.reverse();
        }

        let mut gaps: Vec<(usize, usize)> = Vec::new();
        let mut cur = at;

        if !live_parts.is_empty() {
            let pmap = pagemap_raw(pa, len, page);
            let p_snaps = parent_child_snaps(pa, len);
            let mut stale_keys: Vec<(usize, usize)> = Vec::new();

            for (a, b, sf, file_off) in live_parts {
                if a > cur {
                    gaps.push((cur, a));
                }
                let sz = b - a;
                let n_pages = sz / page;
                let dst_va = ca + (a - at);
                let view = mmap(std::ptr::null_mut(), sz, PROT_READ, MAP_SHARED, sf.file.as_raw_fd(), file_off as i64);
                if view as usize == usize::MAX {
                    reset_child_range(child_base, at, len);
                    return false;
                }
                if !map_nonzero_runs(dst_va, n_pages, &sf, file_off as usize / page, page, child_id) {
                    let _ = munmap(view, sz);
                    reset_child_range(child_base, at, len);
                    return false;
                }
                let view_ptr = view as *const u8;
                let mut dirty_pages = 0usize;
                let mut total_nz = 0usize;
                for i in 0..n_pages {
                    let rel = i * page;
                    let g_off = a + rel;
                    let file_page = (file_off as usize / page) + i;
                    let snap_nz = sf.is_nonzero(file_page);
                    if snap_nz {
                        total_nz += 1;
                    }
                    let parent_unfaulted = pmap
                        .as_ref()
                        .is_some_and(|raw| !pagemap_present_or_swapped(raw, (g_off - at) / page))
                        && !backed_nonzero(&p_snaps, parent_base as usize + g_off, page);
                    if parent_unfaulted {
                        if snap_nz {
                            std::ptr::write_bytes(child_base.add(g_off), 0, page);
                            dirty_pages += 1;
                        }
                        continue;
                    }
                    let p_slice = std::slice::from_raw_parts(parent_base.add(g_off), page);
                    if !snap_nz {
                        if chunk_non_zero(p_slice) {
                            std::ptr::copy_nonoverlapping(p_slice.as_ptr(), child_base.add(g_off), page);
                            dirty_pages += 1;
                        }
                    } else {
                        let v_slice = std::slice::from_raw_parts(view_ptr.add(rel), page);
                        if p_slice != v_slice {
                            std::ptr::copy_nonoverlapping(p_slice.as_ptr(), child_base.add(g_off), page);
                            dirty_pages += 1;
                        }
                    }
                }
                let _ = munmap(view, sz);
                if dirty_pages > 64 && dirty_pages * 2 > total_nz.max(1) {
                    stale_keys.push((a, b));
                }
                cur = b;
            }
            if parent_id != 0 && !stale_keys.is_empty() {
                let mut ps = parent_snaps().lock().unwrap_or_else(|e| e.into_inner());
                for (a, b) in stale_keys {
                    let hits: Vec<(u64, usize)> = ps
                        .range((parent_id, 0)..(parent_id, b))
                        .rev()
                        .take_while(|(_, (e, _, _))| *e > a)
                        .map(|(&k, _)| k)
                        .collect();
                    for k in hits {
                        ps.remove(&k);
                    }
                }
            }
        }

        if cur < end {
            gaps.push((cur, end));
        }

        for (glo, ghi) in gaps {
            let glen = ghi - glo;
            if glen >= GAP_SNAPSHOT_MIN {
                let mut c = glo;
                while c < ghi {
                    let clen = (ghi - c).min(MAX_SNAP_CHUNK);
                    if !snapshot_fresh_child_only(child_base, parent_base, c, clen, page, parent_id, child_id) {
                        reset_child_range(child_base, at, len);
                        return false;
                    }
                    c += clen;
                }
            } else {
                let pmap = pagemap_raw(parent_base as usize + glo, glen, page);
                let p_snaps = parent_child_snaps(parent_base as usize + glo, glen);
                for i in 0..(glen / page) {
                    let off = i * page;
                    if let Some(ref raw) = pmap {
                        if !pagemap_present_or_swapped(raw, i) && !backed_nonzero(&p_snaps, parent_base as usize + glo + off, page) {
                            continue;
                        }
                    }
                    let chunk = std::slice::from_raw_parts(parent_base.add(glo + off), page);
                    if chunk_non_zero(chunk) {
                        std::ptr::copy_nonoverlapping(chunk.as_ptr(), child_base.add(glo + off), page);
                    }
                }
            }
        }
        true
    }
}

/// Give `[start, start + len)` inside `[base, base + total)` back to the OS as
/// fresh zero pages.
///
/// - On Linux: uses `madvise(MADV_DONTNEED)` for anonymous pages (zeroes
///   immediately without splitting VMAs), and `mmap(MAP_PRIVATE|MAP_FIXED|MAP_ANON)`
///   when the range overlaps a `memfd` fork snapshot (since `MADV_DONTNEED` on
///   a private file mapping would reload the snapshot instead of zeroing).
/// - On macOS: `madvise(MADV_DONTNEED)` does not zero, so uses atomic
///   `mmap(PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANON)` matching
///   `gex-mem`.
///
/// SAFETY: `base..base + total` must be a valid private mapping owned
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
        if linux_cow::has_snapshot(at as usize, len_usize) {
            extern "C" {
                fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
            }
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            const MAP_ANON: i32 = 0x20;
            if mmap(at, len_usize, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0) == at {
                linux_cow::forget_snapshots(at as usize, len_usize);
                return true;
            }
            return false;
        }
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

/// Move host pages `[src, src + len)` to `[dst, dst + len)` inside
/// `[base, base + total)`, leaving fresh zero pages at `src`, without reading
/// or faulting untouched pages.
unsafe fn mem_move_raw(base: *mut u8, total: usize, dst: u64, src: u64, len: u64) -> bool {
    let page = mem_page_size();
    if page == 0 || len == 0 || base.is_null() {
        return false;
    }
    let (Some(dst_end), Some(src_end)) = (dst.checked_add(len), src.checked_add(len)) else {
        return false;
    };
    if dst_end > total as u64
        || src_end > total as u64
        || (dst & (page - 1)) != 0
        || (src & (page - 1)) != 0
        || (len & (page - 1)) != 0
        || (dst < src_end && src < dst_end)
    {
        return false;
    }
    if ((base as usize) & (page as usize - 1)) != 0 {
        return false;
    }
    let (Ok(dst_u), Ok(src_u), Ok(len_u)) = (usize::try_from(dst), usize::try_from(src), usize::try_from(len)) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    let _ = src_u;
    #[cfg(target_os = "macos")]
    {
        #[allow(non_upper_case_globals)]
        extern "C" {
            static mach_task_self_: u32;
            fn mach_vm_remap(
                target: u32,
                address: *mut u64,
                size: u64,
                mask: u64,
                flags: i32,
                src_task: u32,
                src_address: u64,
                copy: i32,
                cur: *mut i32,
                max: *mut i32,
                inherit: u32,
            ) -> i32;
            fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
        }
        const VM_FLAGS_FIXED: i32 = 0;
        const VM_FLAGS_OVERWRITE: i32 = 0x4000;
        const VM_INHERIT_COPY: u32 = 1;
        const RW: i32 = 3;
        let base_u64 = base as u64;
        let mut at = base_u64 + dst;
        let (mut cur, mut max) = (0i32, 0i32);
        let task = mach_task_self_;
        let kr = mach_vm_remap(
            task,
            &mut at,
            len,
            0,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            task,
            base_u64 + src,
            0,
            &mut cur,
            &mut max,
            VM_INHERIT_COPY,
        );
        if kr != 0 {
            return false;
        }
        if at != base_u64 + dst || cur & RW != RW {
            // `mach_vm_remap` mapped something unexpected or non-RW over `dst`:
            // replace `dst` with fresh anonymous pages so `src` and `dst` are
            // never left aliased when we return false.
            let dst_ptr = base.add(dst_u) as *mut c_void;
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            const MAP_ANON: i32 = 0x1000;
            let _ = mmap(dst_ptr, len_u, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0);
            return false;
        }
        if !mem_discard_raw(base, total, src, len) {
            // Unalias `dst` by copying into fresh private pages so `src` and
            // `dst` are never left aliased.
            let keep = std::slice::from_raw_parts(base.add(dst_u), len_u).to_vec();
            let dst_ptr = base.add(dst_u) as *mut c_void;
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            const MAP_ANON: i32 = 0x1000;
            if mmap(dst_ptr, len_u, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0) == dst_ptr {
                std::ptr::copy_nonoverlapping(keep.as_ptr(), base.add(dst_u), len_u);
            }
            return false;
        }
        true
    }
    #[cfg(target_os = "linux")]
    {
        let from = base.add(src_u) as *mut c_void;
        let to = base.add(dst_u) as *mut c_void;
        // A range backed by a fork memfd snapshot cannot be moved via
        // `MREMAP_DONTUNMAP` without leaving file bytes at `src`; let the
        // caller fall back to exact copy + anon discard.
        if linux_cow::has_snapshot(from as usize, len_u)
            || linux_cow::has_snapshot(to as usize, len_u)
            || !linux_cow::vma_budget_ok()
        {
            return false;
        }
        extern "C" {
            fn mremap(old: *mut c_void, old_len: usize, new_len: usize, flags: i32, new: *mut c_void) -> *mut c_void;
        }
        const MREMAP_MAYMOVE: i32 = 1;
        const MREMAP_FIXED: i32 = 2;
        const MREMAP_DONTUNMAP: i32 = 4;
        mremap(from, len_u, len_u, MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, to) == to
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (dst_u, src_u, len_u);
        false
    }
}

/// Share `[at, at + len)` copy-on-write from `parent_base` into `child_base`.
/// Both ranges must be host-page aligned, inside their respective memories, and
/// non-overlapping in host VA space.
unsafe fn mem_cow_from_raw(
    child_base: *mut u8,
    child_total: usize,
    parent_base: *const u8,
    parent_total: usize,
    at: u64,
    len: u64,
    parent_id: u64,
    child_id: u64,
) -> bool {
    let page = mem_page_size();
    if page == 0 || len == 0 || child_base.is_null() || parent_base.is_null() {
        return false;
    }
    let Some(end) = at.checked_add(len) else {
        return false;
    };
    if end > child_total as u64
        || end > parent_total as u64
        || (at & (page - 1)) != 0
        || (len & (page - 1)) != 0
    {
        return false;
    }
    if ((child_base as usize) & (page as usize - 1)) != 0 || ((parent_base as usize) & (page as usize - 1)) != 0 {
        return false;
    }
    let (Ok(at_u), Ok(len_u)) = (usize::try_from(at), usize::try_from(len)) else {
        return false;
    };
    let (c_lo, p_lo) = (child_base as usize + at_u, parent_base as usize + at_u);
    let (Some(c_hi), Some(p_hi)) = (c_lo.checked_add(len_u), p_lo.checked_add(len_u)) else {
        return false;
    };
    if c_lo < p_hi && p_lo < c_hi {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (parent_id, child_id);
        #[allow(non_upper_case_globals)]
        extern "C" {
            static mach_task_self_: u32;
            fn mach_vm_remap(
                target: u32,
                address: *mut u64,
                size: u64,
                mask: u64,
                flags: i32,
                src_task: u32,
                src_address: u64,
                copy: i32,
                cur: *mut i32,
                max: *mut i32,
                inherit: u32,
            ) -> i32;
            fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
        }
        const VM_FLAGS_FIXED: i32 = 0;
        const VM_FLAGS_OVERWRITE: i32 = 0x4000;
        const VM_INHERIT_COPY: u32 = 1;
        const RW: i32 = 3;
        let mut to = c_lo as u64;
        let (mut cur, mut max) = (0i32, 0i32);
        let task = mach_task_self_;
        let kr = mach_vm_remap(
            task,
            &mut to,
            len,
            0,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            task,
            p_lo as u64,
            1,
            &mut cur,
            &mut max,
            VM_INHERIT_COPY,
        );
        if kr != 0 {
            return false;
        }
        if to != c_lo as u64 || (cur & RW) != RW {
            // Reset the child range to fresh anonymous RW pages before falling back.
            const PROT_RW: i32 = 1 | 2;
            const MAP_PRIVATE: i32 = 2;
            const MAP_FIXED: i32 = 0x10;
            const MAP_ANON: i32 = 0x1000;
            let _ = mmap(c_lo as *mut c_void, len_u, PROT_RW, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0);
            return false;
        }
        true
    }
    #[cfg(target_os = "linux")]
    {
        linux_cow::cow_from(child_base, parent_base, at_u, len_u, page as usize, parent_id, child_id)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (c_lo, p_lo, parent_id, child_id);
        false
    }
}

/// Release any host-side fork-snapshot tracking for `[base_addr, base_addr + total)`
/// and parent `mem_id` when a `WebAssembly.Memory` is retired so `memfd` handles
/// drop immediately. When `mem_id != 0`, only child entries tagged with
/// `mem_id` are removed so a delayed host cleanup cannot disturb a newer
/// process that reused the same host VA.
fn mem_forget_addr_raw(base_addr: usize, total: usize, mem_id: u64) {
    #[cfg(target_os = "linux")]
    {
        if base_addr != 0 && total > 0 {
            linux_cow::forget_snapshots_for(base_addr, total, mem_id);
        }
        if mem_id != 0 {
            linux_cow::forget_parent(mem_id);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (base_addr, total, mem_id);
    }
}

fn mem_forget_raw(base: *const u8, total: usize, mem_id: u64) {
    mem_forget_addr_raw(base as usize, total, mem_id);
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
        // Never clamp an out-of-range query to `Some(0)`: if this Worker's JS
        // view lags a sibling's `Memory.grow`, clamping would report live data
        // beyond `total` as zero. Return `None` so the caller uses the exact
        // scan.
        if end > len {
            return None;
        }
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
/// `memBase(u8) -> BigInt` (backing store virtual address for memory census, or 0n)
unsafe extern "C" fn napi_mem_base(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 1usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 1];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 1 {
        return js_u64_bigint(env, 0);
    }
    let Some((base, _)) = arg_raw_range(env, argv[0]) else {
        return js_u64_bigint(env, 0);
    };
    js_u64_bigint(env, base as u64)
}

#[cfg(not(test))]
/// `memMove(u8, dst, src, len) -> i32` (1 on success, 0 on failure)
unsafe extern "C" fn napi_mem_move(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 4usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 4];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 4 {
        return js_i32(env, 0);
    }
    let Some((base, total)) = arg_raw_range(env, argv[0]) else {
        return js_i32(env, 0);
    };
    let (Some(dst), Some(src), Some(len)) = (arg_u64_exact(env, argv[1]), arg_u64_exact(env, argv[2]), arg_u64_exact(env, argv[3])) else {
        return js_i32(env, 0);
    };
    js_i32(env, if mem_move_raw(base, total, dst, src, len) { 1 } else { 0 })
}

#[cfg(not(test))]
/// `memId() -> BigInt` (monotonic process-wide unique ID for a `WebAssembly.Memory`)
unsafe extern "C" fn napi_mem_id(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    js_u64_bigint(env, next_mem_id())
}

#[cfg(not(test))]
/// `memCowFrom(childU8, parentU8, at, len[, parentId[, childId]]) -> i32` (1 on success, 0 on failure)
unsafe extern "C" fn napi_mem_cow_from(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 6usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 6];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) != NAPI_OK || argc < 4 {
        return js_i32(env, 0);
    }
    let (Some((cbase, ctotal)), Some((pbase, ptotal))) = (arg_raw_range(env, argv[0]), arg_raw_range(env, argv[1])) else {
        return js_i32(env, 0);
    };
    let (Some(at), Some(len)) = (arg_u64_exact(env, argv[2]), arg_u64_exact(env, argv[3])) else {
        return js_i32(env, 0);
    };
    let parent_id = if argc >= 5 { arg_u64_any(env, argv[4]).unwrap_or(0) } else { 0 };
    let child_id = if argc >= 6 { arg_u64_any(env, argv[5]).unwrap_or(0) } else { 0 };
    js_i32(env, if mem_cow_from_raw(cbase, ctotal, pbase as *const u8, ptotal, at, len, parent_id, child_id) { 1 } else { 0 })
}

#[cfg(not(test))]
/// `memForget(u8[, memId[, spanBytes]]) -> undefined` (release fork-snapshot tracking on memory exit)
unsafe extern "C" fn napi_mem_forget(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 3usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 3];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 1 {
        if let Some((base, total)) = arg_raw_range(env, argv[0]) {
            let mem_id = if argc >= 2 { arg_u64_any(env, argv[1]).unwrap_or(0) } else { 0 };
            let span = if argc >= 3 {
                arg_u64_any(env, argv[2]).and_then(|n| usize::try_from(n).ok()).map(|n| n.max(total)).unwrap_or(total)
            } else {
                total
            };
            mem_forget_raw(base as *const u8, span, mem_id);
        }
    }
    js_undefined(env)
}

#[cfg(not(test))]
/// `memForgetAddr(baseBigInt, lenBigInt, memIdBigInt) -> undefined` (host-side cleanup when a Worker dies)
unsafe extern "C" fn napi_mem_forget_addr(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let mut argc = 3usize;
    let mut argv = [NapiValue(std::ptr::null_mut()); 3];
    if napi_get_cb_info(env, info, &mut argc, argv.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) == NAPI_OK && argc >= 2 {
        let base = arg_u64_any(env, argv[0]).and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
        let len = arg_u64_any(env, argv[1]).and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
        let mem_id = if argc >= 3 { arg_u64_any(env, argv[2]).unwrap_or(0) } else { 0 };
        mem_forget_addr_raw(base, len, mem_id);
    }
    js_undefined(env)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[repr(C)]
struct Mallinfo2 {
    arena: usize,
    ordblks: usize,
    smblks: usize,
    hblks: usize,
    hblkhd: usize,
    usmblks: usize,
    fsmblks: usize,
    uordblks: usize,
    fordblks: usize,
    keepcost: usize,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
extern "C" {
    fn malloc_trim(pad: usize) -> std::os::raw::c_int;
    fn mallinfo2() -> Mallinfo2;
}

/// Release free glibc arena pages back to the OS on Linux (`malloc_trim(0)`).
fn mem_trim_raw() -> i32 {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        malloc_trim(0)
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        0
    }
}

/// Read glibc allocator statistics via `mallinfo2()` on Linux:
/// `(arena, uordblks, fordblks, hblkhd, keepcost)`.
#[cfg_attr(not(all(target_os = "linux", target_env = "gnu")), allow(dead_code))]
fn mem_mallinfo_raw() -> Option<(usize, usize, usize, usize, usize)> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let mi = mallinfo2();
        Some((mi.arena, mi.uordblks, mi.fordblks, mi.hblkhd, mi.keepcost))
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        None
    }
}

#[cfg(not(test))]
/// `memTrim() -> i32` (returns 1 if glibc released memory, 0 otherwise)
unsafe extern "C" fn napi_mem_trim(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    js_i32(env, mem_trim_raw())
}

#[cfg(not(test))]
/// `memMallinfo() -> { arena, uordblks, fordblks, hblkhd, keepcost } | null`
unsafe extern "C" fn napi_mem_mallinfo(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    let Some((arena, uordblks, fordblks, hblkhd, keepcost)) = mem_mallinfo_raw() else {
        return js_null(env);
    };
    let mut obj = NapiValue(std::ptr::null_mut());
    if napi_create_object(env, &mut obj) != NAPI_OK {
        return js_null(env);
    }
    let set_num = |name: &std::ffi::CStr, val: usize| {
        let mut v = NapiValue(std::ptr::null_mut());
        if napi_create_double(env, val as f64, &mut v) == NAPI_OK {
            napi_set_named_property(env, obj, name.as_ptr(), v);
        }
    };
    set_num(c"arena", arena);
    set_num(c"uordblks", uordblks);
    set_num(c"fordblks", fordblks);
    set_num(c"hblkhd", hblkhd);
    set_num(c"keepcost", keepcost);
    obj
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
    export_fn(env, exports, c"gfxstreamJournalBytes", napi_gfxstream_journal_bytes);
    export_fn(env, exports, c"gfxstreamSnapshot", napi_gfxstream_snapshot);
    export_fn(env, exports, c"gfxstreamRestore", napi_gfxstream_restore);
    export_fn(env, exports, c"fsLgetxattr", napi_fs_lgetxattr);
    export_fn(env, exports, c"memPage", napi_mem_page);
    export_fn(env, exports, c"memDiscard", napi_mem_discard);
    export_fn(env, exports, c"memResident", napi_mem_resident);
    export_fn(env, exports, c"memBase", napi_mem_base);
    export_fn(env, exports, c"memId", napi_mem_id);
    export_fn(env, exports, c"memMove", napi_mem_move);
    export_fn(env, exports, c"memCowFrom", napi_mem_cow_from);
    export_fn(env, exports, c"memForget", napi_mem_forget);
    export_fn(env, exports, c"memForgetAddr", napi_mem_forget_addr);
    export_fn(env, exports, c"memTrim", napi_mem_trim);
    export_fn(env, exports, c"memMallinfo", napi_mem_mallinfo);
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
        journal().lock().unwrap().clear_to_mem();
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

    #[test]
    fn reject_journal_write_to_missing_pipe() {
        let _guard = test_lock();
        let mut snap = Vec::new();
        snap.extend_from_slice(GFX_SNAP_MAGIC);
        snap.extend_from_slice(&[0u8; 13]);
        snap.extend_from_slice(&2u32.to_le_bytes());
        snap.extend_from_slice(&0u64.to_le_bytes());
        snap.extend_from_slice(&1u64.to_le_bytes());
        let mut j = Vec::new();
        j.push(JOP_WRITE);
        j.extend_from_slice(&99u32.to_le_bytes());
        j.extend_from_slice(&4u32.to_le_bytes());
        j.extend_from_slice(&[1, 2, 3, 4]);
        snap.extend_from_slice(&(j.len() as u64).to_le_bytes());
        snap.extend_from_slice(&j);
        snap.extend_from_slice(&0u32.to_le_bytes());
        snap.extend_from_slice(&0u32.to_le_bytes());
        let err = gfxstream_restore_bytes(&snap).unwrap_err();
        assert!(err.contains("missing pipe handle 99"), "unexpected error: {err}");
    }

    #[test]
    fn reject_journal_invalid_dma_write() {
        let _guard = test_lock();
        let mut snap = Vec::new();
        snap.extend_from_slice(GFX_SNAP_MAGIC);
        snap.extend_from_slice(&[0u8; 13]);
        snap.extend_from_slice(&1u32.to_le_bytes());
        snap.extend_from_slice(&0u64.to_le_bytes());
        snap.extend_from_slice(&1u64.to_le_bytes());
        let mut j = Vec::new();
        j.push(JOP_DMA_WRITE);
        j.extend_from_slice(&0x1000u64.to_le_bytes());
        j.extend_from_slice(&4u32.to_le_bytes());
        j.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        snap.extend_from_slice(&(j.len() as u64).to_le_bytes());
        snap.extend_from_slice(&j);
        snap.extend_from_slice(&0u32.to_le_bytes());
        snap.extend_from_slice(&0u32.to_le_bytes());
        let err = gfxstream_restore_bytes(&snap).unwrap_err();
        assert!(err.contains("DMA write failed"), "unexpected error: {err}");
    }

    #[test]
    fn file_and_memory_journals_produce_identical_snapshots_and_resume_cleanly() {
        let _guard = test_lock();
        let reset_state = || {
            JOURNAL_ON.store(false, Ordering::SeqCst);
            journal().lock().unwrap().clear_to_mem();
            {
                let mut st = gfx_state().lock().unwrap();
                st.pipes.clear();
                st.renderer = None;
                st.display = None;
            }
            dma_area().lock().unwrap().blocks.clear();
            PIPE_ID.store(11, Ordering::SeqCst);
            PROC_ID.store(5, Ordering::SeqCst);
            DMA_CHANGES.store(42, Ordering::Relaxed);
        };
        // Cross the 256 KiB BufWriter boundary during both recording and read_at copy-out
        let big_payload: Vec<u8> = (0..(300 * 1024)).map(|i| (i * 31 + 7) as u8).collect();
        let record_part1 = || {
            let mut a = dma_area().lock().unwrap();
            let off0 = a.place(512 * 1024).unwrap();
            a.blocks.insert(off0, vec![0u8; 512 * 1024]);
            j_record_dma_alloc(off0, 512 * 1024);
            assert!(a.write_off(off0 + 16, b"spill-check-1"));
            j_record_dma_write(off0 + 16, b"spill-check-1");
            assert!(a.write_off(off0 + 4096, &big_payload));
            j_record_dma_write(off0 + 4096, &big_payload);
            off0
        };

        // 1. Memory journal baseline
        reset_state();
        journal_record_start(None).unwrap();
        let off0 = record_part1();
        let mem_snap1 = gfxstream_snapshot_bytes();

        // 2. File-backed unlinked spill journal in temp dir
        let dir = std::env::temp_dir().join(format!("gex-journal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_str().unwrap().to_string();

        reset_state();
        journal_record_start(Some(&dir_str)).unwrap();
        // Verify unlinked immediately: no files left in spill dir
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let off0_file = record_part1();
        assert_eq!(off0_file, off0);
        // Second record start must be idempotent and keep existing journal
        let len_before = JOURNAL_LEN.load(Ordering::Relaxed);
        journal_record_start(Some(&dir_str)).unwrap();
        assert_eq!(JOURNAL_LEN.load(Ordering::Relaxed), len_before);
        let file_snap1 = gfxstream_snapshot_bytes();
        assert_eq!(file_snap1, mem_snap1, "file spill and memory journals must emit identical snapshot bytes");

        // 3. Simulate failed first snapshot copy, then append more ops and snapshot again
        struct FailingWriter {
            left: usize,
        }
        impl std::io::Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.left == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "injected sink error"));
                }
                let n = buf.len().min(self.left);
                self.left -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        // Fail mid-copy_to_writer (header is 49 bytes; fail 10 bytes into journal copy)
        let mut bad_out = FailingWriter { left: 49 + 10 };
        assert!(gfxstream_snapshot_to_writer(&mut bad_out).is_err());

        // Append more ops after failed copy and take second snapshot
        {
            let mut a = dma_area().lock().unwrap();
            assert!(a.write_off(off0 + 64, b"after-resume-2"));
            j_record_dma_write(off0 + 64, b"after-resume-2");
        }
        let file_snap2 = gfxstream_snapshot_bytes();
        dma_area().lock().unwrap().blocks.clear();
        gfxstream_restore_bytes(&file_snap2).expect("restore second snapshot after failed first copy");
        let mut b1 = [0u8; 13];
        let mut b2 = [0u8; 14];
        let mut b_big = vec![0u8; big_payload.len()];
        assert!(dma_area().lock().unwrap().read_off(off0 + 16, &mut b1));
        assert!(dma_area().lock().unwrap().read_off(off0 + 64, &mut b2));
        assert!(dma_area().lock().unwrap().read_off(off0 + 4096, &mut b_big));
        assert_eq!(&b1, b"spill-check-1");
        assert_eq!(&b2, b"after-resume-2");
        assert_eq!(b_big, big_payload);

        // 4. Write failure disables recording, releases spill fd, and makes snapshot fail
        #[cfg(target_os = "linux")]
        {
            if let Ok(full_file) = std::fs::OpenOptions::new().write(true).open("/dev/full") {
                reset_state();
                {
                    let mut j = journal().lock().unwrap();
                    *j = JournalStore {
                        backing: JournalBacking::File {
                            writer: std::io::BufWriter::with_capacity(64, full_file),
                            advised: 0,
                        },
                        len: 0,
                        failed: None,
                        spill_dir: None,
                    };
                }
                JOURNAL_ON.store(true, Ordering::SeqCst);
                let chunk = vec![0xabu8; 128];
                j_record_dma_write(0, &chunk);
                assert!(!JOURNAL_ON.load(Ordering::SeqCst), "ENOSPC must disable recording");
                assert!(matches!(journal().lock().unwrap().backing, JournalBacking::Mem(_)), "failed journal must drop spill fd");
                let mut out = Vec::new();
                assert!(gfxstream_snapshot_to_writer(&mut out).is_err());
            }
        }
        journal().lock().unwrap().mark_failed("simulated ENOSPC".into());
        assert!(!JOURNAL_ON.load(Ordering::SeqCst));
        assert!(matches!(journal().lock().unwrap().backing, JournalBacking::Mem(_)));
        let mut out = Vec::new();
        let err = gfxstream_snapshot_to_writer(&mut out).unwrap_err();
        assert!(err.to_string().contains("ENOSPC") || err.to_string().contains("space"), "unexpected error: {err}");

        // 5. Missing spill dir fails immediately on fresh start (no silent fallback)
        reset_state();
        let bad_dir = dir.join("does-not-exist-subdir");
        assert!(journal_record_start(Some(bad_dir.to_str().unwrap())).is_err());

        reset_state();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_snapshot_rejected_without_touching_live_state_and_mid_replay_error_clears_all() {
        let _guard = test_lock();
        JOURNAL_ON.store(false, Ordering::SeqCst);
        journal().lock().unwrap().clear_to_mem();
        clear_live_gfx_and_dma();

        // Populate live DMA + journal state before trying a truncated restore.
        journal_record_start(None).unwrap();
        let off = {
            let mut a = dma_area().lock().unwrap();
            let o = a.place(4096).unwrap();
            a.blocks.insert(o, vec![0u8; 4096]);
            j_record_dma_alloc(o, 4096);
            assert!(a.write_off(o + 8, b"live-data"));
            j_record_dma_write(o + 8, b"live-data");
            o
        };
        let valid_snap = gfxstream_snapshot_bytes();
        let jlen_before = JOURNAL_LEN.load(Ordering::Relaxed);

        // Every truncated prefix (mid-header, mid-journal, mid-DMA-block via r_skip,
        // and mid-pipe-tail) plus trailing bytes and out-of-range DMA offsets must be
        // rejected by preflight with live DMA + journal completely untouched!
        let mut cut_points = vec![0usize, 4, 8, 20, 48, 49, 60, valid_snap.len() - 2048, valid_snap.len() - 6, valid_snap.len() - 2, valid_snap.len() - 1];
        cut_points.retain(|&n| n < valid_snap.len());
        for cut in cut_points {
            let err = gfxstream_restore_bytes(&valid_snap[..cut]).unwrap_err();
            assert!(!err.is_empty(), "prefix len {cut} must fail");
            let mut check = [0u8; 9];
            assert!(dma_area().lock().unwrap().read_off(off + 8, &mut check));
            assert_eq!(&check, b"live-data");
            assert_eq!(JOURNAL_LEN.load(Ordering::Relaxed), jlen_before);
            assert!(JOURNAL_ON.load(Ordering::SeqCst));
        }

        // Trailing bytes after a valid tail must be rejected without touching live state
        let mut with_trailing = valid_snap.clone();
        with_trailing.push(0x42);
        let err = gfxstream_restore_bytes(&with_trailing).unwrap_err();
        assert!(err.contains("trailing bytes"), "unexpected trailing-bytes error: {err}");
        let mut check_t = [0u8; 9];
        assert!(dma_area().lock().unwrap().read_off(off + 8, &mut check_t));
        assert_eq!(&check_t, b"live-data");

        // Out-of-range DMA offset in tail must be rejected by preflight without touching live state
        let mut bad_off = Vec::new();
        bad_off.extend_from_slice(GFX_SNAP_MAGIC);
        bad_off.extend_from_slice(&[0u8; 13]);
        bad_off.extend_from_slice(&1u32.to_le_bytes());
        bad_off.extend_from_slice(&0u64.to_le_bytes());
        bad_off.extend_from_slice(&1u64.to_le_bytes());
        bad_off.extend_from_slice(&0u64.to_le_bytes()); // empty journal
        bad_off.extend_from_slice(&1u32.to_le_bytes()); // 1 DMA block
        bad_off.extend_from_slice(&(DMA_AREA_SIZE - 2048).to_le_bytes()); // off
        bad_off.extend_from_slice(&4096u64.to_le_bytes()); // off + len > DMA_AREA_SIZE
        bad_off.extend_from_slice(&vec![0u8; 4096]);
        bad_off.extend_from_slice(&0u32.to_le_bytes());
        let err = gfxstream_restore_bytes(&bad_off).unwrap_err();
        assert!(err.contains("invalid gfxstream snapshot DMA block"), "unexpected bad-off error: {err}");
        let mut check_o = [0u8; 9];
        assert!(dma_area().lock().unwrap().read_off(off + 8, &mut check_o));
        assert_eq!(&check_o, b"live-data");

        // Now test a valid header+tail whose journal fails mid-replay (alloc succeeds, then bad DMA write).
        let mut bad_mid = Vec::new();
        bad_mid.extend_from_slice(GFX_SNAP_MAGIC);
        bad_mid.extend_from_slice(&[0u8; 13]);
        bad_mid.extend_from_slice(&1u32.to_le_bytes());
        bad_mid.extend_from_slice(&0u64.to_le_bytes());
        bad_mid.extend_from_slice(&1u64.to_le_bytes());
        let mut j = Vec::new();
        j.push(JOP_DMA_ALLOC);
        j.extend_from_slice(&0u64.to_le_bytes());
        j.extend_from_slice(&4096u64.to_le_bytes());
        j.push(JOP_DMA_WRITE);
        j.extend_from_slice(&0x9000u64.to_le_bytes()); // unmapped offset -> fails mid-replay!
        j.extend_from_slice(&4u32.to_le_bytes());
        j.extend_from_slice(&[1, 2, 3, 4]);
        bad_mid.extend_from_slice(&(j.len() as u64).to_le_bytes());
        bad_mid.extend_from_slice(&j);
        bad_mid.extend_from_slice(&0u32.to_le_bytes());
        bad_mid.extend_from_slice(&0u32.to_le_bytes());
        let err = gfxstream_restore_bytes(&bad_mid).unwrap_err();
        assert!(err.contains("DMA write failed"), "unexpected error: {err}");
        assert!(dma_area().lock().unwrap().blocks.is_empty(), "mid-replay error must clear DMA");
        assert!(gfx_state().lock().unwrap().pipes.is_empty(), "mid-replay error must clear pipes");
        assert!(gfx_state().lock().unwrap().renderer.is_none(), "mid-replay error must clear renderer");
        assert_eq!(JOURNAL_LEN.load(Ordering::Relaxed), 0, "mid-replay error must clear journal");
        assert!(!JOURNAL_ON.load(Ordering::SeqCst));

        // Finally verify streaming file restore on disk.
        let path = std::env::temp_dir().join(format!("gex-stream-restore-{}.bin", std::process::id()));
        std::fs::write(&path, &valid_snap).unwrap();
        let f = std::fs::File::open(&path).unwrap();
        gfxstream_restore_from_file(f).expect("streaming file restore");
        let _ = std::fs::remove_file(&path);
        let mut check2 = [0u8; 9];
        assert!(dma_area().lock().unwrap().read_off(off + 8, &mut check2));
        assert_eq!(&check2, b"live-data");
        clear_live_gfx_and_dma();
    }

    #[test]
    #[ignore = "needs host EGL"]
    fn replay_batched_vs_unbatched_digest_split_write_mid_batch_break_and_single_final_frame() {
        let _guard = test_lock();
        let frame_path = std::env::temp_dir().join(format!("gex-replay-frame-{}.ppm", std::process::id()));
        let _ = std::fs::remove_file(&frame_path);
        std::env::set_var("GEX_GFXSTREAM_FRAME", &frame_path);

        // Helper to encode a renderControl call using gex-gfxstream's wire format:
        // [opcode:u32][packet_len:u32][args...]
        let rc_op = |name: &str| -> u32 {
            let idx = gex_gfxstream::RENDER_CONTROL
                .entries
                .iter()
                .position(|e| e.name == name)
                .expect(name);
            gex_gfxstream::RENDER_CONTROL.base + idx as u32
        };
        let rc_create_cb_dma = |w: u32, h: u32, fmt: u32, fw: u32| -> Vec<u8> {
            let mut b = Vec::new();
            let op = rc_op("rcCreateColorBufferDMA");
            b.extend_from_slice(&op.to_le_bytes());
            b.extend_from_slice(&24u32.to_le_bytes());
            b.extend_from_slice(&w.to_le_bytes());
            b.extend_from_slice(&h.to_le_bytes());
            b.extend_from_slice(&fmt.to_le_bytes());
            b.extend_from_slice(&fw.to_le_bytes());
            b
        };
        let rc_update_cb = |cb: u32, w: u32, h: u32, px: &[u8]| -> Vec<u8> {
            let mut b = Vec::new();
            let op = rc_op("rcUpdateColorBuffer");
            let len = 8 + 4 * 8 + px.len();
            b.extend_from_slice(&op.to_le_bytes());
            b.extend_from_slice(&(len as u32).to_le_bytes());
            b.extend_from_slice(&cb.to_le_bytes());
            b.extend_from_slice(&0i32.to_le_bytes());
            b.extend_from_slice(&0i32.to_le_bytes());
            b.extend_from_slice(&(w as i32).to_le_bytes());
            b.extend_from_slice(&(h as i32).to_le_bytes());
            b.extend_from_slice(&0x1908u32.to_le_bytes()); // GL_RGBA
            b.extend_from_slice(&0x1401u32.to_le_bytes()); // GL_UNSIGNED_BYTE
            b.extend_from_slice(&(px.len() as u32).to_le_bytes());
            b.extend_from_slice(px);
            b
        };
        let rc_fb_post = |cb: u32| -> Vec<u8> {
            let mut b = Vec::new();
            let op = rc_op("rcFBPost");
            b.extend_from_slice(&op.to_le_bytes());
            b.extend_from_slice(&12u32.to_le_bytes());
            b.extend_from_slice(&cb.to_le_bytes());
            b
        };

        // Record a live session with:
        // - flags handshake + color buffer creation
        // - a call split across two writes
        // - two rapid rcFBPost calls
        JOURNAL_ON.store(false, Ordering::SeqCst);
        journal().lock().unwrap().clear_to_mem();
        clear_live_gfx_and_dma();
        journal_record_start(None).unwrap();
        let r = ensure_gfx_renderer(8, 8, 160, None).expect("init EGL renderer");
        let (mut pipe, _) = make_gfx_pipe(r, "opengles", None).expect("opengles pipe");
        let h = 1u32;
        PIPE_ID.store(2, Ordering::SeqCst);
        j_record_open(h, 0, "opengles");

        let mut init_stream = 0u32.to_le_bytes().to_vec();
        init_stream.extend(rc_create_cb_dma(8, 8, 0x1908, 0));
        assert_eq!(pipe_write(&mut pipe, &init_stream, true), init_stream.len() as i32);
        j_record_write(h, &init_stream);
        let cb = match &mut pipe {
            GfxPipe::OpenGles { out, .. } => {
                let mut b = [0u8; 4];
                for x in &mut b { *x = out.pop_front().unwrap(); }
                u32::from_le_bytes(b)
            }
            _ => unreachable!(),
        };

        let px1: Vec<u8> = (0..64u8).flat_map(|i| [i, 10, 20, 255]).collect();
        let upd = rc_update_cb(cb, 8, 8, &px1);
        // Split update call across two consecutive JOP_WRITEs!
        let mid = upd.len() / 2;
        assert_eq!(pipe_write(&mut pipe, &upd[..mid], false), mid as i32);
        j_record_write(h, &upd[..mid]);
        assert_eq!(pipe_write(&mut pipe, &upd[mid..], false), (upd.len() - mid) as i32);
        j_record_write(h, &upd[mid..]);
        let post = rc_fb_post(cb);
        assert_eq!(pipe_write(&mut pipe, &post, false), post.len() as i32);
        j_record_write(h, &post);
        assert_eq!(pipe_write(&mut pipe, &post, false), post.len() as i32);
        j_record_write(h, &post);

        gfx_state().lock().unwrap().pipes.insert(h, pipe);
        // Capture live renderer digest before snapshot so replays are checked against live ground truth
        let live_digest = {
            let r = gfx_state().lock().unwrap().renderer.clone().unwrap();
            let mut r = r.lock().unwrap();
            r.finish_root();
            r.state_digest()
        };
        let mut expected_ppm = b"P6\n8 8\n255\n".to_vec();
        for px in px1.chunks_exact(4) {
            expected_ppm.extend_from_slice(&px[..3]);
        }
        let snap = gfxstream_snapshot_bytes();
        let _ = std::fs::remove_file(&frame_path);

        // Unbatched replay: must emit sink EXACTLY ONCE (not during 2 replayed rcFBPosts)
        SINK_EMIT_COUNT.store(0, Ordering::SeqCst);
        {
            let mut c = std::io::Cursor::new(snap.as_slice());
            gfxstream_restore_from_reader_opts(&mut c, None, ReplayOpts { batch: false, fast: false }).expect("unbatched replay");
        }
        assert_eq!(SINK_EMIT_COUNT.load(Ordering::SeqCst), 1, "unbatched replay must emit sink exactly once");
        let ppm_unbatched = std::fs::read(&frame_path).unwrap();
        let (d_unbatched, ext_unbatched) = {
            let st = gfx_state().lock().unwrap();
            let mut r = st.renderer.as_ref().unwrap().lock().unwrap();
            (r.state_digest(), r.extended_state_digest())
        };
        assert_eq!(d_unbatched, live_digest, "unbatched replay digest must match live renderer");
        assert_eq!(ppm_unbatched, expected_ppm, "unbatched final PPM must match uploaded px1");
        let _ = std::fs::remove_file(&frame_path);

        // Batched replay: must also emit sink EXACTLY ONCE and match live digest & PPM
        SINK_EMIT_COUNT.store(0, Ordering::SeqCst);
        {
            let mut c = std::io::Cursor::new(snap.as_slice());
            gfxstream_restore_from_reader_opts(&mut c, None, ReplayOpts { batch: true, fast: false }).expect("batched replay");
        }
        assert_eq!(SINK_EMIT_COUNT.load(Ordering::SeqCst), 1, "batched replay must emit sink exactly once");
        let ppm_batched = std::fs::read(&frame_path).unwrap();
        let (d_batched, ext_batched) = {
            let st = gfx_state().lock().unwrap();
            let mut r = st.renderer.as_ref().unwrap().lock().unwrap();
            (r.state_digest(), r.extended_state_digest())
        };
        assert_eq!(d_batched, live_digest, "batched replay digest must match live renderer");
        assert_eq!(d_batched, d_unbatched, "batched and unbatched replays must produce identical state digest");
        assert_eq!(ext_batched, ext_unbatched, "extended state digest must match");
        assert_eq!(ppm_batched, expected_ppm, "batched final PPM must match uploaded px1");
        let _ = std::fs::remove_file(&frame_path);

        // Fast replay (both unbatched and batched) must match full replay digest, extended digest, and PPM
        for batch in [false, true] {
            SINK_EMIT_COUNT.store(0, Ordering::SeqCst);
            let mut c = std::io::Cursor::new(snap.as_slice());
            gfxstream_restore_from_reader_opts(&mut c, None, ReplayOpts { batch, fast: true }).expect("fast replay");
            assert_eq!(SINK_EMIT_COUNT.load(Ordering::SeqCst), 1, "fast replay must emit sink once");
            let ppm_fast = std::fs::read(&frame_path).unwrap();
            let (d_fast, ext_fast) = {
                let st = gfx_state().lock().unwrap();
                let mut r = st.renderer.as_ref().unwrap().lock().unwrap();
                (r.state_digest(), r.extended_state_digest())
            };
            assert_eq!(d_fast, live_digest, "fast replay (batch={batch}) digest must match live");
            assert_eq!(ext_fast, ext_unbatched, "fast replay (batch={batch}) extended digest must match");
            assert_eq!(ppm_fast, expected_ppm, "fast replay (batch={batch}) PPM must match");
            let _ = std::fs::remove_file(&frame_path);
        }

        // Mid-batch stream break followed by another write in the same batch must fail in BOTH full and fast modes
        JOURNAL_ON.store(false, Ordering::SeqCst);
        journal().lock().unwrap().clear_to_mem();
        clear_live_gfx_and_dma();
        journal_record_start(None).unwrap();
        j_record_init(8, 8, 160);
        j_record_open(1, 0, "opengles");
        j_record_write(1, &0u32.to_le_bytes());
        // Bogus opcode 0xdeadbeef with len=8 breaks GfxThread::feed, followed by another write
        let mut bogus = Vec::new();
        bogus.extend_from_slice(&0xdeadbeefu32.to_le_bytes());
        bogus.extend_from_slice(&8u32.to_le_bytes());
        j_record_write(1, &bogus);
        j_record_write(1, &post);
        j_record_close(1);
        let bad_snap = gfxstream_snapshot_bytes();

        for (batch, fast) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut c = std::io::Cursor::new(bad_snap.as_slice());
            let err = gfxstream_restore_from_reader_opts(&mut c, None, ReplayOpts { batch, fast }).unwrap_err();
            assert!(err.contains("pipe_write failed"), "unexpected err (batch={batch}, fast={fast}): {err}");
        }

        std::env::remove_var("GEX_GFXSTREAM_FRAME");
        let _ = std::fs::remove_file(&frame_path);
        clear_live_gfx_and_dma();
    }

    #[test]
    fn prescan_liveness_dead_compose_and_flush_pinned_self_sample_read_and_malformed() {
        let rc_op = |name: &str| -> u32 {
            let idx = gex_gfxstream::RENDER_CONTROL
                .entries
                .iter()
                .position(|e| e.name == name)
                .expect(name);
            gex_gfxstream::RENDER_CONTROL.base + idx as u32
        };
        let enc_u32s = |name: &str, args: &[u32]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&rc_op(name).to_le_bytes());
            b.extend_from_slice(&((8 + args.len() * 4) as u32).to_le_bytes());
            for &a in args {
                b.extend_from_slice(&a.to_le_bytes());
            }
            b
        };
        let enc_compose = |name: &str, display: u32, target: u32, layers: &[u32]| -> Vec<u8> {
            // ComposeDevice_v2: version(2), display, target, count, [56B layer...]
            let mut payload = Vec::new();
            payload.extend_from_slice(&2u32.to_le_bytes());
            payload.extend_from_slice(&display.to_le_bytes());
            payload.extend_from_slice(&target.to_le_bytes());
            payload.extend_from_slice(&(layers.len() as u32).to_le_bytes());
            for &cb in layers {
                let mut l = [0u8; 56];
                l[0..4].copy_from_slice(&cb.to_le_bytes());
                l[4..8].copy_from_slice(&2u32.to_le_bytes()); // HWC2_COMPOSITION_DEVICE
                payload.extend_from_slice(&l);
            }
            let mut b = Vec::new();
            b.extend_from_slice(&rc_op(name).to_le_bytes());
            b.extend_from_slice(&((8 + 4 + 4 + payload.len()) as u32).to_le_bytes());
            b.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // bufferSize
            b.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // In ptr len
            b.extend_from_slice(&payload);
            b
        };
        let mut j = Vec::new();
        let push_open = |j: &mut Vec<u8>, h: u32, name: &str| {
            j.push(JOP_OPEN);
            j.extend_from_slice(&h.to_le_bytes());
            j.extend_from_slice(&0u64.to_le_bytes());
            j.extend_from_slice(&(name.len() as u32).to_le_bytes());
            j.extend_from_slice(name.as_bytes());
        };
        let push_write = |j: &mut Vec<u8>, h: u32, data: &[u8]| {
            j.push(JOP_WRITE);
            j.extend_from_slice(&h.to_le_bytes());
            j.extend_from_slice(&(data.len() as u32).to_le_bytes());
            j.extend_from_slice(data);
        };

        let gles2_op = |name: &str| -> u32 {
            let idx = gex_gfxstream::GLES2
                .entries
                .iter()
                .position(|e| e.name == name)
                .expect(name);
            gex_gfxstream::GLES2.base + idx as u32
        };
        let enc_gl_flush = || -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&gles2_op("glFlush").to_le_bytes());
            b.extend_from_slice(&8u32.to_le_bytes());
            b
        };
        // Scenario:
        // - pipe 1 (non-sticky producer): win 1 -> cb 10, win 2 -> cb 20
        // - pipe 2 (sticky consumer): calls rcBindTexture(20), later runs a GLES call!
        // - flush #0 (win 1 -> cb 10) feeds dead compose #0 (target 100 <- layer 10) -> BOTH DEAD!
        // - flush #1 (win 1 -> cb 10) feeds live compose #1 (target 100 <- layer 10, 20) -> BOTH LIVE!
        // - flush #2 (win 2 -> cb 20) BEFORE pipe 2 GLES call -> LIVE (UseImagedCbs barrier)!
        // - flush #3 (win 2 -> cb 20) AFTER pipe 2 GLES call, then flush #4 (win 2 -> cb 20) -> flush #3 DEAD, flush #4 LIVE!
        // - compose #2 (target 100 <- layer 100 self-sample!): target 100 is live, so compose #1 stays LIVE!
        push_open(&mut j, 1, "opengles");
        push_open(&mut j, 2, "opengles");
        push_write(&mut j, 2, &0u32.to_le_bytes());
        let mut s_bind = Vec::new();
        s_bind.extend(enc_u32s("rcBindTexture", &[20]));
        push_write(&mut j, 2, &s_bind);

        let mut s1a = 0u32.to_le_bytes().to_vec();
        s1a.extend(enc_u32s("rcSetWindowColorBuffer", &[1, 10]));
        s1a.extend(enc_u32s("rcSetWindowColorBuffer", &[2, 20]));
        // Frame 0 (dead)
        s1a.extend(enc_u32s("rcFlushWindowColorBufferAsyncWithFrameNumber", &[1, 1])); // flush #0 -> DEAD
        s1a.extend(enc_compose("rcCompose", 0, 100, &[10])); // compose #0 -> DEAD
        // Frame 1 (live)
        s1a.extend(enc_u32s("rcFlushWindowColorBufferAsyncWithFrameNumber", &[1, 2])); // flush #1 -> LIVE
        s1a.extend(enc_u32s("rcFlushWindowColorBufferAsyncWithFrameNumber", &[2, 3])); // flush #2 -> LIVE (before sticky GLES call)
        push_write(&mut j, 1, &s1a);

        // Sticky pipe 2 executes a GLES call -> UseImagedCbs barrier keeps flush #2 live!
        push_write(&mut j, 2, &enc_gl_flush());

        // Subsequent flushes on cb 20 with no sticky GLES call between them: flush #3 DEAD, flush #4 LIVE!
        let mut s1b = Vec::new();
        s1b.extend(enc_u32s("rcFlushWindowColorBufferAsyncWithFrameNumber", &[2, 4])); // flush #3 -> DEAD
        s1b.extend(enc_u32s("rcFlushWindowColorBufferAsyncWithFrameNumber", &[2, 5])); // flush #4 -> LIVE
        s1b.extend(enc_compose("rcComposeWithoutPost", 0, 100, &[10, 20])); // compose #1 -> LIVE (self-sampled by #2)
        s1b.extend(enc_compose("rcCompose", 0, 100, &[100])); // compose #2 -> LIVE
        push_write(&mut j, 1, &s1b);

        let mut c = std::io::Cursor::new(j.as_slice());
        let plan = prescan_replay_fast_plan(&mut c, 0, j.len() as u64, None).expect("valid plan");
        assert_eq!(plan.skip_compose, vec![true, false, false], "compose #0 dead, #1 live (self-sampled), #2 live");
        assert_eq!(plan.skip_flush, vec![true, false, false, true, false], "flush #0/#3 dead, #1/#2(barrier)/#4 live");

        // Handle reuse on JOP_OPEN resets flags_left=4 cleanly
        let mut j2 = j.clone();
        push_open(&mut j2, 1, "opengles");
        let mut s2 = 0u32.to_le_bytes().to_vec();
        s2.extend(enc_compose("rcCompose", 0, 100, &[10])); // compose #3 -> LIVE, makes compose #2 DEAD!
        push_write(&mut j2, 1, &s2);
        let mut c2 = std::io::Cursor::new(j2.as_slice());
        let plan2 = prescan_replay_fast_plan(&mut c2, 0, j2.len() as u64, None).expect("reused handle plan");
        assert_eq!(plan2.skip_compose, vec![true, true, true, false], "final overwrite of 100 kills #0, #1, #2");

        // Malformed opcode returns None ("no plan") rather than panicking or erroring
        let mut j_bad = Vec::new();
        push_open(&mut j_bad, 1, "opengles");
        let mut sb = 0u32.to_le_bytes().to_vec();
        sb.extend_from_slice(&0xdeadbeefu32.to_le_bytes());
        sb.extend_from_slice(&8u32.to_le_bytes());
        push_write(&mut j_bad, 1, &sb);
        let mut cb = std::io::Cursor::new(j_bad.as_slice());
        assert!(prescan_replay_fast_plan(&mut cb, 0, j_bad.len() as u64, None).is_none(), "malformed stream must yield None");

        // Cross-context EGLImage consumer on a separate non-shared pipe (B3):
        // pipe 1 creates cb 30 + binds it via rcBindTexture; pipe 3 (never called
        // rcBindTexture or rcCreateClientImage!) imports an EGLImage via
        // glEGLImageTargetTexture2DOES between flush #0 and flush #1 of cb 30.
        // Prescan MUST mark pipe 3 sticky and keep flush #0 LIVE!
        let enc_egl_img_target = |target: u32, image: u32| -> Vec<u8> {
            let idx = gex_gfxstream::GLES2
                .entries
                .iter()
                .position(|e| e.name == "glEGLImageTargetTexture2DOES")
                .expect("glEGLImageTargetTexture2DOES");
            let op = gex_gfxstream::GLES2.base + idx as u32;
            let mut b = Vec::new();
            b.extend_from_slice(&op.to_le_bytes());
            b.extend_from_slice(&16u32.to_le_bytes());
            b.extend_from_slice(&target.to_le_bytes());
            b.extend_from_slice(&image.to_le_bytes());
            b
        };
        let mut j_egl = Vec::new();
        push_open(&mut j_egl, 1, "opengles");
        push_open(&mut j_egl, 3, "opengles");
        let mut p1a = 0u32.to_le_bytes().to_vec();
        p1a.extend(enc_u32s("rcSetWindowColorBuffer", &[1, 30]));
        p1a.extend(enc_u32s("rcBindTexture", &[30]));
        p1a.extend(enc_u32s("rcFlushWindowColorBuffer", &[1])); // flush #0 -> MUST BE LIVE!
        push_write(&mut j_egl, 1, &p1a);
        let mut p3 = 0u32.to_le_bytes().to_vec();
        p3.extend(enc_egl_img_target(0x0DE1, 42));
        push_write(&mut j_egl, 3, &p3);
        let mut p1b = Vec::new();
        p1b.extend(enc_u32s("rcFlushWindowColorBuffer", &[1])); // flush #1 -> LIVE (final)
        push_write(&mut j_egl, 1, &p1b);
        let mut c_egl = std::io::Cursor::new(j_egl.as_slice());
        let plan_egl = prescan_replay_fast_plan(&mut c_egl, 0, j_egl.len() as u64, None).expect("egl consumer plan");
        assert_eq!(plan_egl.skip_flush, vec![false, false], "glEGLImageTargetTexture2DOES consumer pipe must keep prior flush live");
    }

    #[test]
    #[ignore = "needs host EGL"]
    fn replay_fast_compose_elision_and_forced_divergence_fallback() {
        let _guard = test_lock();
        let rc_op = |name: &str| -> u32 {
            let idx = gex_gfxstream::RENDER_CONTROL
                .entries
                .iter()
                .position(|e| e.name == name)
                .expect(name);
            gex_gfxstream::RENDER_CONTROL.base + idx as u32
        };
        let enc_u32s = |name: &str, args: &[u32]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&rc_op(name).to_le_bytes());
            b.extend_from_slice(&((8 + args.len() * 4) as u32).to_le_bytes());
            for &a in args {
                b.extend_from_slice(&a.to_le_bytes());
            }
            b
        };
        let rc_update_cb = |cb: u32, w: u32, h: u32, px: &[u8]| -> Vec<u8> {
            let mut b = Vec::new();
            let op = rc_op("rcUpdateColorBuffer");
            let len = 8 + 4 * 8 + px.len();
            b.extend_from_slice(&op.to_le_bytes());
            b.extend_from_slice(&(len as u32).to_le_bytes());
            b.extend_from_slice(&cb.to_le_bytes());
            b.extend_from_slice(&0i32.to_le_bytes());
            b.extend_from_slice(&0i32.to_le_bytes());
            b.extend_from_slice(&(w as i32).to_le_bytes());
            b.extend_from_slice(&(h as i32).to_le_bytes());
            b.extend_from_slice(&0x1908u32.to_le_bytes());
            b.extend_from_slice(&0x1401u32.to_le_bytes());
            b.extend_from_slice(&(px.len() as u32).to_le_bytes());
            b.extend_from_slice(px);
            b
        };
        let enc_compose = |target: u32, layer_cb: u32| -> Vec<u8> {
            let mut payload = Vec::new();
            payload.extend_from_slice(&2u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&target.to_le_bytes());
            payload.extend_from_slice(&1u32.to_le_bytes());
            let mut l = [0u8; 56];
            l[0..4].copy_from_slice(&layer_cb.to_le_bytes());
            l[4..8].copy_from_slice(&2u32.to_le_bytes()); // DEVICE
            l[8..12].copy_from_slice(&0i32.to_le_bytes());
            l[12..16].copy_from_slice(&0i32.to_le_bytes());
            l[16..20].copy_from_slice(&8i32.to_le_bytes());
            l[20..24].copy_from_slice(&8i32.to_le_bytes());
            l[24..28].copy_from_slice(&0.0f32.to_le_bytes());
            l[28..32].copy_from_slice(&0.0f32.to_le_bytes());
            l[32..36].copy_from_slice(&8.0f32.to_le_bytes());
            l[36..40].copy_from_slice(&8.0f32.to_le_bytes());
            l[40..44].copy_from_slice(&1i32.to_le_bytes()); // BLEND_NONE
            l[44..48].copy_from_slice(&1.0f32.to_le_bytes());
            payload.extend_from_slice(&l);
            let mut b = Vec::new();
            b.extend_from_slice(&rc_op("rcCompose").to_le_bytes());
            b.extend_from_slice(&((8 + 8 + payload.len()) as u32).to_le_bytes());
            b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            b.extend_from_slice(&payload);
            b
        };

        JOURNAL_ON.store(false, Ordering::SeqCst);
        journal().lock().unwrap().clear_to_mem();
        clear_live_gfx_and_dma();
        journal_record_start(None).unwrap();
        let r = ensure_gfx_renderer(8, 8, 160, None).expect("init EGL renderer");
        let (mut pipe, _) = make_gfx_pipe(r, "opengles", None).expect("opengles pipe");
        let h = 1u32;
        PIPE_ID.store(2, Ordering::SeqCst);
        j_record_open(h, 0, "opengles");

        let mut init_stream = 0u32.to_le_bytes().to_vec();
        init_stream.extend(enc_u32s("rcCreateColorBufferDMA", &[8, 8, 0x1908, 0])); // src
        init_stream.extend(enc_u32s("rcCreateColorBufferDMA", &[8, 8, 0x1908, 0])); // dst
        assert_eq!(pipe_write(&mut pipe, &init_stream, true), init_stream.len() as i32);
        j_record_write(h, &init_stream);
        let (src, dst) = match &mut pipe {
            GfxPipe::OpenGles { out, .. } => {
                let mut b1 = [0u8; 4];
                let mut b2 = [0u8; 4];
                for x in &mut b1 { *x = out.pop_front().unwrap(); }
                for x in &mut b2 { *x = out.pop_front().unwrap(); }
                (u32::from_le_bytes(b1), u32::from_le_bytes(b2))
            }
            _ => unreachable!(),
        };

        let px1: Vec<u8> = (0..64).flat_map(|_| [200u8, 40, 20, 255]).collect();
        let px2: Vec<u8> = (0..64).flat_map(|_| [20u8, 180, 220, 255]).collect();
        let mut body = Vec::new();
        body.extend(rc_update_cb(src, 8, 8, &px1));
        body.extend(enc_compose(dst, src)); // compose #0 (dead!)
        body.extend(rc_update_cb(src, 8, 8, &px2));
        body.extend(enc_compose(dst, src)); // compose #1 (live!)
        assert_eq!(pipe_write(&mut pipe, &body, false), body.len() as i32);
        j_record_write(h, &body);
        gfx_state().lock().unwrap().pipes.insert(h, pipe);

        let (live_digest, live_ext) = {
            let r = gfx_state().lock().unwrap().renderer.clone().unwrap();
            let mut r = r.lock().unwrap();
            r.finish_root();
            (r.state_digest(), r.extended_state_digest())
        };
        let snap = gfxstream_snapshot_bytes();

        // Fast replay (compose #0 skipped, compose #1 runs) matches live bit-for-bit!
        {
            let mut c = std::io::Cursor::new(snap.as_slice());
            gfxstream_restore_from_reader_opts(&mut c, None, ReplayOpts { batch: true, fast: true }).expect("fast compose replay");
            let st = gfx_state().lock().unwrap();
            let mut r = st.renderer.as_ref().unwrap().lock().unwrap();
            assert_eq!(r.state_digest(), live_digest);
            assert_eq!(r.extended_state_digest(), live_ext);
            assert_eq!(r.posts(), 2);
        }

        // Forced divergence: deliberately give a bogus hint skipping compose #1 (live final compose)!
        // Must detect stale live CB at end of replay, fall back automatically to full replay, and match live bit-for-bit!
        {
            let mut c = std::io::Cursor::new(snap.as_slice());
            let bad_plan = gex_gfxstream::host::ReplayFastPlan {
                skip_compose: vec![true, true],
                skip_flush: vec![],
            };
            gfxstream_restore_from_reader_inner(&mut c, None, ReplayOpts { batch: true, fast: true }, Some(bad_plan))
                .expect("forced divergence must fall back cleanly");
            let st = gfx_state().lock().unwrap();
            let mut r = st.renderer.as_ref().unwrap().lock().unwrap();
            assert_eq!(r.state_digest(), live_digest, "fallback digest must match live");
            assert_eq!(r.extended_state_digest(), live_ext, "fallback extended digest must match live");
            assert_eq!(r.posts(), 2);
        }

        clear_live_gfx_and_dma();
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn mem_resident_rejects_out_of_bounds_and_move_and_cow_preserve_data() {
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
        let total = 6 * page;
        let p_ptr = unsafe { mmap(std::ptr::null_mut(), total, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0) };
        let c1_ptr = unsafe { mmap(std::ptr::null_mut(), total, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0) };
        let c2_ptr = unsafe { mmap(std::ptr::null_mut(), total, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0) };
        assert_ne!(p_ptr, usize::MAX as *mut c_void);
        assert_ne!(c1_ptr, usize::MAX as *mut c_void);
        assert_ne!(c2_ptr, usize::MAX as *mut c_void);
        let (p, c1, c2) = (p_ptr as *mut u8, c1_ptr as *mut u8, c2_ptr as *mut u8);

        // Out-of-bounds query returns None (never clamps to Some(0)).
        assert_eq!(unsafe { mem_resident_raw(p, total, 0, (total + page) as u64) }, None);
        assert_eq!(unsafe { mem_resident_raw(p, total, total as u64, (total + page) as u64) }, None);

        // Write distinct patterns across pages 1..5 of parent, leave 0 and 5 as guards.
        unsafe {
            std::ptr::write_bytes(p, 0xA1, page);
            std::ptr::write_bytes(p.add(page), 0x11, page);
            std::ptr::write_bytes(p.add(2 * page), 0x22, page);
            std::ptr::write_bytes(p.add(3 * page), 0x33, page);
            std::ptr::write_bytes(p.add(4 * page), 0x44, page);
            std::ptr::write_bytes(p.add(5 * page), 0xA5, page);

            let pid = next_mem_id();
            let c1_id = next_mem_id();
            let c2_id = next_mem_id();

            // First COW fork of pages 1..4 into child 1.
            assert!(mem_cow_from_raw(c1, total, p, total, page as u64, (3 * page) as u64, pid, c1_id));
            assert_eq!(std::ptr::read_volatile(c1.add(page)), 0x11);
            assert_eq!(std::ptr::read_volatile(c1.add(2 * page)), 0x22);
            assert_eq!(std::ptr::read_volatile(c1.add(3 * page)), 0x33);
            // Child 1 writes page 1: parent must stay 0x11.
            std::ptr::write_bytes(c1.add(page), 0xC1, page);
            assert_eq!(std::ptr::read_volatile(p.add(page)), 0x11);
            // Parent writes page 2 (non-zero) and zeroes page 3: child 1 must stay 0x22/0x33.
            std::ptr::write_bytes(p.add(2 * page), 0xB2, page);
            assert!(mem_discard_raw(p, total, (3 * page) as u64, page as u64));
            assert_eq!(std::ptr::read_volatile(c1.add(2 * page)), 0x22);
            assert_eq!(std::ptr::read_volatile(c1.add(3 * page)), 0x33);

            // Second COW fork of pages 1..5 (partially overlapping snapshot + zeroed page 3 + new page 4) into child 2.
            assert!(mem_cow_from_raw(c2, total, p, total, page as u64, (4 * page) as u64, pid, c2_id));
            assert_eq!(std::ptr::read_volatile(c2.add(page)), 0x11);
            assert_eq!(std::ptr::read_volatile(c2.add(2 * page)), 0xB2);
            assert_eq!(std::ptr::read_volatile(c2.add(3 * page)), 0);
            assert_eq!(std::ptr::read_volatile(c2.add(4 * page)), 0x44);

            // Delayed forget with a stale memId must NOT remove child 1's live snapshot entry.
            let stale_id = next_mem_id();
            mem_forget_raw(c1, total, stale_id);
            // Discard on COW-backed page 3 of child 1 must still read as zero (not reload memfd).
            assert!(mem_discard_raw(c1, total, (3 * page) as u64, page as u64));
            assert_eq!(std::ptr::read_volatile(c1.add(3 * page)), 0);

            // Move COW-shared page 1 in child 2 to page 5: on macOS it moves
            // via mach_vm_remap while keeping parent isolated; on Linux a
            // snapshot-backed page cleanly returns false so caller copies.
            if mem_move_raw(c2, total, (5 * page) as u64, page as u64, page as u64) {
                assert_eq!(std::ptr::read_volatile(c2.add(page)), 0);
                assert_eq!(std::ptr::read_volatile(c2.add(5 * page)), 0x11);
                std::ptr::write_bytes(c2.add(5 * page), 0xE5, page);
                assert_eq!(std::ptr::read_volatile(p.add(page)), 0x11);
            }

            // Move pages on fresh anonymous region: page 1 -> page 3.
            let m_ptr = mmap(std::ptr::null_mut(), 5 * page, PROT_RW, MAP_PRIVATE | MAP_ANON, -1, 0);
            assert_ne!(m_ptr, usize::MAX as *mut c_void);
            let m = m_ptr as *mut u8;
            std::ptr::write_bytes(m, 0xAA, page);
            std::ptr::write_bytes(m.add(page), 0x55, page);
            std::ptr::write_bytes(m.add(4 * page), 0xBB, page);
            assert!(!mem_move_raw(m, 5 * page, page as u64, page as u64, page as u64)); // overlap rejected
            assert!(mem_move_raw(m, 5 * page, (3 * page) as u64, page as u64, page as u64));
            assert_eq!(std::ptr::read_volatile(m), 0xAA);
            assert_eq!(std::ptr::read_volatile(m.add(page)), 0);
            assert_eq!(std::ptr::read_volatile(m.add(3 * page)), 0x55);
            assert_eq!(std::ptr::read_volatile(m.add(4 * page)), 0xBB);
            assert_eq!(munmap(m_ptr, 5 * page), 0);

            mem_forget_raw(p, total, pid);
            mem_forget_raw(c1, total, c1_id);
            mem_forget_raw(c2, total, c2_id);
            assert_eq!(munmap(p_ptr, total), 0);
            assert_eq!(munmap(c1_ptr, total), 0);
            assert_eq!(munmap(c2_ptr, total), 0);
        }
    }

    #[test]
    fn mem_trim_and_mallinfo_work() {
        let _g = test_lock();
        let buf = vec![0xA5u8; 256 * 1024];
        std::hint::black_box(&buf);
        let trimmed = mem_trim_raw();
        assert!(trimmed == 0 || trimmed == 1);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let (arena, uordblks, _fordblks, _hblkhd, _keepcost) =
                mem_mallinfo_raw().expect("mallinfo2 on glibc Linux");
            assert!(arena > 0);
            assert!(uordblks > 0);
        }
        drop(buf);
        let trimmed2 = mem_trim_raw();
        assert!(trimmed2 == 0 || trimmed2 == 1);
    }
}
