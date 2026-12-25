//! Logging helper that prints to `stderr` natively and forwards to a JS
//! console import on `wasm32-unknown-unknown` (where `eprintln!` is a no-op).

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "gex_gl")]
extern "C" {
    fn gex_gl_log(ptr: *const u8, len: u32);
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn log_str(s: &str) {
    unsafe { gex_gl_log(s.as_ptr(), s.len() as u32) };
}

#[cfg(not(target_arch = "wasm32"))]
macro_rules! gfx_log {
    ($($arg:tt)*) => {
        eprintln!($($arg)*)
    };
}

#[cfg(target_arch = "wasm32")]
macro_rules! gfx_log {
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        $crate::host::log::log_str(&s);
    }};
}

pub(crate) use gfx_log;
