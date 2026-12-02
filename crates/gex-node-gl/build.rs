//! Link settings for a Node-API (.node) addon without npm or node-gyp.
//! On macOS, napi_* symbols come from the host `node` binary at dlopen time.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-cdylib-link-arg=-undefined");
        println!("cargo:rustc-cdylib-link-arg=dynamic_lookup");
    }
}
