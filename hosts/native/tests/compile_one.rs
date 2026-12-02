//! Compile one saved module with gexc's own engine and say how long it took:
//! a module a run kept (`GEX_COMPILE_TRACE=1 GEX_COMPILE_DUMP=<dir>`) whose
//! compile was slow, measured apart from the run.
//!
//!     GEX_COMPILE_FILE=<module.wasm> [GEX_COMPILE_WORKERS=n] \
//!         cargo test --release -p gex-native --test compile_one -- --ignored --nocapture

#[test]
#[ignore]
fn compile_one() {
    let Some(path) = std::env::var_os("GEX_COMPILE_FILE") else {
        eprintln!("compile_one: set GEX_COMPILE_FILE to a module");
        return;
    };
    let wasm = std::fs::read(&path).expect("reading the module");
    let engine = gex_native::engine().expect("the engine");
    let t = std::time::Instant::now();
    gex_cache::compile(&engine, &wasm).expect("compiling");
    eprintln!("compile_one: {} KiB in {:.1}s", wasm.len() >> 10, t.elapsed().as_secs_f64());
}
