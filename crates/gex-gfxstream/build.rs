//! The call tables, made from gfxstream's API descriptions (`spec/`) as
//! emugen reads them (`codegen/generic-apigen` in gfxstream: `Parser.cpp`,
//! `TypeFactory.cpp`, `ApiGen.cpp`):
//!
//! - `.types`: a type's name, its size in bits, a format, and optionally
//!   whether it is a pointer (else: its name ends in `*`).
//! - `.in`: one entry a line, `GL_ENTRY(return type, name, type param, ...)`;
//!   an entry's opcode is the API's base plus its place in the file.
//! - `.attrib`: a section an entry (`GLOBAL` for the API), with a pointer's
//!   direction (`dir`: `in`, the default, `out` or `inout`), its length
//!   expression (not needed here: the wire carries every pointer's length),
//!   its flags (`var_flag`: `nullAllowed`, `isLarge`), and the entry's
//!   (`flag`: `custom_decoder`, `not_api`, `unsupported`).
//!
//! A type is its tokens with whitespace taken out and a leading `const`
//! dropped (`GLchar * const *` is `GLchar*const*`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

struct Type {
    bytes: u32,
    pointer: bool,
}

fn types(text: &str, out: &mut HashMap<String, Type>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let name = f[0].to_string();
        let bits: u32 = f[1].parse().unwrap_or_else(|_| panic!("a type's size: {line}"));
        let pointer = match f.get(3) {
            Some(&"true") => true,
            Some(&"false") => false,
            _ => name.ends_with('*'),
        };
        out.insert(name, Type { bytes: bits / 8, pointer });
    }
}

fn normalize(t: &str) -> String {
    let s: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    s.strip_prefix("const").map(str::to_string).unwrap_or(s)
}

/// A parameter declaration's type and name: the name is the last word.
fn param(decl: &str) -> (String, String) {
    let decl = decl.trim();
    let split = decl.rfind(|c: char| c.is_whitespace() || c == '*').expect("a parameter's name");
    let (ty, name) = decl.split_at(split + 1);
    (normalize(ty), name.trim().to_string())
}

struct Entry {
    name: String,
    ret: String,
    params: Vec<(String, String)>,
}

fn entries(text: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        // `GL_ENRTY` as well: renderControl.in's first line is spelled so,
        // and emugen takes whatever is in the parentheses.
        if !(line.starts_with("GL_ENTRY(") || line.starts_with("GL_ENRTY(")) {
            continue;
        }
        let inner = &line[line.find('(').unwrap() + 1..line.rfind(')').expect("an entry's end")];
        let mut parts = inner.split(',').map(str::trim);
        let ret = normalize(parts.next().unwrap());
        let name = parts.next().expect("an entry's name").to_string();
        let params = parts.filter(|p| !p.is_empty() && *p != "void").map(param).collect();
        out.push(Entry { name, ret, params });
    }
    out
}

#[derive(Default)]
struct Attrib {
    dir: HashMap<String, String>,
    /// Parameters a null pointer may be passed for (`var_flag ... nullAllowed`).
    nullable: Vec<String>,
    /// Pointers sent as a guest physical address (`var_flag ... DMA`).
    dma: Vec<String>,
    flags: Vec<String>,
}

fn attribs(text: &str) -> (u32, HashMap<String, Attrib>) {
    let mut base = 0;
    let mut out: HashMap<String, Attrib> = HashMap::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            current = line.trim().to_string();
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        match (current.as_str(), f[0]) {
            ("GLOBAL", "base_opcode") => base = f[1].parse().expect("a base opcode"),
            ("GLOBAL", _) => {}
            (_, "dir") => {
                out.entry(current.clone()).or_default().dir.insert(f[1].to_string(), f[2].to_string());
            }
            (_, "flag") => out.entry(current.clone()).or_default().flags.extend(f[1..].iter().map(|s| s.to_string())),
            (_, "var_flag") => {
                let a = out.entry(current.clone()).or_default();
                if f[2..].contains(&"nullAllowed") {
                    a.nullable.push(f[1].to_string());
                }
                if f[2..].contains(&"DMA") {
                    a.dma.push(f[1].to_string());
                }
            }
            _ => {}
        }
    }
    (base, out)
}

/// The host's EGL for the `host` feature: on macOS Homebrew's Mesa, or
/// `GEX_MESA_PREFIX` (as `gex-gl` finds it).
fn link_mesa() {
    println!("cargo:rerun-if-env-changed=GEX_MESA_PREFIX");
    if std::env::var_os("CARGO_FEATURE_HOST").is_none()
        || std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32")
        || std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
    {
        return;
    }
    let prefix = std::env::var_os("GEX_MESA_PREFIX").map(std::path::PathBuf::from).or_else(|| {
        ["/opt/homebrew/opt/mesa", "/usr/local/opt/mesa"].into_iter().map(std::path::PathBuf::from).find(|p| p.join("lib").exists())
    });
    let prefix = prefix.expect("gex-gfxstream: no Mesa on macOS; `brew install mesa` or set GEX_MESA_PREFIX");
    println!("cargo:rustc-link-search=native={}", prefix.join("lib").display());
}

fn main() {
    link_mesa();
    let spec = Path::new("spec");
    println!("cargo:rerun-if-changed=spec");
    let mut known = HashMap::new();
    types(&std::fs::read_to_string(spec.join("gex.types")).unwrap(), &mut known);
    let mut code = String::new();
    writeln!(code, "// Generated by build.rs from spec/: do not edit.").unwrap();
    let mut host_calls = String::new();
    writeln!(
        host_calls,
        "// Generated by build.rs from spec/: do not edit.\n\
         /// Calls the host's function `f` for `opcode` with the wire's values\n\
         /// `v`; None for an opcode with no such call.\n\
         #[allow(clippy::all, unused_unsafe)]\n\
         pub unsafe fn call(opcode: u32, f: *mut c_void, v: &[u64]) -> Option<u64> {{\n    Some(match opcode {{"
    )
    .unwrap();
    let mut wasm_thunks = String::new();
    let mut wasm_lookup = String::new();
    let mut seen_thunks = std::collections::HashSet::<String>::new();
    writeln!(
        wasm_thunks,
        "// Generated by build.rs from spec/: do not edit.\n\
         #[allow(clippy::all, unused_unsafe, non_snake_case)]\n\
         #[link(wasm_import_module = \"gex_gl\")]\n\
         extern \"C\" {{\n\
             fn gex_gl_call(opcode: u32, args: *const u64, argc: u32, ret_hi: *mut u32) -> u32;\n\
         }}"
    )
    .unwrap();
    writeln!(
        wasm_lookup,
        "#[allow(clippy::all)]\n\
         pub fn lookup_gl_thunk(name: &str) -> *mut c_void {{\n\
             match name {{"
    )
    .unwrap();
    for (api, konst) in [("renderControl", "RENDER_CONTROL"), ("gles1", "GLES1"), ("gles2", "GLES2")] {
        let read = |ext: &str| std::fs::read_to_string(spec.join(format!("{api}.{ext}"))).unwrap_or_else(|e| panic!("{api}.{ext}: {e}"));
        // emugen's own (`TypeFactory::initBaseTypes`), then the API's.
        let mut ty = HashMap::new();
        for (n, bytes) in [("char", 1), ("int", 4), ("float", 4), ("short", 2)] {
            ty.insert(n.to_string(), Type { bytes, pointer: false });
        }
        types(&read("types"), &mut ty);
        for (k, v) in &known {
            ty.entry(k.clone()).or_insert(Type { bytes: v.bytes, pointer: v.pointer });
        }
        let (base, attrs) = attribs(&read("attrib"));
        let list = entries(&read("in"));
        writeln!(code, "pub static {konst}: Api = Api {{ name: {api:?}, base: {base}, entries: &[").unwrap();
        for e in &list {
            let a = attrs.get(&e.name);
            let size_of = |t: &str| -> u32 {
                if t == "void" {
                    return 0;
                }
                ty.get(t).unwrap_or_else(|| panic!("{api}: {}: no type {t}", e.name)).bytes
            };
            let ret = size_of(&e.ret);
            let mut params = String::new();
            for (t, n) in &e.params {
                let info = ty.get(t.as_str()).unwrap_or_else(|| panic!("{api}: {}: no type {t}", e.name));
                let kind = if info.pointer && a.is_some_and(|a| a.dma.contains(n)) {
                    "Kind::Dma".to_string()
                } else if info.pointer {
                    match a.and_then(|a| a.dir.get(n)).map(String::as_str).unwrap_or("in") {
                        "in" => "Kind::In".to_string(),
                        "out" => "Kind::Out".to_string(),
                        "inout" => "Kind::InOut".to_string(),
                        d => panic!("{api}: {}: {n}: direction {d}", e.name),
                    }
                } else {
                    format!("Kind::Scalar({})", info.bytes)
                };
                let nullable = a.is_some_and(|a| a.nullable.contains(n));
                write!(params, "Param {{ name: {n:?}, ty: {t:?}, kind: {kind}, null_allowed: {nullable} }}, ").unwrap();
            }
            let flag = |f: &str| a.is_some_and(|a| a.flags.iter().any(|x| x == f));
            writeln!(
                code,
                "    Entry {{ name: {:?}, ret: {ret}, ret_ty: {:?}, params: &[{params}], custom_decoder: {}, not_api: {}, unsupported: {} }},",
                e.name,
                e.ret,
                flag("custom_decoder"),
                flag("not_api"),
                flag("unsupported")
            )
            .unwrap();
        }
        writeln!(code, "] }};").unwrap();
        if api != "renderControl" {
            calls(&mut host_calls, &mut wasm_thunks, &mut wasm_lookup, &mut seen_thunks, api, base, &list, &attrs, &ty);
        }
    }
    writeln!(host_calls, "        _ => return None,\n    }})\n}}").unwrap();
    writeln!(wasm_lookup, "        _ => std::ptr::null_mut(),\n    }}\n}}").unwrap();
    wasm_thunks.push_str(&wasm_lookup);
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out.join("apis.rs"), code).unwrap();
    std::fs::write(out.join("calls.rs"), host_calls).unwrap();
    std::fs::write(out.join("wasm_thunks.rs"), wasm_thunks).unwrap();
}

/// How a C type is passed to the host's function: its Rust type, and how
/// it is made from the wire's value (`v`, widened to 64 bits) or a
/// pointer's address. None: not passed through (the call is decoded by
/// hand or not at all).
fn host_type(t: &str, pointer: bool) -> Option<(&'static str, &'static str)> {
    if pointer {
        return Some(("*mut c_void", "v as usize as *mut c_void"));
    }
    Some(match t {
        "GLfloat" | "GLclampf" | "float" => ("f32", "f32::from_bits(v as u32)"),
        "GLint" | "GLsizei" | "GLfixed" | "GLclampx" | "GLint32" | "int" => ("i32", "v as u32 as i32"),
        "GLenum" | "GLbitfield" | "GLuint" | "GLuint32" => ("u32", "v as u32"),
        "GLboolean" | "GLubyte" | "GLchar" | "char" => ("u8", "v as u8"),
        "GLshort" | "short" => ("i16", "v as u16 as i16"),
        // 32 bits on the wire, the host's word in its functions.
        "GLintptr" | "GLsizeiptr" => ("isize", "v as u32 as i32 as isize"),
        "GLint64" => ("i64", "v as i64"),
        "GLuint64" | "uint64_t" => ("u64", "v"),
        _ => return None,
    })
}

/// How a C type is packed back into a u64 slot for `gex_gl_call` in wasm32 thunks.
fn pack_expr(rust_ty: &str, name: &str) -> String {
    match rust_ty {
        "*mut c_void" => format!("{name} as usize as u64"),
        "f32" => format!("{name}.to_bits() as u64"),
        "i32" => format!("{name} as u32 as u64"),
        "u32" => format!("{name} as u64"),
        "u8" => format!("{name} as u64"),
        "i16" => format!("{name} as u16 as u64"),
        "isize" => format!("{name} as u32 as u64"),
        "i64" => format!("{name} as u64"),
        "u64" => name.to_string(),
        _ => format!("{name} as u64"),
    }
}

/// A function calling each GLES entry point the host has (not gfxstream's
/// own entries) by opcode: its arguments
/// as the wire gave them (pointers as addresses), its return value
/// widened. A return the wire cannot carry, or a type with no host
/// meaning (an EGL image's or a sync's handle), leaves the call out.
fn calls(
    code: &mut String,
    wasm_thunks: &mut String,
    wasm_lookup: &mut String,
    seen_thunks: &mut std::collections::HashSet<String>,
    api: &str,
    base: u32,
    list: &[Entry],
    attrs: &HashMap<String, Attrib>,
    ty: &HashMap<String, Type>,
) {
    for (i, e) in list.iter().enumerate() {
        let a = attrs.get(&e.name);
        let flag = |f: &str| a.is_some_and(|a| a.flags.iter().any(|x| x == f));
        // gfxstream's own entries have no host function. Those the image's
        // encoder never sends are decoded all the same, as gfxstream's
        // generated decoders do, and are what its own calls are made of.
        if flag("not_api") {
            continue;
        }
        let mut types = Vec::new();
        let mut args = Vec::new();
        let mut ok = true;
        for (j, (t, _)) in e.params.iter().enumerate() {
            match host_type(t, ty[t.as_str()].pointer) {
                Some((r, conv)) => {
                    types.push(r);
                    args.push(format!("{{ let v = v[{j}]; {conv} }}"));
                }
                None => ok = false,
            }
        }
        let ret = match e.ret.as_str() {
            "void" => Some(("", "0", "")),
            "GLboolean" | "GLubyte" => Some((" -> u8", "r as u64", "r as u8")),
            "GLint" | "int" | "GLsizei" => Some((" -> i32", "r as u32 as u64", "r as i32")),
            "GLenum" | "GLuint" | "GLbitfield" => Some((" -> u32", "r as u64", "r")),
            _ => None,
        };
        let (Some((ret_ty, ret_conv, wasm_ret_conv)), true) = (ret, ok) else { continue };
        let op = base + i as u32;
        writeln!(
            code,
            "        // {api}\n        {op} => {{ let g: unsafe extern \"C\" fn({}){ret_ty} = std::mem::transmute(f); let r = g({}); let _ = &r; {ret_conv} }}",
            types.join(", "),
            args.join(", ")
        )
        .unwrap();
        // Emit one wasm32 thunk per unique GL entry name (GLES2 is scanned
        // before GLES1 when generating thunks, or first-seen when disjoint).
        if seen_thunks.insert(e.name.clone()) {
            let fn_name = format!("thunk_{}", e.name);
            let params: Vec<String> = types.iter().enumerate().map(|(j, t)| format!("p{j}: {t}")).collect();
            let packed: Vec<String> = types.iter().enumerate().map(|(j, t)| pack_expr(t, &format!("p{j}"))).collect();
            let argc = types.len();
            writeln!(
                wasm_thunks,
                "#[allow(clippy::all, non_snake_case, unused_variables)]\n\
                 unsafe extern \"C\" fn {fn_name}({}){ret_ty} {{\n\
                     let args: [u64; {argc}] = [{}];\n\
                     let mut hi: u32 = 0;\n\
                     let r = gex_gl_call({op}, args.as_ptr(), {argc} as u32, &mut hi);\n\
                     let _ = (r, hi);\n\
                     {wasm_ret_conv}\n\
                 }}",
                params.join(", "),
                packed.join(", "),
            )
            .unwrap();
            writeln!(wasm_lookup, "        {:?} => {fn_name} as *const () as *mut c_void,", e.name).unwrap();
        }
    }
}
