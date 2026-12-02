//! A module made easier for wasmtime to compile, in memory only: what is
//! cached and keyed is still the module as it was.
//!
//! A position-independent module's element segment is active at a dynamic
//! offset (`global.get __table_base`). wasmtime compiles it into the
//! module's startup code, one table store per slot: about 60 us a slot,
//! and a large program's (a million slots) took register allocation hours.
//! Made passive and filled by one `table.init` at the head of the start
//! function, which runs before any other code of the module, it compiles
//! three to five times faster (4.0 s against 1.2 s at 64k slots, 13.3 s
//! against 2.8 s at 256k).
//!
//! Only for wasmtime: V8 fills an active segment's slots lazily but makes
//! every funcref of a `table.init` at once (6.5 times the heap for that
//! program), so the module as shipped keeps its active segment.

/// Segments of at most this many slots are left as they are (Wine's
/// builtins: up to about 27k, the core's): below it the rewrite saves
/// under a second of a compile that is cached.
pub const MIN_SLOTS: u64 = 1 << 14;

/// `b` with its active element segments of function indices made passive
/// and filled by `table.init`, in their order, at the head of its start
/// function (one made when it has none); None when none of them has more
/// than `min` slots, or the module has a segment or type of a form this
/// does not rewrite.
///
/// A segment at a constant offset is the image module's: its table's first
/// 1.3 million slots at 0, past the 2^20 that wasmtime fills from a list it
/// precomputes, so it was compiled into startup code a store a slot, which
/// on x86-64 took register allocation hours (SurfaceFlinger's image on the
/// Linux server; minutes on arm64).
pub fn passive_elems(b: &[u8], min: u64) -> Option<Vec<u8>> {
    fn leb(b: &[u8], mut i: usize) -> Option<(u64, usize)> {
        let (mut r, mut s) = (0u64, 0);
        loop {
            let c = *b.get(i)?;
            i += 1;
            r |= ((c & 0x7f) as u64).checked_shl(s)?;
            s += 7;
            if c < 0x80 {
                return Some((r, i));
            }
        }
    }
    fn enc(mut v: u64, o: &mut Vec<u8>) {
        loop {
            let c = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                o.push(c);
                return;
            }
            o.push(c | 0x80);
        }
    }
    fn senc(mut v: i64, o: &mut Vec<u8>) {
        loop {
            let c = (v & 0x7f) as u8;
            v >>= 7;
            if (v == 0 && c & 0x40 == 0) || (v == -1 && c & 0x40 != 0) {
                o.push(c);
                return;
            }
            o.push(c | 0x80);
        }
    }
    if b.len() < 8 {
        return None;
    }
    let mut secs: Vec<(u8, std::ops::Range<usize>)> = Vec::new();
    let mut i = 8;
    while i < b.len() {
        let (size, j) = leb(b, i + 1)?;
        let end = j.checked_add(size as usize).filter(|&e| e <= b.len())?;
        secs.push((b[i], j..end));
        i = end;
    }
    let find = |id: u8| secs.iter().position(|(s, _)| *s == id);
    let (ei, ci) = (find(9)?, find(10)?);

    // The segments: an active one of function indices (flags 0, or 2 with
    // its table and elemkind 0) at `i32.const` or `global.get` becomes
    // passive (flags 1, elemkind 0) with the instructions that fill it;
    // a passive or declarative one of indices (1, 3) is kept as it is.
    let eb = &b[secs[ei].1.clone()];
    let (n, mut k) = leb(eb, 0)?;
    let mut elem = Vec::with_capacity(eb.len());
    enc(n, &mut elem);
    let mut init = Vec::new();
    let mut large = false;
    for seg in 0..n {
        let (flags, k2) = leb(eb, k)?;
        k = k2;
        match flags {
            0 | 2 => {
                let table = if flags == 2 {
                    let (t, k3) = leb(eb, k)?;
                    k = k3;
                    t
                } else {
                    0
                };
                // The offset expression, to its `end`.
                let off_start = k;
                match *eb.get(k)? {
                    0x41 => {
                        k += 1;
                        while *eb.get(k)? & 0x80 != 0 {
                            k += 1;
                        }
                        k += 1;
                    }
                    0x23 => k = leb(eb, k + 1)?.1,
                    _ => return None,
                }
                if *eb.get(k)? != 0x0b {
                    return None;
                }
                let offset = &eb[off_start..k];
                k += 1;
                if flags == 2 {
                    if *eb.get(k)? != 0x00 {
                        return None;
                    }
                    k += 1;
                }
                let items_start = k;
                let (cnt, mut k3) = leb(eb, k)?;
                for _ in 0..cnt {
                    k3 = leb(eb, k3)?.1;
                }
                if cnt > i32::MAX as u64 {
                    return None;
                }
                large |= cnt > min;
                elem.extend_from_slice(&[0x01, 0x00]);
                elem.extend_from_slice(&eb[items_start..k3]);
                k = k3;
                init.extend_from_slice(offset);
                init.extend_from_slice(&[0x41, 0x00, 0x41]);
                senc(cnt as i64, &mut init);
                init.extend_from_slice(&[0xfc, 0x0c]);
                enc(seg, &mut init);
                enc(table, &mut init);
                init.extend_from_slice(&[0xfc, 0x0d]);
                enc(seg, &mut init);
            }
            1 | 3 => {
                let from = k - leb_len(flags);
                if *eb.get(k)? != 0x00 {
                    return None;
                }
                let (cnt, mut k3) = leb(eb, k + 1)?;
                for _ in 0..cnt {
                    k3 = leb(eb, k3)?.1;
                }
                elem.extend_from_slice(&eb[from..k3]);
                k = k3;
            }
            _ => return None,
        }
    }
    if !large || k != eb.len() {
        return None;
    }
    fn leb_len(v: u64) -> usize {
        let mut n = 1;
        let mut v = v >> 7;
        while v != 0 {
            n += 1;
            v >>= 7;
        }
        n
    }

    // The defined functions' numbering starts after the imported ones.
    let mut nimp = 0u64;
    if let Some(ii) = find(2) {
        let ib = &b[secs[ii].1.clone()];
        let (m, mut q) = leb(ib, 0)?;
        for _ in 0..m {
            for _ in 0..2 {
                let (l, q2) = leb(ib, q)?;
                q = q2 + l as usize;
            }
            let kind = *ib.get(q)?;
            q += 1;
            match kind {
                0 => {
                    nimp += 1;
                    q = leb(ib, q)?.1;
                }
                1 | 2 => {
                    q += (kind == 1) as usize;
                    let (fl, q2) = leb(ib, q)?;
                    q = leb(ib, q2)?.1;
                    if fl & 1 != 0 {
                        q = leb(ib, q)?.1;
                    }
                }
                3 => q += 2,
                4 => {
                    q += 1;
                    q = leb(ib, q)?.1;
                }
                _ => return None,
            }
        }
    }

    let cb = &b[secs[ci].1.clone()];
    let (nc, mut q) = leb(cb, 0)?;
    let mut code = Vec::with_capacity(cb.len() + init.len() + 16);
    let mut new_sections: Vec<(u8, Vec<u8>)> = Vec::new();
    match find(8) {
        Some(si) => {
            let (start, _) = leb(&b[secs[si].1.clone()], 0)?;
            let start = start.checked_sub(nimp)?;
            if start >= nc {
                return None;
            }
            enc(nc, &mut code);
            for x in 0..nc {
                let (sz, q2) = leb(cb, q)?;
                let body = cb.get(q2..q2 + sz as usize)?;
                if x == start {
                    let (nl, mut r) = leb(body, 0)?;
                    for _ in 0..nl {
                        r = leb(body, r)?.1 + 1;
                    }
                    enc((body.len() + init.len()) as u64, &mut code);
                    code.extend_from_slice(&body[..r]);
                    code.extend_from_slice(&init);
                    code.extend_from_slice(&body[r..]);
                } else {
                    enc(sz, &mut code);
                    code.extend_from_slice(body);
                }
                q = q2 + sz as usize;
            }
        }
        None => {
            // A start function of its own: a `[] -> []` type (added when
            // the module has none, only among plain function types), a
            // function of it, its body, and the start section.
            let ti = find(1)?;
            let tb = &b[secs[ti].1.clone()];
            let (nt, mut t) = leb(tb, 0)?;
            let mut empty = None;
            for x in 0..nt {
                if *tb.get(t)? != 0x60 {
                    return None;
                }
                let (np, t2) = leb(tb, t + 1)?;
                let mut t3 = t2;
                for _ in 0..np {
                    if matches!(*tb.get(t3)?, 0x63 | 0x64) {
                        return None;
                    }
                    t3 += 1;
                }
                let (nr, t4) = leb(tb, t3)?;
                let mut t5 = t4;
                for _ in 0..nr {
                    if matches!(*tb.get(t5)?, 0x63 | 0x64) {
                        return None;
                    }
                    t5 += 1;
                }
                if np == 0 && nr == 0 && empty.is_none() {
                    empty = Some(x);
                }
                t = t5;
            }
            let ty = match empty {
                Some(x) => x,
                None => {
                    let mut types = Vec::with_capacity(tb.len() + 4);
                    enc(nt + 1, &mut types);
                    types.extend_from_slice(&tb[leb(tb, 0)?.1..]);
                    types.extend_from_slice(&[0x60, 0, 0]);
                    new_sections.push((1, types));
                    nt
                }
            };
            let fi = find(3)?;
            let fb = &b[secs[fi].1.clone()];
            let (nf, f0) = leb(fb, 0)?;
            if nf != nc {
                return None;
            }
            let mut funcs = Vec::with_capacity(fb.len() + 4);
            enc(nf + 1, &mut funcs);
            funcs.extend_from_slice(&fb[f0..]);
            enc(ty, &mut funcs);
            new_sections.push((3, funcs));
            enc(nc + 1, &mut code);
            code.extend_from_slice(&cb[q..]);
            enc((init.len() + 2) as u64, &mut code);
            code.push(0);
            code.extend_from_slice(&init);
            code.push(0x0b);
            let mut st = Vec::new();
            enc(nimp + nc, &mut st);
            new_sections.push((8, st));
        }
    }

    let mut out = b[..8].to_vec();
    let put = |id: u8, body: &[u8], out: &mut Vec<u8>| {
        out.push(id);
        enc(body.len() as u64, out);
        out.extend_from_slice(body);
    };
    let replaced = |id: u8| new_sections.iter().find(|(s, _)| *s == id).map(|(_, v)| v.clone());
    let mut start_put = find(8).is_some();
    for (kk, (id, r)) in secs.iter().enumerate() {
        // A new start section goes before the element section (ids 7, 8, 9
        // in that order; a custom section may sit anywhere).
        if !start_put && *id == 9 {
            if let Some(st) = replaced(8) {
                put(8, &st, &mut out);
            }
            start_put = true;
        }
        let swapped = if *id == 1 || *id == 3 { replaced(*id) } else { None };
        let body: &[u8] = if kk == ei {
            &elem
        } else if kk == ci {
            &code
        } else if let Some(v) = swapped.as_deref() {
            v
        } else {
            &b[r.clone()]
        };
        put(*id, body, &mut out);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use wasmtime::{Engine, Global, GlobalType, Instance, Module, Mutability, Ref, RefType, Store, Table, TableType, Val, ValType};

    fn enc(mut v: u64, o: &mut Vec<u8>) {
        loop {
            let c = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                o.push(c);
                return;
            }
            o.push(c | 0x80);
        }
    }

    /// `k` slots at `global.get env.tb` of an imported table, and a start
    /// function with a local.
    fn module(k: u64) -> Vec<u8> {
        let sec = |id: u8, body: Vec<u8>, o: &mut Vec<u8>| {
            o.push(id);
            enc(body.len() as u64, o);
            o.extend(body);
        };
        let mut o = b"\0asm\x01\0\0\0".to_vec();
        sec(1, vec![1, 0x60, 0, 0], &mut o);
        let mut imp = vec![2, 3, b'e', b'n', b'v', 2, b't', b'b', 3, 0x7f, 0, 3, b'e', b'n', b'v', 1, b't', 1, 0x70, 0];
        enc(k + 8, &mut imp);
        sec(2, imp, &mut o);
        sec(3, vec![2, 0, 0], &mut o);
        sec(8, vec![1], &mut o);
        let mut el = vec![1, 0, 0x23, 0, 0x0b];
        enc(k, &mut el);
        el.extend((0..k).map(|x| (x % 2) as u8));
        sec(9, el, &mut o);
        sec(10, vec![2, 2, 0, 0x0b, 4, 1, 1, 0x7f, 0x0b], &mut o);
        o
    }

    /// Two tables it defines and exports, `k` slots at the constant 3 of
    /// the first and one at 0 of the second, no start function, and no
    /// `[] -> []` type among its types: the image module's shape.
    fn image_like(k: u64) -> Vec<u8> {
        let sec = |id: u8, body: Vec<u8>, o: &mut Vec<u8>| {
            o.push(id);
            enc(body.len() as u64, o);
            o.extend(body);
        };
        let mut o = b"\0asm\x01\0\0\0".to_vec();
        sec(1, vec![1, 0x60, 1, 0x7f, 0], &mut o);
        sec(3, vec![1, 0], &mut o);
        let mut tables = vec![2, 0x70, 0];
        enc(k + 8, &mut tables);
        tables.extend_from_slice(&[0x70, 0, 4]);
        sec(4, tables, &mut o);
        sec(7, vec![2, 1, b'a', 1, 0, 1, b'b', 1, 1], &mut o);
        let mut el = vec![2, 0, 0x41, 3, 0x0b];
        enc(k, &mut el);
        el.extend((0..k).map(|_| 0u8));
        el.extend_from_slice(&[2, 1, 0x41, 0, 0x0b, 0, 1, 0]);
        sec(9, el, &mut o);
        sec(10, vec![1, 2, 0, 0x0b], &mut o);
        o
    }

    #[test]
    fn constant_offsets_without_a_start_function() {
        let k = super::MIN_SLOTS + 1;
        let wasm = super::passive_elems(&image_like(k), super::MIN_SLOTS).expect("rewritten");
        let engine = Engine::default();
        let m = Module::new(&engine, &wasm).unwrap();
        let mut store = Store::new(&engine, ());
        let inst = Instance::new(&mut store, &m, &[]).unwrap();
        let a = inst.get_table(&mut store, "a").unwrap();
        let b = inst.get_table(&mut store, "b").unwrap();
        let set = |s: &mut Store<()>, t: Table, i: u64| !t.get(&mut *s, i).unwrap().unwrap_func().is_none();
        assert!(!set(&mut store, a, 2));
        assert!(set(&mut store, a, 3));
        assert!(set(&mut store, a, 3 + k - 1));
        assert!(!set(&mut store, a, 3 + k));
        assert!(set(&mut store, b, 0));
        assert!(!set(&mut store, b, 1));
        // Small: left alone.
        assert!(super::passive_elems(&image_like(100), super::MIN_SLOTS).is_none());
    }

    #[test]
    fn small_left_alone() {
        assert!(super::passive_elems(&module(100), super::MIN_SLOTS).is_none());
    }

    #[test]
    fn passive_fills_the_same_slots() {
        let k = super::MIN_SLOTS + 1;
        let wasm = super::passive_elems(&module(k), super::MIN_SLOTS).expect("rewritten");
        let engine = Engine::default();
        let m = Module::new(&engine, &wasm).unwrap();
        let mut store = Store::new(&engine, ());
        let tb = Global::new(&mut store, GlobalType::new(ValType::I32, Mutability::Const), Val::I32(3)).unwrap();
        let t = Table::new(&mut store, TableType::new(RefType::FUNCREF, (k + 8) as u32, None), Ref::Func(None)).unwrap();
        Instance::new(&mut store, &m, &[tb.into(), t.into()]).unwrap();
        let set = |s: &mut Store<()>, i: u64| !t.get(&mut *s, i).unwrap().unwrap_func().is_none();
        assert!(!set(&mut store, 2));
        assert!(set(&mut store, 3));
        assert!(set(&mut store, 3 + k - 1));
        assert!(!set(&mut store, 3 + k));
    }
}
