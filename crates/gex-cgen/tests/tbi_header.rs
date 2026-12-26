//! Verify AArch64 TBI pointer-tag masking in generated `gex_abi.h` headers
//! across both `M64` and `M32` flavours, with null guard both off and on,
//! while keeping x86 headers completely free of `GEX_TBI`.

use gex_cgen::header::header;

#[test]
fn tbi_header_matches_arch_and_null_guard() {
    let tbi = gex_emit::tier1::tbi();
    for m64 in [false, true] {
        gex_abi::set_mem_flavor(if m64 { gex_abi::MemFlavor::M64 } else { gex_abi::MemFlavor::M32 });
        for ng in [false, true] {
            gex_abi::set_null_guard(ng);
            let h = header();
            if tbi {
                assert!(h.contains("#define GEX_TBI(a) ((uint64_t)(a) & 0xffffffffffffffull)"), "missing GEX_TBI for m64={m64} ng={ng}");
                if m64 {
                    assert!(h.contains("#define GEX_P(a) ((char *)(uintptr_t)GEX_TBI(a))"));
                    assert!(h.contains("return GEX_TBI(a);"));
                    assert!(h.contains("return (char *)(uintptr_t)GEX_TBI(base + off);"));
                    if ng {
                        assert!(h.contains("uint64_t b = GEX_TBI(a - GEX_NULL_GUARD);"));
                    }
                } else {
                    assert!(h.contains("GEX_INLINE uint32_t gex_g(uint64_t a) {\n    a = GEX_TBI(a);"));
                    assert!(h.contains("GEX_INLINE char *gex_gb(uint64_t a) {\n    a = GEX_TBI(a);"));
                }
            } else {
                assert!(!h.contains("GEX_TBI"), "x86 header must not emit GEX_TBI (m64={m64} ng={ng})");
            }
        }
    }
    gex_abi::set_null_guard(false);
    gex_abi::set_mem_flavor(gex_abi::MemFlavor::M32);
}
