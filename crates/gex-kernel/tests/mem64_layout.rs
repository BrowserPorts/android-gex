//! Integration tests for M64 layout placement (runs in its own test binary so
//! `gex_abi::set_mem_flavor(MemFlavor::M64)` does not affect M32 unit tests).

use gex_abi::MemFlavor;
use gex_kernel::mem::{flags, prot, MemoryMap};

#[test]
fn m64_layout_packs_cfi_and_fits_android_art_in_16g() {
    gex_abi::set_mem_flavor(MemFlavor::M64);
    let mut m = MemoryMap::new(0x0400_0000);

    // 1. Initial clean ranges cover `[HIGH_ARENA_FLOOR64, DISPATCH_DIR64)`.
    assert!(
        m.clean_ranges()
            .iter()
            .any(|&(a, b)| a <= gex_abi::HIGH_ARENA_FLOOR64 && b >= gex_abi::DISPATCH_DIR64),
        "clean_ranges missing [HIGH_ARENA_FLOOR64, DISPATCH_DIR64): {:?}",
        m.clean_ranges()
    );

    // 2. Scudo 8.25 GiB PROT_NONE reservation succeeds in `[4 GiB, DISPATCH_DIR64)`.
    let scudo = m.mmap(0, 0x2_1000_0000, prot::NONE, 0, "scudo:primary_reserve").unwrap();
    if gex_abi::HIGH_ARENA_DOWN64 {
        assert!(scudo >= gex_abi::IMAGE_ZONE64 && scudo + 0x2_1000_0000 <= gex_abi::DISPATCH_DIR64);
    }

    // 3. Bionic 2 GiB CFI shadow PROT_NONE packs into `[2 GiB, 4 GiB)` on AArch64 16 GiB.
    let cfi = m.mmap(0, 0x8000_0000, prot::NONE, 0, "cfi shadow").unwrap();
    if gex_abi::HIGH_ARENA_DOWN64 {
        assert_eq!(cfi, gex_abi::HIGH_ARENA_FLOOR64);
        assert_eq!(cfi + 0x8000_0000, gex_abi::IMAGE_ZONE64);
    }

    // 4. ART boot image hint at 0x7000_0000 is honored at its exact address.
    let boot_art = m.mmap(0x7000_0000, 0x0400_0000, prot::READ, 0, "boot.art").unwrap();
    assert_eq!(boot_art, 0x7000_0000);

    // 5. ART sentinel page at 0xebad_6000 (inside CFI in [2 GiB, 4 GiB)) fails
    //    MAP_FIXED_NOREPLACE with EEXIST, and falls back below 2 GiB when hinted.
    if gex_abi::HIGH_ARENA_DOWN64 {
        assert!(m.mmap(0xebad_6000, 0x1000, prot::NONE, flags::FIXED_NOREPLACE, "sentinel").is_err());
        let sentinel = m.mmap(0xebad_6000, 0x1000, prot::NONE, 0, "sentinel").unwrap();
        assert!(sentinel < gex_abi::HIGH_ARENA_FLOOR64);
    }

    // 6. Libs + jars + from-space (~512 MiB), then ART LinearAlloc (2 GiB -> trimmed to 1 GiB)
    //    and linear-alloc shadow map (2 GiB -> trimmed to 1 GiB) all fit in `[4 GiB, DISPATCH_DIR64)`
    //    and NEVER enter `[HIGH_TABLES_END, LIMIT64)`.
    let libs = m.mmap(0, 0x2000_0000, prot::READ, 0, "libs+jars").unwrap();
    let la_raw = m.mmap(0, 0x7fff_f000, prot::READ | prot::WRITE, 0, "LinearAlloc").unwrap();
    let la_aligned = (la_raw + 0x3fff_ffff) & !0x3fff_ffff;
    if la_aligned > la_raw {
        m.unmap(la_raw, la_aligned - la_raw).unwrap();
    }
    let la_end = la_aligned + 0x4000_0000;
    let raw_end = la_raw + 0x7fff_f000;
    if raw_end > la_end {
        m.unmap(la_end, raw_end - la_end).unwrap();
    }
    let shadow_raw = m.mmap(0, 0x7fff_f000, prot::NONE, 0, "linear-alloc shadow").unwrap();
    if gex_abi::HIGH_ARENA_DOWN64 {
        for a in [libs, la_raw, shadow_raw] {
            assert!(a < gex_abi::DISPATCH_DIR64, "mapping {a:#x} entered 11 MiB slice above DISPATCH_DIR64");
        }
    }

    // 7. Exec (`renew`) preserves clean ranges within `[HIGH_ARENA_FLOOR64, DISPATCH_DIR64)`.
    m.renew(0x0400_0000);
    assert!(
        !m.clean_ranges().is_empty(),
        "renew dropped all clean ranges in M64"
    );
}
