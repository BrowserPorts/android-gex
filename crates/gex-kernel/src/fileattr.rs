//! A file's inode flags and project id, as Linux's VFS gives them to
//! `FS_IOC_GETFLAGS`/`SETFLAGS` and `FS_IOC_FSGETXATTR`/`FSSETXATTR`
//! (`fs/file_attr.c`, `vfs_fileattr_get`/`_set`) on ext4, the filesystem a
//! host tree stands for as a device's `/data` (`fs/ext4/ioctl.c` at
//! android17-6.18): which flags are seen and which may be changed, who may
//! change them, the `xflags` they map to, and what a new file takes from
//! its directory. Kept by the filesystem ([`crate::vfs::FileSystem::fileattr_get`]);
//! the flags are kept, not acted on (an immutable file can still be
//! written here, which is said once).

pub const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
pub const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
pub const FS_IOC32_GETFLAGS: u64 = 0x8004_6601;
pub const FS_IOC32_SETFLAGS: u64 = 0x4004_6602;
pub const FS_IOC_FSGETXATTR: u64 = 0x801c_581f;
pub const FS_IOC_FSSETXATTR: u64 = 0x401c_5820;

pub const IMMUTABLE: u32 = 0x10;
pub const APPEND: u32 = 0x20;
pub const SYNC: u32 = 0x08;
pub const NODUMP: u32 = 0x40;
pub const NOATIME: u32 = 0x80;
pub const DAX: u32 = 0x0200_0000;
pub const PROJINHERIT: u32 = 0x2000_0000;
pub const CASEFOLD: u32 = 0x4000_0000;
pub const VERITY: u32 = 0x0010_0000;

/// `EXT4_FL_USER_MODIFIABLE`.
pub const MODIFIABLE: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004 | SYNC | IMMUTABLE | APPEND | NODUMP | NOATIME | 0x4000 | 0x8000 | 0x0001_0000 | 0x0002_0000 | 0x0008_0000 | 0x0040_0000 | DAX | PROJINHERIT | CASEFOLD;
/// `EXT4_FL_USER_VISIBLE`.
pub const VISIBLE: u32 = MODIFIABLE | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | VERITY | 0x1000_0000;
/// `EXT4_FL_INHERITED`: what a new file takes from its directory.
pub const INHERITED: u32 = 0x1 | 0x2 | 0x4 | SYNC | NODUMP | NOATIME | 0x400 | 0x4000 | 0x8000 | 0x0001_0000 | PROJINHERIT | CASEFOLD | DAX;
/// `EXT4_REG_FLMASK`: the flags a regular file keeps of those it takes
/// (the directory ones, `DIRSYNC`, `TOPDIR`, `CASEFOLD`, `PROJINHERIT`,
/// are a directory's alone).
pub const REG_KEEP: u32 = !(0x0001_0000 | 0x0002_0000 | CASEFOLD | PROJINHERIT);

/// The `xflags` the flags stand for (`fileattr_fill_flags`).
pub fn xflags_of(flags: u32) -> u32 {
    let mut x = 0;
    for (f, xf) in [(IMMUTABLE, 0x8), (APPEND, 0x10), (SYNC, 0x20), (NOATIME, 0x40), (NODUMP, 0x80), (DAX, 0x8000), (PROJINHERIT, 0x200)] {
        if flags & f != 0 {
            x |= xf;
        }
    }
    x
}

/// The flags `xflags` set, over the flags kept (`fileattr_fill_xflags`:
/// the five common ones and the project and DAX ones come from it, the
/// rest stay).
pub fn flags_of_xflags(old: u32, xflags: u32) -> u32 {
    let mut f = old & !(IMMUTABLE | APPEND | SYNC | NOATIME | NODUMP | DAX | PROJINHERIT);
    for (fl, xf) in [(IMMUTABLE, 0x8), (APPEND, 0x10), (SYNC, 0x20), (NOATIME, 0x40), (NODUMP, 0x80), (DAX, 0x8000), (PROJINHERIT, 0x200)] {
        if xflags & xf != 0 {
            f |= fl;
        }
    }
    f
}

/// A new file's flags and project id from its directory's (`ext4_new_inode`):
/// the inherited flags, less a directory's own for a file; the project id
/// with `PROJINHERIT`, else the default 0.
pub fn inherit(parent: (u32, u32), dir: bool) -> (u32, u32) {
    let mut f = parent.0 & INHERITED;
    if !dir {
        f &= REG_KEEP;
    }
    let projid = if parent.0 & PROJINHERIT != 0 { parent.1 } else { 0 };
    (f, projid)
}

/// What a flags attribute holds: the flags and the project id, little
/// endian.
pub fn encode(v: (u32, u32)) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&v.0.to_le_bytes());
    b[4..].copy_from_slice(&v.1.to_le_bytes());
    b
}

pub fn decode(b: &[u8]) -> (u32, u32) {
    if b.len() < 8 {
        return (0, 0);
    }
    (u32::from_le_bytes(b[..4].try_into().unwrap()), u32::from_le_bytes(b[4..8].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_are_ext4s() {
        assert_eq!(MODIFIABLE, 0x624b_c0ff);
        assert_eq!(VISIBLE, 0x725b_dfff);
        assert_eq!(INHERITED, 0x6201_c4cf);
    }

    #[test]
    fn xflags_go_both_ways_and_a_new_file_takes_what_it_inherits() {
        let f = PROJINHERIT | NODUMP | CASEFOLD;
        assert_eq!(xflags_of(f), 0x280);
        assert_eq!(flags_of_xflags(f, 0x200), PROJINHERIT | CASEFOLD);
        // vold's app directory: project inheritance and an id; a file in
        // it takes the id, a directory the flag too.
        assert_eq!(inherit((PROJINHERIT | NODUMP, 1077), true), (PROJINHERIT | NODUMP, 1077));
        assert_eq!(inherit((PROJINHERIT | NODUMP, 1077), false), (NODUMP, 1077));
        assert_eq!(inherit((NODUMP, 1077), false), (NODUMP, 0));
        assert_eq!(decode(&encode((5, 9))), (5, 9));
    }
}
