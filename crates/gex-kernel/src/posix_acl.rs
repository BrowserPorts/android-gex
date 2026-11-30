//! POSIX access control lists, as Linux's VFS keeps them above the
//! filesystems that have them (`fs/posix_acl.c` at android17-6.18): the
//! `system.posix_acl_access` and `system.posix_acl_default` attributes'
//! form, what makes one valid, the mode an access list stands for, the
//! lists a new file takes from its directory's default one, `chmod`'s
//! rewriting of an access list, and the permission an access list grants.
//!
//! A filesystem says whether it keeps them ([`crate::vfs::FileSystem::posix_acl`]);
//! the attributes are stored by it under their own names.

use crate::errno::Errno;

pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";

/// `POSIX_ACL_XATTR_VERSION`.
const VERSION: u32 = 2;

pub const USER_OBJ: u16 = 0x01;
pub const USER: u16 = 0x02;
pub const GROUP_OBJ: u16 = 0x04;
pub const GROUP: u16 = 0x08;
pub const MASK: u16 = 0x10;
pub const OTHER: u16 = 0x20;

/// `ACL_UNDEFINED_ID`, the id of an entry that names no one.
const UNDEFINED_ID: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub tag: u16,
    pub perm: u16,
    pub id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl(pub Vec<Entry>);

/// Whether `name` is one of the two ACL attributes.
pub fn is_acl_name(name: &str) -> bool {
    name == ACCESS || name == DEFAULT
}

impl Acl {
    /// `posix_acl_from_xattr`: `None` for a header with no entries; EINVAL
    /// for a short or ragged value or an unknown tag, EOPNOTSUPP for another
    /// version.
    pub fn from_xattr(b: &[u8]) -> Result<Option<Acl>, Errno> {
        if b.len() < 4 {
            return Err(Errno::EINVAL);
        }
        if u32::from_le_bytes(b[..4].try_into().unwrap()) != VERSION {
            return Err(Errno::EOPNOTSUPP);
        }
        let rest = &b[4..];
        if rest.len() % 8 != 0 {
            return Err(Errno::EINVAL);
        }
        if rest.is_empty() {
            return Ok(None);
        }
        let mut v = Vec::with_capacity(rest.len() / 8);
        for e in rest.chunks_exact(8) {
            let tag = u16::from_le_bytes([e[0], e[1]]);
            let perm = u16::from_le_bytes([e[2], e[3]]);
            let raw = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
            let id = match tag {
                USER_OBJ | GROUP_OBJ | MASK | OTHER => UNDEFINED_ID,
                // `make_kuid` of the id as given: (uid_t)-1 is no one.
                USER | GROUP if raw == UNDEFINED_ID => return Err(Errno::EINVAL),
                USER | GROUP => raw,
                _ => return Err(Errno::EINVAL),
            };
            v.push(Entry { tag, perm, id });
        }
        Ok(Some(Acl(v)))
    }

    /// `posix_acl_to_xattr`: the ids of the entries that name no one as
    /// `ACL_UNDEFINED_ID`.
    pub fn to_xattr(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.0.len() * 8);
        out.extend_from_slice(&VERSION.to_le_bytes());
        for e in &self.0 {
            out.extend_from_slice(&e.tag.to_le_bytes());
            out.extend_from_slice(&e.perm.to_le_bytes());
            let id = if matches!(e.tag, USER | GROUP) { e.id } else { UNDEFINED_ID };
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    /// `posix_acl_valid`: the entries in their order, the named ones
    /// needing a mask, no permission but read, write and execute.
    pub fn valid(&self) -> Result<(), Errno> {
        #[derive(PartialEq)]
        enum S {
            UserObj,
            User,
            Group,
            Other,
            Done,
        }
        let mut state = S::UserObj;
        let mut needs_mask = false;
        for e in &self.0 {
            if e.perm & !7 != 0 {
                return Err(Errno::EINVAL);
            }
            match e.tag {
                USER_OBJ if state == S::UserObj => state = S::User,
                USER if state == S::User => needs_mask = true,
                GROUP_OBJ if state == S::User => state = S::Group,
                GROUP if state == S::Group => needs_mask = true,
                MASK if state == S::Group => state = S::Other,
                OTHER if state == S::Other || (state == S::Group && !needs_mask) => state = S::Done,
                _ => return Err(Errno::EINVAL),
            }
        }
        if state == S::Done { Ok(()) } else { Err(Errno::EINVAL) }
    }

    /// `posix_acl_equiv_mode`: the permission bits the list stands for in
    /// `mode`, and whether it says more than they can.
    pub fn equiv_mode(&self, mode: u32) -> (u32, bool) {
        let mut m = 0u32;
        let mut not_equiv = false;
        for e in &self.0 {
            let p = (e.perm & 7) as u32;
            match e.tag {
                USER_OBJ => m |= p << 6,
                GROUP_OBJ => m |= p << 3,
                OTHER => m |= p,
                MASK => {
                    m = (m & !0o070) | p << 3;
                    not_equiv = true;
                }
                _ => not_equiv = true,
            }
        }
        ((mode & !0o777) | m, not_equiv)
    }

    /// `posix_acl_create_masq`: this (a directory's default list) held to
    /// the mode a file is made with, and the mode held to it.
    pub fn create_masq(&mut self, mode: u32) -> (u32, bool) {
        let mut m = mode;
        let mut not_equiv = false;
        let (mut group_obj, mut mask_obj) = (None, None);
        for (i, e) in self.0.iter_mut().enumerate() {
            match e.tag {
                USER_OBJ => {
                    e.perm &= ((m >> 6) & 7) as u16;
                    m &= ((e.perm as u32) << 6) | !0o700;
                }
                USER | GROUP => not_equiv = true,
                GROUP_OBJ => group_obj = Some(i),
                OTHER => {
                    e.perm &= (m & 7) as u16;
                    m &= e.perm as u32 | !0o007;
                }
                MASK => {
                    mask_obj = Some(i);
                    not_equiv = true;
                }
                _ => {}
            }
        }
        if let Some(i) = mask_obj.or(group_obj) {
            let e = &mut self.0[i];
            e.perm &= ((m >> 3) & 7) as u16;
            m &= ((e.perm as u32) << 3) | !0o070;
        }
        ((mode & !0o777) | (m & 0o777), not_equiv)
    }

    /// `__posix_acl_chmod`: the owner's, the mask's (or the group's, with
    /// no mask) and the others' entries made the new mode's.
    pub fn chmod(&mut self, mode: u32) {
        let (mut group_obj, mut mask_obj) = (None, None);
        for (i, e) in self.0.iter_mut().enumerate() {
            match e.tag {
                USER_OBJ => e.perm = ((mode >> 6) & 7) as u16,
                GROUP_OBJ => group_obj = Some(i),
                MASK => mask_obj = Some(i),
                OTHER => e.perm = (mode & 7) as u16,
                _ => {}
            }
        }
        if let Some(i) = mask_obj.or(group_obj) {
            self.0[i].perm = ((mode >> 3) & 7) as u16;
        }
    }

    /// `posix_acl_permission`: whether the list grants `want` (read 4,
    /// write 2, execute 1) to `uid` in `groups` (its group and the
    /// supplementary ones) on a file `owner` and `group` own.
    pub fn permits(&self, uid: u32, in_group: &dyn Fn(u32) -> bool, owner: u32, group: u32, want: u32) -> bool {
        let want = (want & 7) as u16;
        let mut found = false;
        let entries = &self.0;
        let masked = |i: usize| -> bool {
            let e = entries[i];
            match entries[i + 1..].iter().find(|m| m.tag == MASK) {
                Some(m) => e.perm & m.perm & want == want,
                None => e.perm & want == want,
            }
        };
        for (i, e) in entries.iter().enumerate() {
            match e.tag {
                USER_OBJ if owner == uid => return e.perm & want == want,
                USER if e.id == uid => return masked(i),
                GROUP_OBJ if in_group(group) => {
                    found = true;
                    if e.perm & want == want {
                        return masked(i);
                    }
                }
                GROUP if in_group(e.id) => {
                    found = true;
                    if e.perm & want == want {
                        return masked(i);
                    }
                }
                OTHER => return !found && e.perm & want == want,
                _ => {}
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(tag: u16, perm: u16, id: u32) -> Entry {
        Entry { tag, perm, id }
    }

    /// vold's default list on /data/media/0: 02770, media_rw (1023), and
    /// media_rw again as a named group.
    fn vold_default() -> Acl {
        Acl(vec![e(USER_OBJ, 7, UNDEFINED_ID), e(GROUP_OBJ, 7, UNDEFINED_ID), e(GROUP, 7, 1023), e(MASK, 7, UNDEFINED_ID), e(OTHER, 0, UNDEFINED_ID)])
    }

    #[test]
    fn a_list_goes_through_its_attribute_form() {
        let a = vold_default();
        let b = a.to_xattr();
        assert_eq!(b.len(), 4 + 5 * 8);
        assert_eq!(Acl::from_xattr(&b).unwrap(), Some(a));
        assert_eq!(Acl::from_xattr(&VERSION.to_le_bytes()).unwrap(), None);
        assert_eq!(Acl::from_xattr(&[2, 0, 0]), Err(Errno::EINVAL));
        assert_eq!(Acl::from_xattr(&[1, 0, 0, 0]), Err(Errno::EOPNOTSUPP));
        assert_eq!(Acl::from_xattr(&[2, 0, 0, 0, 1, 0]), Err(Errno::EINVAL));
    }

    #[test]
    fn validity_is_the_order_and_the_mask() {
        assert_eq!(vold_default().valid(), Ok(()));
        let mode_only = Acl(vec![e(USER_OBJ, 6, 0), e(GROUP_OBJ, 4, 0), e(OTHER, 4, 0)]);
        assert_eq!(mode_only.valid(), Ok(()));
        // A named group with no mask; entries out of order; a stray bit.
        assert_eq!(Acl(vec![e(USER_OBJ, 7, 0), e(GROUP_OBJ, 7, 0), e(GROUP, 7, 5), e(OTHER, 0, 0)]).valid(), Err(Errno::EINVAL));
        assert_eq!(Acl(vec![e(GROUP_OBJ, 7, 0), e(USER_OBJ, 7, 0), e(OTHER, 0, 0)]).valid(), Err(Errno::EINVAL));
        assert_eq!(Acl(vec![e(USER_OBJ, 8, 0), e(GROUP_OBJ, 7, 0), e(OTHER, 0, 0)]).valid(), Err(Errno::EINVAL));
        assert_eq!(Acl(vec![e(USER_OBJ, 7, 0), e(GROUP_OBJ, 7, 0)]).valid(), Err(Errno::EINVAL));
    }

    #[test]
    fn a_new_file_takes_its_directorys_default_held_to_its_mode() {
        // A file made 0666 under vold's list: the named group stays, the
        // mask is held to the group bits the mode asks, others get none.
        let mut a = vold_default();
        let (mode, not_equiv) = a.create_masq(0o100666);
        assert_eq!(mode, 0o100660);
        assert!(not_equiv);
        assert_eq!(a.0[3], e(MASK, 6, UNDEFINED_ID));
        assert_eq!(a.0[0], e(USER_OBJ, 6, UNDEFINED_ID));
        // A list that is the mode alone needs nothing stored.
        let mut plain = Acl(vec![e(USER_OBJ, 7, 0), e(GROUP_OBJ, 5, 0), e(OTHER, 5, 0)]);
        assert_eq!(plain.create_masq(0o40777), (0o40755, false));
    }

    #[test]
    fn the_mode_a_list_stands_for() {
        assert_eq!(vold_default().equiv_mode(0o42770), (0o42770, true));
        assert_eq!(Acl(vec![e(USER_OBJ, 6, 0), e(GROUP_OBJ, 4, 0), e(OTHER, 0, 0)]).equiv_mode(0o100777), (0o100640, false));
        let mut a = vold_default();
        a.chmod(0o750);
        assert_eq!(a.equiv_mode(0), (0o750, true));
        assert_eq!(a.0[1], e(GROUP_OBJ, 7, UNDEFINED_ID));
    }

    #[test]
    fn permission_is_the_entry_that_names_the_caller_held_to_the_mask() {
        let mut a = vold_default();
        a.0[3].perm = 5;
        let in_media = |g: u32| g == 1023;
        let nowhere = |_g: u32| false;
        // The owner: its own entry, no mask.
        assert!(a.permits(1023, &nowhere, 1023, 1023, 7));
        // Another uid in media_rw: the named group's rwx, masked to r-x.
        assert!(a.permits(10050, &in_media, 1023, 1023, 5));
        assert!(!a.permits(10050, &in_media, 1023, 1023, 2));
        // Anyone else: others' nothing.
        assert!(!a.permits(10050, &nowhere, 1023, 1023, 4));
    }
}
