//! The kernel's network state a snapshot carries beside its processes: what
//! is the machine's, not any process's (devices, routes, policy rules,
//! iptables' tables and quotas, the network sysctls), and the few settings
//! of `/proc/sys` that are kept the same way.
//!
//! Not carried yet, and refused: queueing disciplines and filters (tc).

use crate::snap::{Refused, R, W};

const SNAP_NETDEV: u32 = 0x4e45_5401;
const SNAP_ROUTES: u32 = 0x4e45_5402;
const SNAP_RULES: u32 = 0x4e45_5403;
const SNAP_XTABLES: u32 = 0x4e45_5404;
const SNAP_NETCONF: u32 = 0x4e45_5405;
const SNAP_SYSCTL: u32 = 0x4e45_5406;

/// Everything above, as sections.
pub fn snap(w: &mut W) -> Result<(), Refused> {
    if !crate::tc::is_empty() {
        return Err(Refused::new("a device's queueing discipline or filter (tc)"));
    }
    w.section(SNAP_NETDEV, 1, |w| {
        crate::netdev::snap(w);
        Ok(())
    })?;
    w.section(SNAP_ROUTES, 1, |w| {
        crate::routes::snap(w);
        Ok(())
    })?;
    w.section(SNAP_RULES, 1, |w| {
        crate::fibrules::snap(w);
        Ok(())
    })?;
    w.section(SNAP_XTABLES, 1, |w| {
        crate::xtables::snap(w);
        Ok(())
    })?;
    w.section(SNAP_NETCONF, 1, |w| {
        crate::netconf::snap(w);
        Ok(())
    })?;
    w.section(SNAP_SYSCTL, 1, |w| {
        use crate::vfs::procfs::{bpf_sysctl::Which, mmap_rnd_bits, overcommit};
        for n in crate::netlink::sysctl::NAMES {
            w.u32(crate::netlink::sysctl::get(n).unwrap_or(0));
        }
        w.u32(mmap_rnd_bits::get());
        w.u32(overcommit::get());
        for which in [Which::UnprivDisabled, Which::JitKallsyms, Which::KptrRestrict] {
            w.u32(which.get());
        }
        Ok(())
    })
}

/// What [`snap`] wrote, in place of this kernel's own.
pub fn unsnap(r: &mut R<'_>) -> Result<(), Refused> {
    crate::netdev::unsnap(&mut r.expect(SNAP_NETDEV, 1, "network devices")?)?;
    crate::routes::unsnap(&mut r.expect(SNAP_ROUTES, 1, "routes")?)?;
    crate::fibrules::unsnap(&mut r.expect(SNAP_RULES, 1, "policy rules")?)?;
    crate::xtables::unsnap(&mut r.expect(SNAP_XTABLES, 1, "iptables")?)?;
    crate::netconf::unsnap(&mut r.expect(SNAP_NETCONF, 1, "network sysctls")?)?;
    let mut s = r.expect(SNAP_SYSCTL, 1, "sysctls")?;
    use crate::vfs::procfs::{bpf_sysctl::Which, mmap_rnd_bits, overcommit};
    let bad = |what: &str, e: crate::errno::Errno| Refused::new(format!("{what}: {e:?}"));
    for n in crate::netlink::sysctl::NAMES {
        crate::netlink::sysctl::set(n, s.u32()?).map_err(|e| bad(n, e))?;
    }
    mmap_rnd_bits::set(s.u32()? as i64).map_err(|e| bad("mmap_rnd_bits", e))?;
    overcommit::set(s.u32()? as i64).map_err(|e| bad("overcommit_memory", e))?;
    for which in [Which::UnprivDisabled, Which::JitKallsyms, Which::KptrRestrict] {
        let v = s.u32()?;
        if v != which.get() {
            which.set(v as i64).map_err(|e| bad("a BPF sysctl", e))?;
        }
    }
    Ok(())
}
