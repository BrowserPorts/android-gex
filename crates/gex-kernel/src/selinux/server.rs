//! The security server: the policy that is loaded, the SIDs it has given
//! out, and its booleans (security/selinux/ss/services.c and sidtab.c).
//!
//! A SID is the number the kernel keeps for a context. The first 27 are
//! the kernel's own, named, which a policy gives contexts to; the rest are
//! given out as contexts are met. Before any policy is loaded the named
//! ones stand for their names and everything is allowed.
//!
//! Its tests are what Linux 7.0 was seen to show, before a policy, with
//! one, and with another in its place (`initial_contexts`, a process's
//! `attr/current`, the status page's words), and the answers a kernel
//! gave through selinuxfs with a policy loaded. What it does for a
//! context that finds its names again in a later policy, and for one a
//! policy has the names for but does not allow, is the reference's as
//! read, not yet as seen.

use crate::selinux::policy::{av, Context, Decision, OContext, Policy, POLICY_CAPABILITIES, VERSION_MAX};
use std::collections::HashMap;

/// `SECINITSID_NUM`: the last of the kernel's own SIDs.
pub const INITIAL_SIDS: u32 = 27;
pub const SID_KERNEL: u32 = 1;
pub const SID_UNLABELED: u32 = 3;
pub const SID_INIT: u32 = 7;

/// The kernel's SIDs by name (include/initial_sid_to_string.h): the ones
/// with no name are no longer used.
pub const INITIAL_SID_NAMES: [Option<&str>; 28] = [
    None, Some("kernel"), Some("security"), Some("unlabeled"), None, Some("file"), None, Some("init"), Some("any_socket"), Some("port"),
    Some("netif"), Some("netmsg"), Some("node"), None, None, None, None, None, None, None, None, None, None, None, None, None, None, Some("devnull"),
];

/// `POLICYDB_CAP_USERSPACE_INITIAL_CONTEXT`: the policy gives the init
/// SID a context of its own.
const CAP_USERSPACE_INITIAL_CONTEXT: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// `EINVAL`: no such SID, or text that is no context.
    Invalid,
    /// `EACCES`: a context the policy does not allow, and it is enforced.
    Denied,
    /// `EPERM`: a change of label the policy's validatetrans rules refuse.
    NotPermitted,
}

/// What a SID stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Context(Context),
    /// A context of an earlier policy that the one loaded has no words
    /// for, kept as it was written: it is treated as unlabeled.
    Unmapped(String),
}

struct Loaded {
    /// The policy as it was written to `load` (for a snapshot).
    raw: Vec<u8>,
    policy: Policy,
    bools: Vec<bool>,
    /// What each boolean becomes at the next commit: what it is, until
    /// `booleans/<name>` is written.
    pending: Vec<bool>,
    initial: Vec<Option<Entry>>,
    /// SID 28 and on, in the order given out (sparse in Workers that cache
    /// globally interned SIDs on demand).
    others: Vec<Option<Entry>>,
    by_context: HashMap<Context, u32>,
}

#[derive(Default)]
pub struct Server {
    loaded: Option<Loaded>,
    enforcing: bool,
    /// How many policies have been loaded (`latest_granting`).
    pub seqno: u32,
    /// How many times the status page has been written anew.
    changes: u32,
}

impl Loaded {
    fn entry(&self, sid: u32) -> Option<&Entry> {
        if sid <= INITIAL_SIDS {
            self.initial.get(sid as usize)?.as_ref()
        } else {
            self.others.get((sid - INITIAL_SIDS - 1) as usize)?.as_ref()
        }
    }

    fn set_remote_entry(&mut self, sid: u32, entry: Entry) {
        if sid <= INITIAL_SIDS {
            return;
        }
        let idx = (sid - INITIAL_SIDS - 1) as usize;
        if self.others.len() <= idx {
            self.others.resize(idx + 1, None);
        }
        if let Entry::Context(ref c) = entry {
            self.by_context.entry(c.clone()).or_insert(sid);
        }
        self.others[idx] = Some(entry);
    }

    /// The context a SID has for a decision: an unmapped one is unlabeled
    /// (`sidtab_search`).
    fn context(&self, sid: u32) -> Option<Context> {
        if let Some(e) = self.entry(sid) {
            return match e {
                Entry::Context(c) => Some(c.clone()),
                Entry::Unmapped(_) => match self.entry(SID_UNLABELED)? {
                    Entry::Context(c) => Some(c.clone()),
                    Entry::Unmapped(_) => None,
                },
            };
        }
        if sid > INITIAL_SIDS {
            if let Some(text) = crate::selinux::remote_lookup(sid, false) {
                return self.policy.context_from_str(&text);
            }
        }
        None
    }

    /// The SID of a context, given one if it has none
    /// (`sidtab_context_to_sid`).
    fn sid_of(&mut self, c: Context) -> u32 {
        if let Some(&sid) = self.by_context.get(&c) {
            return sid;
        }
        if let Some(sid) = crate::selinux::remote_intern(&self.policy.context_string(&c), false) {
            self.set_remote_entry(sid, Entry::Context(c));
            return sid;
        }
        self.others.push(Some(Entry::Context(c.clone())));
        let sid = INITIAL_SIDS + self.others.len() as u32;
        self.by_context.insert(c, sid);
        sid
    }
}

impl Server {
    /// The server as a snapshot keeps it: the policy as it was loaded, its
    /// booleans (as they are and as they will be at the next commit), every
    /// SID given out past the kernel's, in order, by its context's text
    /// (the numbers processes and files hold are those again), whether it
    /// enforces, and its counts.
    pub fn snap(&self, w: &mut crate::snap::W) {
        w.bool(self.loaded.is_some());
        if let Some(l) = &self.loaded {
            w.bytes(&l.raw);
            for v in [&l.bools, &l.pending] {
                w.len_of(v.len());
                for &b in v.iter() {
                    w.bool(b);
                }
            }
            w.len_of(l.others.len());
            for e in &l.others {
                match e {
                    Some(Entry::Context(c)) => {
                        w.bool(true);
                        w.str(&l.policy.context_string(c));
                    }
                    Some(Entry::Unmapped(t)) => {
                        w.bool(false);
                        w.str(t);
                    }
                    None => {
                        w.bool(false);
                        w.str("");
                    }
                }
            }
        }
        w.bool(self.enforcing);
        w.u32(self.seqno);
        w.u32(self.changes);
    }

    /// The server as [`Self::snap`] wrote it, in place of this one.
    pub fn unsnap(&mut self, r: &mut crate::snap::R<'_>) -> Result<(), crate::snap::Refused> {
        use crate::snap::Refused;
        let mut fresh = Server::default();
        if r.bool()? {
            fresh.load(r.bytes()?).map_err(|_| Refused::new("the snapshot's SELinux policy does not load"))?;
            let l = fresh.loaded.as_mut().unwrap();
            for v in [&mut l.bools, &mut l.pending] {
                let n = r.len_of()?;
                if n != v.len() {
                    return Err(Refused::new("the snapshot's SELinux booleans are not its policy's"));
                }
                for b in v.iter_mut() {
                    *b = r.bool()?;
                }
            }
            let n = r.len_of()?;
            for i in 0..n {
                let mapped = r.bool()?;
                let text = r.str()?;
                let e = if !mapped && text.is_empty() {
                    None
                } else {
                    Some(match mapped.then(|| l.policy.context_from_str(text)).flatten() {
                        Some(c) => {
                            l.by_context.entry(c.clone()).or_insert(INITIAL_SIDS + 1 + i as u32);
                            Entry::Context(c)
                        }
                        None => Entry::Unmapped(text.to_string()),
                    })
                };
                l.others.push(e);
            }
        }
        fresh.enforcing = r.bool()?;
        fresh.seqno = r.u32()?;
        fresh.changes = r.u32()?;
        *self = fresh;
        Ok(())
    }

    /// Apply a Worker's snapshot onto the authoritative global server:
    /// when the loaded policy binary is unchanged (enforce/boolean commit,
    /// not a fresh policy load), keep all globally interned SIDs intact.
    pub fn apply_remote_snapshot(&mut self, fresh: Server) -> bool {
        if let (Some(cur), Some(new)) = (&mut self.loaded, &fresh.loaded) {
            if cur.raw == new.raw && cur.bools.len() == new.bools.len() && cur.pending.len() == new.pending.len() {
                cur.bools.clone_from(&new.bools);
                cur.pending.clone_from(&new.pending);
                self.enforcing = fresh.enforcing;
                self.seqno = fresh.seqno;
                self.changes = fresh.changes;
                return true;
            }
        }
        *self = fresh;
        false
    }

    pub fn policy(&self) -> Option<&Policy> {
        self.loaded.as_ref().map(|l| &l.policy)
    }

    /// `security_load_policy`: a first policy, or one in place of
    /// another, whose SIDs keep their numbers and whose booleans keep
    /// their states by name.
    pub fn load(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let policy = Policy::read(bytes).map_err(|_| Error::Invalid)?;
        // The kernel's SIDs, as the policy has them (`policydb_load_isids`).
        let mut initial: Vec<Option<Entry>> = vec![None; INITIAL_SIDS as usize + 1];
        for c in &policy.initial_sids {
            let OContext::InitialSid { sid, context } = c else { continue };
            if *sid == 0 {
                return Err(Error::Invalid);
            }
            if INITIAL_SID_NAMES.get(*sid as usize).copied().flatten().is_some() {
                initial[*sid as usize] = Some(Entry::Context(context.clone()));
            }
        }
        // Init starts as the kernel unless the policy says it has a
        // context of its own for it.
        if !policy.policycaps.get(CAP_USERSPACE_INITIAL_CONTEXT) {
            let kernel = initial[SID_KERNEL as usize].clone().ok_or(Error::Invalid)?;
            initial[SID_INIT as usize] = Some(kernel);
        }
        let mut bools = policy.bool_defaults();
        let mut others = Vec::new();
        if let Some(old) = &self.loaded {
            for (i, b) in policy.bools.iter().enumerate() {
                if let Some(at) = old.policy.bools.iter().position(|o| o.name == b.name) {
                    bools[i] = old.bools[at];
                }
            }
            // Each SID's context again in the new policy's terms, name by
            // name (`convert_context`). One with a name the new policy
            // lacks is kept as text; one it has every name for but does
            // not allow stands, unless it is enforced.
            for e in &old.others {
                others.push(e.as_ref().map(|e| match e {
                    Entry::Context(c) => match policy.convert_context(&old.policy, c) {
                        Some(new) if policy.context_ok(&new) || !self.enforcing => Entry::Context(new),
                        _ => Entry::Unmapped(old.policy.context_string(c)),
                    },
                    // Text an earlier policy left: it may have words now.
                    Entry::Unmapped(text) => match policy.context_from_str(text) {
                        Some(c) => Entry::Context(c),
                        None => Entry::Unmapped(text.clone()),
                    },
                }));
            }
        }
        let mut by_context = HashMap::new();
        for (i, e) in initial.iter().enumerate() {
            if let Some(Entry::Context(c)) = e {
                by_context.entry(c.clone()).or_insert(i as u32);
            }
        }
        for (i, e) in others.iter().enumerate() {
            if let Some(Entry::Context(c)) = e {
                by_context.entry(c.clone()).or_insert(INITIAL_SIDS + 1 + i as u32);
            }
        }
        // Nothing waits for a commit across a load.
        let pending = bools.clone();
        self.loaded = Some(Loaded { raw: bytes.to_vec(), policy, bools, pending, initial, others, by_context });
        self.seqno += 1;
        self.changes += 1;
        Ok(())
    }

    /// `security_sid_to_context`: a SID's context as text. With `force`,
    /// an unmapped one as it was written; without, as unlabeled.
    pub fn sid_to_context(&self, sid: u32, force: bool) -> Result<String, Error> {
        let Some(l) = &self.loaded else {
            // Before a policy the kernel's SIDs are their names, and init
            // is "kernel": what is not "kernel" is taken to mean a policy
            // is loaded.
            let sid = if sid == SID_INIT { SID_KERNEL } else { sid };
            return INITIAL_SID_NAMES.get(sid as usize).copied().flatten().map(str::to_string).ok_or(Error::Invalid);
        };
        match l.entry(sid) {
            Some(Entry::Context(c)) => Ok(l.policy.context_string(c)),
            Some(Entry::Unmapped(text)) if force => Ok(text.clone()),
            Some(Entry::Unmapped(_)) => l.context(sid).map(|c| l.policy.context_string(&c)).ok_or(Error::Invalid),
            None if sid > INITIAL_SIDS => crate::selinux::remote_lookup(sid, force).ok_or(Error::Invalid),
            None => Err(Error::Invalid),
        }
    }

    /// `security_context_to_sid`: the SID of a context given as text.
    pub fn context_to_sid(&mut self, text: &str) -> Result<u32, Error> {
        if text.is_empty() {
            return Err(Error::Invalid);
        }
        let Some(l) = &mut self.loaded else {
            // A kernel SID's name is that SID (all but the last of them,
            // as the kernel's loop has it), and anything else the kernel.
            let named = (1..INITIAL_SIDS).find(|&i| INITIAL_SID_NAMES[i as usize] == Some(text));
            return Ok(named.unwrap_or(SID_KERNEL));
        };
        let c = l.policy.context_from_str(text).ok_or(Error::Invalid)?;
        Ok(l.sid_of(c))
    }

    /// `security_context_to_sid_force`: as [`Server::context_to_sid`],
    /// but text the policy has no words for gets a SID all the same, kept
    /// as written and treated as unlabeled until a policy has the words.
    pub fn context_to_sid_force(&mut self, text: &str) -> Result<u32, Error> {
        match self.context_to_sid(text) {
            Err(Error::Invalid) if !text.is_empty() => {}
            other => return other,
        }
        let Some(l) = &mut self.loaded else { return Err(Error::Invalid) };
        if let Some(at) = l.others.iter().position(|e| matches!(e, Some(Entry::Unmapped(t)) if t == text)) {
            return Ok(INITIAL_SIDS + 1 + at as u32);
        }
        if let Some(sid) = crate::selinux::remote_intern(text, true) {
            l.set_remote_entry(sid, Entry::Unmapped(text.to_string()));
            return Ok(sid);
        }
        l.others.push(Some(Entry::Unmapped(text.to_string())));
        Ok(INITIAL_SIDS + l.others.len() as u32)
    }

    /// `security_compute_av_user`. Everything, before a policy.
    pub fn compute_av(&self, ssid: u32, tsid: u32, class: u32) -> Decision {
        let all = Decision { allowed: !0, auditallow: 0, auditdeny: !0, flags: 0 };
        let Some(l) = &self.loaded else { return all };
        match (l.context(ssid), l.context(tsid)) {
            (Some(s), Some(t)) => l.policy.compute_av(&s, &t, class, &l.bools),
            _ => Decision { allowed: 0, ..all },
        }
    }

    /// `security_compute_sid`, for a program's question (`create`,
    /// `member`, `relabel`): the SID of the context something new gets.
    pub fn compute_sid(&mut self, ssid: u32, tsid: u32, class: u32, specified: u16, name: Option<&str>) -> Result<u32, Error> {
        /// The kernel's own number for the process class.
        const SECCLASS_PROCESS: u32 = 2;
        let enforcing = self.enforcing;
        let Some(l) = &mut self.loaded else {
            return Ok(if class == SECCLASS_PROCESS { ssid } else { tsid });
        };
        let (s, t) = (l.context(ssid).ok_or(Error::Invalid)?.clone(), l.context(tsid).ok_or(Error::Invalid)?.clone());
        let new = l.policy.compute_context(&s, &t, class, specified, name, &l.bools).ok_or(Error::Invalid)?;
        // One the policy does not allow stands, unless it is enforced.
        if !l.policy.context_ok(&new) && enforcing {
            return Err(Error::Denied);
        }
        if new == s {
            return Ok(ssid);
        }
        if new == t {
            return Ok(tsid);
        }
        Ok(l.sid_of(new))
    }

    /// `security_validate_transition_user`: whether something of a class
    /// may go from one label to another at a task's hand. Anything may,
    /// before a policy; a refusal is one whether or not it is enforced.
    pub fn validate_transition(&self, old: u32, new: u32, task: u32, class: u32) -> Result<(), Error> {
        let Some(l) = &self.loaded else { return Ok(()) };
        let (Some(o), Some(n), Some(t)) = (l.context(old), l.context(new), l.context(task)) else { return Err(Error::Invalid) };
        match l.policy.validate_transition(&o, &n, &t, class) {
            Some(true) => Ok(()),
            Some(false) => Err(Error::NotPermitted),
            None => Err(Error::Invalid),
        }
    }

    /// A question written to one of selinuxfs's files that answer in the
    /// file it was written to (`context`, `access`, `create`, `member`,
    /// `relabel`), or to `validatetrans`, which answers by the write's
    /// success alone. Contexts are text, a class is its number in the
    /// policy, and a context in the answer ends in a NUL. `None` for any
    /// other file.
    pub fn transact(&mut self, file: &str, question: &str) -> Option<Result<Vec<u8>, Error>> {
        if !matches!(file, "context" | "access" | "create" | "member" | "relabel" | "validatetrans") {
            return None;
        }
        Some(self.answer(file, question))
    }

    fn answer(&mut self, file: &str, question: &str) -> Result<Vec<u8>, Error> {
        let context = |s: &Server, sid: u32| s.sid_to_context(sid, false).map(|text| [text.as_bytes(), b"\0"].concat());
        if file == "context" {
            // The context as the policy writes it.
            let sid = self.context_to_sid(question.trim_end_matches('\0'))?;
            return context(self, sid);
        }
        // Two contexts and a class's number, as the kernel's `sscanf`
        // takes them, and what follows.
        let (scon, tcon, class, rest) = scanned(question.trim_end_matches('\0')).ok_or(Error::Invalid)?;
        let (word, _) = word(rest);
        match file {
            // What follows the class is not read.
            "access" => {
                let (ssid, tsid) = (self.context_to_sid(scon)?, self.context_to_sid(tcon)?);
                let d = self.compute_av(ssid, tsid, class);
                Ok(format!("{:x} {:x} {:x} {:x} {} {:x}", d.allowed, !0u32, d.auditallow, d.auditdeny, self.seqno, d.flags).into_bytes())
            }
            // A new object's name may follow, with `+` for a space and
            // `%xx` for any byte. One that is not text is no name a policy
            // here has, which is as if none were given.
            "create" => {
                let name = match word {
                    "" => None,
                    coded => String::from_utf8(percent_decoded(coded).ok_or(Error::Invalid)?).ok(),
                };
                let (ssid, tsid) = (self.context_to_sid(scon)?, self.context_to_sid(tcon)?);
                let sid = self.compute_sid(ssid, tsid, class, av::TRANSITION, name.as_deref())?;
                context(self, sid)
            }
            "member" | "relabel" => {
                let specified = if file == "member" { av::MEMBER } else { av::CHANGE };
                let (ssid, tsid) = (self.context_to_sid(scon)?, self.context_to_sid(tcon)?);
                let sid = self.compute_sid(ssid, tsid, class, specified, None)?;
                context(self, sid)
            }
            // Old, new, the class, and the task's after it.
            "validatetrans" if !word.is_empty() => {
                let (old, new, task) = (self.context_to_sid(scon)?, self.context_to_sid(tcon)?, self.context_to_sid(word)?);
                self.validate_transition(old, new, task, class).map(|()| Vec::new())
            }
            _ => Err(Error::Invalid),
        }
    }

    pub fn enforcing(&self) -> bool {
        self.enforcing
    }

    /// `enforce` written: a change of it is a change of the status page,
    /// the same value again is nothing.
    pub fn set_enforcing(&mut self, on: bool) {
        if on != self.enforcing {
            self.enforcing = on;
            self.changes += 1;
        }
    }

    /// The words of the status page a program maps to see a change
    /// without a system call (`struct selinux_kernel_status`): its
    /// version, a sequence that is odd while the page is being written
    /// and so goes up by two a change, enforcing, the count of loads, and
    /// whether an unknown permission is denied.
    pub fn status(&self) -> [u32; 5] {
        let deny_unknown = !self.policy().is_some_and(|p| p.allow_unknown);
        [1, self.changes * 2, self.enforcing as u32, self.seqno, deny_unknown as u32]
    }

    /// What a file of selinuxfs that only reads its state reads, and its
    /// mode (security/selinux/selinuxfs.c): `enforce`, `policyvers`,
    /// `mls`, `deny_unknown`, `reject_unknown`, `checkreqprot`, and the
    /// files under [`Server::dir`]'s directories. A number is its digits
    /// with no newline; a context ends in a NUL. `None` for any other
    /// name: the files that take a question, `load`, `status` and `policy`
    /// are the filesystem's to answer.
    pub fn file(&self, path: &str) -> Option<(u32, Result<Vec<u8>, Error>)> {
        let policy = self.policy();
        let number = |mode: u32, n: u32| Some((mode, Ok(n.to_string().into_bytes())));
        match path.split('/').collect::<Vec<_>>().as_slice() {
            ["enforce"] => number(0o644, self.enforcing as u32),
            // The newest policy this reads, whatever is loaded.
            ["policyvers"] => number(0o444, VERSION_MAX),
            ["mls"] => number(0o444, policy.is_some_and(|p| p.mls) as u32),
            // Before a policy nothing is unknown to it: denied, as a
            // policy that says nothing would have it.
            ["deny_unknown"] => number(0o444, !policy.is_some_and(|p| p.allow_unknown) as u32),
            ["reject_unknown"] => number(0o444, policy.is_some_and(|p| p.reject_unknown) as u32),
            // What mmap's PROT_EXEC is checked by: the kernel no longer
            // lets it be anything but what the program asked for.
            ["checkreqprot"] => number(0o644, 0),
            ["class", class, "index"] => number(0o444, policy?.class_named(class)?),
            ["class", class, "perms", perm] => {
                let policy = policy?;
                let perms = policy.perms_of(policy.class_named(class)?);
                number(0o444, perms.iter().find(|(_, name)| name == perm)?.0)
            }
            // Its value, and the one that waits for a commit.
            ["booleans", name] => {
                let l = self.loaded.as_ref()?;
                let at = l.policy.bools.iter().position(|b| b.name == *name)?;
                Some((0o644, Ok(format!("{} {}", l.bools[at] as u8, l.pending[at] as u8).into_bytes())))
            }
            ["initial_contexts", name] => {
                let sid = INITIAL_SID_NAMES.iter().position(|n| n.as_deref() == Some(*name))? as u32;
                Some((0o444, self.sid_to_context(sid, false).map(|text| [text.as_bytes(), b"\0"].concat())))
            }
            ["policy_capabilities", name] => {
                let bit = POLICY_CAPABILITIES.iter().position(|c| c == name)? as u32;
                number(0o444, policy.is_some_and(|p| p.policycaps.get(bit)) as u32)
            }
            _ => None,
        }
    }

    /// The names in a directory of selinuxfs that the policy fills, or
    /// the kernel's own lists: `class`, `class/<name>`,
    /// `class/<name>/perms`, `booleans`, `initial_contexts`,
    /// `policy_capabilities`. Before a policy `class` and `booleans` are
    /// empty. Each is mode 0555.
    pub fn dir(&self, path: &str) -> Option<Vec<String>> {
        let policy = self.policy();
        match path.split('/').collect::<Vec<_>>().as_slice() {
            ["class"] => Some(policy.map(|p| p.classes.iter().map(|c| c.name.clone()).collect()).unwrap_or_default()),
            ["class", class] => policy?.class_named(class).map(|_| vec!["index".to_string(), "perms".to_string()]),
            ["class", class, "perms"] => {
                let policy = policy?;
                Some(policy.perms_of(policy.class_named(class)?).into_iter().map(|(_, name)| name.to_string()).collect())
            }
            ["booleans"] => Some(policy.map(|p| p.bools.iter().map(|b| b.name.clone()).collect()).unwrap_or_default()),
            ["initial_contexts"] => Some(INITIAL_SID_NAMES.iter().flatten().map(|n| n.to_string()).collect()),
            ["policy_capabilities"] => Some(POLICY_CAPABILITIES.iter().map(|n| n.to_string()).collect()),
            _ => None,
        }
    }

    /// `booleans/<name>` written: the value it takes at the next commit.
    pub fn set_pending_bool(&mut self, name: &str, value: bool) -> Result<(), Error> {
        let l = self.loaded.as_mut().ok_or(Error::Invalid)?;
        let at = l.policy.bools.iter().position(|b| b.name == name).ok_or(Error::Invalid)?;
        l.pending[at] = value;
        Ok(())
    }

    /// `commit_pending_bools` written with other than 0
    /// (`security_set_bools`): every boolean takes the value that waits
    /// for it. It counts as a load and a change of the status page
    /// whether or not a value changed; before a policy there is nothing
    /// to commit and nothing is counted.
    pub fn commit_bools(&mut self) {
        let Some(l) = self.loaded.as_mut() else { return };
        l.bools = l.pending.clone();
        self.seqno += 1;
        self.changes += 1;
    }

    /// Set a boolean, by name: its file written and a commit.
    pub fn set_bool(&mut self, name: &str, value: bool) -> Result<(), Error> {
        self.set_pending_bool(name, value)?;
        self.commit_bools();
        Ok(())
    }
}

/// The next word of `text` (`%s`: white space passed over, then all that
/// is not), and what follows it.
fn word(text: &str) -> (&str, &str) {
    let space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r');
    let text = text.trim_start_matches(space);
    text.split_at(text.find(space).unwrap_or(text.len()))
}

/// `sscanf(text, "%s %s %hu", ...)` and the rest of the text: two words
/// and a number, which is the digits a third word starts with (at least
/// one), kept to sixteen bits. So `12abc` is 12 and `abc` follows.
fn scanned(text: &str) -> Option<(&str, &str, u32, &str)> {
    let (first, rest) = word(text);
    let (second, rest) = word(rest);
    let (third, _) = word(rest);
    let rest = &rest[rest.len() - rest.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']).len()..];
    let digits = third.bytes().take_while(u8::is_ascii_digit).count();
    if first.is_empty() || second.is_empty() || digits == 0 {
        return None;
    }
    let number = third[..digits].bytes().fold(0u64, |n, d| n.wrapping_mul(10).wrapping_add((d - b'0') as u64));
    Some((first, second, number as u16 as u32, &rest[digits..]))
}

/// A name as `create` takes it: `+` a space, `%xx` a byte, and the name
/// ends at a byte of 0. `None` for a `%` without its two digits.
fn percent_decoded(coded: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut bytes = coded.bytes();
    while let Some(b) = bytes.next() {
        let b = match b {
            b'+' => b' ',
            b'%' => {
                let (hi, lo) = ((bytes.next()? as char).to_digit(16)?, (bytes.next()? as char).to_digit(16)?);
                (hi << 4 | lo) as u8
            }
            other => other,
        };
        if b == 0 {
            break;
        }
        out.push(b);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;


    /// As Linux 6.8 was seen to be with SELinux on and nothing loaded: a
    /// process is "kernel", the named SIDs read their names.
    #[test]
    fn before_a_policy_the_kernels_sids_are_their_names() {
        let mut s = Server::default();
        assert_eq!(s.sid_to_context(SID_KERNEL, false).as_deref(), Ok("kernel"));
        assert_eq!(s.sid_to_context(SID_INIT, false).as_deref(), Ok("kernel"));
        assert_eq!(s.sid_to_context(5, false).as_deref(), Ok("file"));
        assert_eq!(s.sid_to_context(27, false).as_deref(), Ok("devnull"));
        assert_eq!(s.sid_to_context(4, false), Err(Error::Invalid));
        assert_eq!(s.sid_to_context(28, false), Err(Error::Invalid));
        assert_eq!((s.context_to_sid("file"), s.context_to_sid("anything at all"), s.context_to_sid("")), (Ok(5), Ok(SID_KERNEL), Err(Error::Invalid)));
        assert_eq!(s.compute_av(1, 5, 2).allowed, !0);
    }

    /// With test.33 loaded, as the kernel that loaded it answered.
    #[test]
    fn with_a_policy_sids_are_contexts() {
        let v33: &[u8] = fixture!("test.33");
        let mut s = Server::default();
        assert_eq!(s.status(), [1, 0, 0, 0, 1], "the status page before a policy, as Linux 7.0's read");
        s.load(v33).unwrap();
        assert_eq!(s.seqno, 1);
        assert_eq!(s.status(), [1, 2, 0, 1, 1], "and after");
        // initial_contexts, as it read: kernel, security, unlabeled, file
        // and devnull.
        assert_eq!(s.sid_to_context(SID_KERNEL, false).as_deref(), Ok("system_u:system_r:kernel_t:s0"));
        assert_eq!(s.sid_to_context(2, false).as_deref(), Ok("system_u:object_r:file_t:s0"));
        assert_eq!(s.sid_to_context(SID_UNLABELED, false).as_deref(), Ok("system_u:object_r:file_t:s0"));
        assert_eq!(s.sid_to_context(5, false).as_deref(), Ok("system_u:object_r:file_t:s0-s1:c0.c2"));
        assert_eq!(s.sid_to_context(27, false).as_deref(), Ok("system_u:object_r:tmp_t:s0"));
        // The policy names a context for init (init_t) and has not the
        // capability that makes it count: init is the kernel's.
        assert_eq!(s.sid_to_context(SID_INIT, false).as_deref(), Ok("system_u:system_r:kernel_t:s0"));
        let init = s.context_to_sid("system_u:system_r:init_t:s0").unwrap();
        let exec = s.context_to_sid("system_u:object_r:exec_t:s0").unwrap();
        assert_eq!((init, exec), (28, 29));
        assert_eq!(s.context_to_sid("system_u:system_r:init_t:s0"), Ok(28), "the same context, the same SID");
        assert_eq!(s.context_to_sid("system_u:system_r:kernel_t:s0"), Ok(SID_KERNEL));
        assert_eq!(s.context_to_sid("nobody:system_r:init_t:s0"), Err(Error::Invalid));
        // create init exec process => system_u:app_r:app_t:s1:c0.c1, which
        // the policy does not allow together (app_r in system_u is fine,
        // the range is the transition's): given while not enforcing.
        let new = s.compute_sid(init, exec, 1, av::TRANSITION, None).unwrap();
        assert_eq!(s.sid_to_context(new, false).as_deref(), Ok("system_u:app_r:app_t:s1:c0,c1"));
    }

    /// A server comes back from its snapshot: the same policy, every SID
    /// given out the same context again (text with no words in the policy
    /// too), the booleans, enforcing, and its counts; and SIDs given out
    /// after it go on from the same place.
    #[test]
    fn a_server_comes_back_from_its_snapshot() {
        let v33: &[u8] = fixture!("test.33");
        let mut s = Server::default();
        s.load(v33).unwrap();
        let init = s.context_to_sid("system_u:system_r:init_t:s0").unwrap();
        let odd = s.context_to_sid_force("odd_u:odd_r:odd_t:s0").unwrap();
        let exec = s.context_to_sid("system_u:object_r:exec_t:s0").unwrap();
        s.set_enforcing(true);
        let mut w = crate::snap::W::new();
        s.snap(&mut w);
        let bytes = w.into_bytes();
        let mut back = Server::default();
        back.unsnap(&mut crate::snap::R::new(&bytes)).unwrap();
        for sid in [SID_KERNEL, 5, 27, init, odd, exec] {
            assert_eq!(back.sid_to_context(sid, true), s.sid_to_context(sid, true), "SID {sid}");
        }
        assert!(back.enforcing());
        assert_eq!((back.seqno, back.status()), (s.seqno, s.status()));
        assert_eq!(back.context_to_sid("system_u:object_r:exec_t:s0"), Ok(exec));
        assert_eq!(back.context_to_sid("system_u:object_r:tmp_t:s0"), s.context_to_sid("system_u:object_r:tmp_t:s0"));
    }

    /// selinuxfs's files before a policy, as Linux 6.8 was seen to have
    /// them (but `policyvers`, which is the newest this reads: 35, as on
    /// Linux 7.0 and android17-6.18, where 6.8 read 33). The NUL a
    /// context ends in and a capability's 0 are as Linux 7.0 has them
    /// (tests/android/src/selinuxfs.c, which passes there, looks).
    #[test]
    fn before_a_policy_its_files_read_as_a_kernels() {
        let s = Server::default();
        let read = |path: &str| s.file(path).map(|(mode, bytes)| (mode, String::from_utf8(bytes.unwrap()).unwrap()));
        for (path, mode, want) in [
            ("enforce", 0o644, "0"),
            ("policyvers", 0o444, "35"),
            ("mls", 0o444, "0"),
            ("deny_unknown", 0o444, "1"),
            ("reject_unknown", 0o444, "0"),
            ("checkreqprot", 0o644, "0"),
            ("initial_contexts/file", 0o444, "file\0"),
            ("initial_contexts/devnull", 0o444, "devnull\0"),
            ("policy_capabilities/open_perms", 0o444, "0"),
        ] {
            assert_eq!(read(path), Some((mode, want.to_string())), "{path}");
        }
        assert_eq!(s.dir("class"), Some(vec![]));
        assert_eq!(s.dir("booleans"), Some(vec![]));
        let mut names = s.dir("initial_contexts").unwrap();
        names.sort();
        assert_eq!(names.join(" "), "any_socket devnull file init kernel netif netmsg node port security unlabeled");
        assert_eq!(s.dir("policy_capabilities").unwrap().len(), 14);
        assert_eq!((read("class/file/index"), read("booleans/allow_stuff"), read("load"), read("initial_contexts/nothing")), (None, None, None, None));
    }

    /// And with test.33 loaded: every file the kernel's answers have
    /// (testdata/answers.txt's `read` lines), after the booleans it had
    /// set by then.
    #[test]
    fn with_a_policy_its_files_read_as_a_kernels() {
        let v33: &[u8] = fixture!("test.33");
        let mut s = Server::default();
        s.load(v33).unwrap();
        let mut read = 0;
        for line in include_str!("testdata/answers.txt").lines() {
            let Some((question, want)) = line.split_once(" => ") else { continue };
            match question.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["bool", name, value] => s.set_bool(name, *value == "1").unwrap(),
                // 6.8's newest policy, not this one's.
                ["read", "policyvers"] => assert_eq!(want, "33"),
                // A process's own, which is not selinuxfs's.
                ["read", path] if path.starts_with('/') => {}
                ["read", path] => {
                    let (_, bytes) = s.file(path).unwrap_or_else(|| panic!("{path}"));
                    let text = String::from_utf8(bytes.unwrap()).unwrap();
                    assert_eq!(text.ends_with('\0'), path.starts_with("initial_contexts/"), "{path}");
                    assert_eq!(text.trim_end_matches('\0'), want, "{path}");
                    read += 1;
                }
                _ => {}
            }
        }
        assert!(read >= 15, "{read} files");
        // A commit of booleans is a change and counts as a load: the
        // kernel's page read 1 24 0 12 1 after two loads with commits
        // between them, the sequence twice the count.
        let before = s.status();
        s.set_bool("other_thing", false).unwrap();
        assert_eq!(s.status(), [1, before[1] + 2, 0, before[3] + 1, 1]);
        // A value written and not committed reads beside the one in
        // force and changes nothing, and a commit puts it in force,
        // counted even with nothing new (as on Linux 7.0: selinuxfs.c).
        s.set_pending_bool("other_thing", true).unwrap();
        assert_eq!(s.file("booleans/other_thing"), Some((0o644, Ok(b"0 1".to_vec()))));
        assert_eq!(s.status(), [1, before[1] + 2, 0, before[3] + 1, 1]);
        assert_eq!(s.set_pending_bool("nothing", true), Err(Error::Invalid));
        s.commit_bools();
        assert_eq!(s.file("booleans/other_thing"), Some((0o644, Ok(b"1 1".to_vec()))));
        s.commit_bools();
        assert_eq!(s.status(), [1, before[1] + 6, 0, before[3] + 3, 1]);
        // From the reference, not seen (the kernel asked was never made
        // to enforce): enforcing set is a change, and set to what it is
        // already is none.
        s.set_enforcing(true);
        s.set_enforcing(true);
        assert_eq!(s.status(), [1, before[1] + 8, 1, before[3] + 3, 1]);
        assert_eq!(s.file("enforce"), Some((0o644, Ok(b"1".to_vec()))));
        // In the policy's order of them, which is not the alphabet's.
        assert_eq!(s.dir("booleans"), Some(vec!["other_thing".to_string(), "allow_stuff".to_string()]));
        assert_eq!(s.dir("class/file"), Some(vec!["index".to_string(), "perms".to_string()]));
        let perms = s.dir("class/file/perms").unwrap();
        assert_eq!((perms[0].as_str(), perms[6].as_str()), ("read", "open"), "by number, as class/file/perms/* read");
        assert!(s.dir("class").unwrap().contains(&"binder".to_string()));
        assert_eq!((s.dir("class/nothing"), s.file("class/file/perms/nothing").map(|f| f.0)), (None, None));
    }

    /// Write each question of `answers` (lines of
    /// tests/android/oracle/selinux-ask.py's) to the file that script
    /// wrote it to, and hold the answer to the kernel's. How many were
    /// asked.
    fn replay(s: &mut Server, answers: &str) -> usize {
        let class = |s: &Server, name: &str| String::from_utf8(s.file(&format!("class/{name}/index")).unwrap().1.unwrap()).unwrap();
        let mut asked = 0;
        for line in answers.lines() {
            let Some((question, want)) = line.split_once(" => ") else { continue };
            let words: Vec<&str> = question.split_whitespace().collect();
            let (file, text) = match words.as_slice() {
                ["bool", name, value] => {
                    s.set_bool(name, *value == "1").unwrap();
                    continue;
                }
                ["context", c] => ("context", c.to_string()),
                ["access", sc, tc, cl] => ("access", format!("{sc} {tc} {} ffffffff", class(&s, cl))),
                [kind @ ("create" | "member" | "relabel"), sc, tc, cl, name @ ..] => (*kind, format!("{sc} {tc} {} {}", class(&s, cl), name.join(" ")).trim_end().to_string()),
                ["validatetrans", old, new, cl, task] => ("validatetrans", format!("{old} {new} {} {task}", class(&s, cl))),
                // A process's own, which is not selinuxfs's.
                ["read", path] if path.starts_with('/') => continue,
                // The asked kernel's newest policy: this one's, unless it
                // was Linux 6.8.
                ["read", "policyvers"] if want == "33" => continue,
                ["read", path] => {
                    let (_, bytes) = s.file(path).unwrap_or_else(|| panic!("{path}"));
                    let text = String::from_utf8(bytes.unwrap()).unwrap();
                    assert_eq!(text.trim_end_matches('\0'), want, "{path}");
                    asked += 1;
                    continue;
                }
                _ => panic!("{question}"),
            };
            let got = match s.transact(file, &text).unwrap() {
                Ok(bytes) if file == "validatetrans" => {
                    assert!(bytes.is_empty());
                    "ok".to_string()
                }
                Ok(bytes) if file == "access" => {
                    // The count of loads is in it, which the answers were
                    // kept without.
                    let text = String::from_utf8(bytes).unwrap();
                    let w: Vec<&str> = text.split(' ').collect();
                    assert_eq!(w[4], s.seqno.to_string());
                    format!("{} {} {} {} {}", w[0], w[1], w[2], w[3], w[5])
                }
                Ok(bytes) => {
                    assert_eq!(bytes.last(), Some(&0), "{question}");
                    String::from_utf8(bytes[..bytes.len() - 1].to_vec()).unwrap()
                }
                Err(Error::Invalid) => "errno EINVAL".to_string(),
                Err(Error::NotPermitted) => "errno EPERM".to_string(),
                Err(Error::Denied) => "errno EACCES".to_string(),
            };
            assert_eq!(got, want, "{question}");
            asked += 1;
        }
        asked
    }

    /// Every question a kernel was asked through selinuxfs with test.33
    /// loaded (testdata/answers.txt), and its answers.
    #[test]
    fn its_question_files_answer_as_a_kernels() {
        let v33: &[u8] = fixture!("test.33");
        let mut s = Server::default();
        s.load(v33).unwrap();
        let asked = replay(&mut s, include_str!("testdata/answers.txt"));
        assert!(asked > 900, "{asked} questions");
        // Not a question, and not a file that takes one.
        assert_eq!(s.transact("access", "system_u:system_r:init_t:s0"), Some(Err(Error::Invalid)));
        assert_eq!(s.transact("create", "a b 1 %4"), Some(Err(Error::Invalid)));
        assert_eq!(s.transact("enforce", "1"), None);
        // A number is the digits its word starts with, kept to sixteen
        // bits, and what is left of the word is the next one (the
        // kernel's sscanf; `odd_questions_answer_as_a_kernels`).
        assert_eq!(scanned("a  b\t12abc d"), Some(("a", "b", 12, "abc d")));
        assert_eq!(scanned("a b 65538"), Some(("a", "b", 2, "")));
        assert_eq!((scanned("a b"), scanned("a b x1"), scanned("")), (None, None, None));
        let (init, exec) = ("system_u:system_r:init_t:s0", "system_u:object_r:exec_t:s0");
        let plain = s.transact("create", &format!("{init} {exec} 1")).unwrap();
        assert!(plain.is_ok());
        assert_eq!(s.transact("create", &format!("{init} {exec} 65537 ignored more")).unwrap().is_ok(), true);
        assert_eq!(s.transact("relabel", &format!("{init} {exec} 1junk")).unwrap().is_ok(), true);
        assert_eq!(s.transact("validatetrans", &format!("{exec} {exec} 1")), Some(Err(Error::Invalid)), "no task");
        assert_eq!(percent_decoded("a+b%2fc%00d").as_deref(), Some(&b"a b/c"[..]));
    }

    /// Questions in odd forms, as Linux 7.0 answered them with test.33
    /// loaded: a class's number is the digits its word starts with, kept
    /// to sixteen bits, and what is left of the word is the next word; a
    /// class the policy has not allows nothing, and something new of one
    /// is labelled as what it is made in; a name's percent coding; and a
    /// context with anything around it is no context.
    #[test]
    fn odd_questions_answer_as_a_kernels() {
        let v33: &[u8] = fixture!("test.33");
        let mut s = Server::default();
        s.load(v33).unwrap();
        let (k, f, e, i) = ("system_u:system_r:kernel_t:s0", "system_u:object_r:file_t:s0", "system_u:object_r:exec_t:s0", "system_u:system_r:init_t:s0");
        let mut ask = |file: &str, text: String| s.transact(file, &text).unwrap().map(|bytes| String::from_utf8(bytes).unwrap());
        for (class, want) in [("2", Ok("5 ffffffff 0 ffffffff 1 0")), ("2junk", Ok("5 ffffffff 0 ffffffff 1 0")), ("65538", Ok("5 ffffffff 0 ffffffff 1 0")), ("x2", Err(Error::Invalid)), ("0", Ok("0 ffffffff 0 ffffffff 1 0")), ("999", Ok("0 ffffffff 0 ffffffff 1 0"))] {
            assert_eq!(ask("access", format!("{k} {f} {class}")).as_deref(), want.as_deref().map_err(|e: &Error| e), "access {class}");
        }
        let app = "system_u:app_r:app_t:s1:c0,c1\0";
        let file = "system_u:object_r:file_t:s0\0";
        let exec = "system_u:object_r:exec_t:s0\0";
        assert_eq!(ask("create", format!("{i} {e} 1")).as_deref(), Ok(app));
        assert_eq!(ask("create", format!("{i} {e} 65537 ignored more")).as_deref(), Ok(app));
        for rest in ["2special", "2 special", "2 sp%65cial", "2 special%00junk", "0", "999"] {
            assert_eq!(ask("create", format!("{k} {f} {rest}")).as_deref(), Ok(file), "create {rest}");
        }
        assert_eq!(ask("create", format!("{k} {f} 2 %4")), Err(Error::Invalid));
        assert_eq!(ask("relabel", format!("{k} {e} 2junk")).as_deref(), Ok(exec));
        assert_eq!(ask("member", format!("{k} {e} 3 extra")).as_deref(), Ok(exec));
        assert_eq!(ask("context", format!("{f}\n")), Err(Error::Invalid));
        assert_eq!(ask("context", format!(" {f}")), Err(Error::Invalid));
        assert_eq!(ask("validatetrans", format!("{f} {f} 2{k}")).as_deref(), Ok(""));
        assert_eq!(ask("validatetrans", format!("{f} {f} 2 {k} more")).as_deref(), Ok(""));
        assert_eq!(ask("validatetrans", format!("{f} {f} 0 {k}")), Err(Error::Invalid));
        assert_eq!(ask("validatetrans", format!("{f} {f} 999 {k}")), Err(Error::Invalid));
    }

    /// Before a policy the question files answer too, as Linux 7.0's did
    /// (selinuxfs.c): everything is allowed, a name of one of the
    /// kernel's SIDs is that SID and any other text the kernel's, and
    /// something new is labelled as its maker if it is a process (class
    /// 2) and as what it is made in if not.
    #[test]
    fn before_a_policy_its_question_files_answer() {
        let mut s = Server::default();
        let mut ask = |file: &str, text: &str| String::from_utf8(s.transact(file, text).unwrap().unwrap()).unwrap();
        assert_eq!(ask("access", "kernel file 6"), "ffffffff ffffffff 0 ffffffff 0 0");
        assert_eq!(ask("context", "file"), "file\0");
        assert_eq!(ask("context", "anything at all"), "kernel\0");
        assert_eq!(ask("create", "kernel file 2"), "kernel\0");
        assert_eq!(ask("create", "kernel file 6 name"), "file\0");
        assert_eq!(ask("validatetrans", "file devnull 6 kernel"), "");
    }

    /// The same for any policy there is a kernel's answers about, as
    /// `policy`'s test of the name has it: `GEX_SELINUX_POLICY` and
    /// `GEX_SELINUX_ANSWERS`.
    #[test]
    #[ignore = "needs GEX_SELINUX_POLICY and GEX_SELINUX_ANSWERS"]
    fn its_question_files_answer_about_a_policy_given_as_a_kernels() {
        let policy = std::fs::read(std::env::var("GEX_SELINUX_POLICY").expect("GEX_SELINUX_POLICY")).unwrap();
        let answers = std::fs::read_to_string(std::env::var("GEX_SELINUX_ANSWERS").expect("GEX_SELINUX_ANSWERS")).unwrap();
        let mut s = Server::default();
        s.load(&policy).unwrap();
        let asked = replay(&mut s, &answers);
        assert!(asked > 0);
        println!("{asked} questions, each answered as the kernel answered it");
    }

    /// The labels a kernel gave files with a policy loaded, against what
    /// the policy's rules say of them: `GEX_SELINUX_POLICY` names the
    /// policy and `GEX_SELINUX_LABELS` the kernel's labels, a line a file
    /// (its path, its filesystem's type, where that is mounted, the
    /// file's class, its label, tab between) and a line for something
    /// newly made (`new file in <dir> (<type>)`, its label). A system
    /// image's policy is not kept here. The Android 17 image's has been
    /// through this against Linux 7.0's labels: 59 files of proc, sysfs,
    /// selinuxfs, binderfs and the other filesystems genfscon labels, 7
    /// of ext4 and hugetlbfs, and 2 made new in tmpfs.
    ///
    /// What is looked at: a file of a filesystem labelled by `genfscon`
    /// has the context of the rule its path falls under, for its class,
    /// or is unlabeled; one of a filesystem with no rule at all is
    /// unlabeled; one of a filesystem labelled by attribute that has no
    /// attribute is the `file` SID's; something a process makes in a
    /// filesystem labelled by transition is what the policy makes of the
    /// process and the filesystem. Not looked at, as not the rules' to
    /// say: a process's own directory in proc, which is the process's;
    /// symbolic links, which take the filesystem's context without the
    /// capability that gives them rules; selinuxfs's `null`; and what was
    /// made before the policy was loaded in a filesystem labelled by
    /// transition.
    #[test]
    #[ignore = "needs GEX_SELINUX_POLICY and GEX_SELINUX_LABELS"]
    fn its_labels_for_a_policy_given_are_a_kernels() {
        use crate::selinux::policy::fs_use;
        let policy = std::fs::read(std::env::var("GEX_SELINUX_POLICY").expect("GEX_SELINUX_POLICY")).unwrap();
        let labels = std::fs::read_to_string(std::env::var("GEX_SELINUX_LABELS").expect("GEX_SELINUX_LABELS")).unwrap();
        let mut s = Server::default();
        s.load(&policy).unwrap();
        let unlabeled = s.sid_to_context(SID_UNLABELED, false).unwrap();
        let file_sid = s.sid_to_context(5, false).unwrap();
        let kernel = s.sid_to_context(SID_KERNEL, false).unwrap();
        let (mut genfs, mut other, mut made) = (0, 0, 0);
        for line in labels.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if let [what, label] = f.as_slice() {
                // "new file in /dev/shm (tmpfs)": made by a process of the
                // kernel's context, as every process of that boot was.
                let Some(rest) = what.strip_prefix("new ") else { continue };
                let class = if rest.starts_with("dir") { "dir" } else { "file" };
                let Some(fstype) = rest.rsplit_once('(').map(|(_, t)| t.trim_end_matches(')')) else { continue };
                let p = s.policy().unwrap();
                let (behavior, context) = p.fs_use(fstype);
                if behavior != fs_use::TRANS {
                    continue;
                }
                let fs_context = p.context_string(context.unwrap());
                let class = p.class_named(class).unwrap();
                let (task, fs) = (s.context_to_sid(&kernel).unwrap(), s.context_to_sid(&fs_context).unwrap());
                let sid = s.compute_sid(task, fs, class, av::TRANSITION, None).unwrap();
                assert_eq!(s.sid_to_context(sid, false).as_deref(), Ok(*label), "{what}");
                made += 1;
                continue;
            }
            let [path, fstype, mount, class, label] = f.as_slice() else { continue };
            let p = s.policy().unwrap();
            let (behavior, _) = p.fs_use(fstype);
            let own = path.starts_with("/proc/1") || path.starts_with("/proc/self/");
            if *class == "lnk_file" || own || (*fstype == "selinuxfs" && path.ends_with("/null")) {
                continue;
            }
            let class_number = p.class_named(class).unwrap();
            match behavior {
                fs_use::GENFS => {
                    let within = match path.strip_prefix(mount.trim_end_matches('/')) {
                        Some("") | None => "/",
                        Some(rest) => rest,
                    };
                    let want = p.genfs_context(fstype, within, class_number).map_or(unlabeled.clone(), |c| p.context_string(c));
                    assert_eq!(want, *label, "{path} of {fstype}");
                    genfs += 1;
                }
                fs_use::NONE => {
                    assert_eq!(unlabeled, *label, "{path} of {fstype}, which no rule labels");
                    other += 1;
                }
                // The oracle's own files have no attribute.
                fs_use::XATTR => {
                    assert_eq!(file_sid, *label, "{path} of {fstype}, with no attribute");
                    other += 1;
                }
                _ => {}
            }
        }
        assert!(genfs > 0 && other > 0 && made > 0, "{genfs} {other} {made}");
        println!("{genfs} files by genfscon, {other} with no rule or no attribute, {made} newly made: each labelled as the kernel labelled it");
    }

    /// When another policy takes a policy's place, a SID keeps its number
    /// and its context goes over name by name. As Linux showed with
    /// other.33 (test.conf with its init_t named start_t) loaded over
    /// test.33: a process that was system_u:system_r:init_t:s0 read as
    /// the new policy's unlabeled context, and the count of loads was 2.
    #[test]
    fn another_policy_in_its_place_keeps_the_sids() {
        let v33: &[u8] = fixture!("test.33");
        let mut s = Server::default();
        s.load(v33).unwrap();
        let init = s.context_to_sid("system_u:system_r:init_t:s0").unwrap();
        let app = s.context_to_sid("system_u:system_r:app_t:s0").unwrap();
        s.load(fixture!("other.33")).unwrap();
        assert_eq!(s.seqno, 2);
        assert_eq!(s.status(), [1, 4, 0, 2, 1], "as its status page read");
        assert_eq!(s.sid_to_context(init, false).as_deref(), Ok("system_u:object_r:file_t:s0"), "no init_t now: unlabeled");
        assert_eq!(s.sid_to_context(init, true).as_deref(), Ok("system_u:system_r:init_t:s0"), "as it was written, for whoever may see that");
        // A context the new policy has every name for is itself, under
        // its number; and the kernel's own SIDs are the new policy's.
        assert_eq!(s.sid_to_context(app, false).as_deref(), Ok("system_u:system_r:app_t:s0"));
        assert_eq!(s.context_to_sid("system_u:system_r:app_t:s0"), Ok(app));
        assert_eq!(s.sid_to_context(SID_KERNEL, false).as_deref(), Ok("system_u:system_r:kernel_t:s0"));
        assert_eq!(s.sid_to_context(SID_UNLABELED, false).as_deref(), Ok("system_u:object_r:file_t:s0"));
        // The first policy again: the text has its names back.
        s.load(v33).unwrap();
        assert_eq!(s.sid_to_context(init, false).as_deref(), Ok("system_u:system_r:init_t:s0"));
        assert_eq!(s.context_to_sid("system_u:system_r:init_t:s0"), Ok(init));
    }
}
