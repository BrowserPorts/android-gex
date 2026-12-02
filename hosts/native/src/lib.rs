//! The native host: wasmtime plus the kernel bindings. A debug-only adapter;
//! the browser is the real target.

#![forbid(unsafe_code)]

mod lockstep;
use anyhow::{anyhow, bail, Context, Result};
use gex_abi::{ctx, exports, imports, GUEST_MEM_PAGES, IMPORT_MODULE};
use gex_kernel::mem::prot;
use gex_kernel::vfs::{DevFs, HostFs, ProcFs, TmpFs};
use gex_kernel::vfs::ProcSource as _;
use gex_kernel::{BlockOp, GuestMem, Kernel, KernelProcSource, ProcCell, SyscallOutcome, ThreadState};
use gex_ld::{build_initial_stack, Identity, Image, Program};
use gex_xlate::{Options, Stats};
use std::sync::{Arc, Mutex};
pub mod aot;
pub mod aot_only;
pub mod libprov;
pub(crate) mod elfprov;
pub mod aot_share;
pub mod gfxstream;
mod vports;
pub mod gl;
pub mod profile;
pub mod pe_units;
pub mod wasmprog;
pub(crate) mod dylink;
pub mod wasmdll;
mod ready;
mod pty;
mod sys_waits;
mod stall;
mod usage;
pub(crate) mod ftab;
pub(crate) mod door;
mod dense;
mod snapshot;
pub mod wayland;

/// The most functions wasmtime takes in one module, and what a translated
/// image has besides its blocks (imports, the dispatch helpers), rounded up.
const WASMTIME_MAX_FUNCS: usize = 1_000_000;
const WASMTIME_FUNCS_MARGIN: usize = 4096;

/// [`WASMTIME_MAX_FUNCS`], or `GEX_IMAGE_MAX_FUNCS` (a test's, to take the
/// path a program too big for one module takes without one that big).
fn image_max_funcs() -> usize {
    std::env::var("GEX_IMAGE_MAX_FUNCS").ok().and_then(|v| v.parse().ok()).unwrap_or(WASMTIME_MAX_FUNCS)
}

/// The decoder's mode (`gex_xlate::set_compat`) is one setting per process,
/// and running an image sets it: a test that sets it or runs an image holds
/// this for as long as it decodes.
#[cfg(test)]
pub(crate) static TEST_DECODE_MODE: std::sync::Mutex<()> = std::sync::Mutex::new(());

use wasmtime::{Caller, Config, Engine, Extern, Linker, Module, Ref, Store, Table, Val};

/// A host function's result for wasmtime 49 (its own error type): the
/// anyhow error inside, which `downcast_ref` still finds (`StopExecution`).
pub(crate) fn host<T>(r: anyhow::Result<T>) -> wasmtime::Result<T> {
    r.map_err(wasmtime::Error::from_anyhow)
}

/// `anyhow::Context` for wasmtime's own error type (wasmtime 49's
/// `wasmtime::Error` is not a `std::error::Error`, so anyhow's trait does
/// not apply to it): the same `context`/`with_context`, giving an
/// `anyhow::Error`.
pub(crate) trait WasmtimeContext<T> {
    fn context<C: std::fmt::Display + Send + Sync + 'static>(self, c: C) -> anyhow::Result<T>;
    fn with_context<C: std::fmt::Display + Send + Sync + 'static, F: FnOnce() -> C>(self, f: F) -> anyhow::Result<T>;
}

impl<T> WasmtimeContext<T> for std::result::Result<T, wasmtime::Error> {
    fn context<C: std::fmt::Display + Send + Sync + 'static>(self, c: C) -> anyhow::Result<T> {
        self.map_err(|e| anyhow::Error::from(e).context(c))
    }
    fn with_context<C: std::fmt::Display + Send + Sync + 'static, F: FnOnce() -> C>(self, f: F) -> anyhow::Result<T> {
        self.map_err(|e| anyhow::Error::from(e).context(f()))
    }
}

/// How a guest run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    /// `exit_group(status)`.
    Status(i32),
    /// A fatal signal.
    Signal {
        signal: i32,
        pc: u64,
        detail: String,
        /// True when the signal reflects a gex limitation, not the guest's own
        /// behaviour — those get a stderr message, an ordinary fatal signal
        /// does not.
        internal: bool,
    },
}

impl Exit {
    /// The status a shell would see.
    pub fn code(&self) -> i32 {
        match self {
            Exit::Status(c) => *c,
            Exit::Signal { signal, .. } => 128 + signal,
        }
    }

    /// The status `wait4` reports, in the kernel's encoding: signal in the low
    /// seven bits, exit code in bits 8..15. Not [`Exit::code`]'s `128 + signal`,
    /// which would make a killed child look like a normal exit to `WIFSIGNALED`.
    pub fn wait_status(&self) -> i32 {
        match self {
            Exit::Status(c) => (c & 0xff) << 8,
            // Whether a core would have been written is not modelled, and
            // `WIFSIGNALED` does not depend on it.
            Exit::Signal { signal, .. } => signal & 0x7f,
        }
    }
}

/// Most entry points a profile will remember. Large enough for a program the
/// size of SQLite to converge, small enough that the file stays trivial.
const PROFILE_LIMIT: usize = 1 << 18;

/// Back-edges between signal polls. Small enough that delivery is prompt,
/// large enough that the check is noise.
const SAFEPOINT_INTERVAL: i32 = 1024;

/// A system call made by native Wine on wasm32 (gexrt's `__gexw_syscall`)
/// carries this bit in its `pc`: a call that sends the thread elsewhere (an
/// APC, an NtContinue) writes that state into the context and returns
/// normally, as the program's native frames cannot be left and resumed; the
/// caller runs it or unwinds itself.
pub(crate) const NATIVE_SYSCALL: u64 = 1 << 61;

/// Signal numbers the runtime raises.
pub mod signal {
    pub const SIGILL: i32 = 4;
    pub const SIGTRAP: i32 = 5;
    pub const SIGBUS: i32 = 7;
    pub const SIGFPE: i32 = 8;
    pub const SIGSEGV: i32 = 11;
    pub const SIGSYS: i32 = 31;
}

/// Options for a native run.
#[derive(Clone, Debug)]
pub struct RunOptions {
    pub args: Vec<String>,
    pub env: Vec<String>,
    /// Print every syscall to stderr.
    pub trace: bool,
    /// Print translation statistics to stderr.
    pub verbose: bool,
    /// Host directory presented as the guest's root. Without one the guest
    /// sees the host filesystem directly.
    pub sysroot: Option<std::path::PathBuf>,
    /// A native wasm32 busybox presented as
    /// `/bin/sh` and the common coreutils in `/bin` and `/usr/bin`, so a
    /// script's shell and tools run natively instead of being translated.
    pub busybox: Option<std::path::PathBuf>,
    /// `--bind HOST=GUEST`: host files or directories mounted at guest paths
    /// (over whatever is there), e.g. a caching `xkbcomp` over
    /// `/usr/bin/xkbcomp` for a translated Xwayland.
    pub binds: Vec<(std::path::PathBuf, String)>,
    /// The program file when argv[0] does not name it (`--busybox` running
    /// `/bin/sh`): what `/proc/self/exe` is, which hush re-executes.
    pub exe: Option<String>,
    /// Who the guest thinks it is. `None` reports the host's own ids, which a
    /// passthrough filesystem needs for consistent stat/getuid answers.
    pub identity: Option<(u32, u32)>,
    /// Sample the guest's back-edges and report the hottest at exit.
    pub sample: bool,
    /// Where each object of the program's closure must be placed, by guest
    /// path. See `Kernel::pins`: an AOT module is only correct if its object
    /// lands where the build assumed.
    pub pins: std::collections::HashMap<String, u64>,
    /// Report at exit where each pinned object actually landed.
    pub report_pins: bool,
    /// Run a Wayland compositor and bind it at this path in the guest, so a
    /// guest client can put a window on the screen. See `wayland`.
    pub wayland: Option<String>,
    /// What size to tell a toplevel it is.
    pub wayland_size: (i32, i32),
    /// Where to write each committed frame, as a PPM. A window would be
    /// nicer; a file is what a test can compare.
    pub wayland_out: Option<String>,
    /// Composite on the GPU. Falls back to the CPU with a note if there is
    /// no adapter.
    pub wayland_gpu: bool,
    /// Give the guest a graphics device at `/dev/gex-gl`, so its GL calls run
    /// on the host's GL. See the `gl` module.
    pub gl: bool,
    /// Mount selinuxfs at `/sys/fs/selinux`, where Android's init mounts
    /// it and libselinux looks for it. Off unless asked: a program that
    /// finds it takes SELinux to be on, and says so in what it prints.
    pub selinuxfs: bool,
    /// A snapshot's directory to resume from in place of starting the
    /// program (`snapshot::apply`): the same program, given as for a run.
    pub restore: Option<std::path::PathBuf>,
    /// What `/proc/cmdline` reads: the kernel's command line. Empty
    /// unless given.
    pub kernel_cmdline: Option<String>,
    /// A file whose text `/proc/bootconfig` reads (`key = "value"`
    /// lines); with none there is no such file.
    pub bootconfig: Option<std::path::PathBuf>,
    /// Statically recompile each shared library as it is mapped, instead of
    /// letting the runtime translator find it a dispatch miss at a time. Off
    /// by default: measured slower (32s vs 0.60s warm on `dpkg --version`)
    /// because scanning seeds far more blocks than the program touches.
    pub recompile_objects: bool,
    /// Feed the previous run's discovered entry points into this one's
    /// translation. Off by default; see the note in `run_program_with`.
    pub profile: bool,
    /// Translate code on demand when a branch reaches an address with no
    /// translation.
    pub jit: bool,
    /// Reuse compiled modules across runs.
    pub cache: bool,
    /// Guest directory to start in. Without one the guest inherits the host's
    /// working directory, or `/` when a sysroot is mounted.
    pub cwd: Option<String>,
    /// Record a profile and a session manifest into this directory (see
    /// `profile`). Tier-1 code only.
    pub record: Option<std::path::PathBuf>,
    /// An ejected project's prebuilt modules and library replacements (see
    /// `aot`). With it, an image is never translated: its module comes from
    /// the project, or the run fails.
    pub aot: Option<Arc<aot::Aot>>,
    /// The guest memory: wasm32 unless this process needs
    /// more address space.
    pub mem: gex_abi::MemFlavor,
    /// Run ahead-of-time code only (`aot_only`): an ejected Windows
    /// program's runtime, with no tier-1 module and no run-time translator.
    pub aot_only: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions {
            mem: gex_abi::MemFlavor::M32,
            args: Vec::new(),
            env: Vec::new(),
            trace: false,
            verbose: false,
            sysroot: None,
            busybox: None,
            binds: Vec::new(),
            exe: None,
            identity: None,
            sample: false,
            pins: std::collections::HashMap::new(),
            report_pins: false,
            wayland: None,
            wayland_size: (640, 480),
            wayland_out: None,
            wayland_gpu: false,
            gl: false,
            selinuxfs: false,
            restore: None,
            kernel_cmdline: None,
            bootconfig: None,
            recompile_objects: false,
            profile: false,
            jit: false,
            cwd: None,
            // On by default: half a minute vs half a second on SQLite; a miss
            // costs only the write.
            cache: true,
            record: None,
            aot: None,
            aot_only: false,
        }
    }
}

/// Host-side state threaded through every import.
struct HostState {
    /// Shared with every other guest thread. The fields that describe one
    /// thread rather than the process live in `thread` and are installed
    /// under the lock; see [`ThreadState`].
    kernel: Arc<Mutex<Kernel>>,
    /// This thread's identity.
    thread: ThreadState,
    memory: Option<gex_mem::GuestMemory>,
    /// Snapshot `/proc` reads from, refreshed before each syscall that could
    /// observe it.
    proc_state: Arc<ProcCell>,
    /// Set when a host function decided the run must stop.
    exit: Option<Exit>,
    /// Set with `exit` when only this thread ends (`exit` with others left),
    /// not the process.
    pub(crate) thread_only: bool,
    /// Set when a host function wants execution to continue elsewhere.
    resume_at: Option<u64>,
    /// Why `resume_at` was set (GEX_WIN_STATS only; `note_resume`).
    pub(crate) resume_cause: Option<String>,
    /// The function tier's call-outs in progress on this thread, innermost
    /// last (`call_out`).
    callouts: Vec<Callout>,
    /// The host functions translated modules import, each made a `Func` in
    /// this store once ([`resolve_import`]).
    host_imports: std::collections::HashMap<(Box<str>, Box<str>), wasmtime::Extern>,
    /// The `enter` of the module this thread's loop started in, for nested
    /// loops entered from code that has none (a function-tier unit or a
    /// function JIT module) when no runtime-translated module exists yet.
    root_enter: Option<wasmtime::Func>,
    /// The `enter` of a module of code in the process's other mode (a
    /// WoW64 thread's 32-bit code), which dispatches through the other
    /// directory: where this thread's loops enter while its CS says so.
    alt_enter: Option<wasmtime::Func>,
    /// What the watch stub decided, for `call_out`'s loop.
    pub(crate) callout_signal: Option<CalloutSignal>,
    /// The host function watched slots hold (`watch_stub`).
    watch_stub: Option<wasmtime::Func>,
    /// Where the guest is spending its time, when anyone asked.
    sampler: Option<Arc<Sampler>>,
    /// The compositor, when the guest was given one.
    wayland: Option<wayland::Wayland>,
    /// Everything needed to translate and install code at run time.
    jit: Option<Jit>,
    /// Everything a new guest thread needs to build a store of its own.
    spawn: Option<Arc<SpawnContext>>,
    /// Set by a `clone` that a host thread still has to be started for.
    pending_spawn: Option<ThreadState>,
    /// Set by a `clone` without CLONE_THREAD: a child process to build.
    pending_fork: Option<ForkRequest>,
    /// Set by `execve`: a program to replace this process with.
    pending_exec: Option<ExecRequest>,
    /// Raised past wasmtime's defaults. See [`store_limits`].
    store_limits: wasmtime::StoreLimits,
    /// This store's profile counters, when recording. See `profile`.
    prof: Option<profile::StoreProf>,
    /// This store's instances of an ejected project's replacement modules,
    /// made on the first call. See `aot`.
    repl: Option<aot::StoreRepl>,
}

/// What a process-creating `clone` asked for.
#[derive(Clone, Copy, Debug)]
struct ForkRequest {
    pid: i32,
    child_stack: u64,
    tls: Option<u64>,
}

/// What `execve` asked for.
#[derive(Clone, Debug)]
struct ExecRequest {
    path: String,
    argv: Vec<String>,
    envp: Vec<String>,
}

/// What a guest thread needs to start running.
///
/// A wasmtime store belongs to one host thread, so a new guest thread cannot
/// be handed the parent's: it builds its own and instantiates the same
/// modules into it. Everything here is either immutable or already shared.
struct SpawnContext {
    /// Set when the process is ending, so every other thread stops at its
    /// next safepoint instead of running on into a torn-down world.
    stopping: Arc<std::sync::atomic::AtomicBool>,
    /// The process's threads running guest code, held still while a fork
    /// copies the address space.
    gate: Arc<GuestGate>,
    /// How many spawned threads have not yet noticed.
    running: Arc<std::sync::atomic::AtomicUsize>,
    /// How the process ended when a thread other than the first ended it
    /// (`exit_group`, a fatal signal, a gex failure): the first thread only
    /// sees `stopping`, and reports this instead of its own way out.
    ended: Arc<Mutex<Option<Exit>>>,
    /// An `execve` made by a thread other than the first. Linux's de_thread:
    /// the other threads go, and the process carries on as the new program
    /// under its pid. The first thread, which owns the process's end, sees
    /// `stopping` and runs it. Claimed under `ended`'s lock, so an exec and
    /// an `exit_group` racing in two threads give one outcome.
    exec: Arc<Mutex<Option<ExecRequest>>>,
    engine: Engine,
    /// The image module, instantiated fresh in each thread's store.
    image_module: Module,
    /// A linker with only the `gex.*` imports registered -- no store-bound
    /// definitions, so it can be cloned into another thread.
    linker: Linker<HostState>,
    memory: gex_mem::GuestMemory,
    /// The options and translation knobs this process started with, so a
    /// child that execs can pass them on.
    opts: RunOptions,
    xlate: Options,
    kernel: Arc<Mutex<Kernel>>,
    proc_state: Arc<ProcCell>,
    /// Where compiled runtime translations are kept, passed to every store.
    jit_cache: Option<(std::path::PathBuf, String)>,
    /// Shared across threads and inherited by children, so a profile of a
    /// process tree is one profile.
    sampler: Option<Arc<Sampler>>,
    /// Inherited the same way, so a client that a shell forked reaches the
    /// same compositor its parent could.
    wayland: Option<wayland::Wayland>,
    jit_shared: Option<Arc<Mutex<JitShared>>>,
    limits: gex_xlate::BlockLimits,
    /// Where this process's objects are, for naming profile counts.
    prof_proc: Option<Arc<profile::ProcProf>>,
    /// A fork's child: the forking thread's blocks for `dlopen`ed modules'
    /// thread-local data, by module, which its first thread keeps
    /// (`dylink::thread_tls` takes each as it instantiates the module).
    fork_dl_tls: Mutex<std::collections::HashMap<u32, u32>>,
    /// Provider stacks of threads that have ended, still mapped, for the
    /// next thread's (`libprov::stack`): a process that starts and ends
    /// threads all its life uses no more of them than it ever ran at once.
    provider_stacks: Mutex<Vec<u64>>,
}

/// Tier-1 counters for `GEX_WIN_STATS`: translations published, units
/// installed into stores, pages retired, the slot high-water mark, and the
/// dispatch-table entries grown across every store.
pub(crate) mod jit_stats {
    use std::sync::atomic::AtomicU64;
    pub static PUBLISHED: AtomicU64 = AtomicU64::new(0);
    pub static BLOCKS: AtomicU64 = AtomicU64::new(0);
    pub static INSTALLS: AtomicU64 = AtomicU64::new(0);
    pub static RETIRED: AtomicU64 = AtomicU64::new(0);
    pub static SLOTS: AtomicU64 = AtomicU64::new(0);
    pub static GROWN: AtomicU64 = AtomicU64::new(0);
    /// Empty dispatch slots a dispatch reached and that were given the
    /// miss stub (`fill_empty_slot`).
    pub static FILLED: AtomicU64 = AtomicU64::new(0);
    pub static WASM_BYTES: AtomicU64 = AtomicU64::new(0);
    /// Tier-1 miss translations: compiled-module cache hits and misses.
    pub static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
    pub static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
    /// Blocks that failed their page check and were translated again.
    pub static STALE: AtomicU64 = AtomicU64::new(0);
    /// Blocks that failed their page check while a newer translation
    /// provided their address (reached by a direct jump), and the pages
    /// retired for such a block reached again and again.
    pub static STALE_PASSED: AtomicU64 = AtomicU64::new(0);
    pub static STALE_SIBLING: AtomicU64 = AtomicU64::new(0);
}

/// Runtime translation state belonging to one store.
///
/// A wasm table belongs to its store, so each guest thread has its own and
/// fills it from the same modules. `replayed` is how far through the shared
/// registry this store has got.
struct Jit {
    shared: Arc<Mutex<JitShared>>,
    engine: Engine,
    linker: Linker<HostState>,
    /// Every dispatch table, in index order; `tables[0]` holds the miss span.
    /// Several exist because V8 caps a table at 10M entries and the code
    /// `br_table`s between them; pages numbered once the first is full have
    /// their slots in the later ones.
    tables: Vec<Table>,
    /// Where compiled runtime translations are kept, and the build they
    /// belong to. `None` when the cache is off or this build cannot name
    /// itself.
    cache: Option<(std::path::PathBuf, String)>,
    /// Instances live here because the table holds funcrefs into them.
    instances: Vec<wasmtime::Instance>,
    /// Registry entries this store has caught up on: instantiated, or for a
    /// lazy unit only given room in the tables.
    replayed: usize,
    /// Units of the registry this store has passed over without taking
    /// them, in the registry's order ([`replay_into`]): what a thread that
    /// takes code only as it needs it has not needed yet.
    deferred: Deferred,
    /// The lazy units instantiated in this store, by module id.
    installed: std::collections::HashSet<u64>,
    limits: gex_xlate::BlockLimits,
    /// This store's function table (`ftab`), made at the first need.
    ftab: Option<ftab::Store>,
    /// This store's `blocks`, when dispatch is dense (`dense`).
    blocks: Option<dense::Blocks>,
}

/// At least as long as every process's `JitShared::registry` (raised after
/// every push, under its lock): `catch_up_in_caller`'s check without the
/// lock. One host runs several processes, each with its own registry, so it
/// only ever rises: a store behind its own registry must never read it as
/// short. A longer registry elsewhere costs that check its lock.
static REGISTRY_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One runtime-translated module, kept so another thread's store can
/// instantiate it rather than translating the same code again.
struct CompiledUnit {
    /// None for a unit that only writes dispatch slots (`bridges`).
    module: Option<Module>,
    /// Its `TranslatedModule::module_id`, for its `gex_module_id` global
    /// (`gex_emit::with_instantiation_globals`); 0 for one without.
    module_id: u64,
    exported_blocks: Vec<(u64, String)>,
    dir_entries: Vec<(u64, u32)>,
    table_slots: u64,
    /// Slots to point at the function table's bridge (`ftab`), each a table
    /// and slot packed as a directory entry: addresses a function body
    /// serves.
    bridges: Vec<u32>,
    /// The guest pages it has code on or gave slots to ([`CompiledUnit::pages`]).
    pages: std::sync::OnceLock<Vec<u64>>,
    /// Its dense blocks and their base in `blocks` (`dense`).
    dense: Option<gex_emit::dense::Section>,
    /// The slot base each of its page-check globals holds
    /// (`gex_emit::module::page_base_global`), set in every instance:
    /// `TranslatedModule::page_globals`.
    page_globals: Vec<u32>,
    /// A store that did not make this unit instantiates it at its first
    /// miss into it (`install_provider`), not when it catches up: tier-1's
    /// translations, of which a large program has tens of thousands and a
    /// thread runs few.
    lazy: bool,
}

/// Whether a thread instantiates tier-1's translations as it first reaches
/// them (the default) or all of them as it catches up
/// (`GEX_TIER1_INSTALL=eager`). A hundred threads catching up on eighty
/// thousand modules is eight million instances: an Unreal Engine game held
/// 24 GB of them three minutes in.
fn lazy_tier1() -> bool {
    static LAZY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LAZY.get_or_init(|| std::env::var("GEX_TIER1_INSTALL").as_deref() != Ok("eager"))
}

impl CompiledUnit {
    /// The guest pages (`gex_abi::page_key`, the process's own mode) this
    /// unit has a block on or allocated slots for, in order: what a thread
    /// that takes code only as it needs it looks a page up in
    /// ([`replay_into`]).
    fn pages(&self) -> &[u64] {
        self.pages.get_or_init(|| {
            let mut pages: Vec<u64> = self.exported_blocks.iter().map(|(a, _)| gex_abi::page_key(*a, false)).chain(self.dir_entries.iter().map(|(p, _)| *p)).collect();
            pages.sort_unstable();
            pages.dedup();
            pages
        })
    }
}

/// Runtime translation state shared by every guest thread.
struct JitShared {
    /// Which guest pages own which table slots. Process-wide, because a
    /// page's directory entry is a single value in shared guest memory.
    page_table: gex_xlate::PageTable,
    /// Addresses whose dispatch slot now holds real code, in *some* store
    /// (`gex_abi::addr_key`: code in the process's other mode with its bit).
    translated: std::collections::HashSet<u64>,
    /// The other directory (`gex_abi::ALT_PAGE`), allocated when a thread
    /// first runs code in the mode the process's own class is not; 0 until
    /// then.
    alt_dir: u64,
    /// Every unit compiled so far, in installation order. Append-only, so a
    /// store catches up by replaying from its own watermark.
    registry: Vec<Arc<CompiledUnit>>,
    /// Which page owns each base slot, so the one thing that must never
    /// happen can be noticed if it ever does. See `publish_unit`.
    slot_owner: std::collections::HashMap<u32, u64>,
    /// Misses at an address already translated, with the last few miss
    /// sources: past [`REMISS_LIMIT`] the run stops (see `remiss`).
    remiss: std::collections::HashMap<u64, (u32, [u64; 4])>,
    /// How often each page has been retired, for that diagnostic.
    retired_pages: std::collections::HashMap<u64, u32>,
    /// A hash of each page's bytes, for a page whose every live
    /// translation was made from those bytes ([`page_hash`]): a flush of
    /// its instruction cache that finds them unchanged retires nothing.
    page_hash: std::collections::HashMap<u64, u64>,
    /// When each page was last retired, and the bases translations running
    /// at once have claimed since (`snapshot`).
    claims: Arc<Mutex<Claims>>,
    /// Blocks a publish did not count as translated because their page was
    /// retired after the translation's snapshot (their slots are abandoned).
    stale_blocks: usize,
    /// Which translation (`TranslatedModule::module_id`) provides each
    /// translated address: a block failing its page check is translated
    /// again only while its own module still does (`PAGE_STALE`).
    provider: std::collections::HashMap<u64, u64>,
    /// Where in `registry` each lazy unit is, by its module id: how a miss
    /// finds the unit that provides its address.
    by_module: std::collections::HashMap<u64, usize>,
    /// The function table's process half (`ftab`).
    ftab: ftab::Shared,
    /// A native wasm32 program (`wasmprog`): its native frames cannot be
    /// unwound and resumed, so a fork is made without leaving them.
    wasm_program: bool,
    /// Wine's PE side as one wasm module (`wasmdll`, shared mode): installed
    /// at the first skeleton that names it, bound DLL by DLL.
    wine_pe: Option<Arc<wasmdll::WinePe>>,
    /// Wine's DLLs linked as modules of their own (pelink.py --split),
    /// each installed at the first skeleton that names it, its imports of
    /// the core bound to `wine_pe`'s exports.
    wine_pe_split: Vec<Arc<wasmdll::WinePe>>,
    /// Calls from one of Wine's modules of their own into another (`wasmdll::Late`).
    wine_pe_late: Vec<wasmdll::Late>,
    /// Each function address a module of Wine's takes (`GOT.func`): its
    /// slot, (ftab module number, offset from that module's table base), by
    /// the taking module's mode (`WinePe::ptr64`) and the function's name.
    wine_pe_canon: std::collections::HashMap<(bool, String), (u32, u32)>,
    /// The stateful modules' data addresses whose relocations this address
    /// space has had (`libprov::relocate_once`). With the process: a fork
    /// shares it (its memory is a copy, relocated), an exec starts empty.
    relocated: Arc<Mutex<std::collections::HashSet<u64>>>,
    /// The trampoline page's unit is published (`pe_units`): once per
    /// address space, with its first Windows image.
    trampolines: bool,
    /// The ELF objects `pe_units::on_elf_maps` has looked at in this address
    /// space: a fork shares them (its table has their units), an exec starts
    /// empty, so every program that maps an object gets its unit.
    elf_units: Vec<pe_units::ElfPlaced>,
    /// Dense dispatch's numbering and maps (`dense`): with the address
    /// space, as `relocated` is.
    dense: dense::Maps,
    /// Diagnostics, reported under --verbose.
    blocks: usize,
    calls: usize,
}

/// Pages' retirements and the bases translations claim between them
/// (`JitShared::claims`).
#[derive(Default)]
struct Claims {
    /// Retirements so far: the clock `retired` and a snapshot's are on.
    clock: u64,
    /// When each page was last retired.
    retired: std::collections::HashMap<u64, u64>,
    /// The base the first translation to find a page without one gave it,
    /// since the page was last retired.
    bases: std::collections::HashMap<u64, u32>,
}

impl Claims {
    /// Whether `page` was retired after `since` (a snapshot's clock).
    fn retired_since(&self, page: u64, since: u64) -> bool {
        self.retired.get(&page).is_some_and(|&r| r > since)
    }
}

/// A translation's copy of the page table, and the retirement clock it was
/// taken at. A page it finds without a base takes the one another
/// translation running at once gave it, or claims its own for the others:
/// threads that miss in a page retired under them (a JIT rewriting code its
/// threads share) each allocated it a base, and all but the first to
/// publish came out stale and translated again, more than once while the
/// page kept being retired. (A translation of a page's old bytes is still
/// caught: a block of a page whose code is written guards its own bytes.)
fn snapshot(sh: &JitShared) -> (gex_xlate::PageTable, u64) {
    let mut table = sh.page_table.clone();
    let since = sh.claims.lock().unwrap_or_else(|e| e.into_inner()).clock;
    let (a, p) = (Arc::clone(&sh.claims), Arc::clone(&sh.claims));
    table.set_identity(Arc::new(gex_xlate::Identity {
        adopt: Box::new(move |page| a.lock().unwrap_or_else(|e| e.into_inner()).bases.get(&page).copied()),
        publish: Box::new(move |page, entry| {
            p.lock().unwrap_or_else(|e| e.into_inner()).bases.entry(page).or_insert(entry);
        }),
    }));
    (table, since)
}

impl JitShared {
    /// A forked child's own copy (`fork_process`): what the child's memory,
    /// a copy of this address space's, was installed and relocated with.
    fn fork_copy(&self) -> JitShared {
        JitShared {
            // Its own slot allocator: a fork family numbering every page
            // its members each translate from one counter ran out of slots.
            page_table: self.page_table.detached(),
            claims: Default::default(),
            translated: self.translated.clone(),
            alt_dir: self.alt_dir,
            registry: self.registry.clone(),
            slot_owner: self.slot_owner.clone(),
            remiss: Default::default(),
            retired_pages: self.retired_pages.clone(),
            page_hash: self.page_hash.clone(),
            stale_blocks: self.stale_blocks,
            provider: self.provider.clone(),
            by_module: self.by_module.clone(),
            ftab: self.ftab.fork_copy(),
            wasm_program: self.wasm_program,
            wine_pe: self.wine_pe.clone(),
            wine_pe_split: self.wine_pe_split.clone(),
            wine_pe_late: self.wine_pe_late.clone(),
            wine_pe_canon: self.wine_pe_canon.clone(),
            relocated: Arc::new(Mutex::new(self.relocated.lock().unwrap_or_else(|e| e.into_inner()).clone())),
            trampolines: self.trampolines,
            elf_units: self.elf_units.clone(),
            dense: self.dense.clone(),
            blocks: 0,
            calls: 0,
        }
    }
}

impl HostState {
    /// Run `f` with the shared kernel locked and describing this thread.
    ///
    /// Every path into the kernel goes through here, which is what makes the
    /// per-thread fields safe to keep in a shared structure: they are only
    /// ever read while the lock that installed them is held.
    fn with_kernel<R>(&mut self, f: impl FnOnce(&mut Kernel) -> R) -> R {
        let shared = Arc::clone(&self.kernel);
        let mut k = shared.lock().unwrap_or_else(|e| e.into_inner());
        k.enter_thread(&self.thread);
        f(&mut k)
    }
}

/// A trap used to unwind out of translated code, for both stopping and
/// redirecting. Redirecting works because the guest's registers live in the
/// context at every host call, so re-entering at a new PC loses nothing.
#[derive(Debug)]
struct StopExecution;

impl std::fmt::Display for StopExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "guest execution finished")
    }
}

impl std::error::Error for StopExecution {}

/// The cache key for an image: everything that determines the wasm — the
/// placed segments rather than the file, because that is what the translator
/// reads.
/// The translation options as key text: their Debug form, but without the
/// program's file (`image_elf`, a whole ELF: its Debug form was a 20 MB list
/// of numbers, 0.4-1.4 s of every Wine child's start) and with the
/// intrinsics in address order (a HashMap's order differs per process, so
/// two with more than one intrinsic never agreed on a key).
fn xlate_identity(xlate: &Options) -> String {
    let mut o = xlate.clone();
    o.image_elf = None;
    let mut intrinsics: Vec<_> = o.intrinsics.drain().collect();
    intrinsics.sort_by_key(|(a, _)| *a);
    // Dense dispatch changes the image's bytes (`blocks`, the dispatch
    // code); said only when on, so the classic keys stay what they were.
    let dense = if dense::on() { " dense" } else { "" };
    format!("{o:?} {intrinsics:?}{dense}")
}

fn cache_key(image: &Image, xlate: &Options, build: &str) -> String {
    // The program file goes in as bytes, not through `Debug`
    // (`xlate_identity`): formatting a multi-MiB file as a list of decimal
    // numbers cost more than all the rest of an exec.
    let mut fields: Vec<Vec<u8>> = vec![
        image.bias.to_le_bytes().into(),
        image.entry.to_le_bytes().into(),
        image.text_range.0.to_le_bytes().into(),
        image.text_range.1.to_le_bytes().into(),
        xlate_identity(xlate).into_bytes(),
        xlate.image_elf.as_deref().unwrap_or(&[]).to_vec(),
        // The same bytes mean different instructions in 32-bit mode.
        vec![image.class32 as u8],
        // Symbols steer discovery, so two images with the same code but
        // different symbol tables translate differently.
        (image.symbols.len() as u64).to_le_bytes().into(),
        // Emitter switches read from the environment.
        vec![gex_emit::tier1::knobs()],
    ];
    // And the rest, named only when one is not at its default (so the keys
    // of an ordinary run are unchanged), with the lifter's.
    let mut more = gex_emit::tier1::knobs_more();
    if gex_xlate::no_flag_liveness() {
        more.push(b'v');
    }
    if !more.is_empty() {
        fields.push(more);
    }
    for seg in &image.segments {
        fields.push(seg.vaddr.to_le_bytes().into());
        fields.push(vec![seg.executable as u8]);
        fields.push(seg.bytes.clone());
    }
    gex_cache::key(build, fields.iter().map(|f| f.as_slice()))
}

/// [`cache_key`], remembered for this host process: every Wine process under
/// 32-bit Wine execs the same 5.7 MB program, and its SHA-256 was 0.36-0.58 s of each
/// child's start (with the other processes' threads busy). The memo
/// is keyed by a 128-bit SipHash of the same fields, a few ms.
fn cache_key_memo(image: &Image, xlate: &Options, build: &str) -> String {
    use std::hash::{Hash, Hasher};
    static MEMO: Mutex<Vec<((u64, u64), String)>> = Mutex::new(Vec::new());
    let mut hs = [std::collections::hash_map::DefaultHasher::new(), std::collections::hash_map::DefaultHasher::new()];
    hs[1].write_u64(0x9e37_79b9_7f4a_7c15);
    for h in hs.iter_mut() {
        (image.bias, image.entry, image.text_range, image.class32, image.symbols.len()).hash(h);
        xlate_identity(xlate).hash(h);
        h.write(xlate.image_elf.as_deref().unwrap_or(&[]));
        build.hash(h);
        for seg in &image.segments {
            (seg.vaddr, seg.executable).hash(h);
            h.write(&seg.bytes);
        }
    }
    let id = (hs[0].finish(), hs[1].finish());
    if let Some((_, k)) = MEMO.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(i, _)| *i == id) {
        return k.clone();
    }
    let key = cache_key(image, xlate, build);
    let mut m = MEMO.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= 64 {
        m.remove(0);
    }
    m.push((id, key.clone()));
    key
}

/// Check that a module is well-formed wasm, without compiling or running it.
/// Cheap next to translating, so `gexc build` does it every time; catches
/// lifter bugs wasmtime would otherwise only reject deep into a module.
/// The `x87` import's work: `gex_ir::X87Op::code` decoded onto
/// `gex_f80`'s pure operations. Returns (the first result, the sign and
/// exponent of an extended result, the status-word bits).
pub fn x87_op(op: i32, a_sig: u64, a_se: u16, b_sig: u64, b_se: u16, cw: u16) -> (u64, u32, u32) {
    use gex_kernel::f80::{self, F80};
    x87_stats(op, a_sig, a_se, b_sig, b_se, cw);
    let (a, b) = (F80 { sig: a_sig, se: a_se }, F80 { sig: b_sig, se: b_se });
    match op {
        1 | 2 => {
            let (r, sw) = f80::narrow_op(a_sig, a_se, cw, op == 1);
            (r, 0, sw)
        }
        _ if op & 0xf00 == 0x100 => {
            let (r, sw) = f80::to_int_op(a_sig, a_se, cw, ((op >> 1) & 0x7f) as u8, op & 1 != 0);
            (r, 0, sw)
        }
        _ if op & 0xf00 == 0x200 => {
            let (r, sw) = f80::arith_op((op & 3) as u8, a, b, cw);
            (r.sig, r.se as u32, sw)
        }
        _ if op & 0xf00 == 0x300 => {
            let (cc, sw) = f80::compare_op(a, b, op & 1 != 0);
            (cc as u64, 0, sw)
        }
        _ => panic!("x87 import: unknown operation {op:#x}"),
    }
}

/// `GEX_X87_STATS=1`: which x87 operations reach the import (the fast
/// paths left them), by operation, operand classes and control word; a
/// summary every 2^20 calls.
fn x87_stats(op: i32, a_sig: u64, a_se: u16, b_sig: u64, b_se: u16, cw: u16) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("GEX_X87_STATS").is_some()) {
        return;
    }
    static COUNTS: Mutex<Option<std::collections::HashMap<String, u64>>> = Mutex::new(None);
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let class = |sig: u64, se: u16| match (sig, se & 0x7fff) {
        (0, 0) => "zero",
        (_, 0x7fff) => "infnan",
        (s, 0) if s != 0 => "denorm",
        (s, _) if (s as i64) >= 0 => "unnormal",
        _ => "normal",
    };
    let b = if op & 0xf00 >= 0x200 { class(b_sig, b_se) } else { "-" };
    let key = format!("op {op:#x} a {} b {b} cw {cw:#x}", class(a_sig, a_se));
    let mut g = COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    *g.get_or_insert_with(std::collections::HashMap::new).entry(key).or_default() += 1;
    if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & ((1 << 20) - 1) == (1 << 20) - 1 {
        let mut v: Vec<_> = g.as_ref().unwrap().iter().map(|(k, n)| (*n, k.clone())).collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        let total: u64 = v.iter().map(|x| x.0).sum();
        let top: Vec<String> = v.iter().take(12).map(|(n, k)| format!("  {n:>10} {k}")).collect();
        eprintln!("gex-x87: {total} calls to the import; by kind:\n{}", top.join("\n"));
    }
}

/// `GEX_PPM_EVERY=N`: `--wayland-out` writes every Nth frame only, each
/// named by its real index (so `GEX_WIN_INPUT`'s frame numbers still line up
/// and the newest name is the frame count). A long run otherwise writes a
/// frame at every present, 6 MB each at 1920x1080.
pub(crate) fn ppm_every() -> u32 {
    static EVERY: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *EVERY.get_or_init(|| std::env::var("GEX_PPM_EVERY").ok().and_then(|v| v.parse().ok()).filter(|&n| n > 0).unwrap_or(1))
}

/// The guest memory's type: 4 GiB of wasm32, or for a 64-bit guest memory
/// all of `LIMIT64` at once, which natively is only a
/// reservation, so the high arena never needs the memory to grow.
pub fn guest_memory_type() -> wasmtime::MemoryType {
    if gex_abi::mem64() {
        wasmtime::MemoryTypeBuilder::new()
            .memory64(true)
            .shared(true)
            .min(gex_abi::LIMIT64_PAGES)
            .max(Some(gex_abi::LIMIT64_PAGES))
            .build()
            .expect("a memory64 type")
    } else {
        wasmtime::MemoryType::shared(GUEST_MEM_PAGES as u32, GUEST_MEM_PAGES as u32)
    }
}

/// How many of the engine's workers compile a module's functions:
/// `GEX_COMPILE_WORKERS`, 2 unless given; 0 compiles on the thread that asks.
///
/// Unbounded (one a core, wasmtime's own default), the workers' heap grew
/// by 2.5 GiB in a booting Android's first minute of zygote and nothing gave
/// it back (`gex_mem::alloc_tag`: on no thread of gex's own), and the host
/// killed the run; with none, a large module (a Rust daemon's image, a
/// library translated whole) compiles on one core while its process waits.
/// A small fixed pool keeps what the workers hold to a few threads' worth.
/// The pool is the process's (rayon's global one, which wasmtime compiles
/// on), made at the first engine.
fn compile_workers(config: &mut Config) {
    let n = std::env::var("GEX_COMPILE_WORKERS").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(2);
    if n == 0 {
        config.parallel_compilation(false);
        return;
    }
    #[cfg(feature = "compile")]
    static POOL: std::sync::Once = std::sync::Once::new();
    #[cfg(feature = "compile")]
    POOL.call_once(|| {
        // Refused only if a pool was already made, which is then the one used.
        let _ = rayon::ThreadPoolBuilder::new().num_threads(n).thread_name(|i| format!("gex-compile-{i}")).build_global();
    });
    config.parallel_compilation(true);
}

pub fn validate_module(wasm: &[u8]) -> Result<()> {
    let mut config = Config::new();
    config.wasm_tail_call(true);
    compile_workers(&mut config);
    config.wasm_threads(true);
    // wasmtime 49 creates no SharedMemory unless asked: the guest's memory is one.
    config.shared_memory(true);
    // Wasm exception handling: setjmp/longjmp in native Wine and wasm32
    // programs (clang's SjLj lowering).
    config.wasm_exceptions(true);
    config.wasm_bulk_memory(true);
    // `ref.test` of a table's function: gexcc's lenient indirect calls
    // (gex_dylink::lenient_calls, GLib's).
    config.wasm_function_references(true);
    config.wasm_gc(true);
    // The profile counters are a second memory (`profile`).
    config.wasm_multi_memory(true);
    // A 64-bit guest memory.
    if gex_abi::mem64() {
        config.wasm_memory64(true);
    }
    let engine = Engine::new(&config).context("creating the wasm engine")?;
    Module::validate(&engine, wasm).map_err(anyhow::Error::from)
}

pub fn run_image(image: &Image, opts: &RunOptions, xlate: &Options) -> Result<(Exit, Stats)> {
    run_program(
        &Program {
            exe: image.clone(),
            interp: None,
            direct: None,
        },
        opts,
        xlate,
    )
}

/// The run may start again with a 64-bit memory ([`restart_mem64`]).
static RESTART_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The run ended to start again with a 64-bit memory.
static RESTART: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the run may start again with a 64-bit memory when its first
/// process execs a program that needs one: a 64-bit guest's run in a 32-bit
/// memory whose flavour was not given (gexc `choose_mem`).
pub fn set_restart_ok(on: bool) {
    RESTART_OK.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the run ended so as to start again with a 64-bit memory: its
/// first process exec'd a program that needs one, and stopped there. The
/// caller starts the whole run again (gexc's `--mem64`); the guest's other
/// processes end with this one.
pub fn restart_mem64() -> bool {
    RESTART.load(std::sync::atomic::Ordering::Relaxed)
}

/// Run a program, which may carry a dynamic linker alongside it.
pub fn run_program(program: &Program, opts: &RunOptions, xlate: &Options) -> Result<(Exit, Stats)> {
    gex_kernel::proc::set_crash_hook(crash_line);
    // A 64-bit guest that outgrew its lowered memory gets a 64-bit one at
    // its next start (`--mem64` for the whole run, `restart_mem64`).
    gex_kernel::syscalls::set_outgrow_host(gex_kernel::syscalls::OutgrowHost {
        reachable: || true,
        debug: |s| {
            if log_on() {
                eprint!("[gex] {s}");
            }
        },
        say: |s| {
            if !log_quiet() {
                eprint!("gex: {s}");
            }
        },
    });
    run_program_with(program, opts, xlate, None)
}

/// What survives an `execve`: the kernel, the process table, and the host-side
/// devices. The devices must be kept because rebinding their socket name would
/// leave a later client talking to a device the old process still services.
/// (`run_program_with` keeps the process — pid, descriptors, cwd — and replaces
/// the address space and program, which is the same work as starting fresh.)
struct Inherited {
    kernel: Kernel,
    proc_state: Arc<ProcCell>,
    wayland: Option<wayland::Wayland>,
}

/// The wasm engine every guest process runs on. Code compiled ahead of time
/// for a run (an ejected project's `.cwasm`) must be compiled by an engine
/// configured exactly so.
///
/// One per host process (per memory flavor): every Wine process under 32-bit Wine
/// runs the same programs and modules, and with an engine per `execve` none
/// of them could be reused across processes (`gex_cache`'s memo is per
/// engine), so each child loaded the 42 MB Wine PE module and the program
/// again.
pub fn engine() -> Result<Engine> {
    static ENGINES: Mutex<Vec<(bool, Engine)>> = Mutex::new(Vec::new());
    let flavor = gex_abi::mem64();
    let mut g = ENGINES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, e)) = g.iter().find(|(f, _)| *f == flavor) {
        return Ok(e.clone());
    }
    let e = new_engine()?;
    g.push((flavor, e.clone()));
    Ok(e)
}

fn new_engine() -> Result<Engine> {
    let mut config = Config::new();
    // Deep guest call chains are wasm recursion (units call units): room for
    // them, on threads with stacks to match (`guest_thread_stack`).
    config.max_wasm_stack(wasm_stack_bytes());
    // wasmtime 49 checks it against the async stack, used or not.
    config.async_stack_size(wasm_stack_bytes() + (1 << 20));
    // Traps are control flow here (a call-out's return, a resume, a callback's
    // end, all StopExecution), hundreds a second in a game, and each walked
    // and symbolised the whole wasm stack for a backtrace nothing reads
    // (`classify_trap` reports the trap's kind). GEX_WASM_BACKTRACE=1 keeps
    // them, for debugging.
    config.wasm_backtrace(std::env::var("GEX_WASM_BACKTRACE").as_deref() == Ok("1"));
    // No native unwind tables on macOS: each compiled module's are
    // registered with the system's unwinder and taken out again when the
    // module goes, by a search of a list there, so a process that ends
    // with tens of thousands of instances (a booting Android's apexd, sixty
    // threads of them) spent half an hour in `CodeMemory::drop`. Nothing
    // here unwinds natively through wasm frames: wasmtime walks its own
    // by frame pointer, and a host panic is caught at the host call.
    // (Linux's unwinder keeps them in a tree; the tables stay there for
    // profilers.)
    if cfg!(target_os = "macos") {
        config.native_unwind_info(false);
    }
    // Tail calls are load-bearing: the whole block-per-function design
    // depends on them.
    config.wasm_tail_call(true);
    compile_workers(&mut config);
    config.wasm_threads(true);
    // wasmtime 49 creates no SharedMemory unless asked: the guest's memory is one.
    config.shared_memory(true);
    // Wasm exception handling: setjmp/longjmp in native Wine and wasm32
    // programs (clang's SjLj lowering).
    config.wasm_exceptions(true);
    config.wasm_bulk_memory(true);
    // `ref.test` of a table's function: gexcc's lenient indirect calls
    // (gex_dylink::lenient_calls, GLib's).
    config.wasm_function_references(true);
    config.wasm_gc(true);
    // The profile counters are a second memory (`profile`).
    config.wasm_multi_memory(true);
    // A 64-bit guest memory: a shared memory is a static
    // allocation, so the reservation has to hold all of it. Only then: a
    // wasm32 process keeps the engine it always had.
    if gex_abi::mem64() {
        config.wasm_memory64(true);
        config.memory_reservation(gex_abi::LIMIT64);
    }
    // `GEX_NO_SIGNAL_TRAPS=1` (debugging): explicit bounds checks, so a wild address in generated code traps
    // with a backtrace instead of faulting outside every guard region (which the signal handler cannot
    // attribute and the process dies of).
    if std::env::var_os("GEX_NO_SIGNAL_TRAPS").is_some() {
        config.signals_based_traps(false);
    }
    // gex's output is already optimised; Cranelift only adds register
    // allocation and peepholes, whose time dominates on a large program (half
    // a minute to compile SQLite vs under two seconds to translate).
    // `GEX_OPT_LEVEL` picks the trade.
    #[cfg(feature = "compile")]
    config.cranelift_opt_level(match std::env::var("GEX_OPT_LEVEL").as_deref() {
        Ok("none") => wasmtime::OptLevel::None,
        Ok("speed_and_size") => wasmtime::OptLevel::SpeedAndSize,
        _ => wasmtime::OptLevel::Speed,
    });
    // `GEX_PERFMAP=1`: name every compiled function in /tmp/perf-<pid>.map,
    // so a host profiler (perf, samply) attributes JIT and unit code.
    if std::env::var_os("GEX_PERFMAP").is_some() {
        config.profiler(wasmtime::ProfilingStrategy::PerfMap);
    }
    Engine::new(&config).context("creating the wasm engine")
}

/// `GEX_JIT_STATS=<seconds>`: every so many seconds, the run's translation
/// counts so far, one line on standard error: what was published, installed
/// into a store (once per store that takes it), compiled or found in the
/// cache, and slots given the miss stub. For seeing what grows with threads.
/// `GEX_PROC_STATS=<seconds>`: every so often, the guest processes' resident
/// memory as each last said it (`ProcTable::set_usage`): the total, then the
/// largest 25 with their threads. What a boot's memory is in, by process.
fn proc_stats_every() {
    let Some(secs) = std::env::var("GEX_PROC_STATS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|&s| s > 0) else {
        return;
    };
    let start = std::time::Instant::now();
    let _ = std::thread::Builder::new().name("gex-proc-stats".into()).spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(secs));
        let Some(procs) = pty::procs() else { continue };
        let mut all: Vec<_> = procs.entries().into_iter().filter(|e| !e.zombie).collect();
        all.sort_by_key(|e| std::cmp::Reverse(e.usage.rss));
        let total: u64 = all.iter().map(|e| e.usage.rss).sum();
        let mut line = format!("gex: procs at {}s: {} MiB resident in {} processes;", start.elapsed().as_secs(), total >> 20, all.len());
        for e in all.iter().take(25) {
            line.push_str(&format!(" {}:{}={}M/{}t", e.pid, e.comm(), e.usage.rss >> 20, e.tasks().len()));
        }
        eprintln!("{line}");
    });
}

fn jit_stats_every() {
    let Some(secs) = std::env::var("GEX_JIT_STATS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|&s| s > 0) else {
        return;
    };
    let start = std::time::Instant::now();
    let _ = std::thread::Builder::new().name("gex-jit-stats".into()).spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(secs));
        use jit_stats::*;
        use std::sync::atomic::Ordering::Relaxed;
        eprintln!(
            "gex: jit at {}s: {} published ({} blocks, {} MiB of wasm), {} installs, {} cache hits, {} misses, {} filled, {} stale ({} passed, {} pages retired for them), {} retired; tmpfs {} MiB",
            start.elapsed().as_secs(),
            PUBLISHED.load(Relaxed),
            BLOCKS.load(Relaxed),
            WASM_BYTES.load(Relaxed) >> 20,
            INSTALLS.load(Relaxed),
            CACHE_HITS.load(Relaxed),
            CACHE_MISSES.load(Relaxed),
            FILLED.load(Relaxed),
            STALE.load(Relaxed),
            STALE_PASSED.load(Relaxed),
            STALE_SIBLING.load(Relaxed),
            RETIRED.load(Relaxed),
            gex_kernel::vfs::tmpfs::TMPFS_BYTES.load(Relaxed) >> 20,
        );
    });
}

/// `GEX_FIXED_RANDOM=<seed>`: what `getrandom` and `/dev/urandom` give is a
/// function of the seed and of which program asks, the same in every run
/// (`gex_kernel::entropy`). For a run whose programs place their own code
/// at random (Android's: bionic's linker draws where each library goes), so
/// that a second run finds the first one's translations; and for finding a
/// fault twice. Never for a run anything trusts: the bytes are no secret.
fn fixed_random() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        gex_mem::raise_open_files();
        // This host holds a stopped process's threads (`freeze_wait`).
        gex_kernel::signal::enable_job_control();
        gex_mem::tune_heap();
        gex_mem::heap_stats_every();
        jit_stats_every();
        snapshot::start_test_hold();
        snapshot::start_survey();
        snapshot::start_idle_skip();
        proc_stats_every();
        if let Ok(seed) = std::env::var("GEX_FIXED_RANDOM") {
            match seed.parse::<u64>() {
                Ok(seed) => gex_kernel::entropy::fix(seed),
                Err(_) => eprintln!("gex: GEX_FIXED_RANDOM={seed:?} is not a number: randomness is not fixed"),
            }
        }
        // `GEX_TIME_SCALE=<n>`: the guest's time runs n times slower than
        // the host's (`gex_kernel::syscalls::set_time_scale`), for programs
        // that give one another a fixed time and are run too slowly here
        // to keep to it.
        if let Ok(n) = std::env::var("GEX_TIME_SCALE") {
            match n.parse::<u32>() {
                Ok(n) if n >= 1 => gex_kernel::syscalls::set_time_scale(n),
                _ => eprintln!("gex: GEX_TIME_SCALE={n:?} is not a number of 1 or more: time is not slowed"),
            }
        }
    });
}

fn run_program_with(
    program: &Program,
    opts: &RunOptions,
    xlate: &Options,
    inherited: Option<Inherited>,
) -> Result<(Exit, Stats)> {
    let fresh_process = inherited.is_none();
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::THREAD);
    gex_kernel::syscalls::set_thread_runners(gex_kernel::syscalls::ThreadRunners { take: take_runner, give: give_runner });
    fixed_random();
    dense::start();
    let image = &program.exe;
    // Before anything is translated: a 32-bit (i386) program's code is
    // decoded in compatibility mode, and the kernel below speaks its ABI.
    // One setting per host process -- the native runner keeps one translator
    // for every guest process, so a mixed tree is not supported here (the
    // browser has a shim per process).
    //
    // A native wasm32 program has no guest code to decode and leaves these
    // alone: it is an i386 ELF (and its kernel speaks the i386 ABI, below),
    // but an x86-64 shell that runs it goes on translating its own code
    // after the wait.
    // ...unless it hosts i386 code itself (Wine's loader, 32-bit Wine: the header's
    // FLAG_GUEST_I386), which is then the process's to translate.
    if !wasmprog::is_wasm32(program) || wasmprog::flags(program) & wasmprog::FLAG_GUEST_I386 != 0 {
        gex_xlate::set_compat(program.compat());
        lockstep::set_compat(program.compat());
        gex_kernel::set_compat32(program.compat() && gex_abi::X86);
    }
    ftab::selftest_init();

    // A profile records where a previous run went, feeding `extra_entries` so
    // discovery reaches entry points static analysis cannot. It changes the
    // cache key, so a run that discovers something new recompiles once.
    //
    // A build that cannot identify itself must not use the cache: reusing
    // another build's compiled code would serve stale translations.
    if let Some(dir) = &opts.record {
        profile::start(dir.clone(), opts)?;
    }
    // Profiled modules differ from plain ones, so they are cached apart.
    let build = gex_cache::build_fingerprint()
        .map(|b| if profile::active() { format!("{b}+profile") } else { b });
    let use_cache = opts.cache && build.is_some();
    let build = build.unwrap_or_default();
    let profile_dir = use_cache.then(gex_cache::profile_dir).flatten();
    let image_key = cache_key_memo(image, &Options::default(), &build);
    let mut xlate = xlate.clone();
    // Off unless asked for: measured, the profile costs a recompile on the
    // second run and buys nothing measurable after it on programs this size.
    // Still written every run, so turning it on costs only the recompile.
    let use_profile = opts.profile;
    if let Some(dir) = profile_dir.as_ref().filter(|_| use_profile) {
        let learned = gex_cache::read_profile(dir, &image_key);
        if !learned.is_empty() && opts.verbose {
            eprintln!("[gex] profile: {} learned entry points", learned.len());
        }
        xlate.extra_entries.extend(learned);
        xlate.extra_entries.sort_unstable();
        xlate.extra_entries.dedup();
    }
    let xlate = &xlate;

    let phase = std::time::Instant::now();
    let engine = engine()?;

    // Only the executable is translated ahead of time; the interpreter and its
    // libraries arrive through runtime translation, because at build time we do
    // not know where they land. Translation is inside the cache miss path, so a
    // hit skips it and reports empty stats apart from the sidecar block count.
    let mut stats = Stats::default();
    let translate = || {
        // Without the translator only an ejected project's
        // AOT-only process gets here, and it never calls this.
        #[cfg(not(feature = "translate"))]
        panic!("{} has no translator to translate the program image", env!("CARGO_PKG_NAME"));
        #[allow(unreachable_code)]
        let (mut m, mut s) = gex_xlate::translate_image(image, xlate);
        // An image with more blocks than wasmtime takes functions in one
        // module (gcc's cc1): nothing ahead of time, all of it translated as
        // it runs (the seed, which any guest can start from).
        if m.n_blocks + WASMTIME_FUNCS_MARGIN > image_max_funcs() {
            eprintln!(
                "[gex] {} has {} blocks, more than one module holds: translating it as it runs",
                opts.args.first().map_or("the program", String::as_str),
                m.n_blocks
            );
            (m, s) = (gex_xlate::seed_module(true), Stats::default());
        }
        if opts.verbose {
            eprintln!(
                "[gex] translated {} blocks / {} instructions -> {} KiB wasm ({} dispatch \
                 slots, {} entry points from data, {} untranslatable blocks, {} dead flag \
                 statements)",
                s.blocks,
                s.instructions,
                s.wasm_bytes / 1024,
                m.table_slots,
                s.discovered_from_data,
                s.illegal_blocks,
                s.dead_flag_stmts,
            );
        }
        (m, s)
    };

    if opts.aot_only {
        aot_only::enable();
    }
    let (module, meta) = if opts.aot_only {
        // An ejected Windows program: no tier-1 module, only the root's
        // entry (`aot_only`).
        (gex_cache::compile(&engine, &aot_only::base_module()).context("compiling the AOT-only base module")?, Default::default())
    } else if let Some(aot) = opts.aot.as_ref().filter(|a| {
        // A program whose own code is a function-tier unit has no image
        // module: it starts from the seed (a tier-1 module that translates
        // nothing), and its units are in before its first instruction.
        !(a.images.get(&aot::image_identity(image)).is_none()
            && opts.args.first().is_some_and(|p| pe_units::elf_wanted(p)))
    }) {
        // An ejected project: the image was translated when it was built.
        let dir = use_cache.then(gex_cache::cache_dir).flatten();
        aot::image_module(aot, &engine, dir.as_deref().map(|d| (d, build.as_str())), image)?
    } else if opts.aot.is_some() {
        let seed = gex_xlate::seed_module(true);
        (gex_cache::compile(&engine, &seed.wasm).context("compiling the seed of a program on its unit")?, seed.metadata())
    } else {
        // Image modules apart from runtime units ([`gex_cache::image_cache_dir`]).
        match use_cache.then(gex_cache::image_cache_dir).flatten() {
        Some(dir) => {
            let t_key = std::time::Instant::now();
            let key = cache_key_memo(image, xlate, &build);
            if wasm_trace() {
                eprintln!(
                    "gex: image key {} (bias {:#x}) over {} KiB in {} segments: {:.3}s",
                    &key[..16],
                    image.bias,
                    image.segments.iter().map(|s| s.bytes.len()).sum::<usize>() >> 10,
                    image.segments.len(),
                    t_key.elapsed().as_secs_f64()
                );
            }
            let mut built: Option<Stats> = None;
            let loaded = gex_cache::load_or_compile(&engine, &dir, &key, || {
                let (m, s) = translate();
                built = Some(s);
                Ok((m.wasm.clone(), m.metadata().encode()))
            })?;
            if let Some(s) = built {
                stats = s;
            }
            let meta = gex_xlate::Metadata::decode(&loaded.metadata)
                .ok_or_else(|| anyhow!("cached module metadata is unreadable"))?;
            if opts.verbose || wasm_trace() {
                eprintln!(
                    "[gex] compiled module {} ({})",
                    if loaded.hit { "from cache" } else { "cached" },
                    dir.join(format!("{key}.cwasm")).display()
                );
            }
            (loaded.module, meta)
        }
        None => {
            let (m, s) = translate();
            stats = s;
            let meta = m.metadata();
            (
                gex_cache::compile(&engine, &m.wasm).context("validating translated wasm")?,
                meta,
            )
        }
        }
    };
    if stats.blocks == 0 {
        stats.blocks = meta.n_blocks;
    }
    if opts.verbose {
        eprintln!(
            "[gex] module ready in {:.2}s",
            phase.elapsed().as_secs_f64()
        );
    }
    let phase = std::time::Instant::now();

    let ctx_addr = gex_abi::ctx_addr(0);
    let sampler = sampler_for(opts);
    RECOMPILE_OBJECTS.store(
        opts.recompile_objects,
        std::sync::atomic::Ordering::Relaxed,
    );
    JIT_ON.store(opts.jit && !opts.aot_only, std::sync::atomic::Ordering::Relaxed);
    std::sync::LazyLock::force(&DUMP_START);
    DUMP_ABORT.store(
        std::env::var_os("GEX_DUMP_ABORT").is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    WATCH_ON.store(
        std::env::var_os("GEX_WATCH").is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    // The same directory the ahead-of-time modules use; the keys cannot
    // collide because they hash different things.
    let jit_cache = use_cache
        .then(gex_cache::cache_dir)
        .flatten()
        .map(|d| (d, build.clone()));
    // `/proc/self/exe` is the resolved program, not argv[0]: a shell that
    // re-executes itself relies on the difference.
    let exe_path = opts
        .exe
        .as_ref()
        .or(opts.args.first())
        .and_then(|a| std::fs::canonicalize(a).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| opts.args.first().cloned().unwrap_or_default());
    // A program inside the sysroot is named by its guest path: the host path
    // leads nowhere in the guest's namespace, and glibc's `$ORIGIN` handling
    // asserts on what it reads back through /proc/self/exe.
    let exe_path = match opts
        .sysroot
        .as_deref()
        .and_then(|r| std::fs::canonicalize(r).ok())
        .and_then(|r| exe_path.strip_prefix(r.to_string_lossy().as_ref()).map(str::to_string))
    {
        Some(rest) if !rest.is_empty() => {
            if rest.starts_with('/') { rest } else { format!("/{rest}") }
        }
        _ => exe_path,
    };
    let fresh = inherited.is_none();
    // Taken before the kernel is moved out, because the setup below uses them
    // to decide whether to build a device or keep the one already bound.
    let kept_wayland = inherited.as_ref().and_then(|i| i.wayland.clone());
    let (kernel, proc_state) = match inherited {
        Some(Inherited {
            kernel: mut k,
            proc_state: ps,
            ..
        }) => {
            // The address space is new, so the map of it starts empty. Every
            // other part of the kernel is what exec is defined to keep.
            k.mem.lock().renew(image.brk);
            k.ctx_addr = ctx_addr;
            // `exec_program` already named the file it loaded, as a guest path;
            // argv[0] (all `exe_path` has here) may be a bare `wc`.
            k.argv = opts.args.clone();
            k.envp = opts.env.clone();
            k.live_threads.store(1, std::sync::atomic::Ordering::Release);
            k.next_ctx_slot.reset(1);
            (k, ps)
        }
        None => (
            {
                let mut k = Kernel::new(ctx_addr, image.brk, exe_path.clone());
                k.pins = std::sync::Arc::new(opts.pins.clone());
                k
            },
            // Filled when the process is first published (`publish_proc`).
            Arc::new(ProcCell::default()),
        ),
    };
    // The run's first program is the host's identity (with hostfs
    // passthrough, a guest that stats a file and then calls getuid must see
    // a consistent answer) or `--uid`'s. An exec keeps the process's ids,
    // a `setuid` before it included, with the capabilities the new program
    // starts with (`Creds::exec`).
    let creds = if !fresh {
        kernel.creds.exec();
        kernel.creds.clone()
    } else {
        let (uid, gid) = opts.identity.unwrap_or_else(host_identity);
        gex_kernel::syscalls::Creds::new(uid, gid)
    };
    // The ids the auxiliary vector gives the program (AT_UID, AT_EUID).
    let (kernel_uid, kernel_gid) = (creds.ruid(), creds.rgid());
    let (kernel_euid, kernel_egid) = (creds.uid(), creds.gid());
    let mut kernel = Kernel {
        trace: opts.trace,
        creds,
        argv: opts.args.clone(),
        envp: opts.env.clone(),
        ..kernel
    };
    // A 32-bit (i386) program: the kernel speaks its ABI and the translator
    // decodes its code in compatibility mode, for this process and the ones
    // it forks. One setting per host process: the native runner keeps one
    // translator for every guest process, so a mixed tree is not supported
    // here (the browser has a shim per process).
    kernel.compat = program.compat();
    // Set again by `wasmprog` if this program is native wasm32.
    kernel.wasm32 = false;
    // An ejected project's replacement code has its own region. Recorded for
    // each new address space, an exec's included.
    if let Some(aot) = &opts.aot {
        aot::reserve_region(&mut kernel, aot);
    }
    // Mounts survive an exec, so they are only established for a new process.
    if fresh {
        mount_filesystems(&mut kernel, opts, Arc::clone(&proc_state))?;
    }
    // The compositor binds a name in the guest's unix-socket namespace (shared
    // across the process tree). Bound before anything runs, or a client that
    // connects first gets ECONNREFUSED and gives up.
    let compositor = kept_wayland.or_else(|| opts.wayland.as_ref().map(|path| {
        let w = wayland::Wayland::new(opts.wayland_size.0, opts.wayland_size.1);
        if let Some(out) = &opts.wayland_out {
            w.write_frames_to(out);
            // A GL client's frames are on the host's surface, not in a
            // buffer the compositor sees: the device hands them over.
            if let Some(dev) = crate::gl::DEVICE.get() {
                let w = w.clone();
                dev.set_frame_sink(Box::new(move |f| w.present_external(f.width, f.height, &f.rgba)));
            }
        }
        if opts.wayland_gpu {
            match w.enable_gpu(opts.wayland_size.0, opts.wayland_size.1) {
                Ok(adapter) => {
                    if opts.verbose {
                        eprintln!("[gex] compositing on {adapter}");
                    }
                }
                // Not fatal. The guest still gets a display; the host just
                // does the drawing itself.
                Err(e) => eprintln!("gex: no GPU compositor ({e}); using the CPU"),
            }
        }
        kernel
            .socket_names
            .bind_host(path, Arc::new(w.clone()) as Arc<dyn gex_kernel::unix::HostListener>);
        w
    }));
    // The interpreter, placed by gex's loader rather than mapped by the guest,
    // announced as its `mmap` would have been: its function-tier unit
    // (`GEX_ELF_UNITS=ld-linux-x86-64.so.2`) is placed after the first syscall.
    if let (Some(path), Some(_)) = (&program.exe.interp, &program.interp) {
        if let Some(bytes) = kernel.read_file(path) {
            let maps = gex_kernel::CodeMap::of_placed(path, &bytes, program.interp_base());
            kernel.mem.lock().log.new_code.extend(maps);
        }
    }
    // The program itself, when it has a unit (GEX_ELF_UNITS names it): placed
    // by gex's loader too, so announced the same way, and its unit is in
    // before its first instruction (`run_thread_loop`).
    if pe_units::elf_wanted(&kernel.exe_path) {
        let path = kernel.exe_path.clone();
        // From the host when the guest cannot read it back: a sysroot's /tmp
        // is hidden under the guest's own (`TmpFs`).
        let host = || match &opts.sysroot {
            Some(r) => std::fs::read(r.join(path.trim_start_matches('/'))).ok(),
            None => std::fs::read(&path).ok(),
        };
        if let Some(bytes) = kernel.read_file(&path).or_else(|| host().inspect(|b| pe_units::note_placed_file(&path, b))) {
            let maps = gex_kernel::CodeMap::of_placed(&path, &bytes, image.bias);
            kernel.mem.lock().log.new_code.extend(maps);
        }
    }
    // The first program (an exec says its own, `exec_program`).
    if fresh_process {
        note_exec(kernel.pid, opts.args.first().map_or("(program)", |a| a.as_str()), &opts.args);
    }
    let tid = kernel.pid;
    let prof_proc = profile::new_process(&kernel, program, kernel.pid, &opts.args, &opts.env);

    let mut store = Store::new(
        &engine,
        HostState {
            kernel: Arc::new(Mutex::new(kernel)),
            thread: ThreadState::new(ctx_addr, tid),
            memory: None,
            proc_state,
            exit: None,
            thread_only: false,
            resume_at: None,
            resume_cause: None,
            callouts: Vec::new(),
            host_imports: std::collections::HashMap::new(),
            root_enter: None,
            alt_enter: None,
            callout_signal: None,
            watch_stub: None,
            sampler: sampler.clone(),
            wayland: compositor.clone(),
            jit: None,
            spawn: None,
            pending_spawn: None,
            pending_fork: None,
            pending_exec: None,
            store_limits: store_limits(),
            prof: None,
            repl: None,
        },
    );
    // Without this the store keeps wasmtime's default of ten thousand
    // instances, and gex spends one per runtime translation.
    store.limiter(|s| &mut s.store_limits);

    let mut linker = Linker::new(&engine);
    register_imports(&mut linker)?;
    if opts.aot_only {
        aot_only::override_imports(&mut linker)?;
    }
    // Kept before any store-bound definition is added, so a thread can clone
    // it and define its own memory and table.
    let base_linker = linker.clone();

    // The guest's memory belongs to the host, not to any module: every guest
    // thread runs in its own store, and a module-defined memory would give
    // each of them a private copy of the address space.
    let shared = wasmtime::SharedMemory::new(
        &engine,
        guest_memory_type(),
    )
    .context("creating the guest's shared memory")?;
    linker.define(&mut store, IMPORT_MODULE, exports::MEMORY, shared.clone())?;
    profile::link(&mut linker, &mut store, &prof_proc)?;

    let instance = linker
        .instantiate(&mut store, &module)
        .context("instantiating the translated module")?;
    profile::attach(&mut store, &instance)?;
    if opts.verbose {
        eprintln!(
            "[gex] instantiated in {:.2}s",
            phase.elapsed().as_secs_f64()
        );
    }
    let phase = std::time::Instant::now();

    let memory = gex_mem::GuestMemory::new(shared.clone());
    // the process's KUSER_SHARED_DATA clock (`gex.usd_tick`) goes with it
    let usd_guard = door::UsdGuard::new(&memory);
    store.data_mut().memory = Some(memory.clone());
    store.data_mut().with_kernel(|k| publish_vm(k, &memory));
    // The memory is new, so all of the guest's part of it reads as zero: an
    // anonymous mapping there need not be scanned to be zeroed (Wine reserves
    // ~3 GiB at each process start), until something is mapped with contents
    // or made writable (`MemoryMap::clean`).
    {
        let top = memory.bytes().len() as u64;
        store.data_mut().with_kernel(|k| k.mem.lock().mark_clean(gex_abi::RESERVED_END, top));
    }
    if let Some(dev) = crate::gl::DEVICE.get() {
        dev.set_memory(memory.clone());
    }

    // Runtime translation needs the table to patch and the engine and linker
    // to build modules with; holding them here turns a dispatch miss into a
    // translation.
    let tables = dispatch_tables(&mut store, &instance)?;
    let table = tables[0];
    // An ejected dynamically linked program's interpreter and libraries,
    // built ahead of time: they go in through the same registry runtime
    // translation uses, so it has to exist even with that off.
    let aot_shared = match &opts.aot {
        Some(aot) => {
            let dir = use_cache.then(gex_cache::cache_dir).flatten();
            aot::shared_modules(aot, &engine, dir.as_deref().map(|d| (d, build.as_str())), image)?
        }
        None => Vec::new(),
    };
    // The machinery here installs a translated module into this store. The
    // miss handler is one user; static object recompilation is another.
    // `--no-jit` turns off the miss handler, not this.
    if opts.jit || opts.recompile_objects || !aot_shared.is_empty() || pe_units::elf_units_on() {
        store.data_mut().jit = Some(Jit {
            shared: Arc::new(Mutex::new(JitShared {
                page_table: gex_xlate::PageTable::from_entries(&meta.dir_entries, first_runtime_slot(meta.next_slot)),
                claims: Default::default(),
                translated: Default::default(),
                alt_dir: 0,
                registry: Vec::new(),
                blocks: 0,
                calls: 0,
                slot_owner: Default::default(),
                remiss: Default::default(),
                retired_pages: Default::default(),
                page_hash: Default::default(),
                stale_blocks: 0,
                provider: Default::default(),
                by_module: Default::default(),
                ftab: Default::default(),
                wasm_program: false,
                wine_pe: None,
                wine_pe_split: Vec::new(),
                wine_pe_late: Vec::new(),
                wine_pe_canon: std::collections::HashMap::new(),
                relocated: Default::default(),
                trampolines: false,
                elf_units: Vec::new(),
                dense: Default::default(),
            })),
            engine: engine.clone(),
            linker: linker.clone(),
            tables,
            cache: jit_cache.clone(),
            instances: Vec::new(),
            replayed: 0,
            deferred: Deferred::default(),
            installed: Default::default(),
            limits: xlate.limits,
            ftab: None,
            blocks: None,
        });
        // Dense dispatch's maps, before anything is translated here.
        if dense::on() {
            let maps = dense::Maps::make(store.data_mut())?;
            store.data().jit.as_ref().unwrap().shared.lock().unwrap_or_else(|e| e.into_inner()).dense = maps;
        }
        store_blocks(&mut store, &instance)?;
        if let Some(t) = gex_kernel::ftab::translator() {
            let process = store.data().jit.as_ref().map(|j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).ftab.process.0);
            if let Some(process) = process {
                t.image(process, program, xlate.image_elf.as_deref());
            }
        }
    }
    if !aot_shared.is_empty() {
        aot::install_shared(&mut store, aot_shared)?;
    }

    place_image(
        &mut store,
        memory.clone(),
        program,
        opts,
        Identity {
            uid: kernel_uid,
            gid: kernel_gid,
            euid: kernel_euid,
            egid: kernel_egid,
            interp_base: program.interp_base(),
            entry_hook: 0,
        },
    )?;
    // A snapshot's process instead of the program's start
    // (`gexc run --restore DIR`): only for a run's first program.
    // Or, in a process a restore exec'd into its program, that process.
    let exec_restored = snapshot::exec_restore_pending();
    let entry = match opts.restore.as_deref().filter(|_| fresh_process) {
        Some(dir) => snapshot::apply(&mut store, &memory, dir)?,
        None if exec_restored => snapshot::apply_exec(&mut store, &memory)?,
        None => program.entry(),
    };

    // Publish the image's page-directory entries, without which none of its
    // blocks are reachable through the table.
    {
        let data = memory.bytes();
        for (page, base) in &meta.dir_entries {
            let off = (gex_abi::dispatch_dir() + page * 4) as usize;
            if off + 4 <= data.len() {
                data[off..off + 4].copy_from_slice(&base.to_le_bytes());
            }
        }
    }

    // A native wasm32 program: its module, not its x86 bytes,
    // runs at the entry. After the directory above, which its bridges
    // overwrite.
    // 32-bit Wine's i386 Wine and 64-bit Wine's x86-64 Wine (FLAG_GUEST_X86_64) alike:
    // Windows' fixed addresses left free, and the trampoline page (its
    // x86-64 entries and the native return pad serve 64-bit Wine)
    // A Linux program's own i386 code (FLAG_LINUX_SPACE) keeps Linux's
    // address space and gets the trampoline page alone.
    if wasmprog::flags(program) & wasmprog::FLAG_WINDOWS_SPACE != 0 {
        if wasmprog::flags(program) & wasmprog::FLAG_LINUX_SPACE == 0 {
            store.data_mut().with_kernel(|k| k.mem.lock().set_mmap_top(0x7ffe_0000));
        }
        if wasmprog::flags(program) & wasmprog::FLAG_GUEST_X86_64 != 0 {
            libprov::reserve_pe_data(store.data_mut());
        }
        // An i386 Wine with KUSER_SHARED_DATA at 32-bit Wine's address: Windows'
        // constant addresses folded there, the old page and above a
        // named fault (`gex_abi::KUSER_GUARD`).
        // (`gex_cgen::image::ProcessFlavour`: what `gexc cgen-flavour` names)
        let pf = gex_cgen::image::ProcessFlavour { flags: wasmprog::flags(program), ..Default::default() };
        if pf.kuser_fold() {
            gex_abi::set_kuser_fold(true);
            gex_xlate::set_guard_limit(gex_abi::KUSER_GUARD);
        }
        // The trampoline page (`gex_kernel::win`), which native Wine's gexrt
        // sends the guest to (jmp eax after NATIVE_LEFT, the vtable
        // wrappers): the same bytes at the same address.
        use gex_kernel::win::{TRAMPOLINES, TRAMPOLINES_END};
        let page = gex_kernel::win::trampoline_page();
        if let Some(dst) = memory.bytes().get_mut(TRAMPOLINES as usize..TRAMPOLINES_END as usize) {
            dst.copy_from_slice(&page);
        }
        store.data_mut().with_kernel(|k| {
            k.mem.lock().insert(TRAMPOLINES, TRAMPOLINES_END, gex_kernel::mem::prot::READ | gex_kernel::mem::prot::EXEC, "[nt-trampolines]")
        });
    }
    wasmprog::install(&mut store, &memory, program)?;

    if opts.verbose {
        eprintln!(
            "[gex] guest state placed in {:.2}s",
            phase.elapsed().as_secs_f64()
        );
    }
    // Everything a new guest thread needs. The linker here is the pristine
    // one -- only the `gex.*` imports -- because a linker carrying store-bound
    // definitions could not be cloned into another thread.
    let spawn = Arc::new(SpawnContext {
        jit_cache: jit_cache.clone(),
        sampler: sampler.clone(),
        wayland: compositor.clone(),
        stopping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        gate: Arc::new(GuestGate::default()),
        running: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        ended: Arc::new(Mutex::new(None)),
        exec: Arc::new(Mutex::new(None)),
        engine: engine.clone(),
        image_module: module.clone(),
        linker: base_linker,
        memory: memory.clone(),
        opts: opts.clone(),
        xlate: xlate.clone(),
        kernel: Arc::clone(&store.data().kernel),
        proc_state: Arc::clone(&store.data().proc_state),
        jit_shared: store.data().jit.as_ref().map(|j| Arc::clone(&j.shared)),
        limits: xlate.limits,
        prof_proc: prof_proc.clone(),
        fork_dl_tls: Mutex::new(std::collections::HashMap::new()),
        provider_stacks: Mutex::new(Vec::new()),
    });
    snapshot::register(&spawn);
    // A restored process's other threads (`--restore`).
    if opts.restore.is_some() && fresh_process {
        snapshot::start_restored(&spawn)?;
    }
    if exec_restored {
        snapshot::start_exec_restored(&spawn)?;
    }
    note_live_process(&spawn);
    let pid = store.data_mut().with_kernel(|k| k.pid);
    note_quiescence(&spawn, pid);
    store.data_mut().spawn = Some(Arc::clone(&spawn));

    // The interpreter is placed by gex's own loader, not by a guest `mmap`,
    // so nothing announces it and the mapping hook never sees it. Without
    // this it is the one object that is never statically recompiled -- and it
    // is the one the guest starts in, so with the runtime translator off the
    // program dies on its first instruction.
    if opts.recompile_objects {
        if let Some(interp) = &program.interp {
            for seg in interp.segments.iter().filter(|s| s.executable) {
                let map = gex_kernel::CodeMap {
                    start: seg.vaddr,
                    end: seg.vaddr + seg.bytes.len() as u64,
                    path: program
                        .exe
                        .interp
                        .clone()
                        .unwrap_or_else(|| "[interp]".to_string()),
                    offset: 0,
                };
                // Empty seeds: scan the whole segment. The interpreter's
                // functions are almost all local and exported nowhere, so its
                // symbol table covers a fraction of it -- and it is small
                // enough that scanning is affordable where it is not for libc.
                if let Err(e) = recompile_object(&mut store, &map, &[]) {
                    eprintln!("gex: could not recompile the interpreter: {e:#}");
                }
            }
        }
    }

    if opts.aot_only {
        aot_only::bind_root(&mut store, &instance)?;
    }
    // A restored tree's other processes (`--restore`), once this one's
    // code is all placed: they take its dispatch directory.
    if opts.restore.is_some() && fresh_process {
        if let Some(cx) = store.data().spawn.clone() {
            snapshot::restore_children(&cx)?;
        }
    }
    let stopped = match run_thread_loop(&mut store, &instance, ctx_addr, entry) {
        Ok(s) => s,
        Err(e) => {
            // A process that dies takes its threads and descriptors with it,
            // as `fork_process`'s failure path does for a forked one. That
            // path cannot for an exec'd process: the kernel moved here. Left
            // open, an exec'd child that trapped kept its end of every pipe
            // and socket (native Wine's server connection: its parent waited
            // for it for ever).
            stop_other_threads(&spawn, false);
            let mut k = spawn.kernel.lock().unwrap_or_else(|e| e.into_inner());
            // its memory record before anything can see it gone
            // (`outgrow_ending`)
            if program_failed(&e) {
                gex_kernel::syscalls::outgrow_ending(k.pid, signal::SIGSEGV as i32, &k.procs);
            }
            k.release_at_exit();
            // A trap or a Wasm exception is the program's crash, not
            // gexc's: it ends as one that a signal ended (SIGSEGV), and its
            // crash is reported. Anything else is gex declining or failing
            // to run it (an ABI refusal's 127), with its own message and
            // status.
            if !program_failed(&e) {
                return Err(e);
            }
            let pid = k.pid;
            drop(k);
            let detail = format!("{e:#}");
            // A program's own abort is its crash, said as SIGILL's (an
            // `unreachable` is `ud2`), not as gex's.
            let exit = if detail.starts_with("the program aborted") {
                Exit::Signal { signal: signal::SIGILL, pc: 0, detail, internal: false }
            } else {
                Exit::Signal { signal: signal::SIGSEGV, pc: 0, detail, internal: true }
            };
            report_first_end(&spawn, pid, &exit);
            return Ok((exit, Stats::default()));
        }
    };
    profile::harvest(&mut store)?;
    // The first thread ended with `exit` while others run: the process goes
    // on, as on Linux, until one of them ends it or execs.
    let stopped = match stopped {
        Stopped::Exited(exit) => {
            if store.data().thread_only {
                wait_for_process_end(&spawn);
            }
            thread_exec(&spawn).map_or(Stopped::Exited(exit), Stopped::Exec)
        }
        s => s,
    };
    if let Stopped::Exec(req) = stopped {
        stop_other_threads(&spawn, opts.verbose);
        // The run's first process execs a program that needs a 64-bit
        // memory (its GEX_MEM64=1, its record, its headers): one host
        // process has one memory flavour, so the run starts again with one.
        let to_m64 = {
            let k = spawn.kernel.lock().unwrap_or_else(|e| e.into_inner());
            k.pid == gex_kernel::INIT_PID && k.exec_mem64 == Some(true) && !gex_abi::mem64()
        };
        if to_m64 && RESTART_OK.load(std::sync::atomic::Ordering::Relaxed) {
            RESTART.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok((Exit::Status(0), Stats::default()));
        }
        let kernel = take_kernel(&spawn);
        let (proc_state, wayland) = (Arc::clone(&spawn.proc_state), spawn.wayland.clone());
        // The old image's memory goes before the new one runs: every holder
        // of it is dropped here, or it stays resident for the new program's
        // whole life.
        drop(usd_guard);
        drop(store);
        drop(linker);
        drop(spawn);
        drop(memory);
        drop(shared);
        return exec_program(req, opts, xlate, kernel, proc_state, wayland);
    }
    let Stopped::Exited(exit) = stopped else {
        unreachable!()
    };
    // Another thread may have ended the process (this one then only saw
    // `stopping`).
    let exit = spawn.ended.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or(exit);
    {
        let pid = spawn.kernel.lock().unwrap_or_else(|e| e.into_inner()).pid;
        report_first_end(&spawn, pid, &exit);
    }

    // The process is over. Every other thread must stop before the stores and
    // memory go away: set the stopping flag and wake anyone parked on a futex,
    // then give them a bounded moment to notice.
    stop_other_threads(&spawn, opts.verbose);

    if let Some(s) = &sampler {
        // Through the vma table, so a hot address in libapt says so rather
        // than printing as `?`.
        let vmas = {
            let k = store.data().kernel.lock().unwrap_or_else(|e| e.into_inner());
            let v = k.mem.lock().vmas().to_vec();
            v
        };
        s.report_mapped(&vmas, opts.sysroot.as_deref().and_then(|p| p.to_str()), 20);
        s.append_out(&s.counts.lock().unwrap_or_else(|e| e.into_inner()));
    }

    // Where the pinned objects actually landed. A pin that silently does not
    // take means code running at the wrong address, so report each one: the
    // `mmap` hint is only honoured when the range is free.
    if opts.report_pins {
        let landed = {
            let k = store.data().kernel.lock().unwrap_or_else(|e| e.into_inner());
            let landed = k.mem.lock().log.pin_landed.clone();
            landed
        };
        let mut wrong = 0;
        for (path, want, got) in &landed {
            if want == got {
                eprintln!("[pin] {path} at {want:#x}");
            } else {
                wrong += 1;
                eprintln!("[pin] {path} WANTED {want:#x} GOT {got:#x}");
            }
        }
        let asked = opts.pins.len();
        if landed.len() < asked {
            eprintln!(
                "[pin] {} of {} objects were never reserved",
                asked - landed.len(),
                asked
            );
        }
        if wrong > 0 {
            eprintln!("[pin] {wrong} landed somewhere else; a build against these is not valid");
        }
    }

    if let Some(jit) = store.data().jit.as_ref() {
        let (blocks, calls, translated) = {
            let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
            (sh.blocks, sh.calls, sh.translated.clone())
        };
        if opts.verbose {
            eprintln!("[gex] runtime translation: {blocks} blocks in {calls} compilations");
        }
        if log_on() {
            // Runtime translations only (a unit's entries count as translated too).
            let (units, blocks) = {
                let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
                (sh.elf_units.clone(), sh.provider.keys().copied().collect::<Vec<u64>>())
            };
            pe_units::exit_line(store.data().kernel.lock().unwrap_or_else(|e| e.into_inner()).pid, &units, &blocks);
        }
        if let Some(dir) = &profile_dir {
            // Only addresses in the executable's own image are worth
            // recording: a shared library lands wherever the interpreter put
            // it, and ahead-of-time translation of the executable cannot
            // reach it anyway.
            let (lo, hi) = image.text_range;
            let found: Vec<u64> = translated
                .iter()
                .copied()
                .filter(|a| *a >= lo && *a < hi)
                .collect();
            gex_cache::write_profile(dir, &image_key, &found, PROFILE_LIMIT);
        }
    }
    Ok((exit, stats))
}

/// The processes of this run, while recording: when the run ends, those still
/// going are stopped so that their threads fold their counts in.
static LIVE_PROCESSES: Mutex<Vec<std::sync::Weak<SpawnContext>>> = Mutex::new(Vec::new());

fn note_live_process(spawn: &Arc<SpawnContext>) {
    if !profile::active() {
        return;
    }
    let mut live = LIVE_PROCESSES.lock().unwrap_or_else(|e| e.into_inner());
    live.retain(|w| w.strong_count() > 0);
    live.push(Arc::downgrade(spawn));
}

/// Ask every process still running to stop, as its own end would: each
/// thread stops at its next syscall or safepoint, or wakes from a wait.
pub(crate) fn stop_every_process() {
    let live: Vec<Arc<SpawnContext>> = LIVE_PROCESSES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter_map(|w| w.upgrade())
        .collect();
    for spawn in &live {
        spawn.stopping.store(true, std::sync::atomic::Ordering::Release);
        let k = spawn.kernel.lock().unwrap_or_else(|e| e.into_inner());
        k.futexes.wake_everything();
    }
    ready::notify();
}

/// How many of a process's threads are running guest code, and a fork's
/// request that they stop.
///
/// Linux copies a process's memory at one instant; gex copies it page by
/// page while the other threads go on writing, so without this the child
/// sees each page as it was at a different moment. A list another thread
/// was changing (glibc's thread stacks, moved between its cache and its
/// list in use by every pthread_create and join) arrived as a cycle, and
/// the child's glibc walked it for ever. A thread counts as in guest code
/// from the run loop's entry into it until it blocks in a syscall or
/// returns; at a safepoint or a syscall it stops while a fork copies.
#[derive(Default)]
pub(crate) struct GuestGate {
    pausing: std::sync::atomic::AtomicBool,
    in_guest: Mutex<usize>,
    cv: std::sync::Condvar,
}

impl GuestGate {
    fn enter(&self) {
        let mut n = self.in_guest.lock().unwrap_or_else(|e| e.into_inner());
        while self.pausing.load(std::sync::atomic::Ordering::Acquire) {
            n = self.cv.wait(n).unwrap_or_else(|e| e.into_inner());
        }
        *n += 1;
    }

    fn leave(&self) {
        let mut n = self.in_guest.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        self.cv.notify_all();
    }

    /// No thread of the process in guest code: each stopped here (a fork,
    /// a freeze) or waiting in a system call.
    fn quiet(&self) -> bool {
        *self.in_guest.lock().unwrap_or_else(|e| e.into_inner()) == 0
    }

    /// At a safepoint or syscall: wait here while a fork copies.
    fn pause_point(&self) {
        if self.pausing.load(std::sync::atomic::Ordering::Acquire) {
            self.leave();
            self.enter();
        }
    }

    /// Stop every other thread running guest code until the guard drops.
    /// The caller is outside guest code (the run loop's fork).
    fn pause(&self) -> GatePaused<'_> {
        use std::sync::atomic::Ordering;
        let mut n = self.in_guest.lock().unwrap_or_else(|e| e.into_inner());
        // Another fork is copying: wait for it like any other thread.
        while self.pausing.load(Ordering::Acquire) {
            n = self.cv.wait(n).unwrap_or_else(|e| e.into_inner());
        }
        self.pausing.store(true, Ordering::Release);
        // Bounded: a thread in a long host call (a GL readback) is not
        // waited for past this.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while *n > 0 {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                eprintln!("gex: fork: {} threads did not stop for the copy", *n);
                break;
            }
            n = self.cv.wait_timeout(n, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        GatePaused(self)
    }
}

struct GatePaused<'a>(&'a GuestGate);

impl Drop for GatePaused<'_> {
    fn drop(&mut self) {
        let _n = self.0.in_guest.lock().unwrap_or_else(|e| e.into_inner());
        self.0.pausing.store(false, std::sync::atomic::Ordering::Release);
        self.0.cv.notify_all();
    }
}

/// A process's word to the kernel's freezer
/// (`gex_kernel::cgroup::set_quiescent`): it runs no guest code while no
/// thread of it is in guest code ([`GuestGate::quiet`]).
fn note_quiescence(spawn: &Arc<SpawnContext>, pid: i32) {
    let gate = Arc::downgrade(&spawn.gate);
    gex_kernel::cgroup::set_quiescent(pid, Arc::new(move || gate.upgrade().is_some_and(|g| g.quiet())));
}

/// Whether this thread's call made something the host has yet to finish:
/// a fork's child, a new thread, an exec (`pending_fork`, `pending_spawn`,
/// `pending_exec`). A snapshot does not hold it there.
fn made_half(state: &HostState) -> bool {
    state.pending_fork.is_some() || state.pending_spawn.is_some() || state.pending_exec.is_some()
}

/// Whether any process may have to be held: frozen, stopped, or with a
/// stop to make.
fn holds_any() -> bool {
    snapshot::pending() || gex_kernel::cgroup::any_freezing() || gex_kernel::proc::any_stopped() || gex_kernel::signal::stops_asked()
}

/// At a safepoint or syscall: stop here while this thread's process is
/// frozen (`gex_kernel::cgroup::freezing`, `cgroup.freeze`) or stopped by
/// a signal (`ProcTable::is_stopped`), out of guest code, so that its
/// group counts it frozen; go on when it is thawed or continued, when
/// `SIGKILL` is pending for it (which both let through), or when the
/// process is ending. As `do_freezer_trap` and `do_signal_stop` stop a
/// task on its way back to user space.
/// Whether it held the thread.
fn freeze_point(state: &mut HostState) -> bool {
    if !holds_any() {
        return false;
    }
    let Some(spawn) = state.spawn.clone() else { return false };
    spawn.gate.leave();
    // A snapshot's hold first (`snapshot`), then the freezer's and a stop's.
    // Not with a fork, a new thread or an exec half made (its call returned,
    // the host not yet done with it): a snapshot then had a parent told of
    // a child it did not have.
    let snapped = !made_half(state) && snapshot::park();
    let held = freeze_wait(state);
    spawn.gate.enter();
    snapped || held
}

/// [`freeze_point`] on the way back to guest code at `pc` (a syscall's
/// return, a safepoint's), and then, if it held the thread, what arrived
/// meanwhile is delivered before guest code runs again, as `get_signal`
/// goes on dequeuing after `do_signal_stop`: a stopped process's `SIGHUP`
/// handler runs when it is continued, before anything else it does.
/// `Ok(())` goes on at `pc`; a delivery leaves a resume or an exit set.
fn hold_then_deliver(caller: &mut Caller<'_, HostState>, pc: u64, cause: &'static str) -> Result<()> {
    if !freeze_point(caller.data_mut()) {
        return Ok(());
    }
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    loop {
        // The process ended in another thread (a `SIGKILL` to the stopped
        // process that the other thread took): this one goes too, as at a
        // safepoint. Held again instead, it would find nothing to deliver
        // and the process still stopped, for ever.
        if caller.data().spawn.as_ref().is_some_and(|s| s.stopping.load(std::sync::atomic::Ordering::Acquire)) {
            caller.data_mut().exit = Some(Exit::Status(0));
            return Err(StopExecution.into());
        }
        let ctx_addr = caller.data().thread.ctx_addr;
        let delivery = {
            let mut gm = GuestMem::new(memory.bytes());
            let _ = gm.write_u64(ctx_addr + ctx::PC as u64, pc);
            caller.data_mut().with_kernel(|k| k.deliver_pending(&mut gm))
        };
        match delivery {
            gex_kernel::signal::Delivery::None => {
                // Stopped again by what it delivered.
                if freeze_point(caller.data_mut()) {
                    continue;
                }
                return Ok(());
            }
            gex_kernel::signal::Delivery::Resume(target) => {
                if run_signal_frames(caller, pc)? {
                    return Err(StopExecution.into());
                }
                let state = caller.data_mut();
                state.resume_cause = Some(cause.into());
                state.resume_at = Some(target);
                return Err(StopExecution.into());
            }
            gex_kernel::signal::Delivery::Terminate { signal, core } => {
                caller.data_mut().exit = Some(Exit::Signal {
                    signal: signal as i32,
                    pc,
                    detail: format!("killed by signal {signal}{}", if core { " (core dumped)" } else { "" }),
                    internal: false,
                });
                return Err(StopExecution.into());
            }
        }
    }
}

/// [`freeze_point`] for a thread already out of guest code (its blocking
/// call just ended): it does not go back into guest code while frozen.
/// Whether it held the thread.
fn freeze_wait(state: &mut HostState) -> bool {
    if !holds_any() {
        return false;
    }
    // Its blocking call ended during a snapshot's hold: still, before it
    // writes its result (unless something is half made, as above).
    if !made_half(state) && snapshot::park() {
        return true;
    }
    let Some(spawn) = state.spawn.clone() else { return false };
    // A stop a delivery found (a stop signal with its default action):
    // made here, its parent told, unless the table discards it.
    let pid = state.with_kernel(|k| {
        if let Some(signal) = k.signals.take_stop() {
            k.procs.stop(k.pid, signal);
        }
        k.pid
    });
    let held = |state: &mut HostState| gex_kernel::cgroup::freezing(pid) || state.with_kernel(|k| k.procs.is_stopped(pid));
    if !held(state) {
        return false;
    }
    gex_kernel::cgroup::frozen_changed();
    loop {
        // What other processes have sent is collected while held: a
        // `SIGKILL` lets it go.
        if spawn.stopping.load(std::sync::atomic::Ordering::Acquire) || state.with_kernel(|k| k.signal_pending() && k.signals.kill_pending()) || !held(state) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    gex_kernel::cgroup::frozen_changed();
    true
}

/// Bring every other guest thread to a halt after the process has exited.
fn stop_other_threads(spawn: &SpawnContext, verbose: bool) {
    use std::sync::atomic::Ordering;
    let started = std::time::Instant::now();
    spawn.stopping.store(true, Ordering::Release);
    {
        let k = spawn.kernel.lock().unwrap_or_else(|e| e.into_inner());
        k.futexes.wake_everything();
    }
    let deadline = started + std::time::Duration::from_millis(500);
    while spawn.running.load(Ordering::Acquire) > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    if verbose {
        let left = spawn.running.load(Ordering::Acquire);
        eprintln!(
            "[gex] stopped other threads in {:.0}ms{}",
            started.elapsed().as_secs_f64() * 1000.0,
            if left > 0 {
                format!(", {left} did not stop in time")
            } else {
                String::new()
            }
        );
    }
}

/// What one store may hold. wasmtime defaults to 10,000 instances, but gex
/// adds one per runtime translation, so the default bounds how much guest code
/// a process may execute (and overrunning it surfaces as a guest SIGSEGV).
/// Raised far above anything real; tables and memories with it, since each
/// instance may bring one.
fn store_limits() -> wasmtime::StoreLimits {
    wasmtime::StoreLimitsBuilder::new()
        .instances(1 << 20)
        .tables(1 << 20)
        .memories(1 << 20)
        .build()
}

/// How much of a timed wait's `deadline` is left once `elapsed` has gone by,
/// or `None` when it is up. Read the clock once and pass it here: testing
/// `start.elapsed() >= d` and then computing `d - start.elapsed()` reads it
/// twice, and a thread descheduled between the two (a loaded machine) got a
/// second reading past the deadline and panicked subtracting durations,
/// taking the guest thread with it.
fn time_left(deadline: std::time::Duration, elapsed: std::time::Duration) -> Option<std::time::Duration> {
    deadline.checked_sub(elapsed).filter(|d| !d.is_zero())
}

#[cfg(test)]
mod cache_key_tests {
    use super::{cache_key, Options};

    /// GEX_INLINE_DISPATCH and GEX_T1_FOLD change tier-1's bytes without
    /// showing in `Options`: a key that ignored them served one setting's
    /// modules to the other (a GEX_T1_FOLD=1 run's modules, which then hung
    /// signal-kill, to default runs).
    #[test]
    fn emitter_switches_change_the_key() {
        let image = gex_ld::elf::headers_only(0x40, 56, 1, 0x1000);
        let o = Options::default();
        let base = cache_key(&image, &o, "b");
        assert_eq!(base, cache_key(&image, &o, "b"));
        gex_emit::tier1::set_t1_fold(true);
        let fold = cache_key(&image, &o, "b");
        gex_emit::tier1::set_t1_fold(false);
        gex_emit::tier1::set_inline_dispatch(true);
        let inline = cache_key(&image, &o, "b");
        gex_emit::tier1::set_inline_dispatch(false);
        assert_ne!(base, fold);
        assert_ne!(base, inline);
        assert_ne!(fold, inline);
        assert_eq!(base, cache_key(&image, &o, "b"));
    }
}

#[cfg(test)]
mod time_left_tests {
    use super::time_left;
    use std::time::Duration;

    #[test]
    fn a_deadline_already_past_is_up_rather_than_a_panic() {
        let ms = Duration::from_millis;
        assert_eq!(time_left(ms(50), ms(20)), Some(ms(30)));
        assert_eq!(time_left(ms(50), ms(50)), None);
        // The case that panicked: the clock read past the deadline.
        assert_eq!(time_left(ms(50), ms(51)), None);
        assert_eq!(time_left(Duration::ZERO, ms(1)), None);
    }
}

/// Run a syscall's blocking half outside the kernel lock.
///
/// `service` runs on every turn so host devices keep working while the guest
/// sleeps — without it the compositor deadlocks. `interrupted` reports a
/// pending signal so a blocking syscall gives up with `EINTR` rather than
/// running its full wait.
fn perform_block(
    op: BlockOp,
    data: &mut [u8],
    service: &dyn Fn(&mut [u8]),
    interrupted: &dyn Fn() -> bool,
) -> Result<u64, gex_kernel::errno::Errno> {
    use gex_kernel::errno::Errno;
    // A wait's time is the guest's; this host counts it on its own clock.
    let op = op.slowed();
    /// One turn of a wait loop: let the host do its work, then give up if a
    /// signal has arrived.
    ///
    /// The turn ends early when a syscall elsewhere may have made a
    /// descriptor ready (`ready`); `$seen` is the sequence taken before this
    /// turn's check.
    macro_rules! turn {
        ($what:ident, $seen:expr) => {
            if interrupted() {
                return Err(Errno::EINTR);
            }
            blocked::$what($seen, std::time::Duration::from_millis(1));
        };
    }
    match op {
        BlockOp::FutexWait {
            table,
            uaddr,
            val,
            deadline,
            parked,
            ..
        } => {
            // The re-read has to happen under the queue's own lock, which is
            // what closes the race between checking the word and sleeping.
            // In slices, so a signal for this thread ends the wait (Linux
            // interrupts a futex wait to run a handler; glibc takes EINTR as
            // a spurious wake). Mono's GC suspends threads that sit in
            // condition-variable waits exactly this way.
            let mem = GuestMem::new(data);
            let start = snapshot::Since::now();
            let slice = std::time::Duration::from_millis(20);
            loop {
                let left = match deadline {
                    Some(d) => time_left(d, start.elapsed()).ok_or(Errno::ETIMEDOUT)?.min(slice),
                    None => slice,
                };
                // From the kernel's place on the queue, taken before it
                // checked the word: a wake landing between two slices is a
                // wake, not the next slice's EAGAIN on the changed word.
                let r = match &parked {
                    Some(p) => p.wait(val, left, &|| mem.read_u32(uaddr).ok()),
                    None => table.wait(uaddr, val, Some(left), &|| mem.read_u32(uaddr).ok()),
                };
                match r {
                    Err(Errno::ETIMEDOUT) => {
                        if deadline.is_some_and(|d| start.elapsed() >= d) {
                            return Err(Errno::ETIMEDOUT);
                        }
                        if interrupted() {
                            return Err(Errno::EINTR);
                        }
                    }
                    r => return r.map(|_| 0),
                }
            }
        }
        BlockOp::FutexLockPi { table, uaddr, tid, deadline } => {
            // Counted as waiting since `sys_futex` parked it: no longer, however
            // this ends.
            struct Done<'a>(&'a gex_kernel::futex::FutexTable, u64);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    self.0.pi_done(self.1);
                }
            }
            let _done = Done(&table, uaddr);
            use gex_kernel::futex::pi;
            let start = snapshot::Since::now();
            loop {
                let mut mem = GuestMem::new(&mut *data);
                let v = gex_atomic::load_u32(mem.word_mut(uaddr).ok_or(Errno::EFAULT)?, 0).ok_or(Errno::EFAULT)?;
                match v & pi::TID_MASK {
                    // Free: take it. The waiters bit stays (set) because
                    // others may still sleep on it, so the next unlock goes
                    // through the kernel and wakes one.
                    0 => {
                        if gex_atomic::cas_u32(mem.word_mut(uaddr).ok_or(Errno::EFAULT)?, 0, v, tid | pi::WAITERS).ok_or(Errno::EFAULT)?.is_ok() {
                            return Ok(0);
                        }
                        continue;
                    }
                    owner if owner == tid => return Err(Errno::EDEADLK),
                    _ => {}
                }
                let want = v | pi::WAITERS;
                if v != want && gex_atomic::cas_u32(mem.word_mut(uaddr).ok_or(Errno::EFAULT)?, 0, v, want).ok_or(Errno::EFAULT)?.is_err() {
                    continue;
                }
                let left = match deadline {
                    Some(d) => time_left(d, start.elapsed()).ok_or(Errno::ETIMEDOUT)?,
                    None => std::time::Duration::from_millis(100),
                };
                // In slices: the owner's UNLOCK_PI wakes this, and the word
                // is re-read either way.
                let _ = table.wait(uaddr, want, Some(left.min(std::time::Duration::from_millis(100))), &|| {
                    mem.read_u32(uaddr).ok()
                });
            }
        }
        BlockOp::Sleep(d) => {
            // In slices, so a signal ends it. A flat `sleep(d)` is why
            // `nanosleep` ran its full five seconds against a one-second
            // alarm while QEMU returned `EINTR` after one.
            let start = snapshot::Since::now();
            while start.elapsed() < d {
                if interrupted() {
                    return Err(Errno::EINTR);
                }
                // Saturating: the deadline can pass between the test above
                // and here, and `Duration` subtraction panics on underflow.
                let left = d.saturating_sub(start.elapsed());
                blocked::sleep(left.min(std::time::Duration::from_millis(1)));
            }
            Ok(0)
        }
        // Both are polls; natively a real thread sleeps here, costing nobody.
        BlockOp::Connect { socket } => loop {
            let seen = ready::seq();
            match socket.status() {
                gex_kernel::net::Status::Connecting => {
                    turn!(connect, seen);
                }
                gex_kernel::net::Status::Open => return Ok(0),
                gex_kernel::net::Status::Refused => return Err(Errno::ECONNREFUSED),
                gex_kernel::net::Status::Closed => return Err(Errno::ECONNRESET),
            }
        },
        BlockOp::Poll {
            fds,
            deadline,
            report,
        } => {
            let start = snapshot::Since::now();
            loop {
                let seen = ready::seq();
                service(data);
                if gex_kernel::syscalls::poll_ready(&fds) {
                    let mut mem = GuestMem::new(data);
                    return gex_kernel::syscalls::poll_finish(&fds, &report, &mut mem);
                }
                if deadline.is_some_and(|d| start.elapsed() >= d) {
                    let mut mem = GuestMem::new(data);
                    return gex_kernel::syscalls::poll_finish(&fds, &report, &mut mem);
                }
                turn!(poll, seen);
            }
        }
        BlockOp::WriteStream { handle, buf, len, gathered } => {
            let data = match gathered {
                Some(g) => g.to_vec(),
                None => GuestMem::new(data).read(buf, len)?.to_vec(),
            };
            let mut done = 0usize;
            while done < data.len() {
                let seen = ready::seq();
                if !handle.poll_writable() {
                    // A partial write already delivered is the caller's
                    // answer; only an untouched write reports the signal.
                    if interrupted() {
                        return if done > 0 { Ok(done as u64) } else { Err(Errno::EINTR) };
                    }
                    blocked::write_stream(seen, std::time::Duration::from_millis(1));
                    continue;
                }
                match handle.write_at(0, &data[done..]) {
                    Ok(0) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    Ok(n) => done += n as usize,
                    // Another writer filled it between the check and the
                    // write: wait again, as the page does, never EAGAIN on a
                    // descriptor that is not non-blocking. (Or a small write
                    // waiting for room for all of it.)
                    Err(Errno::EAGAIN) => {
                        blocked::write_stream(seen, std::time::Duration::from_millis(1));
                        continue;
                    }
                    // A partial write already delivered is what the caller
                    // gets; the error belongs to the next call.
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(done as u64)
        }
        BlockOp::ReadStream { handle, buf, len, vectors } => {
            let mut tmp = vec![0u8; len];
            loop {
                let seen = ready::seq();
                service(data);
                if handle.poll_readable() {
                    // Another reader of the same pipe can take what woke
                    // this one: wait again, as the page does.
                    let n = match handle.read_at(0, &mut tmp) {
                        Err(Errno::EAGAIN) => continue,
                        r => r?,
                    };
                    let mut mem = GuestMem::new(data);
                    match &vectors {
                        // A `readv`, read once and scattered.
                        Some(v) => gex_kernel::syscalls::scatter(&mut mem, v, &tmp[..n as usize])?,
                        None => mem.write(buf, &tmp[..n as usize])?,
                    }
                    return Ok(n);
                }
                turn!(read_stream, seen);
            }
        }
        BlockOp::SigSuspend { .. } => loop {
            // Nothing to poll but the signal state, which `interrupted` is.
            let seen = ready::seq();
            service(data);
            if interrupted() {
                return Err(Errno::EINTR);
            }
            blocked::sigsuspend(seen, std::time::Duration::from_millis(1));
        },
        // `rt_sigtimedwait`: until one of `set` is pending (then the kernel
        // takes it, `finish_blocking`), the time is up (`EAGAIN`), or a
        // signal outside the set is delivered (`EINTR`). `interrupted`
        // collects what other processes sent first, so it is asked first.
        BlockOp::SigWait { set, timeout, thread, process } => {
            let start = snapshot::Since::now();
            loop {
                let seen = ready::seq();
                service(data);
                let intr = interrupted();
                if (thread.pending() | process.shared()) & set != 0 {
                    return Ok(0);
                }
                if intr {
                    return Err(Errno::EINTR);
                }
                let left = match timeout {
                    Some(t) => match time_left(t, start.elapsed()) {
                        Some(left) => left,
                        None => return Err(Errno::EAGAIN),
                    },
                    None => std::time::Duration::from_millis(1),
                };
                blocked::sigwait(seen, left.min(std::time::Duration::from_millis(1)));
            }
        }
        // `F_SETLKW`, `F_OFD_SETLKW` or a blocking `flock`: the request
        // again at every release (each one's call wakes the parked,
        // `wakes_fd_waiters`), until it is granted, a signal ends it, or it
        // would now deadlock.
        BlockOp::FileLock { locks, req } => loop {
            let seen = ready::seq();
            match locks.apply(&req) {
                Err(Errno::EAGAIN) => {}
                r => return r,
            }
            turn!(file_lock, seen);
        },
        BlockOp::AcceptWait { socket } => {
            // Only the wait: the descriptor is made by the kernel afterwards,
            // which is the one place that has a descriptor table.
            loop {
                let seen = ready::seq();
                service(data);
                if socket.poll_readable() {
                    return Ok(0);
                }
                turn!(accept, seen);
            }
        }
        BlockOp::WaitChild {
            children,
            procs,
            want,
            wstatus,
            nohang,
            waitid,
            stops,
            continues,
            exits,
            // The children list passed in is already this process's, so ppid
            // is redundant here.
            ppid: _,
        } => {
            let nowait = waitid.is_some_and(|w| w.nowait);
            let candidates: Vec<_> = children
                .iter()
                .filter(|c| want <= 0 || c.pid == want)
                .collect();
            if candidates.is_empty() {
                return Err(Errno::ECHILD);
            }
            loop {
                for c in &candidates {
                    // A stop or a continue not yet reported, when asked for
                    // and the child has not ended (`wait_task_stopped`,
                    // `wait_task_continued`): reported once, unless `WNOWAIT`.
                    if (stops || continues) && c.status.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
                        let mut job = c.job.lock().unwrap_or_else(|e| e.into_inner());
                        let wanted = match job.report {
                            Some(gex_kernel::proc::JobState::CONTINUED) => continues,
                            Some(_) => stops,
                            None => false,
                        };
                        if let (true, Some(word)) = (wanted, job.report) {
                            if !nowait {
                                job.report = None;
                            }
                            drop(job);
                            let mut mem = GuestMem::new(data);
                            if let Some(w) = waitid {
                                return w.report(&mut mem, c.pid, word);
                            }
                            if wstatus != 0 {
                                mem.write_u32(wstatus, word)?;
                            }
                            return Ok(c.pid as u64);
                        }
                    }
                    if !exits {
                        continue;
                    }
                    let mut st = c.status.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(code) = if nowait { *st } else { st.take() } {
                        if let Some(w) = waitid {
                            if !nowait {
                                c.reaped.store(true, std::sync::atomic::Ordering::Release);
                                procs.reap(c.pid);
                            }
                            let mut mem = GuestMem::new(data);
                            return w.report(&mut mem, c.pid, code as u32);
                        }
                        c.reaped.store(true, std::sync::atomic::Ordering::Release);
                        // Collected, so the table can forget it. Without this
                        // an init that respawns for the life of the machine
                        // grows a record per restart.
                        procs.reap(c.pid);
                        if wstatus != 0 {
                            // Already in the kernel's encoding: see
                            // `Exit::wait_status`.
                            let mut mem = GuestMem::new(data);
                            mem.write_u32(wstatus, code as u32)?;
                        }
                        return Ok(c.pid as u64);
                    }
                }
                if nohang {
                    return match waitid {
                        Some(w) => w.report(&mut GuestMem::new(data), 0, 0),
                        None => Ok(0),
                    };
                }
                // A halt reaches a parked `wait4` here; `EINTR` sends it back
                // to a syscall where the halt check stops it.
                if procs.halt_code().is_some() {
                    return Err(Errno::EINTR);
                }
                // And an ordinary signal, which is what a shell's `timeout`
                // relies on: it parks in `wait4` and expects `SIGALRM` to
                // bring it back so it can kill the child.
                if interrupted() {
                    return Err(Errno::EINTR);
                }
                // Any child's condvar will do to park on; they are woken
                // together with the status they set.
                let c = candidates[0];
                let guard = c.status.lock().unwrap_or_else(|e| e.into_inner());
                let _ = c
                    .done
                    .wait_timeout(guard, std::time::Duration::from_millis(20));
            }
        }
    }
}

/// A blocked syscall's wait (`perform_block`), one function for each thing
/// it waits on, never inlined: a host stack of a hung guest's threads (gdb's)
/// then says what each waits in, where the arms' shared wait would name only
/// itself. A call each, nothing more.
mod blocked {
    macro_rules! waits {
        ($($what:ident),*) => {$(
            #[inline(never)]
            pub fn $what(seen: u64, max: std::time::Duration) {
                super::ready::wait(seen, max);
                // Not a tail call, which would leave no frame of its own,
                // and not the same code as its siblings, to be folded.
                std::hint::black_box(stringify!($what));
            }
        )*};
    }
    waits!(connect, poll, write_stream, read_stream, sigsuspend, sigwait, accept, file_lock);

    /// A sleep's (nanosleep, a Windows program's `Sleep`).
    #[inline(never)]
    pub fn sleep(d: std::time::Duration) {
        std::thread::sleep(d);
        std::hint::black_box("sleep");
    }
}

/// Run one guest thread until it stops.
///
/// A loop rather than a single call because a signal, a `sigreturn`, a
/// freshly translated block or a `clone` all redirect execution by unwinding
/// out of wasm and re-entering at a new address. `clone` in particular has to
/// start its host thread from here: doing it inside the syscall import would
/// mean spawning while a wasm frame is live and the store is borrowed.
enum Stopped {
    Exited(Exit),
    /// The guest called `execve`; the caller must build the new program.
    Exec(ExecRequest),
}

fn run_thread_loop(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
    ctx_addr: u64,
    entry: u64,
) -> Result<Stopped> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::RUN);
    // A live guest thread, for a snapshot's hold to wait for.
    let _live = {
        let tid = store.data().thread.tid;
        snapshot::Live::enter(store.data().memory.as_ref(), ctx_addr, tid)
    };
    let enter = instance
        .get_func(&mut *store, exports::ENTER)
        .ok_or_else(|| anyhow!("translated module does not export `enter`"))?;
    store.data_mut().root_enter = Some(enter.clone());
    // This host thread's processor time is its process's while it runs here.
    usage::install();
    let _cpu = store.data_mut().with_kernel(|k| usage::Counting::enter(k));
    // Units for code that is in place before the first instruction (the
    // interpreter, which gex's loader places): installed now, not at the
    // first syscall, or what runs before it -- ld.so relocating itself --
    // goes to the runtime translator in every process. The maps stay
    // pending for the first syscall's other consumers.
    if store.data().jit.is_some() {
        let pending: Vec<gex_kernel::CodeMap> = store.data_mut().with_kernel(|k| k.mem.lock().log.new_code.clone());
        if !pending.is_empty() {
            let place = wasmtime::Func::wrap(&mut *store, move |mut caller: Caller<'_, HostState>| -> wasmtime::Result<()> {
                crate::host(pe_units::on_elf_maps(&mut caller, &pending))
            });
            place.call(&mut *store, &[], &mut [])?;
        }
    }
    let mut pc = entry;
    let gate = store.data().spawn.as_ref().map(|s| Arc::clone(&s.gate));
    // The protection table as the map stands, before the first instruction:
    // what the loader placed, or a thread's stack its maker mapped.
    if let Some(memory) = store.data().memory.clone() {
        store.data_mut().with_kernel(|k| k.flush_perms(&mut GuestMem::new(memory.bytes())));
    }
    loop {
        if let Some(g) = &gate {
            g.enter();
        }
        let result = match alt_enter_in_store(store, ctx_addr, pc) {
            Ok(Some(alt)) => alt.call(&mut *store, &[Val::I32(ctx_addr as i32), Val::I64(pc as i64)], &mut []),
            Ok(None) => enter.call(&mut *store, &[Val::I32(ctx_addr as i32), Val::I64(pc as i64)], &mut []),
            Err(e) => Err(wasmtime::Error::from_anyhow(e)),
        }
        .map_err(anyhow::Error::from);
        if let Some(g) = &gate {
            g.leave();
        }
        if let Some(req) = store.data_mut().pending_fork.take() {
            fork_process(&*store, req, false)?;
        }
        if let Some(child) = store.data_mut().pending_spawn.take() {
            let cx = store
                .data()
                .spawn
                .clone()
                .ok_or_else(|| anyhow!("clone with no spawn context"))?;
            start_guest_thread(cx, child)?;
        }
        if let Some(req) = store.data_mut().pending_exec.take() {
            return Ok(Stopped::Exec(req));
        }
        match result {
            // Falling off the end of translated code means the guest returned
            // from its entry point, which Linux treats as an exit.
            Ok(()) => {
                return Ok(Stopped::Exited(
                    store.data().exit.clone().unwrap_or(Exit::Status(0)),
                ))
            }
            Err(e) => {
                if let Some(next) = store.data_mut().resume_at.take() {
                    note_resume(store.data_mut(), next, "run loop");
                    pc = next;
                    continue;
                }
                if let Some(x) = store.data().exit.clone() {
                    return Ok(Stopped::Exited(x));
                }
                // A dispatch through a slot this thread's table has not reached
                // yet. Every thread shares the dispatch directory (in guest
                // memory) but has its own table, so one thread can publish a
                // slot another's table is still too short for. Recoverable
                // exactly: both indirect transfers write the target into the
                // context before taking it, so no progress was lost.
                if is_stale_table_trap(&e) {
                    if let Some(next) = catch_up_and_resume(store, ctx_addr)? {
                        pc = next;
                        continue;
                    }
                }
                // A wild pointer in a Linux guest: the process dies of
                // SIGSEGV, as it would natively, or its handler runs. The
                // translated code cannot say which instruction faulted, so
                // the handler sees the context as last written back.
                // Any other trap in guest code the same way, as the signal
                // Linux raises for it ([`trap_signal`]); it used to end the
                // process as a failed child, status 127.
                let other = trap_signal(&e).filter(|&s| {
                    s != signal::SIGSEGV as u32
                        || !matches!(e.downcast_ref::<wasmtime::Trap>(), Some(wasmtime::Trap::MemoryOutOfBounds))
                });
                let other = other.filter(|_| fault_hook_of(store.data()).is_none() && !crate::dylink::behind(store.data()));
                if let Some(signo) = other {
                    let detail = e.downcast_ref::<wasmtime::Trap>().map(|t| t.to_string()).unwrap_or_default();
                    let at = store.data().memory.clone().map(|m| read_u64(m.bytes(), (ctx_addr + ctx::PC as u64) as usize)).unwrap_or(0);
                    if trace_on::guest_fault() {
                        // A trap's signal goes to the handler at the PC last
                        // written back (a block's start), with no address:
                        // say which trap, and where in the wasm.
                        eprintln!("gex: trap in guest code ({detail}), signal {signo} at the context's pc {at:#x}, thread {}: {e:?}", store.data().thread.tid);
                    }
                    // A wasm32 program's handler runs from a frame its own code
                    // finds at a syscall's return (libgex `__gex_signal_frames`),
                    // and the frames that trapped are gone: it dies of the
                    // signal, as with a handler that returns. Translated code's
                    // handler is guest code, run from the frame.
                    let wasm32 = store.data().jit.as_ref().is_some_and(|j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).wasm_program);
                    if let (false, Some(memory)) = (wasm32, store.data().memory.clone()) {
                        let mut gm = GuestMem::new(memory.bytes());
                        if let gex_kernel::signal::Delivery::Resume(target) =
                            store.data_mut().with_kernel(|k| k.raise_fault(&mut gm, signo, at, 0))
                        {
                            note_resume(store.data_mut(), target, "trap signal");
                            pc = target;
                            continue;
                        }
                    }
                    return Ok(Stopped::Exited(Exit::Signal { signal: signo as i32, pc: at, detail, internal: false }));
                }
                if matches!(e.downcast_ref::<wasmtime::Trap>(), Some(wasmtime::Trap::MemoryOutOfBounds)) {
                    let action = store.data_mut().with_kernel(|k| k.signals.action(signal::SIGSEGV as u32));
                    // GEX_TRACE_SEGV=1: where (with GEX_WASM_BACKTRACE=1, the wasm frames).
                    if trace_on::segv() > 0 {
                        eprintln!("gex: guest memory access out of bounds: {e:?}");
                        // The context's PC is the last one stored: the faulting block's entry, or near it.
                        if let Some(memory) = store.data().memory.clone() {
                            let at = read_u64(memory.bytes(), (ctx_addr + ctx::PC as u64) as usize);
                            eprintln!("gex: thread {} context pc {at:#x}", store.data().thread.tid);
                            let maps = store.data_mut().with_kernel(|k| k.mem.lock().proc_maps());
                            // GEX_TRACE_SEGV=2: the whole map, to place the registers.
                            if trace_on::segv() == 2 {
                                eprintln!("gex: guest maps:\n{maps}");
                                // And the first words at each register that points into memory.
                                let bytes = memory.bytes();
                                for r in 0..16u64 {
                                    let v = read_u64(bytes, (ctx_addr + ctx::x(r as u8) as u64) as usize);
                                    if v >= 0x10000 && (v as usize) + 64 <= bytes.len() {
                                        let words: Vec<String> = (0..8).map(|i| format!("{:#x}", read_u64(bytes, v as usize + i * 8))).collect();
                                        eprintln!("gex: x{r} {v:#x}: {}", words.join(" "));
                                    }
                                }
                                // GEX_TRACE_ADDRS=hex,hex,...: the same for chosen addresses.
                                for a in std::env::var("GEX_TRACE_ADDRS").unwrap_or_default().split(',') {
                                    let Ok(v) = u64::from_str_radix(a.trim().trim_start_matches("0x"), 16) else { continue };
                                    if (v as usize) + 64 <= bytes.len() {
                                        let words: Vec<String> = (0..8).map(|i| format!("{:#x}", read_u64(bytes, v as usize + i * 8))).collect();
                                        eprintln!("gex: {v:#x}: {}", words.join(" "));
                                    }
                                }
                            }
                            for l in maps.lines() {
                                let mut r = l.split(|c| c == '-' || c == ' ');
                                let (Some(a), Some(b)) = (r.next(), r.next()) else { continue };
                                let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) else { continue };
                                if (a..b).contains(&at) {
                                    eprintln!("gex: in {l}");
                                }
                            }
                            // And the registers and the return addresses on the stack, as GEX_DUMP_ABORT prints them.
                            let vmas = store.data_mut().with_kernel(|k| k.mem.lock().vmas().to_vec());
                            let tid = store.data().thread.tid;
                            let mut gm = GuestMem::new(memory.bytes());
                            dump_guest(&mut gm, ctx_addr, tid, &vmas);
                        }
                    }
                    if action.handler == 0 {
                        return Ok(Stopped::Exited(Exit::Signal {
                            signal: signal::SIGSEGV,
                            pc: 0,
                            detail: "guest memory access out of bounds".into(),
                            internal: false,
                        }));
                    }
                    // A handler (a null pointer's read, which traps at the null
                    // guard, gex_abi::NULL_GUARD): its frame goes on the
                    // context as the faulting code last wrote it back -- the
                    // block's start in tier-1 -- with the fault's address
                    // unknown (0, a null pointer's).
                    if let Some(memory) = store.data().memory.clone() {
                        let at = read_u64(memory.bytes(), (ctx_addr + ctx::PC as u64) as usize);
                        let mut gm = GuestMem::new(memory.bytes());
                        match store.data_mut().with_kernel(|k| k.raise_fault(&mut gm, signal::SIGSEGV as u32, at, 0)) {
                            gex_kernel::signal::Delivery::Resume(target) => {
                                note_resume(store.data_mut(), target, "SIGSEGV");
                                pc = target;
                                continue;
                            }
                            _ => {
                                return Ok(Stopped::Exited(Exit::Signal {
                                    signal: signal::SIGSEGV,
                                    pc: at,
                                    detail: "guest memory access out of bounds".into(),
                                    internal: false,
                                }))
                            }
                        }
                    }
                }
                return Err(classify_trap(e, store));
            }
        }
    }
}

/// A guest thread's whole host life, once it has a host thread.
fn guest_thread_body(cx: Arc<SpawnContext>, child: ThreadState) {
    let running = Arc::clone(&cx.running);
    match run_guest_thread(Arc::clone(&cx), child) {
        Err(e) => {
            eprintln!("gexc: thread {} failed: {e:#}", child.tid);
            // A thread that fails takes its process with it, as on
            // Linux: otherwise the other threads sit in a futex
            // forever and every descriptor it holds stays open.
            end_process(&cx, Exit::Signal {
                signal: signal::SIGSEGV,
                pc: 0,
                detail: format!("thread {} failed: {e:#}", child.tid),
                internal: true,
            });
            let mut k = cx.kernel.lock().unwrap_or_else(|e| e.into_inner());
            gex_kernel::syscalls::outgrow_ending(k.pid, signal::SIGSEGV as i32, &k.procs);
            k.release_at_exit();
        }
        // `exit_group` or a fatal signal on this thread: the process
        // ends with it, and the first thread, parked in a futex
        // (`pthread_join`) or running, must hear how.
        Ok(Some(exit)) => end_process(&cx, exit),
        Ok(None) => {}
    }
    running.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
}

type Runner = std::sync::mpsc::Sender<(Arc<SpawnContext>, ThreadState)>;

thread_local! {
    /// The host thread this host thread's `clone` was promised
    /// (`take_runner`), until `start_guest_thread` hands it the guest thread
    /// or `give_runner` lets it go. The kernel's thread maker promises and
    /// the thread start follows on the same host thread, with no other
    /// `clone` of it in between.
    static PROMISED: std::cell::RefCell<Option<Runner>> = const { std::cell::RefCell::new(None) };
}

/// The kernel's `ThreadRunners::take` here: a host thread for the guest
/// thread being made, started now and parked until it has one, so that a
/// host that will not start another (a task limit) makes the guest's
/// `clone` say `EAGAIN` before any of the thread exists, as Linux does at
/// its own limit.
fn take_runner() -> bool {
    if PROMISED.with(|p| p.borrow().is_some()) {
        return true;
    }
    let (tx, rx) = std::sync::mpsc::channel::<(Arc<SpawnContext>, ThreadState)>();
    let started = std::thread::Builder::new().name("gex-tid".into()).stack_size(guest_thread_stack()).spawn(move || {
        // A promise given back (or its holder gone) ends the wait unused.
        let Ok((cx, child)) = rx.recv() else { return };
        // Named by its guest tid, as a thread spawned for it is (per-thread
        // CPU by name).
        (gex_kernel::hostos::calls().name_thread)(&format!("gex-tid-{}", child.tid));
        guest_thread_body(cx, child);
    });
    match started {
        Ok(_) => {
            PROMISED.with(|p| *p.borrow_mut() = Some(tx));
            true
        }
        Err(_) => false,
    }
}

/// The kernel's `ThreadRunners::give`: the thread was not made after all.
fn give_runner() {
    PROMISED.with(|p| p.borrow_mut().take());
}

/// Start a host thread for a guest thread a `clone` (or an NT thread
/// creation) asked for: the one its `clone` was promised, else a new one.
/// Called between guest calls, where nothing is borrowed.
fn start_guest_thread(cx: Arc<SpawnContext>, child: ThreadState) -> Result<()> {
    // Detached: a guest thread is joined through its own futex, not
    // through the host's handle, and `exit_group` ends the process
    // whatever its threads are doing.
    cx.running.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    if let Some(tx) = PROMISED.with(|p| p.borrow_mut().take()) {
        if let Err(std::sync::mpsc::SendError((cx, _))) = tx.send((Arc::clone(&cx), child)) {
            cx.running.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            return Err(anyhow!("thread {}: its promised host thread is gone", child.tid));
        }
        return Ok(());
    }
    // Counted as being started until it is in its run loop, for a
    // snapshot's hold.
    let starting = snapshot::Starting::new();
    let spawned = std::thread::Builder::new()
        .name(format!("gex-tid-{}", child.tid))
        .stack_size(guest_thread_stack())
        .spawn({
            let cx = Arc::clone(&cx);
            move || {
                starting.carry();
                guest_thread_body(cx, child)
            }
        });
    if spawned.is_err() {
        cx.running.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
    spawned.context("spawning a guest thread")?;
    Ok(())
}

/// Build and start a child process.
///
/// A forked child is the same program at the same addresses, so it reuses
/// every module the parent translated. What it cannot share is the memory: it
/// gets a fresh one with the parent's mapped regions copied in — one address
/// space per process, no copy-on-write, since wasm cannot fault on a write.
/// Copies the parent's mapped regions into the child's fresh (all-zero)
/// memory, skipping what is zero already: ranges the kernel knows are
/// (`MemoryMap::clean`, the caller's), the pages the host never gave the
/// parent (`/proc/self/pagemap` says neither present nor swapped) without
/// reading them, and the present pages that read as zero without writing
/// them. Wine under 32-bit Wine reserves ~2.5 GiB of address space, almost none of
/// it touched, and copying it whole was 2-3 s of every fork -- twice per Wine
/// child, whose `spawn_process` forks and forks again.
struct SparseCopy {
    pagemap: Option<std::fs::File>,
    buf: Vec<u8>,
    /// Where there is no `pagemap` (macOS): which host pages were ever
    /// touched, by `mincore` ([`gex_mem::host_pages_touched`]).
    touched: Vec<u8>,
}

impl SparseCopy {
    const PAGE: usize = 4096;

    /// [`Self::copy`] of `[a, b)` from `from` (bytes `src`) into `to` (bytes
    /// `dst`), its host-page-aligned interior taken copy-on-write instead
    /// where the host can ([`gex_mem::GuestMemory::cow_from`]): the child
    /// shares the parent's pages until one writes, as a fork's do on
    /// Linux. The edges, and all of it where the remap is refused or
    /// `GEX_FORK_COPY=1`, are copied. Bytes copied, and bytes shared.
    fn copy_or_share(&mut self, from: &gex_mem::GuestMemory, to: &gex_mem::GuestMemory, src: &[u8], dst: &mut [u8], a: usize, b: usize) -> (usize, usize) {
        static COPY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let copy_only = *COPY.get_or_init(|| std::env::var_os("GEX_FORK_COPY").is_some());
        if let (false, Some(page)) = (copy_only, gex_mem::GuestMemory::alias_page()) {
            let page = page as usize;
            let (ia, ib) = (a.next_multiple_of(page), b / page * page);
            if ia < ib && to.cow_from(from, ia as u64, (ib - ia) as u64) {
                let edges = self.copy(src, dst, a, ia) + self.copy(src, dst, ib, b);
                return (edges, ib - ia);
            }
        }
        (self.copy(src, dst, a, b), 0)
    }
    /// Pages looked up per `pagemap` read.
    const BATCH: usize = 4096;

    fn new() -> Self {
        let pagemap = (std::env::var_os("GEX_FORK_FULL_COPY").is_none())
            .then(|| std::fs::File::open("/proc/self/pagemap").ok())
            .flatten();
        SparseCopy { pagemap, buf: vec![0; Self::BATCH * 8], touched: Vec::new() }
    }

    /// Bytes written to `dst` (the non-zero pages of `src[a..b]`).
    fn copy(&mut self, src: &[u8], dst: &mut [u8], a: usize, b: usize) -> usize {
        let page = Self::PAGE;
        // Unaligned edges are copied as they are.
        let (pa, pb) = (a.next_multiple_of(page), b / page * page);
        if pa >= pb {
            dst[a..b].copy_from_slice(&src[a..b]);
            return b - a;
        }
        dst[a..pa].copy_from_slice(&src[a..pa]);
        dst[pb..b].copy_from_slice(&src[pb..b]);
        let mut written = (pa - a) + (b - pb);
        self.nonzero_pages(src, pa, pb, &mut |r| {
            dst[r.clone()].copy_from_slice(&src[r.clone()]);
            written += r.len();
        });
        written
    }

    /// Each page of `src[pa..pb]` (both page-aligned) that the host gave and
    /// that does not read as zero, to `found`: what a copy has to carry, a
    /// fork's or a snapshot's (`snapshot`).
    fn nonzero_pages(&mut self, src: &[u8], pa: usize, pb: usize, found: &mut dyn FnMut(std::ops::Range<usize>)) {
        use std::os::unix::fs::FileExt;
        let page = Self::PAGE;
        let base = src.as_ptr() as usize;
        let mut p = pa;
        while p < pb {
            let n = ((pb - p) / page).min(Self::BATCH);
            // Each entry: bit 63 present, bit 62 swapped. Without the file
            // (or on a short read) every page counts as there.
            let entries = self.pagemap.as_ref().and_then(|f| {
                let off = ((base + p) / page * 8) as u64;
                f.read_exact_at(&mut self.buf[..n * 8], off).ok().map(|()| &self.buf[..n * 8])
            });
            // Without a pagemap: the host's `mincore` (macOS), where a
            // read of a page never touched would make the host give it.
            let host_page = if entries.is_none() && std::env::var_os("GEX_FORK_FULL_COPY").is_none() {
                gex_mem::host_pages_touched(base + p, n * page, &mut self.touched)
            } else {
                None
            };
            let first_host_page = host_page.map(|hp| (base + p) / hp);
            // A host file's pages ([`gex_mem::GuestMemory::map_file`]): one
            // never read in is the file's bytes, not zero, though neither
            // the pagemap nor `mincore` counts it.
            let file_pages = gex_mem::file_backed(base + p, n * page);
            for k in 0..n {
                let present = file_pages || match (entries, host_page, first_host_page) {
                    (Some(e), _, _) => u64::from_le_bytes(e[k * 8..k * 8 + 8].try_into().unwrap()) >> 62 != 0,
                    (None, Some(hp), Some(first)) => self.touched.get((base + p + k * page) / hp - first).is_none_or(|&t| t != 0),
                    _ => true,
                };
                if !present {
                    continue;
                }
                let r = p + k * page..p + (k + 1) * page;
                if src[r.clone()].chunks(64).all(|c| c.iter().fold(0u8, |x, &y| x | y) == 0) {
                    continue;
                }
                found(r);
            }
            p += n * page;
        }
    }
}

/// `GEX_WASM_TRACE`: say what loading wasm modules costs.
pub(crate) fn wasm_trace() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GEX_WASM_TRACE").is_some())
}

/// The trace switches, each read once: several are asked at every guest
/// fault (ART's collector takes thousands a second) or translation miss,
/// where reading the environment each time took its lock and copied.
pub(crate) mod trace_on {
    fn set(name: &str) -> bool {
        std::env::var_os(name).is_some()
    }

    macro_rules! switch {
        ($f:ident, $name:literal) => {
            pub(crate) fn $f() -> bool {
                static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                *ON.get_or_init(|| set($name))
            }
        };
    }

    switch!(guest_fault, "GEX_TRACE_GUEST_FAULT");
    switch!(exit, "GEX_TRACE_EXIT");
    switch!(guard, "GEX_TRACE_GUARD");
    switch!(misses, "GEX_TRACE_MISSES");
    switch!(oob, "GEX_TRACE_OOB");
    switch!(wine32, "GEX_WINE32_TRACE");
    switch!(verbose_objects, "GEX_VERBOSE_OBJECTS");

    /// `GEX_TRACE_SEGV`: 0 unset, 2 for `2`, else 1.
    pub(crate) fn segv() -> u8 {
        static L: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
        *L.get_or_init(|| match std::env::var("GEX_TRACE_SEGV") {
            Ok(v) if v == "2" => 2,
            Ok(_) => 1,
            Err(_) => 0,
        })
    }
}

/// A process's memory as another process's `process_vm_readv` and
/// `process_vm_writev` reach it.
struct PeerMemory(gex_mem::GuestMemory);

impl gex_kernel::proc::PeerMem for PeerMemory {
    fn read(&self, addr: u64, out: &mut [u8]) -> bool {
        let b = self.0.bytes();
        match usize::try_from(addr).ok().and_then(|a| Some(a..a.checked_add(out.len())?)) {
            Some(r) if r.end <= b.len() => {
                out.copy_from_slice(&b[r]);
                true
            }
            _ => false,
        }
    }

    fn write(&self, addr: u64, data: &[u8]) -> bool {
        let b = self.0.bytes();
        match usize::try_from(addr).ok().and_then(|a| Some(a..a.checked_add(data.len())?)) {
            Some(r) if r.end <= b.len() => {
                b[r].copy_from_slice(data);
                true
            }
            _ => false,
        }
    }
}

/// Publish `k`'s process's address space, `memory` and its map, for other
/// processes (`ProcTable::set_vm`): at its start, a fork, and each `execve`.
fn publish_vm(k: &Kernel, memory: &gex_mem::GuestMemory) {
    let vm = gex_kernel::proc::PeerVm { mm: k.mem.shared(), mem: Arc::new(PeerMemory(memory.clone())), fs: Some(Arc::downgrade(&k.proc_fs)), rlimits: Some(Arc::downgrade(&k.rlimits)), creds: Some(Arc::downgrade(&k.creds)) };
    k.procs.set_vm(k.pid, Some(Arc::new(vm)));
    let held = memory.clone();
    k.mem.lock().set_resident(gex_kernel::mem::Resident(Arc::new(move |a, b| held.resident(a, b))));
    // `GEX_RSS_MAP=SECS`: that many seconds in, what the host holds of this
    // process's memory by mapping, largest first (a diagnostic).
    if let Some(secs) = std::env::var("GEX_RSS_MAP").ok().and_then(|v| v.parse::<u64>().ok()) {
        // Held weakly: a process that ends first takes its map with it.
        let mm = k.mem.downgrade();
        let pid = k.pid;
        let _ = std::thread::Builder::new().name("gex-rss-map".into()).spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            let Some(mm) = mm.upgrade() else { return };
            let rows = mm.lock().resident_by_origin();
            let total: u64 = rows.iter().map(|r| r.0).sum();
            eprintln!("gex: rss map of {pid}: {} MiB held", total >> 20);
            for (n, what) in rows.iter().take(25) {
                eprintln!("gex: rss map of {pid}: {:>8} KiB {what}", n >> 10);
            }
        });
    }
    // What the guest empties with `madvise(MADV_DONTNEED)` given back to
    // the host as fresh zero pages, rather than written over with zeros
    // and kept (`GEX_NO_DISCARD=1`: written over, and moves copied, as
    // before).
    // And what it moves with `mremap` moved as whole pages, not copied.
    if let Some(page) = gex_mem::GuestMemory::discard_page().filter(|_| std::env::var_os("GEX_NO_DISCARD").is_none()) {
        let (d, mv) = (memory.clone(), memory.clone());
        let mut pages = gex_kernel::mem::HostPages::new(page, Arc::new(move |start, len| d.discard(start, len)), Arc::new(move |dst, src, len| mv.move_pages(dst, src, len)));
        // `GEX_MAP_FILES=1`: a private mapping of a host file takes the
        // file's own pages, clean and shared by every process that maps it,
        // rather than a copy read in that is each process's own.
        if std::env::var("GEX_MAP_FILES").as_deref() == Ok("1") {
            let f = memory.clone();
            pages = pages.with_map_file(Arc::new(move |start, len, fd, offset| f.map_file(start, len, fd, offset)));
        }
        k.mem.lock().set_host_pages(pages);
    }
    // Two shared mappings of one file in the process as one memory, where
    // the host can map its pages twice (`GEX_NO_ALIAS=1`: copies kept in
    // step at system calls, as before).
    if let Some(page) = gex_mem::GuestMemory::alias_page().filter(|_| std::env::var_os("GEX_NO_ALIAS").is_none()) {
        let (a, u) = (memory.clone(), memory.clone());
        k.mem.lock().set_host_alias(gex_kernel::mem::HostAlias {
            page,
            alias: Arc::new(move |dst, src, len| a.alias(dst, src, len)),
            unalias: Arc::new(move |start, len| u.unalias(start, len)),
        });
    }
}

fn fork_process(store: &impl wasmtime::AsContext<Data = HostState>, req: ForkRequest, inside: bool) -> Result<()> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::FORK);
    let pid = req.pid;
    if let Some(aot) = store.as_context().data().spawn.as_ref().and_then(|s| s.opts.aot.clone()) {
        if aot.single_process {
            bail!(
                "gex-eject: the program forked, and the session {} was ejected from never did: \
                 its runtime is single-process. Record a session that forks",
                aot.label
            );
        }
    }
    let cx = store
        .as_context()
        .data()
        .spawn
        .clone()
        .ok_or_else(|| anyhow!("fork with no spawn context"))?;
    let parent_mem = store
        .as_context()
        .data()
        .memory
        .clone()
        .ok_or_else(|| anyhow!("guest memory unavailable"))?;

    // The child's kernel is a copy of the parent's: descriptors are `Arc`
    // handles, so parent and child share the open file descriptions exactly
    // as Linux does, while the VMA tree and the child list are its own.
    // The other threads hold still from the parent's map to the end of the
    // copy, so the child gets the memory of one moment (`GuestGate`). Not a
    // native wasm32 program's fork (`inside`, made within the syscall): its
    // code has safepoints only where gexcc put polls, so a thread computing
    // without system calls would never stop.
    let paused = (!inside).then(|| cx.gate.pause());
    let (mut child_kernel, regions, ctx_addr) = {
        let k = cx.kernel.lock().unwrap_or_else(|e| e.into_inner());
        // What the parent has mapped, less what it is known to hold only
        // zeros (its reservations): the child's memory is zero already.
        let regions: Vec<(u64, u64)> = {
            let mm = k.mem.lock();
            mm.vmas().iter().flat_map(|v| mm.dirty_parts(v.start, v.end)).collect()
        };
        if std::env::var_os("GEX_FORK_VMAS").is_some() {
            for v in k.mem.lock().vmas().iter().filter(|v| v.end - v.start >= 16 << 20) {
                eprintln!("gex: fork vma {:#x}..{:#x} {} MiB prot {} {:?} code {}", v.start, v.end, (v.end - v.start) >> 20, v.prot, v.name, v.code.is_some());
            }
        }
        let mut child = k.fork_kernel_from(store.as_context().data().thread.ctx_addr);
        gex_kernel::entropy::fork(k.pid, pid);
        child.pid = pid;
        child.tid = pid;
        child.forget_own_pidfds();
        (child, regions, store.as_context().data().thread.ctx_addr)
    };

    // The child gets its own translation state, a copy of the parent's as
    // its memory is: what it maps from now on is its own, and a sibling may
    // have other code at the same address (each of the zygote's children
    // loads its own libraries, in its own order, and its JIT writes its own
    // code), so a translation one makes is not the other's. Sharing it ran
    // one app's code in another (siblingcode.c). A program with shared
    // libraries also gets its own function table and link map this way: a
    // library the child dlopens is mapped and initialised in the child's
    // memory only. Taken before the memory is copied: a dlopen in between
    // leaves the child with the data and no link-map entry, and the child
    // loads it again if it asks.
    let jit_shared = cx.jit_shared.as_ref().map(|s| {
        let s0 = s.lock().unwrap_or_else(|e| e.into_inner());
        Arc::new(Mutex::new(s0.fork_copy()))
    });

    let shared = wasmtime::SharedMemory::new(
        &cx.engine,
        guest_memory_type(),
    )
    .context("creating the child's memory")?;
    let child_mem = gex_mem::GuestMemory::new(shared);
    let copy_t0 = std::time::Instant::now();
    let mut copied = 0usize;
    let mut shared_total = 0usize;
    {
        let src = parent_mem.bytes();
        let dst = child_mem.bytes();
        // Everything below the executable: the register contexts, and the
        // dispatch directory that says which table slots a page owns. The
        // directory begins *at* RESERVED_END, not before it -- copying only up
        // to that boundary leaves the child with an all-zero directory, so
        // every page resolves to the miss stub and the first branch after the
        // fork translates the same block forever.
        // Sparsely too: the child's memory is fresh zero, and the M64
        // directory is 66 MiB, mostly untouched, which a whole copy made
        // the host give both processes (on macOS, a read alone does).
        let mut sparse = SparseCopy::new();
        let mut shared_bytes = 0usize;
        let mut take = |sparse: &mut SparseCopy, a: usize, b: usize| {
            let (c, sh) = sparse.copy_or_share(&parent_mem, &child_mem, src, dst, a, b);
            shared_bytes += sh;
            c
        };
        let low = gex_abi::DISPATCH_DIR_END as usize;
        copied += take(&mut sparse, 0, low);
        // An M64 memory's directory and patched bits are its dense tables
        // above 4 GiB instead.
        if gex_abi::mem64() {
            // (not the protection table after them: the child's kernel
            // writes its own, `Kernel::flush_perms`)
            let (a, b) = (gex_abi::DISPATCH_DIR64 as usize, gex_abi::PERM_TABLE64 as usize);
            copied += take(&mut sparse, a, b);
        }
        for (start, end) in &regions {
            let (a, b) = (*start as usize, (*end as usize).min(src.len()));
            if a < b {
                copied += take(&mut sparse, a, b);
            }
        }
        drop(take);
        shared_total = shared_bytes;
        // `fork` returns zero in the child, and a clone that named a stack
        // starts on it.
        let mut gm = GuestMem::new(dst);
        let _ = gex_kernel::syscalls::set_result(&mut gm, ctx_addr, 0);
        if req.child_stack != 0 {
            let _ = gm.write_u64(ctx_addr + ctx::sp_slot(child_kernel.compat) as u64, req.child_stack);
        }
        if let Some(tls) = req.tls {
            let _ = gm.write_u64(ctx_addr + ctx::TPIDR as u64, tls);
        }
        // A monitor is per-thread; the child's starts clear.
        let _ = gm.write_u64(ctx_addr + ctx::MON_SIZE as u64, 0);
    }
    drop(paused);
    publish_vm(&child_kernel, &child_mem);
    // The child's protection table, before it runs: its memory is new.
    child_kernel.flush_perms(&mut GuestMem::new(child_mem.bytes()));

    if wasm_trace() {
        eprintln!(
            "gex: fork {pid}: copied {} MiB of the parent's memory and shared {} MiB copy-on-write in {:.2}s",
            copied >> 20,
            shared_total >> 20,
            copy_t0.elapsed().as_secs_f64()
        );
    }
    let entry = {
        let data = child_mem.bytes();
        read_u64(data, (ctx_addr + ctx::PC as u64) as usize)
    };
    let dl_tls = crate::dylink::fork_tls(store.as_context().data());
    start_child(&cx, child_kernel, child_mem, jit_shared, dl_tls, ctx_addr, entry)?;
    Ok(())
}

/// A child process's context, and its first thread started at `entry` (its
/// context at `ctx_addr`) on a host thread of its own: a fork's child
/// (`fork_process`), or a snapshot's process restored beside the run's own
/// (`snapshot::restore_children`). Its kernel and memory are made; the
/// process is in the table. The context, for its other threads.
pub(crate) fn start_child(
    cx: &Arc<SpawnContext>,
    mut child_kernel: Kernel,
    child_mem: gex_mem::GuestMemory,
    jit_shared: Option<Arc<Mutex<JitShared>>>,
    dl_tls: std::collections::HashMap<u32, u32>,
    ctx_addr: u64,
    entry: u64,
) -> Result<Arc<SpawnContext>> {
    let pid = child_kernel.pid;
    let child_proc = Arc::new(ProcCell::default());
    // The child's VFS was cloned from the parent's, and that clone included
    // the parent's `/proc` -- so without this the child, and everything it
    // goes on to exec, reads its ancestor's pid, maps and command line from
    // `/proc/self`. Each process gets its own.
    // Its own alone: the mount table is the namespace's, which the child
    // shares with its parent.
    child_kernel.vfs.mount_own(
        "/proc",
        Arc::new(ProcFs::new(Arc::new(KernelProcSource(Arc::clone(&child_proc))))),
    );
    let child_cx = Arc::new(SpawnContext {
        jit_cache: cx.jit_cache.clone(),
        // One profile for the whole process tree: a package manager spends
        // most of its time in programs it started.
        sampler: cx.sampler.clone(),
        wayland: cx.wayland.clone(),
        stopping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        gate: Arc::new(GuestGate::default()),
        running: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        ended: Arc::new(Mutex::new(None)),
        exec: Arc::new(Mutex::new(None)),
        engine: cx.engine.clone(),
        image_module: cx.image_module.clone(),
        linker: cx.linker.clone(),
        memory: child_mem,
        opts: cx.opts.clone(),
        xlate: cx.xlate.clone(),
        kernel: Arc::new(Mutex::new(child_kernel)),
        proc_state: child_proc,
        jit_shared,
        limits: cx.limits,
        prof_proc: profile::fork_process(&cx.prof_proc),
        fork_dl_tls: Mutex::new(dl_tls),
        // the parent's free ones are mapped in the child's copy too
        provider_stacks: Mutex::new(cx.provider_stacks.lock().unwrap_or_else(|e| e.into_inner()).clone()),
    });
    snapshot::register(&child_cx);
    let made = Arc::clone(&child_cx);
    note_live_process(&child_cx);
    note_quiescence(&child_cx, pid);
    let thread = ThreadState::new(ctx_addr, pid);
    let cleanup = Arc::downgrade(&child_cx);
    let kernel = Arc::clone(&child_cx.kernel);
    let compositor = child_cx.wayland.clone();
    run_child_thread(cx, pid, Some(cleanup), Some(kernel), compositor, move || run_guest_process(child_cx, thread, entry))?;
    Ok(made)
}

/// A child process's host thread: `body` runs it (its first thread, or an
/// exec into its program), and its end is told as a fork's child's is: its
/// crash, its descriptors and record locks let go, its parent able to
/// collect it. `cleanup` and `kernel` are its context and kernel where it
/// has them before `body` runs (an exec'd child's are made inside it).
fn run_child_thread(
    cx: &Arc<SpawnContext>,
    pid: i32,
    cleanup: Option<std::sync::Weak<SpawnContext>>,
    kernel: Option<Arc<Mutex<Kernel>>>,
    compositor: Option<wayland::Wayland>,
    body: impl FnOnce() -> Result<Exit> + Send + 'static,
) -> Result<()> {
    let status = {
        let k = cx.kernel.lock().unwrap_or_else(|e| e.into_inner());
        k.procs
            .handle(pid)
            .map(|c| (Arc::clone(&c.status), Arc::clone(&c.done)))
            .ok_or_else(|| anyhow!("forked child {pid} is not registered"))?
    };
    let procs = {
        let k = cx.kernel.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&k.procs)
    };
    let locks = Arc::clone(&cx.kernel.lock().unwrap_or_else(|e| e.into_inner()).file_locks);
    let starting = snapshot::Starting::new();
    std::thread::Builder::new()
        .name(format!("gex-pid-{pid}"))
        .stack_size(guest_thread_stack())
        .spawn(move || {
            starting.carry();
            // (Weak: a child that execs drops its context, and its memory
            // (the parent's copy) with it, while the new program runs.)
            // (Its record locks are in a table every process shares.)
            // Two numbers, deliberately: the process table keeps the one a
            // shell would print, and `wait4` gets the kernel's encoding.
            let (code, wstatus) = match body() {
                Ok(exit) => {
                    say_killed(pid, &exit);
                    if let Some(note) = crash_note(&exit) {
                        procs.set_crash_unless_said(pid, &note);
                    }
                    (exit.code(), exit.wait_status())
                }
                Err(e) => {
                    // gex could not go on with it: a crash of the program's,
                    // as the program sees it (a Wasm exception no frame of its
                    // caught, a trap gex has no signal for). Anything else
                    // (an ABI refusal) is said as gex's own and is no crash.
                    if program_failed(&e) {
                        // A program's own abort is said as its own, not as gex's.
                        let what = format!("{e:#}");
                        let note = if what.starts_with("the program aborted") { format!("\0SIGILL: {what}") } else { format!("\0gex could not run it on: {what}") };
                        procs.set_crash_unless_said(pid, note.as_bytes());
                    } else {
                        eprintln!("gexc: child {pid} failed: {e:#}");
                    }
                    // A process that dies takes its threads and descriptors
                    // with it: otherwise its threads park in a futex nobody
                    // wakes and its pipes never reach EOF for their readers.
                    if let Some(cx) = cleanup.as_ref().and_then(|c| c.upgrade()) {
                        stop_other_threads(&cx, false);
                    }
                    gex_kernel::syscalls::outgrow_ending(pid, 127 << 8, &procs);
                    if let Some(k) = &kernel {
                        k.lock().unwrap_or_else(|e| e.into_inner()).release_at_exit();
                    }
                    (127, 127 << 8)
                }
            };
            // Its windows: only their process reads its clients, so a client
            // of one that ended (a crash most of all) would stay on screen.
            if let Some(w) = &compositor {
                w.forget_process(pid);
            }
            // Its record locks, however it ended (a descriptor table the
            // process drops closes nothing), and whoever waits for them.
            locks.release_pid(pid, None);
            ready::notify();
            if trace_on::exit() {
                eprintln!("[gex:{pid}] process finished: code {code}, wait status {wstatus:#x}");
            }
            // Through the table, so this process's own children -- if any are
            // still running -- become init's rather than being lost. The table
            // publishes into the same cell `wait4` collects from, so it gets
            // the kernel's encoding: handing it `code` and correcting the cell
            // afterwards let a parent parked in `wait4` read `exit 7` as a
            // death by signal 7 ("Bus error") in between.
            // Whether it outgrew its memory, before anything can see it gone
            // (one that exec'd was looked at as its program ended,
            // `report_first_end`).
            gex_kernel::syscalls::outgrow_ending(pid, wstatus, &procs);
            // Its descriptors close before its parent can see it gone, as on
            // Linux: a listening socket's port is free once `wait4` returns.
            if let Some(k) = &kernel {
                k.lock().unwrap_or_else(|e| e.into_inner()).release_at_exit();
            }
            procs.exit(pid, wstatus);
            usage::forget(pid);
            let (st, done) = status;
            *st.lock().unwrap_or_else(|e| e.into_inner()) = Some(wstatus);
            done.notify_all();
            trim_heap();
        })
        .context("spawning a child process")?;
    Ok(())
}

/// A guest process has ended: give the host back what the allocator kept
/// of it. Every thread of a process has its own copy of the process's
/// translated code (a store's instances and tables, tens of megabytes),
/// allocated on its host thread, and glibc keeps what a thread frees in
/// that thread's arena: Android's `apexd-bootstrap`, sixty threads, left
/// 3 GiB resident behind it that nothing was using. Not oftener than every
/// two seconds: the call walks the whole heap.
fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(2)) {
            return;
        }
        *last = Some(std::time::Instant::now());
        drop(last);
        gex_mem::trim_heap();
    }
}

/// A child a signal ended says so, once, as a shell would. A crash (a signal
/// that dumps core) and gex's own failure are said by the process table's
/// report of it (`crash_line`), not here. Of the rest, a SIGKILL is said:
/// gex itself never ends a process with one, so it is another process's
/// doing. The others (a pipeline's SIGPIPE, the SIGTERM a session ends its
/// processes with) only under `GEX_LOG_CHILD_SIGNALS=1`.
fn say_killed(pid: i32, exit: &Exit) {
    let Exit::Signal { signal, pc, detail, internal } = exit else { return };
    if *internal || crash_signal(*signal) {
        return;
    }
    static ALL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let all = *ALL.get_or_init(|| std::env::var("GEX_LOG_CHILD_SIGNALS").is_ok_and(|v| v == "1"));
    if !all && *signal != 9 {
        return;
    }
    let detail = if detail.is_empty() || detail.starts_with("killed by signal") { String::new() } else { format!(": {detail}") };
    eprintln!("[gex] pid {pid} killed by signal {signal} at pc {pc:#x}{detail}");
}

/// Whether `e`, which ended a process's run, is the program's failure: a
/// trap, or a Wasm exception no frame of its caught. Not gex declining to
/// run it (an ABI refusal) or failing itself.
fn program_failed(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<GuestTrap>() || c.is::<wasmtime::Trap>() || c.is::<wasmtime::ThrownException>())
}

/// The signals a crash ends a program with (those that dump core).
fn crash_signal(sig: i32) -> bool {
    matches!(sig, 3 | 4 | 5 | 6 | 7 | 8 | 11 | 24 | 25 | 31)
}

/// What gex knows of a crash that ended a process (`exit`), as a note for
/// the process table (`ProcTable::set_crash`): the signal, where, and the
/// trap's account. None for an exit that is no crash.
fn crash_note(exit: &Exit) -> Option<Vec<u8>> {
    let Exit::Signal { signal, pc, detail, internal } = exit else { return None };
    if !internal && !crash_signal(*signal) {
        return None;
    }
    let at = if *pc != 0 { format!(" at {pc:#x}") } else { String::new() };
    let why = if detail.is_empty() || detail.starts_with("killed by signal") { String::new() } else { format!(": {detail}") };
    if *internal {
        return Some(format!("\0gex could not run it on{at}{why}").into_bytes());
    }
    let sig = gex_kernel::proc::signal_name(*signal as u32);
    Some(format!("\0{sig}{at}{why}").into_bytes())
}

/// The run's first process (pid 1, whose end is gexc's) ends with `exit`:
/// nothing collects it, so its crash, if it is one, is reported here.
fn report_first_end(spawn: &SpawnContext, pid: i32, exit: &Exit) {
    let procs = Arc::clone(&spawn.kernel.lock().unwrap_or_else(|e| e.into_inner()).procs);
    // Any program's end (an exec'd child's too, whose table entry its
    // thread then ends): whether it outgrew its memory.
    gex_kernel::syscalls::outgrow_ending(pid, exit.wait_status(), &procs);
    if pid != gex_kernel::INIT_PID {
        return;
    }
    if let Some(note) = crash_note(exit) {
        procs.set_crash_unless_said(pid, &note);
    }
    procs.report_end(pid, exit.wait_status());
}

/// The message an Android program aborts with, if it left one. bionic's
/// `android_set_abort_message` (every `LOG(FATAL)` and failed `CHECK`
/// goes through it) puts the text in a mapping it names "abort message",
/// after two magic numbers and the mapping's size, for the crash dumper to
/// find. Android's own dumper is another process that reads the dying one
/// with ptrace, which there is none of here, and the text goes to logd
/// otherwise, so a daemon that aborts during boot said nothing anyone
/// could see: vold's abort, which makes init reboot, was one line with no
/// reason. Said with the crash, as the detail of the signal.
fn abort_message(state: &mut HostState, data: &[u8]) -> Option<String> {
    const MAGIC: [u64; 2] = [0xb18e_4088_6ac3_88f0, 0xc6df_ba75_5a1d_e0b5];
    let at = state.with_kernel(|k| {
        k.mem.lock().vmas().iter().find(|v| v.anon_name.as_deref() == Some("abort message")).map(|v| (v.start, v.end))
    })?;
    let bytes = data.get(at.0 as usize..at.1 as usize)?;
    let word = |i: usize| bytes.get(i..i + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    if word(0)? != MAGIC[0] || word(8)? != MAGIC[1] {
        return None;
    }
    // The size is the whole record's; the text is what is left of it, to
    // its NUL, and not more than a screenful.
    let text = bytes.get(24..(word(16)? as usize).min(bytes.len()))?;
    let text = &text[..text.iter().position(|b| *b == 0).unwrap_or(text.len()).min(2048)];
    Some(format!("abort message: {}", String::from_utf8_lossy(text).trim_end()))
}

/// A crash's one line on the host's console.
fn crash_line(c: &gex_kernel::proc::Crash) {
    let name = if c.name.is_empty() { String::new() } else { format!(" ({})", c.name) };
    if c.notice {
        // a running program's notice: said by default, as gex's few are
        eprintln!("gex: pid {}{name}: {}", c.pid, c.reason);
        return;
    }
    eprintln!("[gex] pid {}{name} crashed: {}", c.pid, c.reason);
}

/// Run a child process to completion in this host thread.
fn run_guest_process(cx: Arc<SpawnContext>, thread: ThreadState, entry: u64) -> Result<Exit> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::THREAD);
    let mut store = Store::new(
        &cx.engine,
        HostState {
            kernel: Arc::clone(&cx.kernel),
            thread,
            memory: Some(cx.memory.clone()),
            proc_state: Arc::clone(&cx.proc_state),
            exit: None,
            thread_only: false,
            resume_at: None,
            resume_cause: None,
            callouts: Vec::new(),
            host_imports: std::collections::HashMap::new(),
            root_enter: None,
            alt_enter: None,
            callout_signal: None,
            watch_stub: None,
            sampler: cx.sampler.clone(),
            wayland: cx.wayland.clone(),
            jit: None,
            spawn: Some(Arc::clone(&cx)),
            pending_spawn: None,
            pending_fork: None,
            pending_exec: None,
            store_limits: store_limits(),
            prof: None,
            repl: None,
        },
    );
    // Without this the store keeps wasmtime's default of ten thousand
    // instances, and gex spends one per runtime translation.
    store.limiter(|s| &mut s.store_limits);
    let mut linker = cx.linker.clone();
    linker.allow_shadowing(true);
    linker.define(
        &mut store,
        IMPORT_MODULE,
        exports::MEMORY,
        cx.memory.shared().clone(),
    )?;
    profile::link(&mut linker, &mut store, &cx.prof_proc)?;
    let instance = linker
        .instantiate(&mut store, &cx.image_module)
        .context("instantiating the image module for a child process")?;
    profile::attach(&mut store, &instance)?;
    let tables = dispatch_tables(&mut store, &instance)?;
    let table = tables[0];
    if let Some(shared) = &cx.jit_shared {
        store.data_mut().jit = Some(Jit {
            shared: Arc::clone(shared),
            engine: cx.engine.clone(),
            linker: cx.linker.clone(),
            tables,
            cache: cx.jit_cache.clone(),
            instances: Vec::new(),
            replayed: 0,
            deferred: Deferred::default(),
            installed: Default::default(),
            limits: cx.limits,
            ftab: None,
            blocks: None,
        });
    }
    store_blocks(&mut store, &instance)?;
    replay_into(&mut store, Take::at_start())?;
    if cx.opts.aot_only {
        aot_only::bind_root(&mut store, &instance)?;
    }
    let stopped = run_thread_loop(&mut store, &instance, thread.ctx_addr, entry)?;
    profile::harvest(&mut store)?;
    let stopped = match stopped {
        Stopped::Exited(exit) => {
            if store.data().thread_only {
                wait_for_process_end(&cx);
            }
            thread_exec(&cx).map_or(Stopped::Exited(exit), Stopped::Exec)
        }
        s => s,
    };
    match stopped {
        Stopped::Exited(exit) => {
            stop_other_threads(&cx, false);
            Ok(cx.ended.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or(exit))
        }
        Stopped::Exec(req) => {
            // The child is usually the one that execs: this is the shell's
            // fork-then-exec, and the whole point of the fork.
            stop_other_threads(&cx, false);
            let kernel = take_kernel(&cx);
            let opts = RunOptions {
                args: req.argv.clone(),
                env: req.envp.clone(),
                ..cx.opts.clone()
            };
            let (xlate, proc_state, wayland) = (cx.xlate.clone(), Arc::clone(&cx.proc_state), cx.wayland.clone());
            // The copy of the parent's memory goes before the new program
            // runs (`run_program_with`'s exec says why).
            drop(store);
            drop(linker);
            drop(cx);
            exec_program(req, &opts, &xlate, kernel, proc_state, wayland).map(|(exit, _)| exit)
        }
    }
}

/// Take the kernel out of a process that is about to be replaced.
fn take_kernel(cx: &SpawnContext) -> Kernel {
    let mut guard = cx.kernel.lock().unwrap_or_else(|e| e.into_inner());
    // Every other thread is stopped by now, so nothing else will look at it.
    std::mem::replace(&mut *guard, Kernel::new(0, 0, String::new()))
}

/// `GEXC_HOST_EXEC` (gexc's own environment, `:`-separated): programs a
/// guest's `execve` runs on the host instead -- an exact path, or a
/// directory ending in `/` for everything in it. For builds whose own tools
/// are guest programs that start the build machine's tools: perl's make_ext
/// is miniperl (a wasm32 program) running `make` and the C compiler, which
/// translated are either far too slow or do not load at all (clang's 100 MB
/// library). Paths are the guest's, so this means something only when the
/// guest sees the host's tree (no sysroot), as gexcc's runner does.
/// Opt-in and for build tooling only: no demo, image or test sets it, and
/// the browser shim has no equivalent.
///
/// The process stays: it waits for the host program and exits as it did.
/// Descriptors 0-2 are bridged: a stream the guest got from gexc's own stdio
/// is the host's, anything else (a pipe, a file) is copied through a host
/// pipe. Nothing above 2 is passed (make's jobserver falls back to -j1).
fn host_exec(req: &ExecRequest, kernel: &Kernel) -> Result<Option<Exit>> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let Ok(list) = std::env::var("GEXC_HOST_EXEC") else {
        return Ok(None);
    };
    let path = if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("{}/{}", kernel.caller_cwd().trim_end_matches('/'), req.path)
    };
    let listed = |p: &str| {
        list.split(':').filter(|e| !e.is_empty()).any(|e| {
            if e.ends_with('/') {
                p.starts_with(e) && !p[e.len()..].contains('/')
            } else {
                p == e
            }
        })
    };
    // The kernel has followed a `#!` line by now, so a listed script (gexcc
    // is Python) arrives as its interpreter with the script's path among the
    // first arguments: run the script itself, so its interpreter is the
    // host's too.
    let script = (1..req.argv.len().min(3)).find(|&i| {
        let a = &req.argv[i];
        a.starts_with('/') && listed(a) && kernel.read_file(a).is_some_and(|b| b.starts_with(b"#!"))
    });
    let (path, argv): (String, &[String]) = match script {
        Some(i) => (req.argv[i].clone(), &req.argv[i..]),
        None if listed(&path) => (path, &req.argv[..]),
        None => return Ok(None),
    };
    let mut cmd = Command::new(&path);
    if let Some(a0) = argv.first() {
        use std::os::unix::process::CommandExt;
        cmd.arg0(a0);
    }
    cmd.args(argv.iter().skip(1));
    cmd.env_clear();
    for kv in &req.envp {
        if let Some((k, v)) = kv.split_once('=') {
            cmd.env(k, v);
        }
    }
    cmd.current_dir(kernel.caller_cwd());
    // For a launcher that limits how many gexcs run at once (gexcc-exec): a
    // gexc started below this one must not wait for a slot this one holds.
    cmd.env("GEXC_HOSTED", "1");
    // A guest stream that is gexc's own stdio is passed as is; the rest piped.
    let files: Vec<Option<Arc<gex_kernel::file::OpenFile>>> = (0..3).map(|fd| kernel.fds.get(fd).ok()).collect();
    let is_std = |f: &Option<Arc<gex_kernel::file::OpenFile>>, want: &str| {
        f.as_ref().is_some_and(|f| format!("{:?}", f.handle).contains(want))
    };
    let std_names = ["stream: In", "stream: Out", "stream: Err"];
    let mut piped = [false; 3];
    for (i, f) in files.iter().enumerate() {
        let st = if f.is_none() {
            Stdio::null()
        } else if is_std(f, std_names[i]) {
            Stdio::inherit()
        } else {
            piped[i] = true;
            Stdio::piped()
        };
        match i {
            0 => cmd.stdin(st),
            1 => cmd.stdout(st),
            _ => cmd.stderr(st),
        };
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("execve: running {path} on the host (GEXC_HOST_EXEC)"))?;
    let mut threads = Vec::new();
    if piped[0] {
        let (mut to, from) = (child.stdin.take().unwrap(), files[0].clone().unwrap());
        // Detached: a guest stdin that never ends must not hold the exit up.
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                match from.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if to.write_all(&buf[..n as usize]).is_err() {
                            break;
                        }
                    }
                    Err(gex_kernel::errno::Errno::EAGAIN) => std::thread::sleep(std::time::Duration::from_millis(2)),
                    Err(_) => break,
                }
            }
        });
    }
    let out: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|r| Box::new(r) as Box<dyn Read + Send>),
        child.stderr.take().map(|r| Box::new(r) as Box<dyn Read + Send>),
    ];
    for (k, r) in out.into_iter().enumerate() {
        let (Some(mut r), Some(to)) = (r, files[k + 1].clone()) else { continue };
        if !piped[k + 1] {
            continue;
        }
        threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut at = 0;
                while at < n {
                    match to.write(&buf[at..n]) {
                        Ok(w) => at += w as usize,
                        Err(gex_kernel::errno::Errno::EAGAIN) => std::thread::sleep(std::time::Duration::from_millis(2)),
                        Err(_) => return,
                    }
                }
            }
        }));
    }
    let status = child.wait()?;
    for t in threads {
        let _ = t.join();
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(Some(match (status.code(), status.signal()) {
        (Some(c), _) => Exit::Status(c),
        (None, Some(sig)) => Exit::Signal { signal: sig, pc: 0, detail: format!("{path} on the host"), internal: false },
        _ => Exit::Status(1),
    }))
}

/// Load and run the program `execve` asked for, keeping the process.
#[allow(clippy::too_many_arguments)]
/// `GEX_LOG` set (to anything but `0`): gex's debug narration, which is off
/// by default. By default gex says only a process starting, a library loaded
/// for the first time in this run, and what went wrong.
pub(crate) fn log_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("GEX_LOG").is_ok_and(|v| !v.is_empty() && v != "0" && v != "off" && v != "none"))
}

/// `GEX_LOG=off` (or `none`): not even the default lines, for tests that
/// compare a program's output with its native run.
pub(crate) fn log_quiet() -> bool {
    static Q: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *Q.get_or_init(|| std::env::var("GEX_LOG").is_ok_and(|v| v == "off" || v == "none"))
}

/// One of the default lines: a process starting, the file it runs and its
/// arguments (the page says the same, hosts/browser `note_exec`).
fn note_exec(pid: i32, path: &str, argv: &[String]) {
    if log_quiet() {
        return;
    }
    let mut args: String = argv.iter().skip(1).map(|a| format!(" {a}")).collect();
    if args.len() > 200 {
        let mut cut = 200;
        while !args.is_char_boundary(cut) {
            cut -= 1;
        }
        args.truncate(cut);
        args.push_str("...");
    }
    eprintln!("[gex] pid {pid}: exec {path}{args}");
}

/// One of the default lines: a library (a Wine DLL, a wasm32 module) loaded
/// for the first time in this gexc, once rather than once per process.
pub(crate) fn note_library(path: &str) {
    if log_quiet() {
        return;
    }
    static SEEN: std::sync::Mutex<Option<std::collections::HashSet<String>>> = std::sync::Mutex::new(None);
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.get_or_insert_with(Default::default).insert(path.to_string()) {
        eprintln!("[gex] loaded {path}");
    }
}

fn exec_program(
    req: ExecRequest,
    opts: &RunOptions,
    xlate: &Options,
    mut kernel: Kernel,
    proc_state: Arc<ProcCell>,
    wayland: Option<wayland::Wayland>,
) -> Result<(Exit, Stats)> {
    if let Some(exit) = host_exec(&req, &kernel)? {
        return Ok((exit, Stats::default()));
    }
    // The file comes from the guest's namespace, not the host's, so a sysroot
    // is honoured and `/bin/sh` means the guest's.
    let bytes = kernel
        .read_file(&req.path)
        .ok_or_else(|| anyhow!("execve: cannot read {}", req.path))?;
    let program = gex_ld::load_program(
        &bytes,
        gex_abi::PIE_BASE,
        // Where `gexc run` and the browser put it: the kernel knows the
        // loader by that address (its reservations for code stay below 4 GiB
        // in a 64-bit memory).
        gex_abi::INTERP_BASE,
        &|p| kernel.read_file(p),
    )
    .with_context(|| format!("execve: loading {}", req.path))?;
    note_exec(kernel.pid, &req.path, &req.argv);
    // What the translators knew of the old image is about addresses the new
    // one holds now.
    let mut xlate = xlate.clone();
    xlate.intrinsics = gex_xlate::intrinsic::program_intrinsics(&program);
    // The run-time translator hears of the new image when its process half
    // is made (`Translator::image`, in `run_program_with`): a new identity,
    // so nothing learned of the old image, or of another process, applies.
    xlate.image_elf = Some(Arc::from(bytes.as_slice()));
    // Descriptors marked close-on-exec go now; the rest survive, which is how
    // a shell hands a pipe to the command it starts.
    kernel.close_on_exec();
    // And the handlers, which are addresses in the image being replaced.
    // Every other thread is gone; their signal state with them.
    let tid = if kernel.sig_tid != 0 { kernel.sig_tid } else { kernel.tid };
    // `/proc/self/exe` is the file just loaded, by its guest path -- not
    // argv[0], which for a busybox applet run through `$PATH` is a bare `wc`
    // (and glibc's `$ORIGIN` handling asserts on a relative link).
    // (an exec of `/proc/self/exe` runs the program it links to, and that
    // is what the new image's link says too)
    let exe_path = if req.path == "/proc/self/exe" || req.path == format!("/proc/{}/exe", kernel.pid) {
        kernel.exe_path.clone()
    } else if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("{}/{}", kernel.caller_cwd().trim_end_matches('/'), req.path)
    };
    // SELinux's part first: what the process becomes by the program's
    // label, where it asked for nothing itself.
    kernel.exec_selinux(&exe_path);
    kernel.exec_signals(tid);
    // Its randomness, in a run made to repeat, is this program's.
    gex_kernel::entropy::exec(kernel.pid, &exe_path);
    kernel.exe_path = exe_path;
    // `GEX_STRACE_EXE=S`: `--strace` for the programs whose path has S in
    // it, and what they fork, so one process of a big session is traced;
    // with GEX_STRACE_ONLY it is that list's calls only, for those
    // programs (the kernel's `strace_exe`).
    let trace = opts.trace
        || (std::env::var_os("GEX_STRACE_ONLY").is_none()
            && std::env::var("GEX_STRACE_EXE").is_ok_and(|s| gex_kernel::syscalls::strace_exe_matches(&s, &kernel.exe_path)));
    let opts = RunOptions {
        // (a program its interpreter maps: the interpreter's command line
        // for it, gex_ld::Program::direct)
        args: program.argv(req.argv, &kernel.exe_path),
        env: req.envp,
        trace,
        ..opts.clone()
    };
    run_program_with(
        &program,
        &opts,
        &xlate,
        Some(Inherited {
            kernel,
            proc_state,
            wayland,
        }),
    )
}

/// A guest thread: its own store, its own instances, the same memory.
/// Run one spawned thread to its end. `Some` when its end is the process's
/// (`exit_group`, a fatal signal), not just its own.
fn run_guest_thread(cx: Arc<SpawnContext>, thread: ThreadState) -> Result<Option<Exit>> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::THREAD);
    // Without the kernel lock at the end, which a process ending may hold.
    let slots = Arc::clone(&cx.kernel.lock().unwrap_or_else(|e| e.into_inner()).next_ctx_slot);
    let store_tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::STORE);
    let mut store = Store::new(
        &cx.engine,
        HostState {
            kernel: Arc::clone(&cx.kernel),
            thread,
            memory: Some(cx.memory.clone()),
            proc_state: Arc::clone(&cx.proc_state),
            exit: None,
            thread_only: false,
            resume_at: None,
            resume_cause: None,
            callouts: Vec::new(),
            host_imports: std::collections::HashMap::new(),
            root_enter: None,
            alt_enter: None,
            callout_signal: None,
            watch_stub: None,
            sampler: cx.sampler.clone(),
            wayland: cx.wayland.clone(),
            jit: None,
            spawn: Some(Arc::clone(&cx)),
            pending_spawn: None,
            pending_fork: None,
            pending_exec: None,
            store_limits: store_limits(),
            prof: None,
            repl: None,
        },
    );
    // Without this the store keeps wasmtime's default of ten thousand
    // instances, and gex spends one per runtime translation.
    store.limiter(|s| &mut s.store_limits);
    let mut linker = cx.linker.clone();
    linker.allow_shadowing(true);
    linker.define(
        &mut store,
        IMPORT_MODULE,
        exports::MEMORY,
        cx.memory.shared().clone(),
    )?;
    profile::new_thread();
    profile::link(&mut linker, &mut store, &cx.prof_proc)?;
    drop(store_tag);
    let image_tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::IMAGE);
    let instance = linker
        .instantiate(&mut store, &cx.image_module)
        .context("instantiating the image module for a new thread")?;
    profile::attach(&mut store, &instance)?;
    drop(image_tag);
    let tables_tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::TABLES);
    let tables = dispatch_tables(&mut store, &instance)?;
    let table = tables[0];
    if let Some(shared) = &cx.jit_shared {
        store.data_mut().jit = Some(Jit {
            shared: Arc::clone(shared),
            engine: cx.engine.clone(),
            linker: cx.linker.clone(),
            tables,
            cache: cx.jit_cache.clone(),
            instances: Vec::new(),
            replayed: 0,
            deferred: Deferred::default(),
            installed: Default::default(),
            limits: cx.limits,
            ftab: None,
            blocks: None,
        });
    }
    drop(tables_tag);
    let blocks_tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::BLOCKS);
    store_blocks(&mut store, &instance)?;
    drop(blocks_tag);

    // This thread's table starts with only what the image module installed,
    // so everything translated since has to be replayed into it before the
    // first branch reaches for it (or, for a thread that takes code only
    // as it needs it, when its first branch misses: `Take::at_start`).
    replay_into(&mut store, Take::at_start())?;

    let entry = {
        let data = cx.memory.bytes();
        read_u64(data, (thread.ctx_addr + ctx::PC as u64) as usize)
    };
    if cx.opts.aot_only {
        aot_only::bind_root(&mut store, &instance)?;
    }
    let stopped = run_thread_loop(&mut store, &instance, thread.ctx_addr, entry)?;
    if matches!(stopped, Stopped::Exited(_)) && store.data().thread_only && !cx.stopping.load(std::sync::atomic::Ordering::Acquire) {
        crate::dylink::free_thread_tls(store.data_mut());
        crate::libprov::free_stacks(store.data_mut());
        // nothing runs on its context any more
        slots.give(thread.ctx_addr);
    }
    profile::harvest(&mut store)?;
    match stopped {
        Stopped::Exec(req) => {
            exec_from_thread(&cx, req);
            Ok(None)
        }
        // Stopped because another thread ended the process: that one says how.
        Stopped::Exited(_) if cx.stopping.load(std::sync::atomic::Ordering::Acquire) => Ok(None),
        Stopped::Exited(_) if store.data().thread_only => Ok(None),
        Stopped::Exited(exit) => Ok(Some(exit)),
    }
}

/// Wait, after the first thread's `exit` (a thread exit, others running),
/// until another thread ends the process.
fn wait_for_process_end(cx: &SpawnContext) {
    while !cx.stopping.load(std::sync::atomic::Ordering::Acquire) {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// A thread other than the first called `execve`: hand the exec to the first
/// thread and stop the rest, without waiting for them (this thread is one of
/// the ones counted). Lost to an `exit_group` or exec that came first.
fn exec_from_thread(cx: &SpawnContext, req: ExecRequest) {
    use std::sync::atomic::Ordering;
    {
        let ended = cx.ended.lock().unwrap_or_else(|e| e.into_inner());
        if ended.is_some() || cx.stopping.load(Ordering::Acquire) {
            return;
        }
        *cx.exec.lock().unwrap_or_else(|e| e.into_inner()) = Some(req);
        cx.stopping.store(true, Ordering::Release);
    }
    cx.kernel.lock().unwrap_or_else(|e| e.into_inner()).futexes.wake_everything();
}

/// The exec a thread other than the first handed over, once the first thread
/// has stopped.
fn thread_exec(cx: &SpawnContext) -> Option<ExecRequest> {
    cx.exec.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// A thread other than the first ended the process with `exit`: keep the
/// first such end and stop every thread.
fn end_process(cx: &SpawnContext, exit: Exit) {
    {
        let mut ended = cx.ended.lock().unwrap_or_else(|e| e.into_inner());
        if ended.is_none() && !cx.stopping.load(std::sync::atomic::Ordering::Acquire) {
            *ended = Some(exit);
        }
    }
    stop_other_threads(cx, false);
}

/// Instantiate every registry entry into this store, outside a wasm frame.
fn catch_up_table(store: &mut Store<HostState>) -> Result<()> {
    replay_into(&mut *store, Take::All).map(|_| ())
}

/// What a replay of the registry installs in a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Take {
    /// Everything the store has not got.
    All,
    /// What has code on one guest page, or gave it slots: the page a
    /// thread is about to run code on.
    Page(u64),
    /// Nothing with code: a thread that has run nothing yet.
    Nothing,
}

impl Take {
    /// What a thread that wants the code at `pc` takes: that page's, when
    /// threads take code only as they need it ([`lazy_catch_up`]; not for a
    /// process with code in two modes, whose pages are keyed by mode).
    fn at(pc: u64) -> Take {
        if lazy_catch_up() && !gex_abi::X86 {
            Take::Page(gex_abi::page_key(pc, false))
        } else {
            Take::All
        }
    }

    /// What a thread takes before it has run anything.
    fn at_start() -> Take {
        if lazy_catch_up() && !gex_abi::X86 {
            Take::Nothing
        } else {
            Take::All
        }
    }
}

/// Bring a store up to date with the registry: every unit it has not seen
/// is installed or, when `take` does not want it, kept for a later replay
/// (`Jit::deferred`), with the ones kept before looked at again first, in
/// the registry's order. A unit with no module (slots for the function
/// table's bridges) is always taken. Whether anything was installed.
///
/// A thread's own copy of a module is what a thread costs (a table cannot
/// be shared between stores): taking only the modules with code on the
/// pages a thread runs keeps a thread that runs little small, where every
/// thread of Android's apexd had all 1,500 modules of the process.
fn replay_into(mut cx: impl wasmtime::AsContextMut<Data = HostState>, take: Take) -> Result<bool> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::REPLAY);
    // The units to install, in the order the registry has them: the
    // deferred ones the take wants (found by page, not by a walk of all of
    // them), and of the new ones those it wants, the rest deferred.
    let wanted = {
        let mut store = cx.as_context_mut();
        let Some(jit) = store.data_mut().jit.as_mut() else {
            return Ok(false);
        };
        let pending: Vec<Arc<CompiledUnit>> = {
            let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
            sh.registry[jit.replayed.min(sh.registry.len())..].to_vec()
        };
        jit.replayed += pending.len();
        for unit in pending {
            jit.deferred.push(unit, matches!(take, Take::All));
        }
        match take {
            Take::All => jit.deferred.take_all(),
            Take::Page(page) => jit.deferred.take_page(page),
            Take::Nothing => jit.deferred.take_always(),
        }
    };
    let installed = !wanted.is_empty();
    // A lazy unit only gets room in the tables: it is instantiated at
    // this thread's first miss into it (`install_provider`).
    let mut room = 0;
    let mut lazy = Vec::new();
    for unit in wanted {
        if unit.lazy {
            room = room.max(unit.table_slots);
            lazy.push(unit);
        } else {
            install_unit(cx.as_context_mut(), &unit)?;
        }
    }
    grow_tables(cx.as_context_mut(), room)?;
    // And its directory entries, in this process's memory. A forked family
    // shares one registry, but each process has a directory of its own: a
    // page another process gave its base to has no entry here until one is
    // written here, and a later unit with code on the page names the base
    // without the entry. Dispatch there then missed for good (netd, whose
    // children translate before they exec). The slots stay empty until a
    // miss installs the unit; the entry only says where they are.
    if !lazy.is_empty() {
        let memory = cx.as_context().data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
        for unit in &lazy {
            write_current_dir(&cx.as_context(), memory.clone(), unit)?;
        }
    }
    Ok(installed)
}

/// A store's deferred units ([`Jit::deferred`]): in the registry's order,
/// and found by page, so that a miss on one page looks at the units with
/// code there and not at every unit the store has passed over (a forked
/// family's registry, tens of thousands in a booting Android, at every
/// miss of every thread).
#[derive(Default)]
struct Deferred {
    /// In the registry's order; `None` once taken.
    units: Vec<Option<Arc<CompiledUnit>>>,
    /// Each page's units, by their place in `units`, ascending.
    by_page: std::collections::HashMap<u64, Vec<usize>>,
    /// Units with no module (the function table's bridges), always taken
    /// at the next replay, by their place in `units`.
    always: Vec<usize>,
    /// How many of `units` are taken.
    taken: usize,
}

impl Deferred {
    fn is_empty(&self) -> bool {
        self.taken == self.units.len()
    }

    /// A unit passed over (or, `all`, about to be taken with the rest).
    fn push(&mut self, unit: Arc<CompiledUnit>, all: bool) {
        let at = self.units.len();
        if unit.module.is_none() {
            self.always.push(at);
        } else if !all {
            for &p in unit.pages() {
                self.by_page.entry(p).or_default().push(at);
            }
        }
        self.units.push(Some(unit));
    }

    /// The units at `places` not yet taken, taken, in the registry's order.
    fn take_at(&mut self, mut places: Vec<usize>) -> Vec<Arc<CompiledUnit>> {
        places.sort_unstable();
        places.dedup();
        let mut out = Vec::with_capacity(places.len());
        for i in places {
            if let Some(u) = self.units.get_mut(i).and_then(Option::take) {
                out.push(u);
                self.taken += 1;
            }
        }
        self.compact();
        out
    }

    /// The units with code on `page`, and those always taken.
    fn take_page(&mut self, page: u64) -> Vec<Arc<CompiledUnit>> {
        let mut places = self.by_page.remove(&page).unwrap_or_default();
        places.append(&mut self.always);
        self.take_at(places)
    }

    /// Only those always taken.
    fn take_always(&mut self) -> Vec<Arc<CompiledUnit>> {
        let places = std::mem::take(&mut self.always);
        self.take_at(places)
    }

    /// All of them.
    fn take_all(&mut self) -> Vec<Arc<CompiledUnit>> {
        let out: Vec<_> = self.units.drain(..).flatten().collect();
        *self = Deferred::default();
        out
    }

    /// Once most are taken, the rest moved down and indexed again.
    fn compact(&mut self) {
        if self.taken < 1024 || self.taken * 2 < self.units.len() {
            return;
        }
        let rest: Vec<_> = self.units.drain(..).flatten().collect();
        *self = Deferred::default();
        for u in rest {
            self.push(u, false);
        }
    }
}

/// What `--busybox` presents (the applets toolchain/busybox/busybox.config
/// builds; the list is toolchain/busybox/busybox.applets, which the browser's
/// run-node.mjs reads too).
pub static BUSYBOX_APPLETS: std::sync::LazyLock<Vec<&'static str>> =
    std::sync::LazyLock::new(|| include_str!("../../../toolchain/busybox/busybox.applets").lines().filter(|l| !l.is_empty()).collect());

/// Build the guest's namespace.
///
/// The layout follows what a container presents: a root (the host, or a
/// sysroot when one is given), the synthetic `/proc` and `/dev`, and a
/// writable `/tmp` that never touches the host. Mount order does not matter
/// because the VFS resolves by longest prefix.
fn mount_filesystems(
    kernel: &mut Kernel,
    opts: &RunOptions,
    proc_state: Arc<ProcCell>,
) -> Result<()> {
    match &opts.sysroot {
        Some(root) => {
            if !root.is_dir() {
                bail!("sysroot {} is not a directory", root.display());
            }
            kernel.vfs.mount("/", Arc::new(HostFs::new(root)));
        }
        None => kernel.vfs.mount("/", Arc::new(HostFs::new("/"))),
    }
    if let Some(bb) = &opts.busybox {
        // Each name a file mount of the one binary: busybox picks its
        // applet by argv[0]. GEX_BUSYBOX_APPLETS replaces the list.
        let list = std::env::var("GEX_BUSYBOX_APPLETS").unwrap_or_else(|_| BUSYBOX_APPLETS.join(","));
        for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            for dir in ["/bin", "/usr/bin"] {
                kernel.vfs.mount(&format!("{dir}/{name}"), Arc::new(HostFs::read_only(bb)));
            }
        }
    }
    for (host, guest) in &opts.binds {
        kernel.vfs.mount(guest, Arc::new(HostFs::new(host)));
    }
    let mut devfs = DevFs::new();
    // The emulator's graphics pipes behind the goldfish pipe, when the
    // kernel stands in for the emulator.
    crate::gfxstream::install();
    crate::vports::install();
    if opts.gl {
        // Named for what it is rather than as `/dev/dri/renderD128`: this is
        // not a DRM device and a program that probed it as one would be
        // misled. The guest's GL library looks for this name.
        let dev = crate::gl::GlDevice::new(1024, 1024);
        let _ = crate::gl::DEVICE.set(Arc::clone(&dev));
        devfs.add("gex-gl", dev);
    }
    // Audio : OSS's /dev/dsp and /dev/mixer, a null output, for
    // native Wine's wineoss.drv (and any OSS program).
    devfs.add_oss();
    // As Android's init leaves them: binderfs at /dev/binderfs, and the
    // three devices linked into /dev.
    for name in ["binder", "hwbinder", "vndbinder"] {
        devfs.add_link(name, &format!("/dev/binderfs/{name}"));
    }
    // Pseudoterminals (`/dev/ptmx`, `/dev/pts`): a terminal emulator's
    // shell. The pairs live in this host process (`pty.rs`).
    devfs.add_pts(Arc::new(crate::pty::in_use));
    kernel.ptys = Some(crate::pty::remote(Arc::clone(&kernel.procs)));
    kernel.vfs.mount("/dev", Arc::new(devfs));
    // POSIX shared memory (shm_open) lives in /dev/shm: a guest's own,
    // in memory (Chromium's, in a CEF game, refuses to start without it).
    // Over the host's root, the host's directories there stay the host's
    // (a ramdisk work tree: `gex_kernel::vfs::mount_dev_shm`).
    match opts.sysroot {
        None => gex_kernel::vfs::mount_dev_shm(&mut kernel.vfs, "/dev/shm", std::path::Path::new("/dev/shm")),
        Some(_) => kernel.vfs.mount("/dev/shm", Arc::new(TmpFs::new())),
    }
    match gex_kernel::vfs::BinderFs::new(gex_kernel::vfs::BinderFs::options("").expect("no options")) {
        Ok(binderfs) => kernel.vfs.mount("/dev/binderfs", Arc::new(binderfs)),
        Err(e) => eprintln!("[gex] no binderfs: {e:?}"),
    }
    if opts.selinuxfs {
        kernel.vfs.mount("/sys/fs/selinux", Arc::new(gex_kernel::vfs::SelinuxFs::of_kernel()));
    }
    if let Some(line) = &opts.kernel_cmdline {
        gex_kernel::vfs::procfs::set_kernel_cmdline(line.clone());
    }
    if let Some(file) = &opts.bootconfig {
        let text = std::fs::read_to_string(file).with_context(|| format!("--bootconfig {}", file.display()))?;
        gex_kernel::vfs::procfs::set_bootconfig(text);
    }
    // A native host has real sockets, so the guest gets a real network.
    kernel.net = Some(Arc::new(HostNet));
    forward_host_ports(&kernel.ports)?;
    // The process's own: every process has a /proc made of its own state.
    kernel.vfs.mount_own(
        "/proc",
        Arc::new(ProcFs::new(Arc::new(KernelProcSource(proc_state)))),
    );
    // The processors `gex_kernel::cpus` reports, over the host's own sysfs
    // (whose count `GEX_CPUS` may differ from), as glibc's get_nprocs and
    // Wine's topology read them.
    kernel.vfs.mount("/sys/devices/system/cpu", Arc::new(gex_kernel::vfs::SysCpuFs));
    if opts.sysroot.is_some() {
        // A sysroot has no host /tmp behind it, so give the guest one.
        kernel.vfs.mount("/tmp", Arc::new(TmpFs::new()));
    }
    // Start where the host process is, so relative paths on the command line
    // mean what the user typed.
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".into());
    let start = match &opts.cwd {
        Some(d) => d.clone(),
        None if opts.sysroot.is_some() => "/".to_string(),
        None => cwd,
    };
    let _ = kernel.set_cwd(&start);
    Ok(())
}

/// Where the guest spends its time, sampled at back-edge safepoints. Biased
/// towards loops, which is the point; straight-line code is invisible to it.
#[derive(Debug, Default)]
pub struct Sampler {
    counts: Mutex<std::collections::HashMap<u64, u64>>,
}

impl Sampler {
    /// `GEX_SAMPLE_OUT=path`: append every sampled address and its count to
    /// `path`, one `pc count` line each (hex, decimal), so a run that never
    /// exits still leaves a full profile. Lines for the same address add up.
    pub fn append_out(&self, counts: &std::collections::HashMap<u64, u64>) {
        let Some(path) = std::env::var_os("GEX_SAMPLE_OUT") else { return };
        let mut text = String::new();
        for (pc, n) in counts {
            text.push_str(&format!("{pc:x} {n}\n"));
        }
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = f.write_all(text.as_bytes());
        }
    }

    fn sample(&self, pc: u64) {
        *self
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(pc)
            .or_insert(0) += 1;
    }

    /// Print the hottest addresses, naming them through the vma table so a hot
    /// address in a library resolves to its object and function rather than
    /// `?`. `root` is the sysroot guest paths are relative to, or `None` for
    /// host paths.
    pub fn report_mapped(
        &self,
        vmas: &[gex_kernel::mem::Vma],
        root: Option<&str>,
        top: usize,
    ) {
        let counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let total: u64 = counts.values().sum();
        if total == 0 {
            return;
        }
        let mut rows: Vec<(u64, u64)> = counts.iter().map(|(a, n)| (*a, *n)).collect();
        rows.sort_by_key(|(a, n)| (std::cmp::Reverse(*n), *a));
        rows.truncate(top);
        eprintln!("[gex] {total} safepoint samples, hottest back-edges:");

        let vma_of = |addr: u64| vmas.iter().find(|v| addr >= v.start && addr < v.end);

        // Every object the hot rows land in, read once each. Loaded before
        // anything is formatted so the borrow is simple: a table built, then
        // a table used.
        let mut want: Vec<String> = rows
            .iter()
            .filter_map(|(a, _)| vma_of(*a).and_then(|v| v.origin.as_ref()).map(|(p, _)| p.clone()))
            .collect();
        want.sort();
        want.dedup();
        let mut syms: std::collections::HashMap<String, Vec<gex_ld::elf::Symbol>> =
            std::collections::HashMap::new();
        for path in want {
            let full = match root {
                Some(r) => {
                    format!("{}/{}", r.trim_end_matches('/'), path.trim_start_matches('/'))
                }
                None => path.clone(),
            };
            let mut v: Vec<gex_ld::elf::Symbol> = std::fs::read(&full)
                .ok()
                .and_then(|b| gex_ld::elf::load(&b, 0).ok())
                .map(|img| img.symbols.into_iter().filter(|s| s.size > 0).collect())
                .unwrap_or_default();
            v.sort_by_key(|s| s.value);
            syms.insert(path, v);
        }

        for (addr, n) in rows {
            let pct = 100.0 * n as f64 / total as f64;
            let where_ = match vma_of(addr) {
                // Mapped from a file: the load base is the mapping's start
                // less its offset into that file, and the symbol table is in
                // the object's own address space.
                Some(v) => match &v.origin {
                    Some((path, off)) => {
                        let vaddr = addr.wrapping_sub(v.start.wrapping_sub(*off));
                        let short = path.rsplit('/').next().unwrap_or(path);
                        let named = syms.get(path).and_then(|t| {
                            let i = match t.binary_search_by(|s| s.value.cmp(&vaddr)) {
                                Ok(i) => i,
                                Err(0) => return None,
                                Err(i) => i - 1,
                            };
                            let s = &t[i];
                            (vaddr < s.value + s.size)
                                .then(|| format!("{} {}+{:#x}", short, s.name, vaddr - s.value))
                        });
                        named.unwrap_or_else(|| format!("{short}+{vaddr:#x}"))
                    }
                    None => format!("[{}]+{:#x}", v.name, addr - v.start),
                },
                None => "unmapped".to_string(),
            };
            eprintln!("[gex]   {pct:5.1}%  {addr:#012x}  {where_}");
        }
    }

    /// Print the hottest addresses, naming them where the image can.
    pub fn report(&self, symbols: &[gex_ld::elf::Symbol], top: usize) {
        let counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let total: u64 = counts.values().sum();
        if total == 0 {
            return;
        }
        let mut rows: Vec<(u64, u64)> = counts.iter().map(|(a, n)| (*a, *n)).collect();
        rows.sort_by_key(|(a, n)| (std::cmp::Reverse(*n), *a));
        eprintln!("[gex] {total} safepoint samples, hottest back-edges:");
        // Sorted once so each address is a binary search rather than a scan.
        let mut syms: Vec<&gex_ld::elf::Symbol> =
            symbols.iter().filter(|s| s.size > 0).collect();
        syms.sort_by_key(|s| s.value);
        for (addr, n) in rows.into_iter().take(top) {
            let name = match syms.binary_search_by(|s| s.value.cmp(&addr)) {
                Ok(i) => Some(syms[i]),
                Err(0) => None,
                Err(i) => Some(syms[i - 1]),
            }
            .filter(|s| addr < s.value + s.size)
            .map(|s| format!("{}+{:#x}", s.name, addr - s.value))
            .unwrap_or_else(|| "?".to_string());
            eprintln!(
                "[gex]   {:5.1}%  {addr:#012x}  {name}",
                100.0 * n as f64 / total as f64
            );
        }
    }
}

/// The one sampler for this run.
///
/// Process-wide rather than passed down, because `exec` replaces everything
/// else and a profile that stopped at the first `exec` would miss the part
/// of a package manager's work that matters.
static SAMPLER: std::sync::OnceLock<Option<Arc<Sampler>>> = std::sync::OnceLock::new();

/// Whether to statically recompile each object as it is mapped. Process-wide
/// for the same reason the sampler is: the import surface is registered once
/// and outlives any one program.
static RECOMPILE_OBJECTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether a dispatch miss may translate. Distinct from whether the
/// installation machinery exists.
static JIT_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Whether to print the guest's registers and stack when it aborts. `abort`
/// unwinds nothing, so the state must be captured at the syscall or it is gone
/// (e.g. which function's canary failed, from the stack's return addresses).
static DUMP_ABORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static DUMP_AT: std::sync::LazyLock<Option<f64>> =
    std::sync::LazyLock::new(|| std::env::var("GEX_DUMP_AT").ok().and_then(|v| v.parse().ok()));
static DUMP_START: std::sync::LazyLock<std::time::Instant> = std::sync::LazyLock::new(std::time::Instant::now);
static DUMPED: std::sync::LazyLock<Mutex<std::collections::HashSet<i32>>> = std::sync::LazyLock::new(Default::default);

/// A watch on a range of guest memory: `GEX_WATCH=<hex addr>[+<hex len>]`. A
/// software watchpoint: every safepoint and syscall compares the bytes and
/// reports the first pc they differ at. Coarse (the pc is the poll, not the
/// write) but narrows corruption to one loop.
static WATCH: std::sync::Mutex<Option<(u64, usize, Vec<u8>)>> = std::sync::Mutex::new(None);

fn watch_check(gm: &GuestMem<'_>, pc: u64, tid: i32) {
    if !WATCH_ON.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut w = WATCH.lock().unwrap_or_else(|e| e.into_inner());
    if w.is_none() {
        watch_arm(gm, &mut w);
    }
    let Some((addr, len, before)) = w.as_mut() else {
        return;
    };
    let Ok(now) = gm.read(*addr, *len) else {
        return;
    };
    if now == before.as_slice() {
        return;
    }
    eprintln!(
        "gex: watch {addr:#x} changed at pc {pc:#x} (thread {tid})\n  was {}\n  now {}",
        hex_bytes(before),
        hex_bytes(now)
    );
    before.clear();
    before.extend_from_slice(now);
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

static WATCH_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Take the initial snapshot, at the guest's first syscall.
///
/// Later than it looks: by the time a dynamic program makes a syscall the
/// loader is running, so an address in a library that is not mapped yet reads
/// as zero and the mapping itself is reported as the first change.
fn watch_arm(gm: &GuestMem<'_>, slot: &mut Option<(u64, usize, Vec<u8>)>) {
    let Some(spec) = std::env::var_os("GEX_WATCH") else {
        WATCH_ON.store(false, std::sync::atomic::Ordering::Relaxed);
        return;
    };
    let spec = spec.to_string_lossy().to_string();
    let (a, l) = spec.split_once('+').unwrap_or((spec.as_str(), "8"));
    let (Ok(addr), Ok(len)) = (
        u64::from_str_radix(a.trim_start_matches("0x"), 16),
        usize::from_str_radix(l.trim_start_matches("0x"), 16),
    ) else {
        eprintln!("gex: GEX_WATCH wants <hex addr>[+<hex len>], got {spec:?}");
        WATCH_ON.store(false, std::sync::atomic::Ordering::Relaxed);
        return;
    };
    let Ok(bytes) = gm.read(addr, len).map(<[u8]>::to_vec) else {
        return;
    };
    eprintln!("gex: watching {addr:#x}+{len:#x}, now {}", hex_bytes(&bytes));
    *slot = Some((addr, len, bytes));
}

/// Print the register file and the return addresses on the stack. No unwind
/// info: scanning for words that point just after a `bl` in executable memory
/// finds the call chain plus some easily-ignored noise.
fn dump_guest(gm: &mut GuestMem<'_>, ctx_addr: u64, tid: i32, vmas: &[gex_kernel::mem::Vma]) {
    let at = |a: u64| -> Option<&gex_kernel::mem::Vma> {
        vmas.iter().find(|v| a >= v.start && a < v.end)
    };
    let describe = |a: u64| -> String {
        match at(a) {
            Some(v) if !v.name.is_empty() => format!("{}+0x{:x}", v.name, a - v.start),
            _ => String::new(),
        }
    };
    let read =
        |gm: &mut GuestMem<'_>, off: usize| gm.read_u64(ctx_addr + off as u64).unwrap_or(0);
    let pc = read(gm, ctx::PC);
    let sp = read(gm, ctx::SP);
    eprintln!("gex: guest state of thread {tid}");
    eprintln!("  pc  {pc:#018x}  {}", describe(pc));
    eprintln!("  sp  {sp:#018x}  {}", describe(sp));
    for row in 0..8 {
        let mut line = String::new();
        for col in 0..4 {
            let i = row * 4 + col;
            if i > 30 {
                break;
            }
            line.push_str(&format!("  x{i:<2} {:#018x}", read(gm, ctx::x(i))));
        }
        eprintln!(" {line}");
    }
    // glibc keeps a frame pointer, so the call chain is a linked list rather
    // than a guess: x29 points at the saved pair, and the return address is
    // the word above it.
    eprintln!("  frames:");
    let mut fp = read(gm, ctx::x(29));
    for _ in 0..32 {
        if fp == 0 || fp % 8 != 0 {
            break;
        }
        let (Ok(next), Ok(ra)) = (gm.read_u64(fp), gm.read_u64(fp + 8)) else {
            break;
        };
        if ra == 0 {
            break;
        }
        eprintln!("    fp {fp:#014x}  ra {ra:#018x}  {}", describe(ra));
        if next <= fp {
            break;
        }
        fp = next;
    }
    // The stack, upwards from where it is now. 32 KB is more than a canary
    // failure needs and cheap enough not to think about.
    eprintln!("  return addresses on the stack:");
    let mut found = 0;
    let mut a = sp & !7;
    while a < sp + 0x8000 && found < 40 {
        let Ok(w) = gm.read_u64(a) else { break };
        // A return address points *after* a `bl`, so the word before it must
        // be executable too; that alone discards most stray data.
        if w >= 4 && at(w).is_some_and(|v| v.prot & prot::EXEC != 0) {
            eprintln!("    [sp+{:#06x}] {w:#018x}  {}", a - sp, describe(w));
            found += 1;
        }
        a += 8;
    }
}

fn sampler_for(opts: &RunOptions) -> Option<Arc<Sampler>> {
    // Off unless asked for: it is a lock and a hash insert on every back-edge
    // safepoint, which is not free.
    // GEX_SAMPLE_OUT=path also turns it on, and rewrites `path` with the
    // counts so far every 20 s (a game killed by a timeout never reaches
    // the report at exit).
    SAMPLER
        .get_or_init(|| {
            let periodic = std::env::var_os("GEX_SAMPLE_OUT").is_some();
            let s = (opts.sample || periodic).then(|| Arc::new(Sampler::default()))?;
            if periodic {
                let w = Arc::downgrade(&s);
                let _ = std::thread::Builder::new().name("gex-sample-out".into()).spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(20));
                    let Some(s) = w.upgrade() else { return };
                    let counts = s.counts.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let Some(path) = std::env::var_os("GEX_SAMPLE_OUT") else { return };
                    let mut text = String::new();
                    for (pc, n) in &counts {
                        text.push_str(&format!("{pc:x} {n}\n"));
                    }
                    let tmp = std::path::PathBuf::from(&path).with_extension("tmp");
                    if std::fs::write(&tmp, text).is_ok() {
                        let _ = std::fs::rename(&tmp, &path);
                    }
                });
            }
            Some(s)
        })
        .clone()
}

/// `GEX_HOST_FORWARD=PORT[:GUEST_PORT],...`: the host listens on
/// 127.0.0.1:PORT and takes each connection to the guest's listener on
/// GUEST_PORT (the same by default), as the emulator forwards a host port to
/// the guest's adbd. Guests' listeners are the kernel's own (`net::Ports`);
/// without this nothing off the guest reaches them. A connection made while
/// nothing listens there is closed at once, as a refused one.
fn forward_host_ports(ports: &Arc<gex_kernel::net::Ports>) -> Result<()> {
    let Ok(spec) = std::env::var("GEX_HOST_FORWARD") else {
        return Ok(());
    };
    for item in spec.split(',').filter(|s| !s.is_empty()) {
        let (host, guest) = item.split_once(':').unwrap_or((item, item));
        let (Ok(host), Ok(guest)) = (host.parse::<u16>(), guest.parse::<u16>()) else {
            bail!("GEX_HOST_FORWARD: '{item}' is not PORT or PORT:GUEST_PORT");
        };
        let listener = std::net::TcpListener::bind(("127.0.0.1", host)).with_context(|| format!("GEX_HOST_FORWARD: listening on 127.0.0.1:{host}"))?;
        eprintln!("[gex] forwarding 127.0.0.1:{host} to the guest's port {guest}");
        let ports = Arc::clone(ports);
        std::thread::Builder::new().name(format!("gex-forward-{host}")).spawn(move || {
            for stream in listener.incoming().flatten() {
                match ports.connect_from_host(guest) {
                    Ok(end) => {
                        let _ = std::thread::Builder::new().name(format!("gex-forward-{host}-conn")).spawn(move || pump_forward(stream, end));
                    }
                    Err(_) => drop(stream),
                }
            }
        })?;
    }
    Ok(())
}

/// Carries one forwarded connection both ways until both directions have
/// ended. The guest's end is polled, as every loopback end is (it has no
/// wait queue); a pass that moved nothing sleeps a moment.
fn pump_forward(mut stream: std::net::TcpStream, end: Arc<gex_kernel::net::LoopEnd>) {
    use gex_kernel::errno::Errno;
    use gex_kernel::net::Transport;
    use std::io::{ErrorKind, Read, Write};
    if stream.set_nonblocking(true).is_err() {
        end.close();
        return;
    }
    let mut buf = vec![0u8; 64 << 10];
    let (mut host_done, mut guest_done) = (false, false);
    // What the guest has not taken yet, and what the host has not.
    let (mut to_guest, mut to_host): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    while !(host_done && guest_done) || !to_host.is_empty() {
        let mut moved = false;
        if !host_done && to_guest.is_empty() {
            match stream.read(&mut buf) {
                Ok(0) => {
                    host_done = true;
                    let _ = end.shutdown(1);
                    moved = true;
                }
                Ok(n) => {
                    to_guest.extend_from_slice(&buf[..n]);
                    moved = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if !to_guest.is_empty() {
            match end.send(&to_guest) {
                Ok(n) => {
                    to_guest.drain(..n);
                    moved |= n > 0;
                }
                Err(Errno::EAGAIN) => {}
                Err(_) => break,
            }
        }
        if !guest_done && to_host.is_empty() {
            match end.recv(&mut buf) {
                Ok(0) => {
                    guest_done = true;
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    moved = true;
                }
                Ok(n) => {
                    to_host.extend_from_slice(&buf[..n]);
                    moved = true;
                }
                Err(Errno::EAGAIN) => {}
                Err(_) => break,
            }
        }
        if !to_host.is_empty() {
            match stream.write(&to_host) {
                Ok(n) => {
                    to_host.drain(..n);
                    moved |= n > 0;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if !moved {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    end.close();
}

/// The guest's network, as the host's real sockets. The kernel does its own
/// waiting, so the socket is non-blocking and the kernel polls it.
#[derive(Debug)]
struct HostNet;

impl gex_kernel::net::NetStack for HostNet {
    fn tcp(&self) -> Result<Arc<dyn gex_kernel::net::Transport>, gex_kernel::Errno> {
        Ok(Arc::new(HostStream::default()))
    }
    fn udp(&self) -> Result<Arc<dyn gex_kernel::net::Transport>, gex_kernel::Errno> {
        Ok(Arc::new(HostDgram::default()))
    }
}

/// A guest's UDP flow (`NetStack::udp`), as a connected host UDP socket:
/// one datagram per `send` and per `recv`.
#[derive(Debug, Default)]
struct HostDgram {
    sock: Mutex<Option<std::net::UdpSocket>>,
}

impl HostDgram {
    fn with<T>(&self, f: impl FnOnce(&std::net::UdpSocket) -> std::io::Result<T>) -> Result<T, gex_kernel::Errno> {
        let guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let sock = guard.as_ref().ok_or(gex_kernel::Errno::ENOTCONN)?;
        f(sock).map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock => gex_kernel::Errno::EAGAIN,
            _ => gex_kernel::Errno::from_io(&e),
        })
    }
}

impl gex_kernel::net::Transport for HostDgram {
    fn connect(&self, host: &str, port: u16) -> Result<(), gex_kernel::Errno> {
        use std::net::ToSocketAddrs;
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|_| gex_kernel::Errno::ENETUNREACH)?
            .find(|a| a.is_ipv4())
            .ok_or(gex_kernel::Errno::ENETUNREACH)?;
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| gex_kernel::Errno::from_io(&e))?;
        sock.connect(addr).map_err(|e| gex_kernel::Errno::from_io(&e))?;
        sock.set_nonblocking(true).map_err(|e| gex_kernel::Errno::from_io(&e))?;
        *self.sock.lock().unwrap_or_else(|e| e.into_inner()) = Some(sock);
        Ok(())
    }

    fn status(&self) -> gex_kernel::net::Status {
        match &*self.sock.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(_) => gex_kernel::net::Status::Open,
            None => gex_kernel::net::Status::Closed,
        }
    }

    fn send(&self, data: &[u8]) -> Result<usize, gex_kernel::Errno> {
        self.with(|s| s.send(data))
    }

    fn recv(&self, buf: &mut [u8]) -> Result<usize, gex_kernel::Errno> {
        self.with(|s| s.recv(buf))
    }

    fn peek(&self, buf: &mut [u8]) -> Result<usize, gex_kernel::Errno> {
        self.with(|s| s.peek(buf))
    }

    fn has_data(&self) -> bool {
        self.with(|s| s.peek(&mut [0u8; 1])).is_ok()
    }

    /// The next datagram's length: peeked whole, into one buffer per thread.
    fn available(&self) -> usize {
        thread_local! {
            static PEEK: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 65536]);
        }
        PEEK.with(|b| self.with(|s| s.peek(&mut b.borrow_mut())).unwrap_or(0))
    }

    fn close(&self) {
        let _ = self.sock.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

#[derive(Debug, Default)]
struct HostStream {
    sock: Mutex<Option<std::net::TcpStream>>,
    /// Set once the connection has been shown to be up or to have failed, so
    /// the status does not depend on probing a socket that is already open.
    settled: Mutex<Option<gex_kernel::net::Status>>,
}

impl HostStream {
    /// Whether the connection has finished coming up.
    ///
    /// A non-blocking `connect` reports its outcome through the socket's
    /// error, which `take_error` returns exactly once, so the answer is
    /// remembered.
    fn probe(&self) -> gex_kernel::net::Status {
        use gex_kernel::net::Status;
        if let Some(s) = *self.settled.lock().unwrap_or_else(|e| e.into_inner()) {
            return s;
        }
        let guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_ref() else {
            return Status::Closed;
        };
        let s = match sock.take_error() {
            Ok(Some(_)) => Status::Refused,
            Err(_) => Status::Refused,
            // Writability is how a finished connect announces itself; a peer
            // name is the cheapest way to ask.
            Ok(None) => match sock.peer_addr() {
                Ok(_) => Status::Open,
                Err(e) if e.kind() == std::io::ErrorKind::NotConnected => Status::Connecting,
                Err(_) => Status::Refused,
            },
        };
        if s != Status::Connecting {
            *self.settled.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
        }
        s
    }
}

impl gex_kernel::net::Transport for HostStream {
    fn connect(&self, host: &str, port: u16) -> Result<(), gex_kernel::Errno> {
        use gex_kernel::Errno;
        use std::net::ToSocketAddrs;
        // The host's own resolver, which is the one thing a native host has
        // that a page does not. Every address it gives, IPv4 first (the
        // guest's network is IPv4): the first is often IPv6, which a host
        // without an IPv6 route refuses at once, and taking only that one
        // made every dual-stack name unreachable there. Each try is bounded, so an address that drops
        // the SYN costs seconds, not the two minutes of the host's retries.
        let mut addrs: Vec<std::net::SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|_| Errno::ENETUNREACH)?
            .collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if addrs.is_empty() {
            return Err(Errno::ENETUNREACH);
        }
        let mut last = Errno::ECONNREFUSED;
        let mut found = None;
        for addr in &addrs {
            match std::net::TcpStream::connect_timeout(addr, std::time::Duration::from_secs(10)) {
                Ok(s) => {
                    found = Some(s);
                    break;
                }
                Err(e) => {
                    last = match e.kind() {
                        std::io::ErrorKind::TimedOut => Errno::ETIMEDOUT,
                        std::io::ErrorKind::ConnectionRefused => Errno::ECONNREFUSED,
                        _ => Errno::ENETUNREACH,
                    }
                }
            }
        }
        let sock = found.ok_or(last)?;
        sock.set_nonblocking(true)
            .map_err(|_| Errno::ENETUNREACH)?;
        *self.sock.lock().unwrap_or_else(|e| e.into_inner()) = Some(sock);
        Ok(())
    }

    fn status(&self) -> gex_kernel::net::Status {
        self.probe()
    }

    fn send(&self, data: &[u8]) -> Result<usize, gex_kernel::Errno> {
        use std::io::Write;
        let mut guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_mut() else {
            return Err(gex_kernel::Errno::ENOTCONN);
        };
        match sock.write(data) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
            Err(e) => Err(gex_kernel::Errno::from_io(&e)),
        }
    }

    fn recv(&self, buf: &mut [u8]) -> Result<usize, gex_kernel::Errno> {
        use std::io::Read;
        let mut guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_mut() else {
            return Ok(0);
        };
        match sock.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                Err(gex_kernel::Errno::EAGAIN)
            }
            Err(e) => Err(gex_kernel::Errno::from_io(&e)),
        }
    }

    fn has_data(&self) -> bool {
        use std::io::Read;
        if self.probe() != gex_kernel::net::Status::Open {
            return true;
        }
        let mut guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_mut() else {
            return true;
        };
        // Peek one byte to tell whether data is there; a zero-length read
        // cannot, and there is no `MSG_PEEK` in std.
        let mut probe = [0u8; 1];
        match sock.peek(&mut probe) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(_) => true,
        }
    }

    /// How much has arrived, by peeking. A real syscall, but `FIONREAD` is
    /// asked rarely and the alternative -- guessing -- is what made glibc's
    /// resolver read a datagram into a zero-length buffer.
    fn available(&self) -> usize {
        let mut guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_mut() else {
            return 0;
        };
        let mut scratch = vec![0u8; 64 * 1024];
        sock.peek(&mut scratch).unwrap_or(0)
    }

    fn peek(&self, buf: &mut [u8]) -> Result<usize, gex_kernel::Errno> {
        let guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_ref() else { return Err(gex_kernel::Errno::ENOTCONN) };
        match sock.peek(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Err(gex_kernel::Errno::EAGAIN),
            Err(_) => Err(gex_kernel::Errno::ECONNRESET),
        }
    }
    fn close(&self) {
        let _ = self.sock.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    fn shutdown(&self, how: u64) -> Result<(), gex_kernel::Errno> {
        use std::net::Shutdown;
        let guard = self.sock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sock) = guard.as_ref() else {
            return Err(gex_kernel::Errno::ENOTCONN);
        };
        let h = match how {
            0 => Shutdown::Read,
            1 => Shutdown::Write,
            _ => Shutdown::Both,
        };
        sock.shutdown(h).map_err(|e| gex_kernel::Errno::from_io(&e))
    }
}

#[cfg(test)]
mod host_stream_tests {
    use super::HostStream;
    use gex_kernel::net::{Status, Transport};

    /// A name whose first address is IPv6 and whose server listens on IPv4
    /// only: `localhost` on most hosts (::1 first), to a listener on
    /// 127.0.0.1. The connection must come up on the IPv4 address.
    #[test]
    fn a_name_connects_on_any_of_its_addresses() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let s = HostStream::default();
        s.connect("localhost", port).unwrap();
        let (_peer, _) = l.accept().unwrap();
        let t0 = std::time::Instant::now();
        while s.status() == Status::Connecting && t0.elapsed().as_secs() < 5 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(s.status(), Status::Open);
    }
}

/// The host process's real user and group ids, as the host says them
/// (`gex_kernel::hostos`); falling back to 1000 costs only fidelity.
fn host_identity() -> (u32, u32) {
    (gex_kernel::hostos::calls().ids)().map_or((1000, 1000), |ids| (ids.uid, ids.gid))
}

/// Copy the ELF segments and the initial stack into guest memory.
fn place_image(
    store: &mut Store<HostState>,
    memory: gex_mem::GuestMemory,
    program: &Program,
    opts: &RunOptions,
    id: Identity,
) -> Result<()> {
    let image = &program.exe;
    // A native wasm32 program's module rides in its image (wasm-elf.py), but
    // nothing in the guest reads it there: the host takes it from the
    // program (`wasmprog::install`). Not placed, its pages are never touched.
    let module = gex_cgen::image::program_flags::module(image).map(|(at, len)| (at as usize, (at + len) as usize));
    // Segments first: the executable's, then the interpreter's.
    for seg in program.segments() {
        let data = memory.bytes();
        let start = seg.vaddr as usize;
        let end = start + seg.mem_size as usize;
        if end > data.len() {
            bail!(
                "segment 0x{:x}..0x{:x} does not fit in guest memory",
                seg.vaddr,
                seg.vaddr + seg.mem_size
            );
        }
        gex_kernel::big_op("segment", end - start);
        let filled = start + seg.bytes.len();
        let (ma, mb) = module.filter(|&(a, b)| a >= start && b <= filled).unwrap_or((filled, filled));
        data[start..ma].fill(0);
        data[mb..end].fill(0);
        data[start..ma].copy_from_slice(&seg.bytes[..ma - start]);
        data[mb..start + seg.bytes.len()].copy_from_slice(&seg.bytes[mb - start..]);
        // (zeroes already where nothing wrote: a page is touched only to clear it)
        if data[ma..mb].iter().any(|&b| b != 0) {
            data[ma..mb].fill(0);
        }

        let mut p = 0;
        if seg.readable {
            p |= prot::READ;
        }
        if seg.writable {
            p |= prot::WRITE;
        }
        if seg.executable {
            p |= prot::EXEC;
        }
        store.data_mut().with_kernel(|k| {
            k.mem
                .lock()
                .insert(seg.vaddr, seg.vaddr + seg.mem_size, p, "[image]")
        });
    }

    // Which file each of them is of, and where in it, for /proc/<pid>/maps:
    // the program's own path, and its interpreter's. (A program run by its
    // interpreter directly is the interpreter, by that path.)
    store.data_mut().with_kernel(|k| {
        let exe_path = program.direct.clone().unwrap_or_else(|| k.exe_path.clone());
        let files = [(Some(&program.exe), Some(exe_path)), (program.interp.as_ref(), program.exe.interp.clone())];
        for (image, path) in files {
            let (Some(image), Some(path)) = (image, path) else { continue };
            let Ok((_, ranges)) = gex_ld::elf::plan(&|at, out| k.read_file_at(&path, at, out), gex_abi::PIE_BASE) else { continue };
            // The file's own name, as Linux lists a mapping: not a link
            // the program was run through (`cat`, which is toybox).
            let named = k.vfs.canonical(&path);
            let mut mm = k.mem.lock();
            for (seg, &(off, _)) in image.segments.iter().zip(&ranges) {
                mm.show_file(seg.vaddr, seg.vaddr + seg.mem_size, &named, off);
            }
        }
    });

    // Then the stack. Determinism by default means a fixed
    // AT_RANDOM unless the caller asks otherwise.
    let layout = build_initial_stack(
        image,
        gex_abi::STACK_TOP,
        &opts.args,
        &opts.env,
        *b"gexdeterministic",
        id,
    );
    let data = memory.bytes();
    let start = layout.low as usize;
    let end = start + layout.bytes.len();
    if end > data.len() {
        bail!("initial stack does not fit in guest memory");
    }
    data[start..end].copy_from_slice(&layout.bytes);

    let stack_low = gex_abi::STACK_TOP - gex_abi::STACK_SIZE;
    store.data_mut().with_kernel(|k| {
        k.signals.set_saved_auxv(&layout.auxv);
        let mut mm = k.mem.lock();
        mm.insert(
            stack_low,
            gex_abi::STACK_TOP,
            prot::READ | prot::WRITE,
            "[stack]",
        );
        mm.set_start_stack(layout.sp);
        mm.set_strings(layout.strings);
    });

    // Finally the initial register state: sp, and x0 cleared the way Linux
    // leaves it.
    let data = memory.bytes();
    let ctx_addr = gex_abi::ctx_addr(0) as usize;
    // Registers first, then the stack pointer: on x86-64 `SP` is one of them.
    for i in 0..31u8 {
        write_u64(data, ctx_addr + ctx::x(i), 0);
    }
    // (an i386-ABI process's is `esp` in every build: `ctx::sp_slot`)
    write_u64(data, ctx_addr + ctx::sp_slot(program.compat()), layout.sp);
    write_u64(data, ctx_addr + ctx::PC, image.entry);
    data[ctx_addr + ctx::SAFEPOINT_COUNTER..ctx_addr + ctx::SAFEPOINT_COUNTER + 4]
        .copy_from_slice(&SAFEPOINT_INTERVAL.to_le_bytes());
    // x87 control word: the power-on default glibc expects (round to
    // nearest, 64-bit precision, all exceptions masked).
    // (`MXCSR` is A64's `FPCR` slot, which starts at zero.)
    if gex_abi::X86 {
        data[ctx_addr + ctx::X87_CW..ctx_addr + ctx::X87_CW + 4].copy_from_slice(&0x37fu32.to_le_bytes());
        data[ctx_addr + ctx::MXCSR..ctx_addr + ctx::MXCSR + 4].copy_from_slice(&0x1f80u32.to_le_bytes());
    }
    Ok(())
}

fn write_u64(data: &mut [u8], off: usize, v: u64) {
    data[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn read_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

/// A guest write into the runtime's own low memory (below
/// `gex_abi::GUEST_FLOOR`), where hardware would have faulted: said, then
/// an access violation (a write, at `addr`) for the process's fault hook
/// (Wine), SIGSEGV without one. `pc` is the block's start.
fn low_access(caller: &mut Caller<'_, HostState>, what: &str, addr: u64, pc: u64) -> Result<()> {
    eprintln!("gex: {what} at {addr:#x}, in the runtime's low memory (a null pointer's field?), in block {pc:#x}: an access violation");
    if deliver_guest_fault_kind(caller, fault_code::ACCESS_VIOLATION, pc, addr, 1)? {
        return Err(StopExecution.into());
    }
    caller.data_mut().exit = Some(Exit::Signal {
        signal: 11,
        pc,
        detail: format!("{what} at {addr:#x}, below the guest's floor"),
        internal: false,
    });
    Err(StopExecution.into())
}

/// `GEX_TRACE_FAULT_PC=0xaaa,0xbbb`: access faults at these guest PCs say
/// the registers and the translation's page state (where
/// `GEX_TRACE_GUEST_FAULT` would say every one of a boot's faults).
fn fault_pc_watched(pc: u64) -> bool {
    static PCS: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();
    let pcs = PCS.get_or_init(|| {
        std::env::var("GEX_TRACE_FAULT_PC")
            .map(|v| v.split(',').filter_map(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok()).collect())
            .unwrap_or_default()
    });
    !pcs.is_empty() && pcs.contains(&pc)
}

/// `GEX_TRACE_ACCERR=1`: an access a mapping is there for and its protection
/// does not allow (`SEGV_ACCERR`; not a missing mapping, nor a page a
/// userfaultfd has yet to fill), said with the process, thread and mapping.
/// Rare in a boot, where `GEX_TRACE_GUEST_FAULT` would say every one of
/// ART's own faults.
fn trace_accerr(state: &mut HostState, what: &str, addr: u64, pc: u64, write: bool, how: &str) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("GEX_TRACE_ACCERR").is_some()) {
        return;
    }
    let tid = state.thread.tid;
    let line = state.with_kernel(|k| {
        let mm = k.mem.lock();
        let v = mm.vma_at(addr)?;
        let allowed = if write { v.prot & 2 != 0 } else { v.prot & 1 != 0 };
        if allowed {
            return None;
        }
        let p = |bit: u32, c: char| if v.prot & bit != 0 { c } else { '-' };
        let name = if v.name.is_empty() { "[anon]" } else { &v.name };
        let at_pc = mm.vma_at(pc).map(|c| if c.name.is_empty() { "[anon]".to_string() } else { c.name.clone() }).unwrap_or_else(|| "nothing".into());
        Some(format!(
            "gex: SEGV_ACCERR in pid {} tid {tid}: {what} at {addr:#x} by pc {pc:#x} ({at_pc}) in {:#x}-{:#x} {}{}{} {name}, SIGSEGV {how}",
            k.pid,
            v.start,
            v.end,
            p(1, 'r'),
            p(2, 'w'),
            p(4, 'x')
        ))
    });
    if let Some(line) = line {
        eprintln!("{line}");
    }
}

/// An access check failed (`cache_op::PERM_READ`, `PERM_WRITE`): the
/// instruction at `pc`, whose registers the context holds, would load from
/// or store to the `size` bytes at `addr`. The kernel decides (`Kernel::access_fault`): the
/// instruction runs again, its handler runs, or the process ends.
fn access_fault(caller: &mut Caller<'_, HostState>, addr: u64, pc: u64, size: u32, write: bool) -> Result<()> {
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    if fault_pc_watched(pc) {
        // `GEX_TRACE_FAULT_PC`: the registers the instruction saw (the
        // checks are precise: the context holds the state before it).
        let gm = GuestMem::new(memory.bytes());
        let ctx = caller.data().thread.ctx_addr;
        let regs: Vec<String> = (0u8..31).map(|i| format!("x{i}={:#x}", gm.read_u64(ctx + ctx::x(i) as u64).unwrap_or(0))).collect();
        let sp = gm.read_u64(ctx + ctx::SP as u64).unwrap_or(0);
        let words: Vec<String> = (0..8u64).map(|i| format!("{:#x}", gm.read_u64(sp + i * 8).unwrap_or(0))).collect();
        eprintln!(
            "gex: fault at watched pc {pc:#x} (tid {}): {} at {addr:#x}, {size} bytes\n      {} sp={sp:#x}\n      at sp: {}",
            caller.data().thread.tid,
            if write { "store" } else { "load" },
            regs.join(" "),
            words.join(" ")
        );
    }
    if trace_on::guest_fault() || fault_pc_watched(pc) {
        // What the translation of `pc` was made against and what is there
        // now: a fault in code changed since (a JIT's reused cache) shows
        // as an instruction that cannot make it, or a page whose directory
        // entry no longer names the base the block checks.
        let alt = thread_alt(&*caller);
        let page = gex_abi::page_key(pc, alt);
        let key = gex_abi::addr_key(pc, alt);
        let (provider, translated, base, retired) = caller.data().jit.as_ref().map_or((None, false, None, 0), |j| {
            let sh = j.shared.lock().unwrap_or_else(|e| e.into_inner());
            (sh.provider.get(&key).copied(), sh.translated.contains(&key), sh.page_table.lookup(page), sh.retired_pages.get(&page).copied().unwrap_or(0))
        });
        let alt_dir = if alt { other_dir(&*caller) } else { 0 };
        let gm = GuestMem::new(memory.bytes());
        let dir = gex_abi::dir_entry_addr(page, alt_dir).and_then(|a| gm.read_u32(a).ok());
        let inst = gm.read_u32(pc).ok();
        eprintln!(
            "gex: access fault at {addr:#x} ({size} bytes, write {write}) at pc {pc:#x}: instruction there now {inst:08x?}; provider {provider:x?}, translated {translated}; page {page:#x} has base {base:?}, directory entry {dir:?}, retired {retired} times"
        );
    }
    let state = caller.data_mut();
    let mut gm = GuestMem::new(memory.bytes());
    let what = if write { "a store" } else { "a load" };
    match state.with_kernel(|k| k.access_fault(&mut gm, pc, addr, size, write)) {
        gex_kernel::syscalls::AccessFault::Retry => {
            // The translated check said no and the map says yes: the table
            // was behind, and the instruction runs again. The same pc again
            // and again, with nothing else between, is a check and a map
            // that disagree for good (a livelock with no system call in
            // it): said once, with what each side sees.
            thread_local! {
                static RETRIES: std::cell::Cell<(u64, u64, bool)> = const { std::cell::Cell::new((0, 0, false)) };
            }
            RETRIES.with(|r| {
                let (at, n, said) = r.get();
                let n = if at == pc { n + 1 } else { 1 };
                let mut said = said && at == pc;
                if n >= 100_000 && !said {
                    said = true;
                    let page = addr >> gex_abi::PERM_PAGE_SHIFT;
                    let byte = |a: u64| gm.read(gex_abi::perm_table() + (a >> gex_abi::PERM_PAGE_SHIFT), 1).ok().map(|b| b[0]);
                    let last = addr.wrapping_add(size as u64 - 1);
                    eprintln!(
                        "gex: BUG: {what} of {size} at {addr:#x} (pc {pc:#x}) retried {n} times: the check refuses it and the map allows it (table byte {:x?} for page {page:#x}, {:x?} for its last byte's)",
                        byte(addr),
                        byte(last)
                    );
                }
                r.set((pc, n, said));
            });
            let _ = gm.write_u64(state.thread.ctx_addr + ctx::PC as u64, pc);
            state.resume_cause = Some("an access the map allows".into());
            state.resume_at = Some(pc);
        }
        gex_kernel::syscalls::AccessFault::Raised(gex_kernel::signal::Delivery::Resume(target)) => {
            if trace_on::guest_fault() {
                eprintln!("gex: {what} at {addr:#x} its page does not allow, at pc {pc:#x}: SIGSEGV to the handler at {target:#x}");
            }
            trace_accerr(state, what, addr, pc, write, "to the handler");
            state.resume_cause = Some("SIGSEGV".into());
            state.resume_at = Some(target);
        }
        gex_kernel::syscalls::AccessFault::Raised(_) => {
            trace_accerr(state, what, addr, pc, write, "with no handler");
            let place = place_of(state, pc);
            state.exit = Some(Exit::Signal {
                signal: signal::SIGSEGV,
                pc,
                detail: format!("{what} at {addr:#x}, which its page does not allow (the instruction {place})"),
                internal: false,
            })
        }
    }
    Err(StopExecution.into())
}

/// Where `addr` is in the process's map, for a crash report: the mapping
/// that holds it (its range, protection and name, and the file and offset
/// its bytes came from), or the ones either side of it when none does.
fn place_of(state: &mut HostState, addr: u64) -> String {
    state.with_kernel(|k| {
        let mm = k.mem.lock();
        let say = |v: &gex_kernel::mem::Vma| {
            let p = |bit: u32, c: char| if v.prot & bit != 0 { c } else { '-' };
            format!("{:#x}-{:#x} {}{}{} {}", v.start, v.end, p(1, 'r'), p(2, 'w'), p(4, 'x'), if v.name.is_empty() { "[anon]" } else { &v.name })
        };
        match mm.vma_at(addr) {
            Some(v) => {
                let file = v.code.as_ref().or(v.origin.as_ref()).map(|(f, off)| format!(" ({f}+{:#x})", off + (addr - v.start))).unwrap_or_default();
                format!("in {}{file}", say(v))
            }
            None => {
                let vmas = mm.vmas();
                let i = vmas.partition_point(|v| v.start <= addr);
                let below = i.checked_sub(1).and_then(|j| vmas.get(j)).map(say).unwrap_or_else(|| "nothing".into());
                let above = vmas.get(i).map(say).unwrap_or_else(|| "nothing".into());
                format!("in no mapping (below: {below}; above: {above})")
            }
        }
    })
}

/// A far transfer to a selector that names no user code segment: the #GP
/// Windows delivers as an access violation, SIGSEGV here.
/// A far transfer to a selector that is no code segment: #GP, which the
/// guest sees as an access violation (Wine's hook) or SIGSEGV.
fn far_fault(caller: &mut Caller<'_, HostState>, sel: u16, pc: u64) -> Result<()> {
    if trace_on::guest_fault() {
        eprintln!("gex: far transfer to selector {sel:#x} in block {pc:#x}: #GP");
    }
    gp_fault(caller, pc, format!("a far transfer to selector {sel:#x}, which is no code segment"))
}

/// #GP at `pc`: an access violation to Wine's hook, else SIGSEGV.
fn gp_fault(caller: &mut Caller<'_, HostState>, pc: u64, detail: String) -> Result<()> {
    if deliver_guest_fault(caller, fault_code::ACCESS_VIOLATION, pc, 0)? {
        return Err(StopExecution.into());
    }
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let mut gm = GuestMem::new(memory.bytes());
    let state = caller.data_mut();
    match state.with_kernel(|k| k.raise_fault(&mut gm, signal::SIGSEGV as u32, pc, 0)) {
        gex_kernel::signal::Delivery::Resume(target) => {
            state.resume_cause = Some("SIGSEGV".into());
            state.resume_at = Some(target);
        }
        _ => {
            state.exit = Some(Exit::Signal {
                signal: signal::SIGSEGV,
                pc,
                detail,
                internal: false,
            });
        }
    }
    Err(StopExecution.into())
}

/// Whether `cs` (a `ctx::CS` value) is the process's other mode.
fn cs_alt(cs: u32) -> bool {
    let own = gex_xlate::default_compat();
    gex_abi::ctx::cs_compat(cs, own) != own
}

/// The `enter` to run this thread at `pc` with: None while its CS is the
/// process's own mode (the caller's usual one), else a module of the other
/// mode's -- translating `pc` first when no such module is in this store.
fn alt_enter_for(caller: &mut Caller<'_, HostState>, pc: u64) -> Result<Option<wasmtime::Func>> {
    // An AOT-only process (`aot_only`) enters either mode by its base
    // module's `enter`, whose root serves `pc` from the function table: no
    // directory of either mode is ever filled, and the other mode's
    // runtime `enter` dispatches through one.
    if !thread_alt(caller) || crate::aot_only::enabled() {
        return Ok(None);
    }
    if caller.data().alt_enter.is_none() {
        catch_up_in_caller(caller)?;
    }
    if caller.data().alt_enter.is_none() {
        translate_and_install(caller, pc)?;
    }
    if let Some(e) = caller.data().alt_enter.clone() {
        return Ok(Some(e));
    }
    // Nothing of that mode translated in this store, the thread entering
    // it at a function bound there (a WoW64 thread's first 32-bit code,
    // LdrInitializeThunk in a native i386 ntdll): the other mode's runtime
    // dispatches through its directory as well.
    ftab::enter_alt(&mut *caller).map(Some)
}

/// [`alt_enter_for`] from a loop that holds the store, not a caller.
fn alt_enter_in_store(store: &mut Store<HostState>, ctx_addr: u64, pc: u64) -> Result<Option<wasmtime::Func>> {
    if !gex_abi::X86 || crate::aot_only::enabled() {
        return Ok(None);
    }
    let Some(memory) = store.data().memory.clone() else { return Ok(None) };
    let cs = read_u64(memory.bytes(), (ctx_addr + ctx::CS as u64) as usize) as u32;
    if !cs_alt(cs) {
        return Ok(None);
    }
    if store.data().alt_enter.is_none() {
        let find = wasmtime::Func::wrap(&mut *store, move |mut caller: Caller<'_, HostState>| -> wasmtime::Result<()> {
            crate::host(alt_enter_for(&mut caller, pc).map(|_| ()))
        });
        find.call(&mut *store, &[], &mut [])?;
    }
    Ok(store.data().alt_enter.clone())
}

/// Wire the `gex.*` import surface to the kernel.
fn register_imports(linker: &mut Linker<HostState>) -> Result<()> {
    let m = IMPORT_MODULE;
    libprov::register(linker)?;
    ftab::register_ffi(linker)?;

    linker.func_wrap(
        m,
        imports::SYSCALL,
        |mut caller: Caller<'_, HostState>, _ctx: i32, pc: i64| -> wasmtime::Result<()> { let r = (|| -> anyhow::Result<()> {
            usage::tick();
            // A system call from the other mode's code (int 0x80, syscall or
            // sysenter in a WoW64 thread's 32-bit code): no such gate, #GP.
            // (Not gexrt's own call from a native i386 Wine module, marked
            // native: NATIVE_LEFT, below.)
            if gex_abi::X86 && thread_alt(&caller) && pc as u64 & NATIVE_SYSCALL == 0 {
                return gp_fault(&mut caller, pc as u64 & !NATIVE_SYSCALL, "a system call from code in the process's other mode".into());
            }
            // A Unix call from guest code under Wine's own Unix side (32-bit Wine).
            if pc as u64 & NATIVE_SYSCALL == 0 {
                if let Some(memory) = caller.data().memory.clone() {
                    let ctx_addr = caller.data().thread.ctx_addr;
                    if read_u64(memory.bytes(), (ctx_addr + ctx::x(0) as u64) as usize) as u32 == gex_kernel::win::nr::UNIX_CALL
                        && guest_unix_call(&mut caller)?
                    {
                        return Ok(());
                    }
                }
            }
            // gexrt's NATIVE_LEFT under Wine's own Unix side (32-bit Wine): the
            // innermost native call-out the guest has left is abandoned.
            if pc as u64 & NATIVE_SYSCALL != 0 {
                if let Some(memory) = caller.data().memory.clone() {
                    let ctx_addr = caller.data().thread.ctx_addr;
                    let nr = read_u64(memory.bytes(), (ctx_addr + ctx::x(0) as u64) as usize) as u32;
                    if nr == gex_kernel::win::nr::NATIVE_LEFT {
                        let target = read_u64(memory.bytes(), (ctx_addr + ctx::BALLAST as u64) as usize);
                        let sp = read_u64(memory.bytes(), (ctx_addr + ctx::x(4) as u64) as usize) & 0xffff_ffff;
                        if innermost_native_unwound(&caller, sp) {
                            let _ = GuestMem::new(memory.bytes()).write_u64(ctx_addr + ctx::x(0) as u64, target);
                            caller.data_mut().callout_signal = Some(CalloutSignal::Abort);
                            return Err(StopExecution.into());
                        }
                        return Ok(());
                    }
                }
            }
            // An ejected project's runtime allows only the recorded calls.
            if let Some(stop) = aot::check_syscall(&mut caller, pc as u64) {
                return stop;
            }
            // Every thread shares the dispatch directory (guest memory) but has
            // its own table, filled only when its own store installs a
            // translation. So a thread can be told to call slot N while its
            // table is still shorter than N — a hard trap, not a recoverable
            // miss. Catching up here closes that window; dpkg's decompressor
            // hit it with two threads a moment apart.
            // (Left to the miss and the trap, which do recover, when a
            // thread is to take code only as it needs it: `lazy_catch_up`.)
            if !lazy_catch_up() {
                catch_up_in_caller(&mut caller)?;
            }
            let memory = caller
                .data()
                .memory
                .clone()
                .ok_or_else(|| anyhow!("guest memory unavailable"))?;
            // Profiling: count the call against its function.
            profile::syscall_enter(&mut caller, &GuestMem::new(memory.bytes()), pc as u64);
            let dump_bt = DUMP_AT.filter(|&at| DUMP_START.elapsed().as_secs_f64() >= at).and_then(|_| {
                let tid = caller.data().thread.tid;
                (!DUMPED.lock().unwrap_or_else(|e| e.into_inner()).contains(&tid))
                    .then(|| format!("{:?}", wasmtime::WasmBacktrace::force_capture(&caller)))
            });
            let data = memory.bytes();
            let state = caller.data_mut();
            // A thread that loops on a blocking syscall -- a condition
            // variable is exactly this -- never reaches a back-edge
            // safepoint, so the process-is-ending check has to be here too.
            if state
                .spawn
                .as_ref()
                .is_some_and(|s| s.stopping.load(std::sync::atomic::Ordering::Acquire))
            {
                state.exit = Some(Exit::Status(0));
                return Err(StopExecution.into());
            }
            // A fork in another thread is copying the address space.
            if let Some(s) = &state.spawn {
                s.gate.pause_point();
            }
            // The process's group is frozen (`cgroup.freeze`). Held here for
            // a snapshot, the thread makes its call again when resumed: its
            // PC is past the call, and nothing of it is done
            // (`snapshot::AtEntry`).
            {
                let _at_entry = state.memory.as_ref().map(|m| snapshot::AtEntry::enter(m, state.thread.ctx_addr));
                freeze_point(state);
            }
            let mut gm = GuestMem::new(data);
            // /proc must reflect the state this syscall will see, so the
            // snapshot is refreshed before the call rather than after.
            let proc_state = Arc::clone(&state.proc_state);
            // The syscall number decides whether /proc has to be rebuilt
            // first; most of the hot ones cannot observe it.
            let nr = gm
                .read_u64(state.thread.ctx_addr + ctx::x(8) as u64)
                .unwrap_or(!0);
            // `GEX_SYS_WAITS`: wall time per (thread, syscall), blocking included.
            let sys_t0 = sys_waits::on().then(std::time::Instant::now);
            let mut sys_nr = !0u64;
            let stall_on = stall::on();
            if stall_on {
                let pid = KernelProcSource(Arc::clone(&state.proc_state)).pid();
                match state.memory.clone() {
                    Some(memory) => stall::enter_at(pid, state.thread.tid, nr, &memory, state.thread.ctx_addr, || state.with_kernel(|k| k.mem.shared())),
                    None => stall::enter(pid, state.thread.tid, nr),
                }
            }
            watch_check(&gm, pc as u64, state.thread.tid);
            lockstep::log_entry(&gm, state.thread.ctx_addr, state.thread.tid, pc as u64);
            if lockstep::fake_syscall(&mut gm, state.thread.ctx_addr) {
                lockstep::log_result(&gm, state.thread.ctx_addr, state.thread.tid);
                return Ok(());
            }
            // A guest that is about to kill itself is the last moment its
            // state means anything. `abort` unwinds nothing, so by the time
            // the process is gone there is no way to ask where it was.
            // `GEX_DUMP_AT=SECONDS`: each thread's state once, at its first syscall after that long -- where a
            // run that has stopped making progress is (a thread waiting in a loop of sleeps shows up; one
            // blocked for good does not).
            if let Some(at) = *DUMP_AT {
                if DUMP_START.elapsed().as_secs_f64() >= at
                    && DUMPED.lock().unwrap_or_else(|e| e.into_inner()).insert(state.thread.tid)
                {
                    let ctx_addr = state.thread.ctx_addr;
                    let tid = state.thread.tid;
                    let vmas = state.with_kernel(|k| k.mem.lock().vmas().to_vec());
                    eprintln!("gex: GEX_DUMP_AT: thread {tid} at syscall {nr}");
                    dump_guest(&mut gm, ctx_addr, tid, &vmas);
                    if let Some(bt) = &dump_bt {
                        eprintln!("  wasm: {bt}");
                    }
                }
            }
            if DUMP_ABORT.load(std::sync::atomic::Ordering::Relaxed) {
                // x86-64 numbers and argument registers (rsi = x(6), rdx = x(2)) when the guest is x86-64.
                let signo = if gex_abi::X86 {
                    match gm.read_u64(state.thread.ctx_addr + ctx::x(0) as u64).unwrap_or(!0) {
                        62 | 200 => gm.read_u64(state.thread.ctx_addr + ctx::x(6) as u64),
                        234 => gm.read_u64(state.thread.ctx_addr + ctx::x(2) as u64),
                        _ => Err(gex_kernel::Errno::EINVAL),
                    }
                } else {
                    match nr {
                        gex_kernel::syscalls::nr::KILL | gex_kernel::syscalls::nr::TKILL => {
                            gm.read_u64(state.thread.ctx_addr + ctx::x(1) as u64)
                        }
                        gex_kernel::syscalls::nr::TGKILL => {
                            gm.read_u64(state.thread.ctx_addr + ctx::x(2) as u64)
                        }
                        _ => Err(gex_kernel::Errno::EINVAL),
                    }
                };
                if signo == Ok(6) {
                    let ctx_addr = state.thread.ctx_addr;
                    let tid = state.thread.tid;
                    let vmas = state.with_kernel(|k| k.mem.lock().vmas().to_vec());
                    dump_guest(&mut gm, ctx_addr, tid, &vmas);
                }
            }
            let outcome = state.with_kernel(|k| {
                // Cheap when nothing changed; an exec changes the image.
                k.publish_proc(&proc_state);
                let o = {
                    let _t = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::KERNEL);
                    k.syscall(&mut gm, pc as u64)
                };
                sys_nr = k.syscall_nr;
                o
            });
            if stall_on {
                stall::decoded(sys_nr);
            }
            // A blocking syscall is run here, with the kernel unlocked, and
            // then finished under the lock again; and again, for a call
            // whose finish finds it has to wait once more (a binder read
            // whose work another thread took).
            let mut outcome = outcome;
            while let SyscallOutcome::Blocking(op) = outcome {
                // `GEX_STALL_BT=1`: where in the guest each blocking call was
                // made, for a stall dump to say what a stuck thread waits in.
                if stall_on && stall::want_bt() {
                    let bt = wasmtime::WasmBacktrace::force_capture(&caller);
                    let names: Vec<&str> = bt.frames().iter().take(20).map(|f| f.func_name().unwrap_or("?")).collect();
                    stall::blocked(names.join(" < "));
                }
                let compositor = caller.data().wayland.clone();
                let kernel_for_service = Arc::clone(&caller.data().kernel);
                let service = move |bytes: &mut [u8]| {
                    if let Some(w) = &compositor {
                        let k = kernel_for_service
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let gm = GuestMem::new(bytes);
                        w.pump(&k, &gm);
                    }
                };
                // Timers are checked here rather than only at syscall entry:
                // a process asleep in a wait loop issues no syscalls, so
                // nothing else would ever arm `SIGALRM`.
                let kernel_for_signals = Arc::clone(&caller.data().kernel);
                // Signals for *this* thread: masks and thread-directed signals
                // are per thread, and the kernel's loaded state may be another
                // thread's by the time this asks.
                let waiting_tid = caller.data().thread.tid;
                // And the process ending (`stopping`: an exec from another
                // thread, an `exit_group`): the wait gives up with EINTR and
                // the guest's retry stops at the syscall entry's check. The
                // ender's `wake_everything` misses a thread that passed that
                // check but had not yet queued on the futex: the old main
                // thread of a test program, in `pthread_join` on
                // the exec'ing thread's tid word, which never changes, slept
                // on and the process never ended (1 run in 15-200 hung).
                let stopping = caller.data().spawn.as_ref().map(|s| Arc::clone(&s.stopping));
                // The kernel's lock only when a signal may be there
                // ([`gex_kernel::signal::Probe`]): every blocked thread asks
                // each millisecond.
                let probe = kernel_for_signals.lock().unwrap_or_else(|e| e.into_inner()).signal_probe(waiting_tid);
                let seen = std::cell::Cell::new(u64::MAX);
                let interrupted = move || {
                    if stopping.as_ref().is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
                        return true;
                    }
                    if !probe.maybe(seen.get()) {
                        return false;
                    }
                    let count = gex_kernel::proc::sent();
                    let r = kernel_for_signals.lock().unwrap_or_else(|e| e.into_inner()).signal_pending_for(waiting_tid);
                    seen.set(count);
                    r
                };
                // Blocked, the thread does not hold up a fork's copy; it
                // waits for the copy before writing its result.
                let gate = caller.data().spawn.as_ref().map(|s| Arc::clone(&s.gate));
                if let Some(g) = &gate {
                    g.leave();
                }
                let r = {
                    // Still while it waits, as far as a snapshot's hold is
                    // concerned.
                    let _blocked = snapshot::Blocked::enter(&memory, caller.data().thread.ctx_addr);
                    perform_block(op, memory.bytes(), &service, &interrupted)
                };
                // Not back into guest code while frozen.
                freeze_wait(caller.data_mut());
                if let Some(g) = &gate {
                    g.enter();
                }
                let mut gm = GuestMem::new(memory.bytes());
                outcome = caller.data_mut().with_kernel(|k| k.finish_blocking(&mut gm, r));
            }
            // Wake threads parked on descriptors if this call may have made
            // one ready (`ready`).
            if caller.data_mut().with_kernel(|k| k.take_fd_activity()) {
                ready::notify();
            }
            profile::syscall_exit(caller.data_mut(), memory.bytes());
            // The compositor runs here, between one syscall and the next. A
            // client writes a request and then waits for the reply, and the
            // write is a syscall, so by the time it waits the reply is
            // already in its socket.
            if let Some(w) = caller.data().wayland.clone() {
                let kernel = Arc::clone(&caller.data().kernel);
                let k = kernel.lock().unwrap_or_else(|e| e.into_inner());
                let gm = GuestMem::new(memory.bytes());
                w.pump(&k, &gm);
            }
            // Code that has gone away, retired before the newly mapped code
            // below: a `dlclose`+`dlopen` reuses addresses, and retiring after
            // would throw away the fresh translation.
            let retired: Vec<(u64, u64)> = caller.data_mut().with_kernel(|k| {
                let mut mm = k.mem.lock();
                // (this host keeps no translation of writable code: those
                // ranges are retired with the rest)
                mm.log.writable_code.clear();
                let r = std::mem::take(&mut mm.log.retired_code);
                drop(mm);
                if !r.is_empty() {
                    RETIRING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                r
            });
            if !retired.is_empty() {
                let r = retire_translations(&mut caller, &retired);
                RETIRING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                r?;
            }
            await_retires();
            recheck_units(&mut caller);
            let mapped: Vec<gex_kernel::CodeMap> = caller
                .data_mut()
                .with_kernel(|k| std::mem::take(&mut k.mem.lock().log.new_code));
            profile::note_mapped(caller.data_mut(), &mapped);
            // Shared objects only: Wine maps its server's shared memory
            // (`/tmp/.wine-*/tmpmap-*`) executable too.
            for m in &mapped {
                let name = m.path.rsplit('/').next().unwrap_or("");
                if m.path.starts_with('/') && (name.ends_with(".so") || name.contains(".so.")) {
                    note_library(&m.path);
                }
            }
            // A library a stateful provider replaces: bound before
            // the loader can call into it.
            libprov::on_linux_maps(&mut caller, &mapped)?;
            // Libraries some of whose exports a provider serves (glibc's
            // mem*): bound before the dynamic linker relocates them.
            elfprov::on_elf_maps(&mut caller, &mapped)?;
            // Function-tier units for listed shared objects (GEX_ELF_UNITS).
            pe_units::on_elf_maps(&mut caller, &mapped)?;
            profile::poll(&mut caller)?;
            let want_objects = RECOMPILE_OBJECTS.load(std::sync::atomic::Ordering::Relaxed);
            for m in mapped.into_iter().filter(|_| want_objects) {
                // Which seeds depend on whether the runtime translator is
                // behind this. With it on, leaders (symbols + address-taken
                // data) are enough and far cheaper than a block at every
                // decodable address, which is complete but quadratic. With it
                // off, the static pass is the only pass and must be complete.
                let seeds = if JIT_ON.load(std::sync::atomic::Ordering::Relaxed) {
                    object_seeds(&mut caller, &m)
                } else {
                    Vec::new()
                };
                if let Err(e) = recompile_object(&mut caller, &m, &seeds) {
                    // Not fatal: the runtime translator is still behind this,
                    // and it will pick the object up a block at a time.
                    eprintln!("gex: could not recompile {}: {e:#}", m.path);
                }
            }
            {
                let (ctx_addr, tid) = (caller.data().thread.ctx_addr, caller.data().thread.tid);
                lockstep::log_result(&GuestMem::new(memory.bytes()), ctx_addr, tid);
            }
            if let Some(t0) = sys_t0 {
                sys_waits::record(caller.data().thread.tid, sys_nr, t0);
            }
            if stall_on {
                stall::exit(sys_nr);
            }
            check_i386_high(&caller, "a syscall");
            let state = caller.data_mut();
            match outcome {
                // A stop the call's return delivered is made here, before
                // guest code (`do_signal_stop` on the way to user space).
                SyscallOutcome::Continue => hold_then_deliver(&mut caller, pc as u64 & !NATIVE_SYSCALL, "signal after a stop"),
                SyscallOutcome::Resume(target) => {
                    state.resume_cause = Some("linux syscall".into());
                    state.resume_at = Some(target);
                    Err(StopExecution.into())
                }
                SyscallOutcome::Exit(code) => {
                    state.exit = Some(Exit::Status(code));
                    Err(StopExecution.into())
                }
                SyscallOutcome::Exec { path, argv, envp } => {
                    state.pending_exec = Some(ExecRequest { path, argv, envp });
                    Err(StopExecution.into())
                }
                SyscallOutcome::SpawnProcess {
                    pid,
                    child_stack,
                    tls,
                    ..
                } => {
                    // A native wasm32 program: its frames are native code
                    // that cannot be resumed at a guest PC, so the child is
                    // made here and the parent carries on (`wasmprog`).
                    if state.jit.as_ref().is_some_and(|j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).wasm_program) {
                        fork_process(&caller, ForkRequest { pid, child_stack, tls }, true)?;
                        return Ok(());
                    }
                    let state = caller.data_mut();
                    // Same reason as a thread: the store is borrowed here, and
                    // a fork has to copy the whole address space.
                    state.pending_fork = Some(ForkRequest {
                        pid,
                        child_stack,
                        tls,
                    });
                    state.resume_cause = Some("fork".into());
                    state.resume_at = Some(
                        gm.read_u64(state.thread.ctx_addr + ctx::PC as u64)
                            .unwrap_or(0),
                    );
                    Err(StopExecution.into())
                }
                SyscallOutcome::SpawnThread { ctx_addr, tid } => {
                    // Started here, and the caller carries on (the child
                    // gets a store of its own; nothing of this one is
                    // borrowed). Leaving for the run loop would unwind every
                    // wasm frame, which under the function table means every
                    // caller resumes at an interior address.
                    let cx = state.spawn.clone().ok_or_else(|| anyhow!("clone with no spawn context"))?;
                    start_guest_thread(cx, ThreadState { ctx_addr, tid })?;
                    Ok(())
                }
                SyscallOutcome::Blocking(_) => {
                    unreachable!("a blocking syscall was already completed")
                }
                SyscallOutcome::ThreadExit => {
                    state.exit = Some(Exit::Status(0));
                    state.thread_only = true;
                    Err(StopExecution.into())
                }
                SyscallOutcome::Killed { signal, core } => {
                    // What the program said it was aborting for, when it is
                    // bionic's and said (`abort_message`; 6 is SIGABRT).
                    let said = (signal as i32 == 6).then(|| abort_message(state, memory.bytes())).flatten();
                    state.exit = Some(Exit::Signal {
                        signal: signal as i32,
                        pc: pc as u64,
                        detail: said.unwrap_or_else(|| {
                            format!(
                                "killed by signal {signal}{}",
                                if core { " (core dumped)" } else { "" }
                            )
                        }),
                        internal: false,
                    });
                    Err(StopExecution.into())
                }
            }
        })();
        // and a library another thread has `dlopen`ed since is in this
        // thread's table before it goes on (`dylink::sync`)
        crate::host(r.and_then(|()| crate::dylink::sync(&mut caller))) },
    )?;

    linker.func_wrap(
        m,
        gex_abi::ftab::LOOKUP,
        |mut caller: Caller<'_, HostState>, _ctx: i32, addr: i64| -> wasmtime::Result<i32> { crate::host((|| -> anyhow::Result<i32> { ftab::lookup(&mut caller, addr as u64) })()) },
    )?;

    linker.func_wrap(
        m,
        imports::CALL_OUT,
        |mut caller: Caller<'_, HostState>, ctx: i32, target: i64, ret: i64, sp_want: i64| -> wasmtime::Result<i32> { crate::host((|| -> anyhow::Result<i32> {
            call_out(&mut caller, ctx, target as u64, ret as u64, sp_want as u64, gex_abi::ftab::NEED_ALL)
        })()) },
    )?;

    linker.func_wrap(
        m,
        imports::DISPATCH_MISS,
        |mut caller: Caller<'_, HostState>, _ctx: i32, pc: i64| -> wasmtime::Result<i32> { crate::host((|| -> anyhow::Result<i32> {
            let pc = pc as u64;
            // The same address missing again and again with nothing else
            // missing between: a dispatch that never finds what it was
            // given (the livelock check in `remiss` sees only the misses
            // that translate again). Said once, with what dispatch sees.
            thread_local! {
                static MISSES: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
            }
            let n = MISSES.with(|r| {
                let (at, n) = r.get();
                let n = if at == pc { n + 1 } else { 1 };
                r.set((pc, n));
                n
            });
            // (not the signal-return trampoline, which every handler's
            // return reaches, and which no translation ever serves)
            if n == 100_000 && pc != gex_kernel::signal::SIGRETURN_TRAMPOLINE {
                let (translated, replays) = caller.data().jit.as_ref().map_or((false, 0), |j| {
                    let sh = j.shared.lock().unwrap_or_else(|e| e.into_inner());
                    (sh.translated.contains(&gex_abi::addr_key(pc, false)), sh.registry.len())
                });
                let c = caller.data().thread.ctx_addr;
                let m = caller.data().memory.clone();
                let (at, lt) = m.map_or((0, 0), |m| (read_u64(m.bytes(), (c + ctx::PC as u64) as usize), read_u64(m.bytes(), (c + ctx::LAST_TARGET as u64) as usize)));
                eprintln!("gex: BUG: dispatch missed {pc:#x} {n} times running (translated: {translated}; {replays} units; ctx pc {at:#x}, last target {lt:#x})");
            }
            // Returning from a signal handler with no `sa_restorer` lands
            // here: the trampoline address deliberately has no translation.
            if pc == gex_kernel::signal::SIGRETURN_TRAMPOLINE {
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let state = caller.data_mut();
                let mut gm = GuestMem::new(data);
                return match state.with_kernel(|k| k.sigreturn(&mut gm)) {
                    Ok(target) => {
                        state.resume_cause = Some("sigreturn".into());
                        state.resume_at = Some(target);
                        Err(StopExecution.into())
                    }
                    Err(_) => {
                        state.exit = Some(Exit::Signal {
                            signal: signal::SIGSEGV,
                            pc,
                            detail: "corrupt signal frame on sigreturn".into(),
                            internal: true,
                        });
                        Err(StopExecution.into())
                    }
                };
            }
            // WoW64's stops with no call-out waiting there (their watch takes
            // any arrival one waits for): 32-bit code reached 64-bit code's
            // entry with no wow64cpu run to take it. Named, not the filler's
            // breakpoint.
            if wow64_stray(&caller, pc) {
                eprintln!("gex: 32-bit code reached WoW64's stop {pc:#x} with no wow64cpu run waiting for it");
                caller.data_mut().exit = Some(Exit::Signal { signal: signal::SIGSEGV, pc, detail: format!("WoW64 stop {pc:#x} reached with no run waiting"), internal: true });
                return Err(StopExecution.into());
            }
            // Translate on demand and patch the slot, then resume there.
            match translate_and_install(&mut caller, pc) {
                // Installed in this store: the miss stub dispatches again
                // in place, keeping every wasm frame below it. Not for the
                // other mode's code: the shared miss stub's `enter` reads the
                // process's own directory, so the loop enters again there.
                Ok(true) if thread_alt(&caller) => {
                    let state = caller.data_mut();
                    state.resume_cause = Some("other-mode miss".into());
                    state.resume_at = Some(pc);
                    Err(StopExecution.into())
                }
                Ok(true) => Ok(gex_emit::module::DISPATCH_MISS_REDISPATCH),
                Ok(false) => {
                    branch_not_executable(&mut caller, pc)
                }
                Err(e) => {
                    caller.data_mut().exit = Some(Exit::Signal {
                        signal: signal::SIGSEGV,
                        pc,
                        detail: format!("translating 0x{pc:x} failed: {e:#}"),
                        internal: true,
                    });
                    Err(StopExecution.into())
                }
            }
        })()) },
    )?;

    linker.func_wrap(
        m,
        imports::ILLEGAL,
        |mut caller: Caller<'_, HostState>, _ctx: i32, pc: i64, raw: i32| -> wasmtime::Result<()> { crate::host((|| -> anyhow::Result<()> {
            let pc = (pc as u64 & !(gex_cgen::RESUMABLE_PC | gex_abi::ILLEGAL_RETURNS_PC)) as i64;
            let pc = pc as u64;
            let raw = raw as u32;
            // `GEX_TRACE_GUEST_FAULT`: which instruction it was, said before
            // a handler of the guest's takes it and says less.
            if trace_on::guest_fault() {
                eprintln!("gex: illegal instruction {raw:#010x} at {pc:#x}");
            }
            // Code that ran on into a page that may not be run, or into
            // nothing: no instruction was fetched there, and the fault is
            // the branch's (`branch_not_executable`), not SIGILL.
            if !gex_abi::X86 && caller.data_mut().with_kernel(|k| k.mem.lock().exec_fault(pc)).is_some() {
                return branch_not_executable(&mut caller, pc).map(|_| ());
            }
            if deliver_guest_fault(&mut caller, fault_code::ILLEGAL_INSTRUCTION, pc, pc)? {
                return Err(StopExecution.into());
            }
            let memory = caller
                .data()
                .memory
                .clone()
                .ok_or_else(|| anyhow!("guest memory unavailable"))?;
            let data = memory.bytes();
            let state = caller.data_mut();
            let mut gm = GuestMem::new(data);
            // A guest that installed a SIGILL handler gets to see it, which
            // is how some runtimes probe for optional instructions.
            match state.with_kernel(|k| k.raise_fault(&mut gm, signal::SIGILL as u32, pc, pc)) {
                gex_kernel::signal::Delivery::Resume(target) => {
                    state.resume_cause = Some("SIGILL".into());
                    state.resume_at = Some(target);
                }
                _ => {
                    // Where the last indirect branch was aimed, and how the
                    // dispatch directory names its page and this one: an
                    // illegal instruction at an address no branch should
                    // reach is usually a dispatch that landed in the wrong
                    // slot, and these are the numbers that say so.
                    let last = gm
                        .read_u64(state.thread.ctx_addr + ctx::LAST_TARGET as u64)
                        .unwrap_or(0);
                    let dir = |a: u64| {
                        gm.read_u32(gex_abi::dispatch_dir() + gex_abi::dispatch_page(a) * 4)
                            .unwrap_or(0)
                    };
                    state.exit = Some(Exit::Signal {
                        signal: signal::SIGILL,
                        pc,
                        detail: format!(
                            "instruction 0x{raw:08x} at 0x{pc:x} is not implemented (last indirect target 0x{last:x}; directory entry for its page {:#x}, for this page {:#x})",
                            dir(last),
                            dir(pc)
                        ),
                        internal: true,
                    });
                }
            }
            Err(StopExecution.into())
        })()) },
    )?;

    linker.func_wrap(
        m,
        imports::BREAKPOINT,
        |mut caller: Caller<'_, HostState>, ctx: i32, pc: i64, imm: i32| -> wasmtime::Result<()> { crate::host((|| -> anyhow::Result<()> {
            // 32-bit Wine with KUSER_SHARED_DATA folded: an access at or above the old
            // page through a pointer the translator could not fold. Named,
            // then an access violation for Wine's handler (SIGSEGV without
            // one); never a read there.
            if imm == gex_abi::imports::BRK_KUSER_UNFOLDED || imm == gex_abi::imports::BRK_KUSER_UNFOLDED_RESUMABLE {
                let (pc, addr) = gex_abi::kuser_miss_unpack(pc);
                let name = match wine32_image_at(pc) {
                    Some((n, off)) => format!("{n} +{off:#x}"),
                    None => caller.data_mut().with_kernel(|k| {
                        k.mem.lock().vma_at(pc).map(|v| {
                            let n = v.code.as_ref().map(|(p, _)| p.as_str()).unwrap_or(&v.name);
                            format!("{} +{:#x}", n.rsplit('/').next().unwrap_or(n), pc - v.start)
                        })
                    }).unwrap_or_default(),
                };
                eprintln!("[gex] KUSER access not folded at pc {pc:#x} ({name}), address {addr:#x}: an access violation");
                if deliver_guest_fault(&mut caller, fault_code::ACCESS_VIOLATION, pc, addr)? {
                    return Err(StopExecution.into());
                }
                caller.data_mut().exit = Some(Exit::Signal {
                    signal: signal::SIGSEGV,
                    pc,
                    detail: format!("KUSER access not folded at {pc:#x} ({name}), address {addr:#x}"),
                    internal: false,
                });
                return Err(StopExecution.into());
            }
            let pc = (pc as u64 & !gex_cgen::RESUMABLE_PC) as i64;
            // The diagnostic trace points dump the registers and carry on.
            if imm == gex_abi::imports::BRK_TRAP_PC || imm == gex_abi::imports::BRK_TRACE {
                if let Some(memory) = caller.data().memory.clone() {
                    let data = memory.bytes();
                    let c = ctx as u32 as usize;
                    let r = |i: u8| read_u64(data, c + ctx::x(i));
                    if trace_ring_on() {
                        let sp = r(4) as usize;
                        let top = data.get(sp..sp + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
                        let e = [pc as u64, sp as u64, top, read_u64(data, c + ctx::LAST_TARGET), read_u64(data, c + ctx::LAST_SOURCE)];
                        TRACE_RING.with(|t| {
                            let mut t = t.borrow_mut();
                            if t.len() >= 512 {
                                t.pop_front();
                            }
                            t.push_back(e);
                        });
                        return Ok(());
                    }
                    if gex_abi::X86 {
                        eprintln!(
                            "[trace] pc={pc:#x} tid={} rax={:#x} rcx={:#x} rdx={:#x} rbx={:#x} rsp={:#x} rbp={:#x} rsi={:#x} rdi={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} fl={:#x} [rsp]={:#x} [rsp+8]={:#x} last={:#x}<-{:#x}",
                            ctx, r(0), r(1), r(2), r(3), r(4), r(5), r(6), r(7), r(8), r(9), r(10), r(11), r(12), r(13), r(14), r(15),
                            read_u64(data, c + ctx::NZCV),
                            data.get(r(4) as usize..r(4) as usize + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap())), data.get(r(4) as usize + 8..r(4) as usize + 16).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap())),
                            read_u64(data, c + ctx::LAST_TARGET), read_u64(data, c + ctx::LAST_SOURCE)
                        );
                    } else {
                        let regs: Vec<String> = (0..31u8).map(|i| format!("x{i}={:#x}", r(i))).collect();
                        eprintln!(
                            "[trace] pc={pc:#x} sp={:#x} {}",
                            read_u64(data, c + ctx::SP),
                            regs.join(" ")
                        );
                    }
                }
                return Ok(());
            }
            // A divide error (`Stmt::Trap`): x86 #DE. Linux reports a zero
            // divisor and a quotient overflow alike, as SIGFPE with
            // FPE_INTDIV at the dividing instruction.
            if imm == gex_abi::imports::BRK_DIVIDE_BY_ZERO || imm == gex_abi::imports::BRK_DIVIDE_OVERFLOW {
                let pc = pc as u64;
                let code = if imm == gex_abi::imports::BRK_DIVIDE_BY_ZERO { fault_code::INT_DIVIDE_BY_ZERO } else { fault_code::INT_OVERFLOW };
                if deliver_guest_fault(&mut caller, code, pc, 0)? {
                    return Err(StopExecution.into());
                }
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let state = caller.data_mut();
                let mut gm = GuestMem::new(data);
                match state.with_kernel(|k| k.raise_fault(&mut gm, signal::SIGFPE as u32, pc, pc)) {
                    gex_kernel::signal::Delivery::Resume(target) => {
                        state.resume_cause = Some("SIGFPE".into());
                        state.resume_at = Some(target)
                    }
                    _ => {
                        state.exit = Some(Exit::Signal {
                            signal: signal::SIGFPE,
                            pc,
                            detail: format!(
                                "integer divide {} at 0x{pc:x}",
                                if imm == gex_abi::imports::BRK_DIVIDE_BY_ZERO { "by zero" } else { "overflow" }
                            ),
                            internal: false,
                        })
                    }
                }
                return Err(StopExecution.into());
            }
            // A general-protection fault (a privileged instruction in user
            // mode): SIGSEGV at the instruction.
            if imm == gex_abi::imports::BRK_GENERAL_PROTECTION {
                let pc = pc as u64;
                if deliver_guest_fault(&mut caller, fault_code::ACCESS_VIOLATION, pc, 0xffff_ffff)? {
                    return Err(StopExecution.into());
                }
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let state = caller.data_mut();
                let mut gm = GuestMem::new(data);
                match state.with_kernel(|k| k.raise_fault(&mut gm, signal::SIGSEGV as u32, pc, 0)) {
                    gex_kernel::signal::Delivery::Resume(target) => {
                        state.resume_cause = Some("SIGSEGV".into());
                        state.resume_at = Some(target)
                    }
                    _ => {
                        state.exit = Some(Exit::Signal {
                            signal: signal::SIGSEGV,
                            pc,
                            detail: format!("general protection fault (privileged instruction) at 0x{pc:x}"),
                            internal: false,
                        })
                    }
                }
                return Err(StopExecution.into());
            }
            // An alignment fault (a sixteen-byte atomic off its boundary):
            // SIGBUS at the instruction.
            if imm == gex_abi::imports::BRK_ALIGNMENT {
                let pc = pc as u64;
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let state = caller.data_mut();
                let mut gm = GuestMem::new(data);
                match state.with_kernel(|k| k.raise_fault(&mut gm, signal::SIGBUS as u32, pc, 0)) {
                    gex_kernel::signal::Delivery::Resume(target) => {
                        state.resume_cause = Some("SIGBUS".into());
                        state.resume_at = Some(target)
                    }
                    _ => {
                        state.exit = Some(Exit::Signal {
                            signal: signal::SIGBUS,
                            pc,
                            detail: format!("misaligned sixteen-byte atomic at 0x{pc:x}"),
                            internal: false,
                        })
                    }
                }
                return Err(StopExecution.into());
            }
            // An instruction running onto memory that is not executable: an
            // access violation, executing, at the first byte of it there
            // (the fault hook's); else SIGSEGV with that address.
            if imm == gex_abi::imports::BRK_FETCH_FAULT {
                let pc = pc as u64;
                let at = gex_abi::fetch_fault_addr(pc);
                if deliver_guest_fault_kind(&mut caller, fault_code::ACCESS_VIOLATION, pc, at, 8)? {
                    return Err(StopExecution.into());
                }
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let state = caller.data_mut();
                let mut gm = GuestMem::new(data);
                match state.with_kernel(|k| k.raise_fault(&mut gm, signal::SIGSEGV as u32, pc, at)) {
                    gex_kernel::signal::Delivery::Resume(target) => {
                        state.resume_cause = Some("SIGSEGV".into());
                        state.resume_at = Some(target)
                    }
                    _ => {
                        state.exit = Some(Exit::Signal {
                            signal: signal::SIGSEGV,
                            pc,
                            detail: format!("instruction at 0x{pc:x} runs onto 0x{at:x}, which is not executable guest memory"),
                            internal: false,
                        })
                    }
                }
                return Err(StopExecution.into());
            }
            // An x87 exception the control word unmasks: not delivered, so
            // the process dies of SIGFPE, saying so.
            if imm == gex_abi::imports::BRK_X87_EXCEPTION {
                caller.data_mut().exit = Some(Exit::Signal {
                    signal: signal::SIGFPE,
                    pc: pc as u64,
                    detail: format!("unmasked x87 floating-point exception at 0x{pc:x}; gex does not deliver x87 exceptions"),
                    internal: true,
                });
                return Err(StopExecution.into());
            }
            // The return pad's filler: a guest return to native Wine that no
            // call-out caught. Its native caller is gone, so no handler can
            // make sense of it; say so instead of raising a breakpoint at an
            // address no code has.
            if pc as u64 == gex_kernel::win::tramp::NATIVE_RETURN_PAD {
                let sp = caller.data().memory.clone().and_then(|m| GuestMem::new(m.bytes()).read_u64(caller.data().thread.ctx_addr + ctx::x(sp_index()) as u64).ok()).unwrap_or(0);
                let open: Vec<String> = caller.data().callouts.iter().map(|co| format!("{:#x} sp {:#x} slot {:?} live {}", co.ret, co.sp_want, co.slot.as_ref().map(|s| s.0), co.live)).collect();
                let detail = format!("BUG: a guest return reached native Wine's return pad {pc:#x} (sp {sp:#x}) with no call-out catching it; call-outs open: {open:?}");
                eprintln!("gex: {detail}");
                caller.data_mut().exit = Some(Exit::Signal { signal: signal::SIGTRAP, pc: pc as u64, detail, internal: true });
                return Err(StopExecution.into());
            }
            // int3: the hook sees the address after it, as hardware leaves it.
            if deliver_guest_fault(&mut caller, fault_code::BREAKPOINT, pc as u64 + 1, pc as u64)? {
                return Err(StopExecution.into());
            }
            caller.data_mut().exit = Some(Exit::Signal {
                signal: signal::SIGTRAP,
                pc: pc as u64,
                detail: format!("brk #{imm}"),
                internal: false,
            });
            Err(StopExecution.into())
        })()) },
    )?;

    linker.func_wrap(
        m,
        imports::SYSREG_READ,
        |_caller: Caller<'_, HostState>, _ctx: i32, _pc: i64, reg: i32| -> i64 {
            match reg {
                // CNTVCT_EL0. Served from the host clock at the frequency the
                // guest was told (CNTFRQ), which keeps its arithmetic exact.
                -3 => {
                    if let Some(c) = lockstep::counter() {
                        return c;
                    }
                    // (The guest's clock: slowed with it, GEX_TIME_SCALE.)
                    let (secs, nanos) = gex_kernel::syscalls::system_clock();
                    (secs as i64).wrapping_mul(1_000_000_000).wrapping_add(nanos as i64)
                }
                // MIDR_EL1: a plausible Cortex-A72.
                -7 => 0x410f_d083,
                gex_kernel::x86::SYSREG_FAR_NEXT if gex_abi::X86 => FAR_NEXT.with(|c| c.get()) as i64,
                _ => 0,
            }
        },
    )?;

    linker.func_wrap(
        m,
        imports::SYSREG_WRITE,
        |mut caller: Caller<'_, HostState>, ctx: i32, pc: i64, reg: i32, v: i64| -> wasmtime::Result<()> { crate::host((|| -> anyhow::Result<()> {
            // A function an ejected project replaced (`Intrinsic::Replace`).
            if reg == gex_xlate::intrinsic::REPLACE_SYSREG {
                return aot::call(&mut caller, ctx, pc as u64, v as u64);
            }
            // The x86-64 lifter routes `cpuid` here: the leaf and subleaf come
            // in `v`, the four results go back into the context.
            if reg == gex_kernel::x86::SYSREG_CPUID {
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let mut gm = GuestMem::new(data);
                gex_kernel::x86::serve_cpuid(&mut gm, ctx as u32 as u64, v as u64);
            }
            // An AArch64 sixteen-byte atomic, under the host's lock. The
            // block has loaded from the address already, so it is the
            // guest's; if it no longer is, the instruction did not run.
            if let Some((op, a, b, c)) = gex_abi::pair_op::parts(reg).filter(|_| !gex_abi::X86) {
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let mut gm = GuestMem::new(memory.bytes());
                gex_kernel::a64::serve_pair(&mut gm, ctx as u32 as u64, op, [a, b, c], v as u64).map_err(|e| {
                    anyhow!("a sixteen-byte atomic at {:#x} in block {:#x} lost its memory ({e:?})", v as u64, pc as u64)
                })?;
                return Ok(());
            }
            // An x87 transcendental or remainder, computed on the register
            // stack in the context.
            // `cmpxchg16b`, under the host's lock.
            if reg == gex_kernel::x86::SYSREG_CMPXCHG16B {
                if (v as u64) < gex_abi::GUEST_FLOOR {
                    return low_access(&mut caller, "a cmpxchg16b", v as u64, pc as u64);
                }
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let mut gm = GuestMem::new(memory.bytes());
                gex_kernel::x86::serve_cmpxchg16b(&mut gm, ctx as u32 as u64, v as u64);
            }
            if gex_abi::X86 && reg == gex_kernel::x86::SYSREG_TRACE {
                let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let gm = GuestMem::new(memory.bytes());
                lockstep::log_trace(&gm, ctx as u32 as u64, v as u64);
            }
            // A far transfer: the selector checked, the thread's mode set.
            // A change of mode leaves the block's module, whose directory is
            // the old mode's: the thread loop goes on at the target through
            // the new mode's (`alt_enter_for`).
            if gex_abi::X86 && (reg == gex_kernel::x86::SYSREG_FAR || reg == gex_kernel::x86::SYSREG_FAR_IN_PLACE) {
                let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let mut gm = GuestMem::new(memory.bytes());
                let cs_at = ctx as u32 as u64 + ctx::CS as u64;
                let before = gm.read_u32(cs_at).unwrap_or(0);
                if let Err(sel) = gex_kernel::x86::serve_far(&mut gm, ctx as u32 as u64, v as u64) {
                    return far_fault(&mut caller, sel, pc as u64);
                }
                let after = gm.read_u32(cs_at).unwrap_or(0);
                // GEX_TRACE_FAR: each far transfer, with the stacks around it
                // (RSP, and R14, a WoW64 thread's other one).
                static TRACE_FAR: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                if *TRACE_FAR.get_or_init(|| std::env::var_os("GEX_TRACE_FAR").is_some()) {
                    let x = |r: u64| gm.read_u64(ctx as u32 as u64 + ctx::X as u64 + 8 * r).unwrap_or(0);
                    eprintln!(
                        "gex: far tid {} at {pc:#x} to {:#x}:{:#x}, cs {before:#x} -> {after:#x}, rsp {:#x}, r14 {:#x}",
                        caller.data().thread.tid,
                        (v as u64 >> 32) & 0xffff,
                        v as u64 & 0xffff_ffff,
                        x(4),
                        x(14)
                    );
                }
                // The block's dispatch after it (`SYSREG_FAR_NEXT`): within
                // the mode, the target.
                FAR_NEXT.with(|c| c.set(v as u64 & 0xffff_ffff));
                if cs_alt(before) != cs_alt(after) {
                    let target = v as u64 & 0xffff_ffff;
                    let state = caller.data_mut();
                    state.resume_cause = Some("far transfer".into());
                    state.resume_at = Some(target);
                    return Err(StopExecution.into());
                }
            }
            if reg == gex_kernel::x86::SYSREG_X87 {
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let mut gm = GuestMem::new(memory.bytes());
                gex_kernel::x86::serve_x87(&mut gm, ctx as u32 as u64, v as u64);
            }
            Ok(())
        })()) },
    )?;

    linker.func_wrap(
        m,
        imports::CACHE_OP,
        |mut caller: Caller<'_, HostState>, _ctx: i32, pc: i64, op: i32, addr: i64| -> wasmtime::Result<()> { crate::host((|| -> anyhow::Result<()> {
            if let Some((write, size)) = gex_abi::cache_op::perm_of(op) {
                let pc = pc as u64 & !gex_cgen::RESUMABLE_PC;
                return access_fault(&mut caller, addr as u64, pc, size, write);
            }
            if op == gex_abi::cache_op::DC_ZVA {
                let memory = caller
                    .data()
                    .memory
                    .clone()
                    .ok_or_else(|| anyhow!("guest memory unavailable"))?;
                let data = memory.bytes();
                let block = gex_abi::DCZID_BLOCK_BYTES;
                let start = ((addr as u64) & !(block - 1)) as usize;
                let end = start + block as usize;
                if end <= data.len() {
                    data[start..end].fill(0);
                }
            }
            // `ic ivau` tells the translator the bytes here are no longer the
            // instructions that were translated; without honouring it the guest
            // runs the previous compilation. Retired by dispatch page rather
            // than cache line — coarser, but a generator sweeps a whole
            // function so later lines find the page already retired.
            // A block entered for a neighbour sharing its dispatch slot
            // (x86-64): forget the neighbour so the miss that follows lifts it
            // again, with this block as a mate, into a trampoline.
            // The C tier's sample of a nested exit (one in 4096): nothing
            // here keeps them now.
            if op == gex_abi::cache_op::NEST_EXIT_SAMPLE {
                return Ok(());
            }
            if op == gex_abi::cache_op::PAGE_STALE {
                // A block failed its page check. Translate its address again
                // only if its module still provides it; a newer translation
                // otherwise already sits in the slot dispatch reaches.
                let start = pc as u64;
                // In the mode the block ran in: the thread's.
                let key = gex_abi::addr_key(start, thread_alt(&caller));
                // The same block failing its check again and again: a page
                // check that nothing this does can satisfy. Said once.
                thread_local! {
                    static STALES: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
                }
                let n = STALES.with(|r| {
                    let (at, n) = r.get();
                    let n = if at == start { n + 1 } else { 1 };
                    r.set((start, n));
                    n
                });
                // A block that runs onto the next page checks that page's
                // directory entry too. Where this process's entry there is not
                // the one the family's page table gives (a zygote's child,
                // whose units for that page were never installed here), no
                // translation can pass: the entry is written as a replay would
                // write it, and the block dispatched again. (Translating again
                // gave the same unit, two million times, in a WebView zygote.)
                let next = (start | (gex_abi::DISPATCH_PAGE - 1)) + 1;
                if next - start <= 256 {
                    let alt = thread_alt(&caller);
                    let next_key = gex_abi::page_key(next, alt);
                    let shared_base = caller.data().jit.as_ref().and_then(|j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).page_table.lookup(next_key));
                    let alt_dir = if alt { other_dir(&caller) } else { 0 };
                    if let (Some(base), Some(memory), Some(at)) = (shared_base, caller.data().memory.clone(), gex_abi::dir_entry_addr(next_key, alt_dir)) {
                        let mut gm = GuestMem::new(memory.bytes());
                        if gm.read_u32(at).ok().is_some_and(|e| e != base) {
                            let _ = gm.write_u32(at, base);
                            jit_stats::STALE_PASSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return Ok(());
                        }
                    }
                }
                if n == 100_000 {
                    let alt = thread_alt(&caller);
                    let page = gex_abi::page_key(start, alt);
                    let (provider, translated, shared_base, retired) = caller.data().jit.as_ref().map_or((None, false, None, 0), |j| {
                        let sh = j.shared.lock().unwrap_or_else(|e| e.into_inner());
                        (sh.provider.get(&key).copied(), sh.translated.contains(&key), sh.page_table.lookup(page), sh.retired_pages.get(&page).copied().unwrap_or(0))
                    });
                    let dir = caller.data().memory.clone().and_then(|m| {
                        let alt_dir = if alt { other_dir(&caller) } else { 0 };
                        gex_abi::dir_entry_addr(page, alt_dir).and_then(|a| GuestMem::new(m.bytes()).read_u32(a).ok())
                    });
                    eprintln!(
                        "gex: BUG: block {start:#x} failed its page check {n} times running: it says module {:#x} (dense base {:#x}); provider {provider:x?}, translated {translated}; page {page:#x} has base {shared_base:?}, directory entry {dir:?}, retired {retired} times",
                        addr as u64 & 0xffff_ffff,
                        addr as u64 >> 32
                    );
                }
                let again = match caller.data().jit.as_ref().map(|j| Arc::clone(&j.shared)) {
                    Some(shared) => {
                        let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                        // `addr`'s low half is the module id; the high half its
                        // dense base, when it has one (tier1 `emit_page_check`).
                        let again = sh.provider.get(&key).map_or(true, |&m| m & 0xffff_ffff == addr as u64 & 0xffff_ffff);
                        if again {
                            sh.translated.remove(&key);
                            sh.provider.remove(&key);
                        }
                        again
                    }
                    None => false,
                };
                if !again {
                    jit_stats::STALE_PASSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                if again && n % STALE_SIBLING_LIMIT == 0 {
                    // Its own module still provides it and translating it
                    // again has not helped, many times running: what comes
                    // back is the same unit, its page check expecting the
                    // same base (a zygote's WebView child sat at one block of
                    // boot-framework.oat two million times). The page is
                    // retired: it is numbered afresh, and what is translated
                    // for it next checks the new base.
                    jit_stats::STALE_SIBLING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let page = start / gex_abi::DISPATCH_PAGE * gex_abi::DISPATCH_PAGE;
                    retire_translations(&mut caller, &[(page, page + gex_abi::DISPATCH_PAGE)])?;
                } else if again {
                    jit_stats::STALE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    translate_and_install(&mut caller, start)?;
                } else if n == STALE_SIBLING_LIMIT {
                    // A newer translation provides the address, yet this
                    // block is reached again and again: by a direct jump
                    // from a sibling in its own module whose pages have not
                    // changed, so nothing would translate the sibling again,
                    // and a loop through the two costs a trip here every
                    // pass (ART's JIT, whose code cache is written a page
                    // past code that already runs). The block's page is
                    // retired: the siblings on it fail their own checks and
                    // are translated again, without the jump.
                    jit_stats::STALE_SIBLING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let page = start / gex_abi::DISPATCH_PAGE * gex_abi::DISPATCH_PAGE;
                    retire_translations(&mut caller, &[(page, page + gex_abi::DISPATCH_PAGE)])?;
                } else if n % (4 * STALE_SIBLING_LIMIT) == 0 {
                    // Retiring the block's page did not stop it: the jump
                    // that reaches it is from a sibling on another page of
                    // its module (an app's JIT code cache, boot s9, a
                    // hundred thousand times). Every page the module has
                    // code on is retired, so no block of it is run again
                    // without being translated afresh.
                    let own = addr as u64 & 0xffff_ffff;
                    let pages: Vec<u64> = caller.data().jit.as_ref().map_or_else(Vec::new, |j| {
                        let sh = j.shared.lock().unwrap_or_else(|e| e.into_inner());
                        sh.registry.iter().find(|u| u.module_id == own).map_or_else(Vec::new, |u| u.pages().to_vec())
                    });
                    let ranges: Vec<(u64, u64)> = pages
                        .iter()
                        .filter(|&&k| !gex_abi::key_page(k).1)
                        .map(|&k| {
                            let at = gex_abi::key_page(k).0 * gex_abi::DISPATCH_PAGE;
                            (at, at + gex_abi::DISPATCH_PAGE)
                        })
                        .collect();
                    if ranges.is_empty() {
                        catch_up_in_caller(&mut caller)?;
                    } else {
                        jit_stats::STALE_SIBLING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        retire_translations(&mut caller, &ranges)?;
                    }
                } else {
                    // The newer translation is in the shared registry, but
                    // not necessarily in this thread's table yet: without
                    // the catch-up, dispatch reached the stale block again,
                    // which asked again, for ever (x64 mtx under load, all
                    // threads at one return address).
                    catch_up_in_caller(&mut caller)?;
                }
                return Ok(());
            }
            if op == gex_abi::cache_op::FTAB_TIER1 {
                if wasm_trace() {
                    let memory = caller.data().memory.clone();
                    let c = caller.data().thread.ctx_addr;
                    let sp = memory.map(|m| GuestMem::new(m.bytes()).read_u64(c + ctx::x(4) as u64).unwrap_or(0)).unwrap_or(0);
                    let w: Vec<String> = caller.data().callouts.iter().map(|c| format!("{:#x}@{:#x}", c.ret, c.sp_want)).collect();
                    eprintln!("gex: bridge hands {addr:#x} to tier-1 (sp {sp:#x}, call-outs [{}])", w.join(" "));
                }
                if let Some(shared) = caller.data().jit.as_ref().map(|j| Arc::clone(&j.shared)) {
                    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                    sh.translated.remove(&(addr as u64));
                    sh.ftab.tier1_only.insert(addr as u64);
                }
                return Ok(());
            }
            if op == gex_abi::cache_op::SLOT_CONFLICT {
                let key = gex_abi::addr_key(addr as u64, thread_alt(&caller));
                if let Some(shared) = caller.data().jit.as_ref().map(|j| Arc::clone(&j.shared)) {
                    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                    sh.translated.remove(&key);
                }
                return Ok(());
            }
            if op == gex_abi::cache_op::LOW_ACCESS {
                return low_access(&mut caller, "a locked access", addr as u64, pc as u64);
            }
            if op == gex_abi::cache_op::SPLIT_LOCK {
                eprintln!(
                    "gex: a locked access at {:#x} (block {:#x}) spans two 8-byte words; such accesses run under one global lock, atomic against each other but not against plain accesses",
                    addr as u64, pc as u64
                );
                return Ok(());
            }
            if op == gex_abi::cache_op::IC_INVALIDATE || op == gex_abi::cache_op::GUARD_HIT {
                // A guard names its block in `pc` (and its module in `addr`);
                // the native host retires the page either way.
                let addr = if op == gex_abi::cache_op::GUARD_HIT { pc as u64 } else { addr as u64 };
                if trace_on::guard() {
                    eprintln!("[guard] {addr:#x} changed (block {:#x})", pc as u64);
                }
                let page = addr / gex_abi::DISPATCH_PAGE;
                // A flush of a page whose bytes are the ones all its
                // translations were made from changes nothing (a JIT flushes
                // what it wrote, and writes again what is there).
                let unchanged = caller.data().jit.as_ref().is_some_and(|j| {
                    let known = j.shared.lock().unwrap_or_else(|e| e.into_inner()).page_hash.get(&page).copied();
                    known.is_some() && known == page_hash(&memory_of(&caller), page)
                });
                if !unchanged {
                    retire_translations(
                        &mut caller,
                        &[(page * gex_abi::DISPATCH_PAGE, (page + 1) * gex_abi::DISPATCH_PAGE)],
                    )?;
                }
            }
            Ok(())
        })()) },
    )?;

    // The cryptographic extension (`gex_abi::crypto`): three 16-byte
    // operands at `spill`, the result written over the first.
    linker.func_wrap(
        m,
        imports::CRYPTO,
        |caller: Caller<'_, HostState>, _ctx: i32, op: i64, spill: i64| -> wasmtime::Result<()> {
            let Some(memory) = caller.data().memory.clone() else { return Ok(()) };
            let mut gm = GuestMem::new(memory.bytes());
            let at = spill as u64;
            let mut v = [[0u8; 16]; 3];
            for (i, r) in v.iter_mut().enumerate() {
                r.copy_from_slice(gm.read(at + 16 * i as u64, 16).map_err(|_| wasmtime::Error::msg(format!("crypto operands at {at:#x} are outside guest memory")))?);
            }
            let out = gex_abi::crypto::run(op as u64, v[0], v[1], v[2]);
            gm.write(at, &out).map_err(|_| wasmtime::Error::msg(format!("crypto result at {at:#x} is outside guest memory")))?;
            Ok(())
        },
    )?;

    // Fused multiply-add. The host has one; wasm does not, and a multiply
    // followed by an add rounds twice.
    linker.func_wrap(
        m,
        imports::FMA,
        |_caller: Caller<'_, HostState>, _ctx: i32, a: i64, b: i64, c: i64, double: i32| -> i64 {
            if double != 0 {
                f64::from_bits(a as u64)
                    .mul_add(f64::from_bits(b as u64), f64::from_bits(c as u64))
                    .to_bits() as i64
            } else {
                f32::from_bits(a as u32)
                    .mul_add(f32::from_bits(b as u32), f32::from_bits(c as u32))
                    .to_bits() as i64
            }
        },
    )?;

    linker.func_wrap(
        m,
        imports::X87,
        |caller: Caller<'_, HostState>,
         ctx: i32,
         op: i32,
         a_sig: i64,
         a_se: i32,
         b_sig: i64,
         b_se: i32,
         cw: i32|
         -> wasmtime::Result<i64> { crate::host((|| -> anyhow::Result<i64> {
            let (r, se, sw) = x87_op(op, a_sig as u64, a_se as u16, b_sig as u64, b_se as u16, cw as u16);
            let memory = caller
                .data()
                .memory
                .clone()
                .ok_or_else(|| anyhow!("guest memory unavailable"))?;
            let data = memory.bytes();
            let at = ctx as u32 as usize + ctx::X87_TMP + 8;
            data[at..at + 4].copy_from_slice(&se.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&sw.to_le_bytes());
            Ok(r as i64)
        })()) },
    )?;

    // An SSE operation under a rounding control other than to nearest
    // (`gex_abi::imports::MX`); MXCSR's other bits ignored.
    linker.func_wrap(m, imports::MX, |_ctx: i32, code: i32, a: i64, b: i64, mx: i32| -> i64 {
        gex_kernel::f80::sse::op(code as u32, a as u64, b as u64, mx as u32 & gex_ir::MX_SPECIAL) as i64
    })?;

    // The counting flavor's table-call note (`gex_cgen::image::icall_count`):
    // natively a debugging run only, so nothing is tallied.
    linker.func_wrap(m, imports::ICALL_NOTE, |_ctx: i32, _ret: i64, _target: i64| {})?;

    linker.func_wrap(
        m,
        imports::SAFEPOINT,
        |mut caller: Caller<'_, HostState>, _ctx: i32, pc: i64| -> wasmtime::Result<()> { crate::host((|| -> anyhow::Result<()> {
            if let Some(s) = caller.data().sampler.clone() {
                s.sample(pc as u64);
            }
            profile::poll(&mut caller)?;
            // Same reason as the syscall hook: a loop that never calls the
            // kernel still reaches a back-edge, and this is where it does.
            if !lazy_catch_up() {
                catch_up_in_caller(&mut caller)?;
            }
            let memory = caller
                .data()
                .memory
                .clone()
                .ok_or_else(|| anyhow!("guest memory unavailable"))?;
            // A call-out whose caller's frame the stack has unwound past
            // (longjmp, an exception) is abandoned: its caller leaves.
            if let Some(co) = caller.data().callouts.last() {
                let ctx_addr = caller.data().thread.ctx_addr;
                // In a WoW64 process the stack the call-outs were made on is
                // not always RSP: 32-bit code runs on its 32-bit stack, the
                // 64-bit one's pointer in R14 (`hook_stack`), which is what
                // has or has not unwound (`wow64_live_sp`).
                // A call-out made from 32-bit code waits on ESP, and not
                // while the thread is in 64-bit code (`callout_live_sp`).
                let sp = if gex_abi::X86 {
                    let wow64 = caller.data().jit.as_ref().is_some_and(|j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).alt_dir != 0);
                    gex_kernel::x86::callout_live_sp(&GuestMem::new(memory.bytes()), ctx_addr, thread_alt(&caller), wow64, co.alt)
                } else {
                    GuestMem::new(memory.bytes()).read_u64(ctx_addr + ctx::x(sp_index()) as u64).ok()
                };
                // Not at a function's own address under a native caller (the
                // bridge's poll there): leaving would hand the function back
                // with the PC its body left for, which the bridge takes as
                // "nothing served it" and gives the address to tier-1. The
                // entry about to run sees the guest left and leaves itself
                // (gex_nr::NATIVE_LEFT).
                let at_function = || {
                    co.ret == gex_kernel::win::tramp::NATIVE_RETURN_PAD
                        && caller.data().jit.as_ref().is_some_and(|j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).ftab.map.get(pc as u64).is_some())
                };
                // A call-out that never returns (ret 0: Wine's 32-bit Wine thread loop,
                // `gex_call_out(ctx, pc, 0, 0)`) has no caller frame to
                // unwind past. Its sp_want of 0 made every safepoint abandon
                // it: a whole trap-out and re-entry per safepoint on every
                // thread but the main one (wined3d's command-stream thread
                // spun at a crawl, and a game drew no frame).
                if co.ret != 0 && sp.is_some_and(|sp| co.left(sp)) && !at_function() {
                    if wasm_trace() {
                        eprintln!("gex: safepoint at {pc:#x} leaves the call-out to {:#x} (sp {:#x}, want {:#x})", co.ret, sp.unwrap_or(0), co.sp_want);
                    }
                    let _ = GuestMem::new(memory.bytes()).write_u64(ctx_addr + ctx::PC as u64, pc as u64);
                    caller.data_mut().callout_signal = Some(CalloutSignal::Abort);
                    return Err(StopExecution.into());
                }
            }
            let data = memory.bytes();
            let state = caller.data_mut();
            let mut gm = GuestMem::new(data);
            // The context is complete here, so a handler frame built now
            // captures exactly the state the guest would see on hardware.
            let ctx_addr = state.thread.ctx_addr;
            watch_check(&gm, pc as u64, state.thread.tid);
            let _ = gm.write_u64(ctx_addr + gex_abi::ctx::PC as u64, pc as u64);
            // Rearm before delivering, so a handler that loops still polls.
            let _ = gm.write(ctx_addr + gex_abi::ctx::SAFEPOINT_COUNTER as u64, &SAFEPOINT_INTERVAL.to_le_bytes());
            // The process may have ended in another thread while this one was
            // running. A safepoint is the only place it is safe to notice.
            if state
                .spawn
                .as_ref()
                .is_some_and(|s| s.stopping.load(std::sync::atomic::Ordering::Acquire))
            {
                state.exit = Some(Exit::Status(0));
                return Err(StopExecution.into());
            }
            // A fork in another thread is copying the address space.
            if let Some(s) = &state.spawn {
                s.gate.pause_point();
            }
            // The process's group is frozen (`cgroup.freeze`).
            freeze_point(state);
            match state.with_kernel(|k| k.deliver_pending(&mut gm)) {
                // A stop it delivered is made at once, before guest code.
                gex_kernel::signal::Delivery::None => hold_then_deliver(&mut caller, pc as u64, "signal after a stop"),
                gex_kernel::signal::Delivery::Resume(target) => {
                    if run_signal_frames(&mut caller, pc as u64)? {
                        return Err(StopExecution.into());
                    }
                    let state = caller.data_mut();
                    state.resume_cause = Some("signal at safepoint".into());
                    state.resume_at = Some(target);
                    Err(StopExecution.into())
                }
                gex_kernel::signal::Delivery::Terminate { signal, core } => {
                    state.exit = Some(Exit::Signal {
                        signal: signal as i32,
                        pc: pc as u64,
                        detail: format!(
                            "killed by signal {signal}{}",
                            if core { " (core dumped)" } else { "" }
                        ),
                        internal: false,
                    });
                    Err(StopExecution.into())
                }
            }
        })()) },
    )?;

    Ok(())
}

/// Whether the calling thread runs code in the mode its process's own class
/// is not (`ctx::CS`): a WoW64 process's 32-bit code.
pub(crate) fn thread_alt(caller: &Caller<'_, HostState>) -> bool {
    if !gex_abi::X86 {
        return false;
    }
    let Some(memory) = caller.data().memory.as_ref() else { return false };
    let cs = read_u64(memory.bytes(), (caller.data().thread.ctx_addr + ctx::CS as u64) as usize) as u32;
    let own = gex_xlate::default_compat();
    gex_abi::ctx::cs_compat(cs, own) != own
}

/// Whether `pc` is one of WoW64's stops (`win::tramp::wow64_stop`) that no
/// call-out of this thread waits for.
fn wow64_stray(caller: &Caller<'_, HostState>, pc: u64) -> bool {
    use gex_kernel::win::tramp;
    tramp::wow64_stop(pc)
        && !caller.data().callouts.iter().any(|co| tramp::returns_at(co.ret, pc))
}

/// The process's other directory (`gex_abi::ALT_PAGE`), made the first time
/// a thread runs code in that mode: top-down below 4 GiB, out of a 32-bit
/// program's way, zero (every page a miss) until code there is translated.
pub(crate) fn ensure_alt_dir(caller: &mut Caller<'_, HostState>, shared: &Arc<Mutex<JitShared>>) -> Result<u64> {
    ensure_alt_dir_in(caller.data_mut(), shared)
}

/// [`ensure_alt_dir`] for a store's state (an ejected project's prebuilt
/// modules of that mode, installed before the program runs).
pub(crate) fn ensure_alt_dir_in(state: &mut HostState, shared: &Arc<Mutex<JitShared>>) -> Result<u64> {
    let have = shared.lock().unwrap_or_else(|e| e.into_inner()).alt_dir;
    if have != 0 {
        return Ok(have);
    }
    let at = libprov::alloc_above_code(state, gex_abi::alt_dir_bytes(), "[gex other-mode dispatch]")?;
    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
    if sh.alt_dir == 0 {
        sh.alt_dir = at;
    }
    Ok(sh.alt_dir)
}

/// Translate the block at `pc`, install it and everything reachable from it,
/// and report whether there was anything there to translate.
///
/// Blocks land in a module that *imports* the guest memory and the dispatch
/// table, so freshly translated code shares state with everything already
/// running and can branch into it through the table.
fn translate_and_install(caller: &mut Caller<'_, HostState>, pc: u64) -> Result<bool> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::TRANSLATE);
    // A page retired under its translation is translated again, for as long
    // as other threads keep running and retiring it (a JIT's threads each
    // rewriting their own code in one page retire it at every rewrite they
    // run): each retry is a fresh chance, and a count of them failed a run
    // whose threads were all making progress. Bounded in time, so a page
    // that keeps changing under its translator still reports.
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);
    let mut first = None;
    let mut tries = 0u32;
    loop {
        if let Some(r) = translate_once(caller, pc)? {
            return Ok(r);
        }
        jit_stats::STALE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tries += 1;
        let since = *first.get_or_insert_with(std::time::Instant::now);
        if since.elapsed() > PATIENCE {
            bail!("translated blocks but none covered 0x{pc:x} (its page kept being retired: {tries} translations in {}s)", PATIENCE.as_secs());
        }
        std::thread::yield_now();
    }
}

/// [`translate_and_install`] once: `None` when what it translated is stale,
/// its page retired since its snapshot.
fn translate_once(caller: &mut Caller<'_, HostState>, pc: u64) -> Result<Option<bool>> {
    // No translator in this build: nothing is ever translated.
    if cfg!(not(feature = "translate")) {
        return Ok(Some(false));
    }
    // With runtime translation off, a miss is still worth catching up on --
    // another thread or a freshly mapped object may already have covered this
    // address -- but nothing new is translated for it. A miss that survives
    // that is a hole in the static recompilation and should be reported as
    // one rather than quietly filled in.
    // Code in the process's other mode (a WoW64 thread's 32-bit code) is
    // its own set of translations: keyed apart, in the other directory, and
    // never served by a unit or function of the process's own class.
    let alt = thread_alt(caller);
    let key = gex_abi::addr_key(pc, alt);
    if !JIT_ON.load(std::sync::atomic::Ordering::Relaxed) {
        let replayed = replay_registry(caller)?;
        let covered = install_provider(caller, key)? || replayed && {
            let jit = caller.data().jit.as_ref().unwrap();
            let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
            sh.translated.contains(&key)
        };
        return Ok(Some(covered));
    }
    // Another thread may already have translated this code. Catching up on
    // the shared registry is far cheaper than translating again, and it is
    // also how a newly spawned thread fills a table that starts out holding
    // only what the image module put there.
    let replayed_any = replay_registry_taking(caller, Take::at(pc))?;
    // A translation another thread made is instantiated here only now, at
    // this thread's first miss into it (`CompiledUnit::lazy`).
    if install_provider(caller, key)? || replayed_any && {
        let jit = caller.data().jit.as_ref().unwrap();
        let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
        sh.translated.contains(&key)
    } {
        return Ok(Some(true));
    }

    // 32-bit Wine: an image Wine relocated gets its function-tier unit at its first
    // miss (`pe_units::wine32_image`); in either mode, a WoW64 process's i386
    // images being the other mode's (`ftab::serve_alt` below serves them).
    pe_units::wine32_miss(caller, pc)?;
    if !alt {
        // A function the table holds, or the run-time translator can make,
        // serves this address: tier-1 reaches it through the bridge.
        if ftab::serve(caller, pc)? {
            return Ok(Some(true));
        }
    }
    let (limits, shared) = {
        let jit = caller
            .data()
            .jit
            .as_ref()
            .ok_or_else(|| anyhow!("runtime translation is not set up"))?;
        (jit.limits, Arc::clone(&jit.shared))
    };
    if alt {
        ensure_alt_dir(caller, &shared)?;
        // An i386 Wine module's function bound there (WoW64's 32-bit
        // builtins as native modules): its bridge, in the other directory.
        if ftab::serve_alt(caller, pc)? {
            return Ok(Some(true));
        }
    }
    remiss(caller, &shared, key)?;
    // Not serialised: misses on several threads translate concurrently, each
    // from this snapshot, and two that both lack a page give it the same
    // base (`snapshot`'s claims).
    let (page_table, since) = {
        let sh = shared.lock().unwrap_or_else(|e| e.into_inner());
        snapshot(&sh)
    };
    // The bytes of the page the translation starts on and the next, as they
    // are before it reads them: a page found the same after is one it was
    // made from whole (`page_hash`).
    let hashes_before: Vec<(u64, Option<u32>, Option<u64>)> = if alt || gex_abi::X86 {
        Vec::new()
    } else {
        let first = pc / gex_abi::DISPATCH_PAGE;
        (first..first + 2).map(|p| (p, page_table.lookup(p), page_hash(&memory_of(caller), p))).collect()
    };
    if pc % gex_abi::INST_ALIGN != 0 || pc >= gex_abi::dispatch_max_pages() * gex_abi::DISPATCH_PAGE {
        return Ok(Some(false));
    }
    // Only translate what the guest says is executable, so a wild branch into
    // data reports SIGSEGV rather than running whatever bytes are there.
    if !caller
        .data_mut()
        .with_kernel(|k| k.mem.lock().check_access(pc, gex_abi::INST_ALIGN, prot::EXEC))
    {
        return Ok(Some(false));
    }

    let memory = caller
        .data()
        .memory
        .clone()
        .ok_or_else(|| anyhow!("guest memory unavailable"))?;
    // What is already translated, asked of the shared state per address
    // rather than copied: a copy of the set (half a million entries for
    // a large game) per miss was 0.7% of tier-1's CPU in memcpy alone.
    // An address a function serves counts too: a miss there gets its bridge
    // (`ftab::serves`), and its bytes may be no code at all (a 32-bit Wine builtin's
    // `ud2` stub).
    // `GEX_REPEATABLE_REGIONS=1`: a region found from the address that
    // missed without stopping at what other threads have translated, so
    // that it is the same region, and the same bytes and cache key, in
    // every run. Without it the region ends where another thread's
    // translation began, which depends on timing, and a threaded process's
    // translations missed the cache three times in four in a warm boot
    // (b148). Code the function tier serves still bounds it.
    static REPEATABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let repeatable = *REPEATABLE.get_or_init(|| std::env::var("GEX_REPEATABLE_REGIONS").as_deref() == Ok("1"));
    let known = |a: u64| {
        let s = shared.lock().unwrap_or_else(|e| e.into_inner());
        (!repeatable && s.translated.contains(&gex_abi::addr_key(a, alt))) || ftab::serves(&s, memory.bytes(), a, alt)
    };
    let exec_ranges: Vec<(u64, u64)> = caller.data_mut().with_kernel(|k| {
        k.mem
            .lock()
            .vmas()
            .iter()
            .filter(|v| v.prot & prot::EXEC != 0)
            .map(|v| (v.start, v.end))
            .collect()
    });
    // Writable-and-executable ranges (a JIT's), and code written through
    // another view, whose blocks guard their own bytes (x86-64; A64
    // announces its code writes with `ic ivau`). See `Block::guard`,
    // `MemoryMap::volatile_code`.
    if gex_abi::X86 {
    let volatile: Vec<(u64, u64)> = caller.data_mut().with_kernel(|k| k.mem.lock().volatile_code());
    gex_xlate::set_volatile_ranges(volatile);
    }
    let (translated_module, stats) = gex_emit::with_instantiation_globals(|| {
        let data = memory.bytes();
        // In the mode the thread runs in (a WoW64 thread's `ctx::CS`).
        let cs = read_u64(data, (caller.data().thread.ctx_addr + ctx::CS as u64) as usize) as u32;
        let _mode = gex_xlate::cs_scope(if gex_abi::X86 { cs } else { 0 });
        gex_xlate::translate_runtime(
            data,
            pc,
            &|a| exec_ranges.iter().any(|(s, e)| a >= *s && a + gex_abi::INST_ALIGN <= *e),
            &known,
            page_table,
            limits,
            // A cap keeps one miss from translating an entire library
            // synchronously; the next miss picks up where this stopped.
            // Repeatable regions stop at nothing else, and at 4096 a
            // threaded program ran six to eleven times slower (GcStress:
            // 105 s to 1175 s cold, 67 to 423 warm, for 84% hits against
            // 68%): `GEX_REPEATABLE_BLOCKS` sets theirs (256 unless said).
            if repeatable {
                static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
                *CAP.get_or_init(|| std::env::var("GEX_REPEATABLE_BLOCKS").ok().and_then(|v| v.parse().ok()).unwrap_or(256))
            } else {
                4096
            },
            true,
            &Default::default(),
        )
    });
    // 32-bit Wine's KUSER_SHARED_DATA folds (`gex_abi::fold_kuser`), by object: the
    // translator's line for them, as the browser's.
    let folds = gex_ir::take_kuser_folds();
    if folds != 0 {
        let name = match wine32_image_at(pc) {
            Some((n, _)) => n,
            None => caller.data_mut().with_kernel(|k| {
                k.mem.lock().vma_at(pc).map(|v| {
                    let n = v.code.as_ref().map(|(p, _)| p.as_str()).unwrap_or(&v.name);
                    n.rsplit('/').next().unwrap_or(n).to_string()
                })
            }).unwrap_or_default(),
        };
        eprintln!("[gex] kuser: {folds} KUSER_SHARED_DATA access(es) folded translating {pc:#x} in {name}");
    }
    if trace_on::misses() {
        let (name, start) = caller
            .data_mut()
            .with_kernel(|k| k.mem.lock().vma_at(pc).map(|v| (v.name.clone(), v.start)).unwrap_or_default());
        eprintln!(
            "[miss] pc={pc:#x} blocks={} wasm={} KiB in {name} (+{:#x})",
            stats.blocks,
            translated_module.wasm.len() >> 10,
            pc - start
        );
    }
    if translated_module.exported_blocks.is_empty() {
        return Ok(Some(false));
    }

    let engine = {
        let jit = caller.data().jit.as_ref().unwrap();
        jit.engine.clone()
    };
    // Cranelift is the expensive half of a miss and its output is a pure
    // function of the wasm, so it is cached by that hash across runs and
    // processes. Without the cache every dynamic program recompiles ld.so and
    // libc from scratch (eight seconds on `dpkg --version`).
    let cache = caller.data().jit.as_ref().and_then(|j| j.cache.clone());
    // `GEX_DUMP_BAD_WASM=DIR`: keep a translation the engine rejects, as
    // DIR/PC.wasm, to take apart offline (wasm-tools validate/print).
    let keep_bad = |e: anyhow::Error| -> anyhow::Error {
        if let Some(dir) = std::env::var_os("GEX_DUMP_BAD_WASM") {
            let path = std::path::Path::new(&dir).join(format!("{pc:x}.wasm"));
            let _ = std::fs::create_dir_all(&dir);
            if std::fs::write(&path, &translated_module.wasm).is_ok() {
                return e.context(format!("the module is in {}", path.display()));
            }
        }
        e
    };
    let module = match cache {
        Some((dir, build)) => {
            let key = gex_cache::key(&build, [translated_module.wasm.as_slice()]);
            let wasm = translated_module.wasm.clone();
            let _load = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::LOAD);
            let l = gex_cache::load_or_compile(&engine, &dir, &key, move || Ok((wasm, Vec::new())))
                .map_err(keep_bad)
                .context("compiling runtime-translated wasm")?;
            let c = if l.hit { &jit_stats::CACHE_HITS } else { &jit_stats::CACHE_MISSES };
            c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            l.module
        }
        None => gex_cache::compile(&engine, &translated_module.wasm)
            .map_err(keep_bad)
            .context("validating runtime-translated wasm")?,
    };

    // Publish first, install second. The store's watermark only ever advances
    // through `replay_registry`, so installing here as well would double-count
    // whenever another thread appended between the catch-up above and this
    // push -- which is exactly what filled one store with ten thousand
    // instances of the same modules.
    let unit = publish_unit(&shared, &translated_module, module, stats.blocks)?;
    // A page this translation gave a base of its own, unchanged while it
    // was made: every translation under that base is of these bytes, and
    // the page's hash says so. A page that had a base already keeps a hash
    // only if it was these bytes'; else it has none, and the next flush of
    // it retires it.
    if !hashes_before.is_empty() {
        let mem = memory_of(caller);
        let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
        for (p, base_before, before) in hashes_before {
            let ours = translated_module.page_table.lookup(p);
            if ours.is_none() {
                continue;
            }
            let after = page_hash(&mem, p);
            let kept = ours == sh.page_table.lookup(p);
            let same = before.is_some() && before == after;
            let fresh = base_before.is_none();
            if kept && same && (fresh || sh.page_hash.get(&p).copied() == after) {
                sh.page_hash.insert(p, after.unwrap());
            } else {
                sh.page_hash.remove(&p);
            }
        }
    }
    replay_registry_taking(caller, Take::at(pc))?;
    // Its own translation, which catching up left for a first miss
    // (`CompiledUnit::lazy`): this thread is that miss, and a page numbered
    // for it has no directory entry until an install writes one.
    if unit.lazy && !caller.data().jit.as_ref().is_some_and(|j| j.installed.contains(&unit.module_id)) {
        install_unit(&mut *caller, &unit)?;
        refresh_callouts(&mut *caller)?;
    }

    // If the address that faulted did not end up with code, resuming would
    // fault again at the same place forever. Say so instead -- unless its
    // page was retired while this translation was being made (another
    // thread's block guard saw a JIT rewrite code there, or an munmap or
    // mprotect): `publish_unit` then counts the block stale, and translating
    // again from the current memory is the answer (None). (Retired since the
    // snapshot by the clock: the page may have its base back since, the one
    // a translation running at once claimed.)
    let (covered, retired) = {
        let sh = shared.lock().unwrap_or_else(|e| e.into_inner());
        let page = gex_abi::page_key(pc, alt);
        let lately = sh.claims.lock().unwrap_or_else(|e| e.into_inner()).retired_since(page, since);
        (sh.translated.contains(&key), lately || sh.page_table.lookup(page) != translated_module.page_table.lookup(page))
    };
    if !covered {
        if retired {
            return Ok(None);
        }
        thread_local! {
            static RETRIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        const MAX_RETRIES: u32 = 16;
        // Or it was not published for another reason, seen only with many
        // threads translating at once (Android's apexd, fifty reading
        // archives; one run in several, always at a page's last
        // instruction): once the translation had no block at the address,
        // once it had one and the address's page had slots neither in the
        // shared table nor in the translation's own. Neither is
        // understood. Trying again begins by taking what others have
        // published; if the address is still not covered after that many
        // tries, the report says what was made and where the page stood.
        let made = translated_module.exported_blocks.iter().any(|(a, _)| *a == pc);
        if RETRIES.with(|r| r.get()) < MAX_RETRIES {
            jit_stats::STALE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            RETRIES.with(|r| r.set(r.get() + 1));
            let again = translate_and_install(caller, pc);
            RETRIES.with(|r| r.set(r.get() - 1));
            return again.map(Some);
        }
        let word = memory.bytes().get(pc as usize..pc as usize + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let below = translated_module.exported_blocks.iter().map(|(a, _)| *a).filter(|a| *a < pc).max();
        let above = translated_module.exported_blocks.iter().map(|(a, _)| *a).filter(|a| *a > pc).min();
        let (shared_base, own_base) = {
            let sh = shared.lock().unwrap_or_else(|e| e.into_inner());
            let page = gex_abi::page_key(pc, alt);
            (sh.page_table.lookup(page), translated_module.page_table.lookup(page))
        };
        bail!(
            "translated blocks but none covered 0x{pc:x}{} (a block made there: {made}; the instruction: {word:x?}; {} blocks made, the nearest at {below:x?} and {above:x?}; its page's slots: shared {shared_base:?}, this translation's {own_base:?})",
            "",
            translated_module.exported_blocks.len(),
        );
    }
    Ok(Some(true))
}

/// How many times an address already translated may miss dispatch again
/// before the run stops. A miss there is legitimate a few times (a
/// neighbour's slot conflict, a page retired and translated anew), never
/// hundreds: translating it again each time ate 100 MB/s until MemoryMax.
const REMISS_LIMIT: u32 = 64;

/// How many times running a block that a newer translation has replaced may
/// fail its page check before its page is retired (`PAGE_STALE`).
const STALE_SIBLING_LIMIT: u64 = 64;

/// Count a miss at `pc` when it is already translated, and past
/// [`REMISS_LIMIT`] stop with what dispatch sees there.
fn remiss(caller: &mut Caller<'_, HostState>, shared: &Arc<Mutex<JitShared>>, pc: u64) -> Result<()> {
    let ctx_addr = caller.data().thread.ctx_addr;
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let gm = GuestMem::new(memory.bytes());
    let source = gm.read_u64(ctx_addr + ctx::LAST_SOURCE as u64).unwrap_or(0);
    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
    if !sh.translated.contains(&pc) {
        return Ok(());
    }
    let n = {
        let e = sh.remiss.entry(pc).or_insert((0, [0; 4]));
        e.1[(e.0 % 4) as usize] = source;
        e.0 += 1;
        e.0
    };
    if n <= REMISS_LIMIT {
        return Ok(());
    }
    // (`pc` is a key: the other mode's carries `gex_abi::ALT_ADDR`)
    let (addr, alt) = (pc & !gex_abi::ALT_ADDR, pc & gex_abi::ALT_ADDR != 0);
    let page = gex_abi::page_key(addr, alt);
    let dir = gex_abi::dir_entry_addr(page, sh.alt_dir).and_then(|a| gm.read_u32(a).ok()).unwrap_or(u32::MAX);
    let base = sh.page_table.lookup(page);
    let slot = base.map(|b| b as u64 + ((addr % gex_abi::DISPATCH_PAGE) >> gex_abi::DISPATCH_SHIFT));
    let owner = base.and_then(|b| sh.slot_owner.get(&b).copied());
    let units: Vec<usize> = sh
        .registry
        .iter()
        .enumerate()
        .filter(|(_, u)| u.exported_blocks.iter().any(|(a, _)| *a == addr))
        .map(|(i, _)| i)
        .collect();
    let retired = sh.retired_pages.get(&page).copied().unwrap_or(0);
    let sources = sh.remiss[&pc].1;
    let (n_units, stale) = (sh.registry.len(), sh.stale_blocks);
    // Who should have written the directory entry: the units that gave the
    // page a base, and the one a miss installs (`install_provider`), each
    // with whether it is lazy and whether this store has instantiated it.
    let (installed, replayed, deferred) = caller
        .data()
        .jit
        .as_ref()
        .map(|j| (j.installed.clone(), j.replayed, j.deferred.units.iter().flatten().map(|u| u.module_id).collect::<std::collections::HashSet<u64>>()))
        .unwrap_or_default();
    let describe = |i: usize| {
        let u = &sh.registry[i];
        let what = if deferred.contains(&u.module_id) {
            "deferred"
        } else if !u.lazy {
            "eager"
        } else if installed.contains(&u.module_id) {
            "installed"
        } else {
            "lazy, not installed"
        };
        format!("#{i} id {:#x} {what}", u.module_id)
    };
    let numbered: Vec<String> = sh
        .registry
        .iter()
        .enumerate()
        .filter(|(_, u)| u.dir_entries.iter().any(|&(p, _)| p == page))
        .map(|(i, u)| format!("{} base {:?}", describe(i), u.dir_entries.iter().find(|&&(p, _)| p == page).map(|&(_, b)| b)))
        .collect();
    let provider = sh.provider.get(&pc).copied();
    let provider_at = provider.and_then(|id| sh.by_module.get(&id).copied().or_else(|| sh.registry.iter().position(|u| u.module_id == id)));
    let detail = format!(
        "numbered by [{}]; provider {provider:#x?} at {}; this store has replayed {replayed} of {n_units}",
        numbered.join(", "),
        provider_at.map_or("none".to_string(), describe),
    );
    drop(sh);
    let writable = caller.data_mut().with_kernel(|k| k.mem.lock().check_access(addr, 1, prot::WRITE));
    eprintln!(
        "gex: BUG: {pc:#x} is translated but missed dispatch {n} times: page {page:#x} directory          entry {dir} (shared table: {base:?}, slot {slot:?}, base owned by page {owner:x?});          in units {:?} of {n_units} (first, last); page retired {retired} times; writable now:          {writable}; stale blocks so far {stale}; last miss sources {sources:x?}; {detail}",
        (units.first(), units.last())
    );
    bail!("{pc:#x} keeps missing dispatch after translation (retranslation livelock)")
}

/// `GEX_LAZY_CATCH_UP=1`: a thread takes what other threads have translated
/// only when it needs some of it, and then only what it needs, not all of
/// it at every system call and safepoint.
///
/// Every thread has its own instance of every translated module and its
/// own tables (a table cannot be shared between stores), so catching up is
/// what a thread's memory is made of: 60 MiB in Android's apexd, whose
/// sixty threads all caught up with whatever any one of them translated,
/// the ones asleep in a retry loop as much as the one doing the work, until
/// the host had no memory left. A thread that runs only code it already
/// has needs none of it. It finds out that it needs more by a miss (a slot
/// of its table that holds nothing yet: the miss handler replays first) or
/// by the trap of a slot past its table's end (the run loop and a call-out
/// replay and take the transfer again; both write the target into the
/// context first, so nothing is lost), and what it takes then is the
/// modules with code on the page it was going to ([`Take`],
/// [`replay_into`]); the rest it keeps note of. A thread starts with
/// none. On unless `GEX_LAZY_CATCH_UP=0` (the eager way): every Android
/// boot has run this way (`tests/android/oracle/boot.sh`).
fn lazy_catch_up() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GEX_LAZY_CATCH_UP").is_none_or(|v| v != "0"))
}

/// Replay anything this store has not seen, cheaply enough to call often: the
/// check is a length comparison, and the registry is append-only so a store
/// catches up by walking forward from its own watermark. Whether it replayed
/// anything.
fn catch_up_in_caller(caller: &mut Caller<'_, HostState>) -> Result<bool> {
    let behind = match caller.data().jit.as_ref() {
        // Nothing published past this store's watermark: no lock (every
        // syscall and safepoint comes through here).
        // (Or passed over and kept: this catch-up takes those too.)
        Some(jit) if REGISTRY_LEN.load(std::sync::atomic::Ordering::Acquire) <= jit.replayed && jit.deferred.is_empty() => false,
        Some(jit) => {
            let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
            sh.registry.len() > jit.replayed || !jit.deferred.is_empty()
        }
        None => false,
    };
    if behind {
        return replay_registry(caller);
    }
    Ok(false)
}

/// [`catch_up_and_resume`] for a trap in a call-out: what has code on the
/// page the dispatch was going to; else an empty slot, given the miss stub
/// ([`fill_empty_slot`]); else everything published. Whether anything
/// answered the trap.
fn recover_dispatch_in_caller(caller: &mut Caller<'_, HostState>, ctx_addr: u64) -> Result<bool> {
    let pc = caller.data().memory.clone().map_or(0, |m| read_u64(m.bytes(), (ctx_addr + ctx::PC as u64) as usize));
    if replay_registry_taking(caller, Take::at(pc))? || fill_empty_slot(caller, ctx_addr)? {
        return Ok(true);
    }
    if catch_up_in_caller(caller)? {
        return Ok(true);
    }
    let Some(memory) = caller.data().memory.clone() else { return Ok(false) };
    Ok(dispatch_moved(caller, &memory, pc))
}

fn replay_registry(caller: &mut Caller<'_, HostState>) -> Result<bool> {
    replay_registry_taking(caller, Take::All)
}

/// [`replay_registry`] of what `take` wants ([`replay_into`]).
fn replay_registry_taking(caller: &mut Caller<'_, HostState>, take: Take) -> Result<bool> {
    if !replay_into(&mut *caller, take)? {
        return Ok(false);
    }
    refresh_callouts(&mut *caller)?;
    Ok(true)
}

/// Instantiate the lazy unit that provides `key` (`gex_abi::addr_key`) into
/// this store, when it is translated and this store has not yet: a miss at
/// code another thread translated. Whether it did. The unit's directory
/// entries are written only where still current (`write_current_dir`), and a
/// page retired since has no provider, so a retired translation is never
/// brought back.
fn install_provider(caller: &mut Caller<'_, HostState>, key: u64) -> Result<bool> {
    let unit = {
        let Some(jit) = caller.data().jit.as_ref() else {
            return Ok(false);
        };
        let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
        if !sh.translated.contains(&key) {
            return Ok(false);
        }
        let Some(id) = sh.provider.get(&key) else {
            return Ok(false);
        };
        if jit.installed.contains(id) {
            return Ok(false);
        }
        let Some(&at) = sh.by_module.get(id) else {
            return Ok(false);
        };
        Arc::clone(&sh.registry[at])
    };
    install_unit(&mut *caller, &unit)?;
    refresh_callouts(&mut *caller)?;
    Ok(true)
}

/// Merge a finished translation into the shared state, checking the invariant
/// that no dispatch base is owned by two guest pages — if it were, an indirect
/// branch would land inside the wrong function and fail somewhere unrelated.
fn publish_unit(
    shared: &Arc<Mutex<JitShared>>,
    translated: &gex_xlate::TranslatedModule,
    module: Module,
    blocks: usize,
) -> Result<Arc<CompiledUnit>> {
    aot_share::note(&module, aot_share::Kind::Tier1);
    {
        use std::sync::atomic::Ordering::Relaxed;
        jit_stats::PUBLISHED.fetch_add(1, Relaxed);
        jit_stats::BLOCKS.fetch_add(blocks as u64, Relaxed);
        jit_stats::WASM_BYTES.fetch_add(translated.wasm.len() as u64, Relaxed);
        jit_stats::SLOTS.fetch_max(translated.table_slots, Relaxed);
    }
    // Its range of `blocks`, when dense (the words are written as each
    // store installs it: `install_unit`).
    let dense = shared.lock().unwrap_or_else(|e| e.into_inner()).dense.register(&translated.wasm, &translated.dense_entries)?;
    let unit = Arc::new(CompiledUnit {
        module: Some(module),
        module_id: translated.module_id,
        exported_blocks: translated.exported_blocks.clone(),
        dir_entries: translated.dir_entries.clone(),
        table_slots: translated.table_slots,
        bridges: Vec::new(),
        pages: Default::default(),
        dense,
        page_globals: translated.page_globals.clone(),
        // By its id, which is how a miss finds it: one without stays eager.
        lazy: lazy_tier1() && translated.module_id != 0,
    });
    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
    for &(page, base) in &translated.dir_entries {
        match sh.slot_owner.entry(base) {
            std::collections::hash_map::Entry::Occupied(e) if *e.get() != page => {
                // Loudly, and not only through the error: an error out of here
                // becomes a guest fault somewhere unrelated, which is exactly
                // the kind of silence this check exists to break.
                eprintln!(
                    "gex: BUG: dispatch base {base} is claimed by guest page \
                     {:#x} and again by {page:#x}; slot allocation is not \
                     atomic",
                    e.get()
                );
                bail!("two guest pages were given the same dispatch slots");
            }
            std::collections::hash_map::Entry::Occupied(_) => {}
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(page);
            }
        }
    }
    // Only the pages this translation allocated join the shared table. The
    // rest of its snapshot is what the table held when it started; a page
    // retired since then must stay retired (merging the snapshot brought it
    // back with its old base while its directory entry stayed zero, so every
    // translation in it reused that base, never wrote the directory, and
    // missed again: a retranslation livelock).
    sh.page_table.insert_entries(&translated.dir_entries);
    // A block counts as translated only if its page still has the base it
    // was placed at; otherwise its slots are abandoned and the next miss
    // translates it again into the page's new slots.
    let mut stale = 0usize;
    let alt = translated.page_table.alt();
    for (a, _) in &translated.exported_blocks {
        let page = gex_abi::page_key(*a, alt);
        if sh.page_table.lookup(page).is_some() && sh.page_table.lookup(page) == translated.page_table.lookup(page) {
            sh.translated.insert(gex_abi::addr_key(*a, alt));
            sh.provider.insert(gex_abi::addr_key(*a, alt), translated.module_id);
        } else {
            stale += 1;
        }
    }
    sh.stale_blocks += stale;
    if unit.lazy {
        let at = sh.registry.len();
        sh.by_module.insert(unit.module_id, at);
    }
    sh.registry.push(Arc::clone(&unit));
    crate::REGISTRY_LEN.fetch_max(sh.registry.len(), std::sync::atomic::Ordering::Release);
    sh.blocks += blocks;
    sh.calls += 1;
    Ok(unit)
}

/// Instantiate one compiled unit into this store and point its table slots at
/// the result.
/// An import of a translated module: a host function from the store's own
/// (made from the linker the first time), anything else from the linker as
/// this install defined it.
fn resolve_import(
    cx: &mut impl wasmtime::AsContextMut<Data = HostState>,
    linker: &wasmtime::Linker<HostState>,
    module: &str,
    name: &str,
) -> Result<wasmtime::Extern> {
    if let Some(e) = cx.as_context().data().host_imports.get(&(Box::from(module), Box::from(name))) {
        return Ok(e.clone());
    }
    let e = linker
        .get(cx.as_context_mut(), module, name)
        .with_context(|| format!("a translated module's import {module}::{name}"))?;
    if matches!(e, wasmtime::Extern::Func(_)) {
        cx.as_context_mut().data_mut().host_imports.insert((module.into(), name.into()), e.clone());
    }
    Ok(e)
}

fn install_unit(
    mut cx: impl wasmtime::AsContextMut<Data = HostState>,
    unit: &CompiledUnit,
) -> Result<()> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::INSTALL);
    let (memory, linker, tables, blocks) = {
        let data = cx.as_context().data();
        let jit = data
            .jit
            .as_ref()
            .ok_or_else(|| anyhow!("runtime translation is not set up"))?;
        (
            data.memory
                .clone()
                .ok_or_else(|| anyhow!("guest memory unavailable"))?,
            jit.linker.clone(),
            jit.tables.clone(),
            jit.blocks.clone(),
        )
    };
    grow_tables(cx.as_context_mut(), unit.table_slots)?;
    install_unit_grown(cx, unit, memory, linker, tables, blocks)
}

/// Give this store's dispatch tables room for `table_slots` slots, each new
/// one a miss: what a unit needs before it is instantiated, and all a lazy
/// unit gets until a thread reaches it.
fn grow_tables(mut cx: impl wasmtime::AsContextMut<Data = HostState>, table_slots: u64) -> Result<()> {
    if table_slots == 0 {
        return Ok(());
    }
    let Some((tables, blocks)) = cx.as_context().data().jit.as_ref().map(|j| (j.tables.clone(), j.blocks.clone())) else {
        return Ok(());
    };
    // Slots are allocated in one space that spans every table, so the figure
    // the unit carries is a running total and each table's share is that
    // total clamped to its own window.
    let per = gex_xlate::PageTable::slots_per_table();
    let miss = tables[0]
        .get(cx.as_context_mut(), 0)
        .ok_or_else(|| anyhow!("dispatch table is empty"))?;
    for (i, t) in tables.iter().enumerate() {
        // A dense table's slots are words in the maps, not this table's.
        if blocks.is_some() && gex_emit::dense::table(i) {
            continue;
        }
        let want = table_slots
            .saturating_sub(i as u64 * per)
            .min(per);
        let have = t.size(cx.as_context_mut());
        if want > have {
            if have == 0 && i > 0 && per < gex_xlate::PageTable::SLOTS_PER_TABLE {
                // (GEX_DISPATCH_TABLE_SLOTS: what a test of the later tables checks for)
                static SAID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                if SAID.fetch_max(i, std::sync::atomic::Ordering::Relaxed) < i {
                    eprintln!("gex: dispatch table {i} in use");
                }
            }
            jit_stats::GROWN.fetch_add(want - have, std::sync::atomic::Ordering::Relaxed);
            // Empty slots, which cost nothing until written, where every
            // slot once held the miss stub: a dispatch that reaches one is
            // given the stub then ([`fill_empty_slot`]). Not for x86, whose
            // code in a second mode is dispatched through a directory of
            // its own.
            let init = if gex_abi::X86 { miss.clone() } else { Ref::Func(None) };
            t.grow(cx.as_context_mut(), want - have, init)
                .with_context(|| format!("growing dispatch table {i}"))?;
        }
    }
    Ok(())
}

/// [`install_unit`] once the tables have its slots.
fn install_unit_grown(
    mut cx: impl wasmtime::AsContextMut<Data = HostState>,
    unit: &CompiledUnit,
    memory: gex_mem::GuestMemory,
    linker: Linker<HostState>,
    tables: Vec<Table>,
    blocks: Option<dense::Blocks>,
) -> Result<()> {
    if unit.module.is_none() {
        // Bridges only: tier-1's slots for addresses a function serves.
        ftab::install_bridges(cx.as_context_mut(), &unit.bridges)?;
        return write_current_dir(&cx, memory, unit);
    }
    let mut linker = linker;
    linker.allow_shadowing(true);
    linker.define(
        cx.as_context_mut(),
        gex_abi::IMPORT_MODULE,
        exports::MEMORY,
        memory.shared().clone(),
    )?;
    for (i, t) in tables.iter().enumerate() {
        linker.define(
            cx.as_context_mut(),
            gex_abi::IMPORT_MODULE,
            exports::dispatch_table(i),
            *t,
        )?;
    }
    // Dense: this store's `blocks`, long enough for the module's entries,
    // and where they go in it.
    if let Some(b) = &blocks {
        let (base, span) = unit.dense.as_ref().map_or((0, 0), |d| (d.base, d.span()));
        b.reach(cx.as_context_mut(), base + span)?;
        linker.define(cx.as_context_mut(), gex_abi::IMPORT_MODULE, gex_emit::dense::TABLE_NAME, b.table)?;
        let g = wasmtime::Global::new(
            cx.as_context_mut(),
            wasmtime::GlobalType::new(wasmtime::ValType::I32, wasmtime::Mutability::Const),
            Val::I32(base as i32),
        )?;
        linker.define(cx.as_context_mut(), gex_abi::IMPORT_MODULE, gex_emit::dense::GLOBAL, g)?;
    }
    // A module of code in the process's other mode reads its directory
    // through this (`gex_abi::imports::ALT_DIR`); the others ignore it.
    if gex_abi::X86 {
        let alt_dir = {
            let jit = cx.as_context().data().jit.as_ref().unwrap();
            let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
            sh.alt_dir
        };
        let g = wasmtime::Global::new(
            cx.as_context_mut(),
            wasmtime::GlobalType::new(
                if gex_abi::mem64() { wasmtime::ValType::I64 } else { wasmtime::ValType::I32 },
                wasmtime::Mutability::Const,
            ),
            if gex_abi::mem64() { Val::I64(alt_dir as i64) } else { Val::I32(alt_dir as u32 as i32) },
        )?;
        linker.define(cx.as_context_mut(), gex_abi::IMPORT_MODULE, gex_abi::imports::ALT_DIR, g)?;
    }
    let proc = cx
        .as_context()
        .data()
        .spawn
        .as_ref()
        .and_then(|s| s.prof_proc.clone());
    profile::link(&mut linker, cx.as_context_mut(), &proc)?;
    jit_stats::INSTALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if !cx.as_context().data().callouts.is_empty() {
        let alt_dir = unit.dir_entries.iter().any(|&(p, _)| p & gex_abi::ALT_PAGE != 0).then(|| other_dir(&cx));
        let slots: std::collections::HashSet<Slot> =
            unit.exported_blocks.iter().filter_map(|(a, _)| dispatch_slot_of(&memory, *a, alt_dir)).collect();
        note_overwritten(&mut cx, &|s| slots.contains(&s));
    }
    // Not `Linker::instantiate`: that roots the whole import list in the
    // store again at each instantiation, and makes each host function a
    // new `Func` there, all kept for the store's life (some 2.5 KB an
    // install, and a booting Android installs over a million). The host
    // functions are made once a store; the rest are this install's.
    let module = unit.module.as_ref().unwrap();
    let mut imports = Vec::with_capacity(module.imports().len());
    for import in module.imports() {
        imports.push(resolve_import(&mut cx, &linker, import.module(), import.name())?);
    }
    let instance = match wasmtime::Instance::new(cx.as_context_mut(), module, &imports) {
        Ok(i) => i,
        Err(e) => {
            // What the unit wanted against what this store has: which table
            // was short when its elements did not fit.
            let sizes: Vec<u64> = cx.as_context().data().jit.as_ref().map(|j| j.tables.clone()).unwrap_or_default().iter().map(|t| t.size(cx.as_context_mut())).collect();
            let blocks = cx.as_context().data().jit.as_ref().and_then(|j| j.blocks.clone()).map(|b| b.table.size(cx.as_context_mut()));
            let dense = unit.dense.as_ref().map(|d| (d.base, d.span()));
            eprintln!(
                "gex: a unit of {:#x}.. would not instantiate ({e:#}): it wants {} slots, dense {dense:?}; this store's tables {sizes:?}, blocks {blocks:?}; pages {:x?}",
                unit.exported_blocks.first().map_or(0, |b| b.0),
                unit.table_slots,
                unit.dir_entries.iter().take(4).collect::<Vec<_>>()
            );
            return Err(e).context("instantiating a runtime-translated module");
        }
    };
    profile::attach(cx.as_context_mut(), &instance)?;
    if gex_abi::X86 && cx.as_context().data().alt_enter.is_none() && unit.dir_entries.iter().any(|&(p, _)| p & gex_abi::ALT_PAGE != 0) {
        let enter = instance.get_func(cx.as_context_mut(), exports::ENTER);
        cx.as_context_mut().data_mut().alt_enter = enter;
    }
    // Its id, which its page checks pass `PAGE_STALE` (gex_emit::
    // with_instantiation_globals): set before anything here can run it.
    if let Some(g) = instance.get_global(cx.as_context_mut(), gex_emit::MODULE_ID_GLOBAL) {
        g.set(cx.as_context_mut(), wasmtime::Val::I32(unit.module_id as u32 as i32))?;
    }
    // And the slot base each page check expects, likewise.
    for (k, &base) in unit.page_globals.iter().enumerate() {
        let g = instance
            .get_global(cx.as_context_mut(), &gex_emit::module::page_base_global(k))
            .ok_or_else(|| anyhow!("a translation has no page-base global {k}"))?;
        g.set(cx.as_context_mut(), wasmtime::Val::I32(base as i32))?;
    }

    // The module carries element segments for the table it imports, so
    // instantiating it already filled its slots. Writing the directory is
    // idempotent: it lives in shared guest memory.
    // Only entries still current: replaying an old unit into a new store
    // must not point a page retired since back at its abandoned slots.
    // Its dense slots' words, in this store's process's memory.
    if let (Some(b), Some(d)) = (&blocks, &unit.dense) {
        b.write(&memory, d)?;
    }
    write_current_dir(&cx, memory, unit)?;
    let mut c = cx.as_context_mut();
    let jit = c.data_mut().jit.as_mut().unwrap();
    jit.instances.push(instance);
    if unit.lazy {
        jit.installed.insert(unit.module_id);
    }
    store_stats(cx.as_context_mut());
    Ok(())
}

/// `GEX_STORE_STATS=1`: what a thread's own copy of the translated code
/// comes to, said each time it has taken another 500 modules. A wasm table
/// cannot be shared between stores, so every thread of a process
/// instantiates every module and has dispatch tables of its own: the cost
/// of a thread is the process's translated code, and this is how much.
fn store_stats(mut cx: impl wasmtime::AsContextMut<Data = HostState>) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("GEX_STORE_STATS").is_some()) {
        return;
    }
    let (instances, tables, tid) = {
        let data = cx.as_context().data();
        let Some(jit) = data.jit.as_ref() else { return };
        (jit.instances.len(), jit.tables.clone(), data.thread.tid)
    };
    if instances % 500 != 0 {
        return;
    }
    let slots: u64 = tables.iter().map(|t| t.size(cx.as_context_mut())).sum();
    eprintln!("gex: thread {tid}: {instances} modules, {} tables of {slots} slots ({} MiB of slots)", tables.len(), slots * 8 >> 20);
}

/// Write `unit`'s directory entries that are still the page table's, checked
/// and written under the lock `retire_translations` zeroes them under, so a
/// retired page's old base is never written back.
fn write_current_dir(
    cx: &impl wasmtime::AsContext<Data = HostState>,
    memory: gex_mem::GuestMemory,
    unit: &CompiledUnit,
) -> Result<()> {
    let jit = cx.as_context().data().jit.as_ref().unwrap();
    let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
    let current: Vec<(u64, u32)> =
        unit.dir_entries.iter().copied().filter(|&(p, b)| sh.page_table.lookup(p) == Some(b)).collect();
    write_dispatch_dir(memory, &current, sh.alt_dir)
}

thread_local! {
    /// Where the block that made this thread's last far transfer goes on
    /// (`SYSREG_FAR_NEXT`). Natively a change of mode leaves the block's
    /// module instead (`resume_at`), so this is always the target.
    static FAR_NEXT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A function-tier call-out in progress (`call_out`): the return it waits
/// for, and the dispatch slot it watches for it with the old content.
struct Callout {
    ret: u64,
    sp_want: u64,
    /// How far above `sp_want` a safepoint must find the stack pointer to
    /// call the caller unwound: `CALLOUT_UNWOUND`, or for a guest call from
    /// native Wine its callee's argument bytes (`ftab::need_args`), none
    /// when it names none and its stack is known (`stack_top`: anything
    /// above its frame there is the native frames' or the guest's below
    /// them), else `NATIVE_UNWOUND`.
    unwound: u64,
    /// How far above `sp_want` the awaited return may come back:
    /// `CALLOUT_UNWOUND`, or for a guest call from native Wine that names its
    /// callee's argument bytes exactly those (a return to the pad with the
    /// stack above them is an outer native caller's).
    span: u64,
    /// Made from code in the mode its process's class is not (`thread_alt`):
    /// a WoW64 process's 32-bit code, whose frames are on the 32-bit stack.
    alt: bool,
    /// The top of the stack it was made on (`x86::callout_stack_top`): a
    /// stack pointer above it is another fiber's, not past the caller.
    stack_top: u64,
    /// `(slot, what the slot held)` while watched.
    slot: Option<(Slot, wasmtime::Ref)>,
    /// The slot holds the watch stub (an install may have written over it).
    live: bool,
}

impl Callout {
    /// Whether the guest, at `sp`, has unwound past this call-out's caller:
    /// above its frame on the stack it was made on.
    fn left(&self, sp: u64) -> bool {
        sp > self.sp_want.saturating_add(self.unwound) && sp <= self.stack_top
    }
}

/// What the watch stub found when a dispatch reached a watched slot.
pub(crate) enum CalloutSignal {
    /// The return call-out `i` waits for.
    Return(usize),
    /// Something else that shares the slot: run what it held.
    Bypass(wasmtime::Func),
    /// The stack unwound past the innermost call-out's caller.
    Abort,
}

/// Call-outs nested deeper than this leave instead: each holds a host frame
/// and a nested wasm call. Native Wine's guest calls and WoW64's stops,
/// which cannot leave, nest as deep as the guest thread's stack and the
/// host's have room for (`native_call_spent`).
const CALLOUT_MAX_DEPTH: usize = 32;

thread_local! {
    /// The host's stack pointer at this thread's outermost call-out.
    static CALLOUT_HOST_SP0: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Why a guest call from native Wine cannot be made: its thread's guest
/// stack is spent (`win::tramp::native_call_stack_spent`; native Wine's
/// frames, on that stack, have no guard page), or the host's stack has used
/// three quarters of the wasm stack since the thread's outermost call-out
/// (each level holds its native Wine frames and the host's, a few KiB; the
/// rest is room for what ran below that call-out, short of wasmtime's own
/// overflow, which would end gexc). `sp` is `None` for a WoW64 stop, which
/// names no guest stack pointer: only the host's stack is asked about.
fn native_call_spent(caller: &Caller<'_, HostState>, ctx_addr: u64, sp: Option<u64>) -> Option<&'static str> {
    let here = 0u8;
    let host = std::hint::black_box(&here) as *const u8 as usize;
    if caller.data().callouts.is_empty() {
        CALLOUT_HOST_SP0.with(|s| s.set(host));
    } else if CALLOUT_HOST_SP0.with(|s| s.get()).saturating_sub(host) > wasm_stack_bytes() / 4 * 3 {
        return Some("the host's stack");
    }
    let sp = sp?;
    if !gex_abi::X86 {
        return None;
    }
    let memory = caller.data().memory.as_ref()?;
    let class32 = gex_xlate::default_compat() != thread_alt(caller);
    let teb = read_u64(memory.bytes(), (ctx_addr + if class32 { ctx::FS_BASE } else { ctx::GS_BASE } as u64) as usize);
    let m = GuestMem::new(memory.bytes());
    let read = |a: u64| if class32 { m.read_u32(a).ok().map(u64::from) } else { m.read_u64(a).ok() };
    gex_kernel::win::tramp::native_call_stack_spent(class32, teb, sp, read).then_some("the thread's stack")
}

/// How far above `sp_want` a safepoint must find the stack pointer to call
/// a call-out's caller unwound (well past any argument popping), and how far
/// above it the awaited return may come back: what a stdcall callee pops,
/// or, for a call-out entered inside a function (a unit body resuming at a
/// `setjmp` or `catch` continuation, `gex_resume`), the rest of that
/// function's frame. `sp_want` is the stack at the call-out plus the
/// return address; a deeper activation returning to the same address
/// (recursion) is always below it.
const CALLOUT_UNWOUND: u64 = 64 << 10;

/// gex_nr::NATIVE_LEFT: whether the innermost call-out is a native caller's
/// and the guest, at `sp`, is above its callee's frame: then it left that
/// caller's frames. gexrt's mark is only a hint (its entry stack pointer
/// goes stale when a trap skips an entry's restore).
pub(crate) fn innermost_native_unwound(caller: &Caller<'_, HostState>, sp: u64) -> bool {
    caller
        .data()
        .callouts
        .last()
        .is_some_and(|co| co.ret == gex_kernel::win::tramp::NATIVE_RETURN_PAD && co.left(sp))
}

/// The same for a guest call from native Wine (its return address is
/// `tramp::NATIVE_RETURN_PAD`) that names no argument bytes, made on a stack
/// the TEB does not name (`x86::callout_stack_top`): the callee's frame is
/// built just below the native caller's (gexrt `__gexw_guest_call`), so
/// anything past its arguments is the native frames' and the guest has left
/// them -- a catch block continuing in an outer frame. Its native callers then leave
/// (gexrt's `run_until` drops them), instead of the guest running on
/// nested inside them.
const NATIVE_UNWOUND: u64 = 512;

/// A dispatch slot: the table it is in and its index there. Pages are
/// numbered in one slot space that spans every table, so a page numbered
/// once the first table is full has its slots in a later one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Slot {
    pub(crate) table: usize,
    pub(crate) index: u64,
}

impl Slot {
    /// The slot a packed directory entry names (`gex_abi::dispatch_entry`).
    pub(crate) fn of_entry(packed: u32) -> Slot {
        Slot { table: gex_abi::dispatch_entry_table(packed), index: gex_abi::dispatch_entry_base(packed) as u64 }
    }

    /// One of the miss stub's own slots, which every page with no directory
    /// entry shares.
    fn is_miss(self) -> bool {
        self.table == 0 && self.index < gex_abi::MISS_SLOTS
    }
}

/// The slot dispatch reaches `pc` through, as the directory says now: in
/// the miss span when its page has no entry.
/// `alt_dir`: in the process's other directory (code of the other mode: a
/// WoW64 thread's 32-bit code), `None` for its own.
fn dispatch_slot_of(memory: &gex_mem::GuestMemory, pc: u64, alt_dir: Option<u64>) -> Option<Slot> {
    let at = gex_abi::dir_entry_addr(gex_abi::page_key(pc, alt_dir.is_some()), alt_dir.unwrap_or(0))?;
    let entry = GuestMem::new(memory.bytes()).read_u32(at).ok()?;
    Some(Slot { table: gex_abi::dispatch_entry_table(entry), index: gex_abi::dispatch_index(pc, entry) })
}

/// The process's other directory (`gex_abi::ALT_PAGE`; 0 while there is none).
fn other_dir(cx: &impl wasmtime::AsContext<Data = HostState>) -> u64 {
    cx.as_context().data().jit.as_ref().map_or(0, |j| j.shared.lock().unwrap_or_else(|e| e.into_inner()).alt_dir)
}

/// The per-store stub a watched slot holds (`call_out`), made once.
fn watch_stub(cx: &mut impl wasmtime::AsContextMut<Data = HostState>) -> wasmtime::Func {
    if let Some(f) = cx.as_context().data().watch_stub.clone() {
        return f;
    }
    let f = wasmtime::Func::wrap(cx.as_context_mut(), |mut caller: Caller<'_, HostState>, ctx: i32| -> wasmtime::Result<()> { crate::host((|| -> anyhow::Result<()> {
        let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
        let gm = GuestMem::new(memory.bytes());
        let c = ctx as u32 as u64;
        // The dispatch's target, as the dispatcher recorded it. Not
        // `ctx::PC`: after an indirect branch's safepoint that is the branch
        // itself, to be re-executed (a callback's `ret` into a call-out's
        // return), though dispatch goes on to the target. A64's inline
        // dispatch records nothing, and leaves only the PC.
        let at = if gex_abi::X86 || !gex_emit::tier1::inline_dispatch() { ctx::LAST_TARGET } else { ctx::PC };
        let target = gm.read_u64(c + at as u64).unwrap_or(0);
        let sp = gm.read_u64(c + ctx::x(sp_index()) as u64).unwrap_or(0);
        let mode_dir = thread_alt(&caller).then(|| other_dir(&caller));
        let state = caller.data_mut();
        let hit = state.callouts.iter().rposition(|co| gex_kernel::win::tramp::returns_at(co.ret, target) && sp >= co.sp_want && sp <= co.sp_want.saturating_add(co.span));
        let signal = match hit {
            Some(i) => CalloutSignal::Return(i),
            None => {
                // Another address in the slot, or the same return for a
                // deeper frame (recursion): what the slot held runs it.
                let slot = dispatch_slot_of(&memory, target, mode_dir);
                let old = state.callouts.iter().rev().find_map(|co| match &co.slot {
                    Some((s, r)) if Some(*s) == slot => r.as_func().flatten().cloned(),
                    _ => None,
                });
                match old {
                    Some(f) => CalloutSignal::Bypass(f),
                    None => bail!(
                        "a watched dispatch slot with nothing to run for {target:#x} (slot {slot:?}, sp {sp:#x}; call-outs {:?})",
                        state.callouts.iter().map(|co| (format!("{:#x}", co.ret), format!("{:#x}", co.sp_want), co.slot.as_ref().map(|s| s.0), co.live)).collect::<Vec<_>>()
                    ),
                }
            }
        };
        let _ = GuestMem::new(memory.bytes()).write_u64(c + ctx::PC as u64, target);
        state.callout_signal = Some(signal);
        Err(StopExecution.into())
    })()) });
    cx.as_context_mut().data_mut().watch_stub = Some(f.clone());
    f
}

/// The stack pointer's register index in the context.
fn sp_index() -> u8 {
    if gex_abi::X86 {
        4
    } else {
        31
    }
}

/// An install wrote dispatch slots `written`: a watched one no longer holds
/// the stub, and what it now holds is what the return should run when it is
/// not the awaited one.
fn note_overwritten(cx: &mut impl wasmtime::AsContextMut<Data = HostState>, written: &dyn Fn(Slot) -> bool) {
    for co in cx.as_context_mut().data_mut().callouts.iter_mut() {
        if let Some((s, _)) = &co.slot {
            if written(*s) {
                co.live = false;
            }
        }
    }
}

/// Point every call-out's watched slot at the watch stub again, wherever the
/// directory now says its return is: a translation or a retirement may have
/// moved it, and an install may have written over it.
fn refresh_callouts(cx: &mut impl wasmtime::AsContextMut<Data = HostState>) -> Result<()> {
    if cx.as_context().data().callouts.is_empty() {
        return Ok(());
    }
    let Some(memory) = cx.as_context().data().memory.clone() else { return Ok(()) };
    let Some(tables) = cx.as_context().data().jit.as_ref().map(|j| j.tables.clone()) else { return Ok(()) };
    let stub = watch_stub(cx);
    let sizes: Vec<u64> = tables.iter().map(|t| t.size(cx.as_context_mut())).collect();
    let n = cx.as_context().data().callouts.len();
    for i in 0..n {
        let (ret, alt) = (cx.as_context().data().callouts[i].ret, cx.as_context().data().callouts[i].alt);
        // (only a page with an entry of its own: the miss slots are shared;
        // in the directory of the mode the call-out was made in)
        let want = dispatch_slot_of(&memory, ret, alt.then(|| other_dir(cx))).filter(|s| !s.is_miss() && sizes.get(s.table).is_some_and(|&n| s.index < n));
        let have = cx.as_context().data().callouts[i].slot.as_ref().map(|(s, _)| *s);
        if have.is_some() && have != want {
            // The return moved: put the old slot back, unless another
            // call-out still watches it or an install wrote over the stub.
            let (s, old, live) = {
                let mut c = cx.as_context_mut();
                let co = &mut c.data_mut().callouts[i];
                let (s, old) = co.slot.take().unwrap();
                (s, old, std::mem::replace(&mut co.live, false))
            };
            let shared = cx.as_context().data().callouts.iter().any(|c| matches!(&c.slot, Some((os, _)) if *os == s));
            if live && !shared {
                tables[s.table].set(cx.as_context_mut(), s.index, old)?;
            }
        }
        let Some(s) = want else { continue };
        // Is the stub live in `s` for some call-out?
        let sharing = cx.as_context().data().callouts.iter().position(|co| co.live && matches!(&co.slot, Some((os, _)) if *os == s));
        if let Some(j) = sharing {
            let old = cx.as_context().data().callouts[j].slot.as_ref().unwrap().1.clone();
            let mut c = cx.as_context_mut();
            let co = &mut c.data_mut().callouts[i];
            co.slot = Some((s, old));
            co.live = true;
            continue;
        }
        // The slot holds real content: save it for every call-out watching
        // it, and arm the stub.
        let cur = tables[s.table].get(cx.as_context_mut(), s.index).ok_or_else(|| anyhow!("dispatch slot {s:?} out of range"))?;
        for (k, co) in cx.as_context_mut().data_mut().callouts.iter_mut().enumerate() {
            if k == i || matches!(&co.slot, Some((os, _)) if *os == s) {
                co.slot = Some((s, cur.clone()));
                co.live = true;
            }
        }
        tables[s.table].set(cx.as_context_mut(), s.index, wasmtime::Ref::Func(Some(stub.clone())))?;
    }
    Ok(())
}

/// An `enter` that reaches every slot: the calling module's, or -- when the
/// call came from code that has none (a function-tier unit, a function JIT
/// module) -- any tier-1 module's in this store, or the thread loop's root
/// module's. They all reach every slot through the same tables.
pub(crate) fn any_enter(caller: &mut Caller<'_, HostState>) -> Option<wasmtime::Func> {
    // The thread loop's, when there is one: the others are found by name,
    // one instance at a time, and a call-out from a unit (most of them)
    // would look through every tier-1 module before reaching it.
    if let Some(f) = caller.data().root_enter.clone() {
        return Some(f);
    }
    if let Some(f) = caller.get_export(exports::ENTER).and_then(Extern::into_func) {
        return Some(f);
    }
    let instances = caller.data().jit.as_ref().map(|j| j.instances.clone()).unwrap_or_default();
    instances
        .iter()
        .find_map(|i| i.get_func(&mut *caller, exports::ENTER))
        .or_else(|| caller.data().root_enter.clone())
}

/// Guest fault hooks, by process (its kernel's address): a native wasm32
/// program that runs x86 code (Wine's ntdll.so)
/// registers `void hook(int ctx, unsigned code, unsigned addr)`
/// (`gex.fault_hook`), and a fault in its x86 code -- a memory access past
/// the guest's memory, an illegal instruction, int3, a divide error -- is
/// delivered to it instead of ending the process: the context holds the
/// guest state with PC at the fault, the hook leaves the state to go on
/// from (ntdll.so: KiUserExceptionDispatcher's), and the call-out the guest
/// ran under resumes there, the native frames under it intact.
///
/// The hook must read the guest registers out of the context before it
/// makes any Linux system call: a native program's libc (musl's gex arch)
/// makes its own system calls through that same context, so the first one
/// overwrites the number and argument registers and puts its result in
/// the first (x86-64: RAX, RDI, RSI, RDX, R10, R8, R9, RSP restored after;
/// i386: EAX, EBX, ECX, EDX, ESI, EDI, EBP and ESP).
/// A hook that resumes the guest writes the whole state back (Wine's
/// signal_wasm64.c: ctx_to_frame first, frame_to_ctx last).
static FAULT_HOOKS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());

fn fault_hook_of(state: &HostState) -> Option<u32> {
    let key = Arc::as_ptr(&state.kernel) as usize;
    FAULT_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(k, _)| *k == key).map(|&(_, h)| h)
}

pub(crate) fn set_fault_hook(state: &HostState, idx: u32) {
    let key = Arc::as_ptr(&state.kernel) as usize;
    let mut v = FAULT_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|(k, _)| *k != key);
    v.push((key, idx));
}

/// A native wasm32 program's signal hook , by process: the function
/// that runs the signal frames gex-kernel leaves on the guest's stack
/// (libgex's `__gex_signal_frames(ctx, pc)`, which calls the program's wasm
/// handlers), for a signal that arrives while the thread runs guest code.
static SIGNAL_HOOKS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());

fn signal_hook_of(state: &HostState) -> Option<u32> {
    let key = Arc::as_ptr(&state.kernel) as usize;
    SIGNAL_HOOKS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(k, _)| *k == key).map(|&(_, h)| h)
}

pub(crate) fn set_signal_hook(state: &HostState, idx: u32) {
    let key = Arc::as_ptr(&state.kernel) as usize;
    let mut v = SIGNAL_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|(k, _)| *k != key);
    v.push((key, idx));
}

/// The C stack pointer of the process's native Wine (a stateful provider's):
/// the i64 one of 64-bit Wine's lowered LP64 modules where there is one, else
/// 32-bit Wine's i32 one (`libprov::stack`, `libprov::stack64`).
fn native_sp(d: &HostState) -> Option<wasmtime::Global> {
    let s = d.jit.as_ref().and_then(|j| j.ftab.as_ref())?;
    s.provider_sp64.clone().or_else(|| s.provider_sp.clone())
}

/// The guest stack pointer a hook's native frames go below. In code of the
/// process's other mode (a WoW64 process's 32-bit code) that is the 64-bit
/// stack, which R14 holds while the 32-bit one is in RSP (the WoW64 CPU's
/// convention, Windows' and Wine's): the 32-bit stack may be nearly full,
/// and the fault is dispatched on the 64-bit one, a little below R14
/// ([`WOW64_DISPATCH_ROOM`] keeps the hook's frames under that).
fn hook_stack(caller: &Caller<'_, HostState>, mem: &[u8], ctx_addr: u64) -> u64 {
    let x = |r: u64| read_u64(mem, (ctx_addr + ctx::X as u64 + 8 * r) as usize) & 0xffff_ffff;
    if thread_alt(caller) {
        x(14).saturating_sub(WOW64_DISPATCH_ROOM)
    } else {
        x(4)
    }
}

/// The room left below a WoW64 thread's 64-bit stack pointer for the
/// exception frame the hook builds there for a fault in 32-bit code, and
/// wow64's copy of it.
const WOW64_DISPATCH_ROOM: u64 = 0x4000;

/// [`native_sp`]'s value as an address, whichever its width.
fn sp_get(cx: impl wasmtime::AsContextMut, g: &wasmtime::Global) -> u64 {
    match g.get(cx) {
        Val::I64(v) => v as u64 & 0xffff_ffff,
        v => v.i32().unwrap_or(0) as u32 as u64,
    }
}

/// Set [`native_sp`] to an address, at its own width.
fn sp_set(mut cx: impl wasmtime::AsContextMut, g: &wasmtime::Global, v: u64) -> Result<()> {
    let val = if matches!(g.ty(&cx).content(), wasmtime::ValType::I64) { Val::I64(v as i64) } else { Val::I32(v as u32 as i32) };
    g.set(&mut cx, val)?;
    Ok(())
}

/// Run the signal frame gex-kernel just built at a safepoint through the
/// process's signal hook (its handlers are wasm functions, not guest code):
/// the hook's C frames below the frame, the guest resumed where sigreturn
/// put it. False when the process has no hook.
fn run_signal_frames(caller: &mut Caller<'_, HostState>, interrupted: u64) -> Result<bool> {
    let Some(hook) = signal_hook_of(caller.data()) else { return Ok(false) };
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let ctx_addr = caller.data().thread.ctx_addr;
    let f = crate::ftab::table_func(caller, hook)?;
    // 64-bit Wine's hook takes the pc as 64 bits (a guest above 4 GiB in a
    // 64-bit memory: cut to its low half, it never matched the pc the frames
    // return to, and the hook ran that pc as a handler); 32-bit Wine's as 32.
    let wide = matches!(f.ty(&*caller).params().nth(1), Some(wasmtime::ValType::I64));
    let sp = native_sp(caller.data());
    let saved = match &sp {
        Some(g) if !gex_abi::mem64() => {
            let cur = sp_get(&mut *caller, g);
            let esp = hook_stack(&*caller, memory.bytes(), ctx_addr);
            sp_set(&mut *caller, g, (cur.min(esp).saturating_sub(256)) & !15)?;
            Some(cur)
        }
        _ => None,
    };
    let r = if wide {
        f.typed::<(i32, i64), ()>(&*caller)
            .context("gex.signal_hook: the hook is not void(int, unsigned long long)")?
            .call(&mut *caller, (ctx_addr as i32, interrupted as i64))
    } else {
        f.typed::<(i32, i32), ()>(&*caller)
            .context("gex.signal_hook: the hook is not void(int, unsigned)")?
            .call(&mut *caller, (ctx_addr as i32, interrupted as u32 as i32))
    };
    if let (Some(g), Some(cur)) = (&sp, saved) {
        sp_set(&mut *caller, g, cur)?;
    }
    r?;
    let next = read_u64(memory.bytes(), (ctx_addr + ctx::PC as u64) as usize);
    caller.data_mut().resume_cause = Some("signal (wasm handler)".into());
    caller.data_mut().resume_at = Some(next);
    Ok(true)
}

/// Wine's Unix-side system-call dispatcher, by process : op 0 sets
/// it, op 1 returns it (0 for none).
static UNIX_DISPATCHERS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());

pub(crate) fn unix_dispatcher(state: &HostState, op: i32, idx: u32) -> u32 {
    let key = Arc::as_ptr(&state.kernel) as usize;
    // ops 4 and 5: the Unix-call dispatcher itself, for wasm callers that
    // reach the trampoline's address (gexrt calls it directly)
    if op >= 4 {
        let mut v = NATIVE_UNIX_CALLS.lock().unwrap_or_else(|e| e.into_inner());
        if op == 4 {
            v.retain(|(k, _)| *k != key);
            v.push((key, idx));
            return 0;
        }
        return v.iter().find(|(k, _)| *k == key).map_or(0, |&(_, d)| d);
    }
    // ops 2 and 3: the same for the guest's Unix calls (the trampoline
    // page's `UNIX_CALL_32`, i386 code calling `__wine_unix_call_dispatcher`)
    if op >= 2 {
        let mut v = GUEST_UNIX_CALLS.lock().unwrap_or_else(|e| e.into_inner());
        if op == 2 {
            v.retain(|(k, _)| *k != key);
            v.push((key, idx));
            return 0;
        }
        return v.iter().find(|(k, _)| *k == key).map_or(0, |&(_, d)| d);
    }
    let mut v = UNIX_DISPATCHERS.lock().unwrap_or_else(|e| e.into_inner());
    if op == 0 {
        v.retain(|(k, _)| *k != key);
        v.push((key, idx));
        return 0;
    }
    v.iter().find(|(k, _)| *k == key).map_or(0, |&(_, d)| d)
}

/// Wine's `__wine_unix_call_dispatcher` (32-bit Wine), by process.
static NATIVE_UNIX_CALLS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());

/// Wine's handler for a Unix call from guest code (32-bit Wine), by process.
static GUEST_UNIX_CALLS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());

/// A guest's Unix call (`int 0x80` with EAX = UNIX_CALL, from the
/// trampoline page) in a process whose ntdll.so takes them: its handler
/// runs below the guest's stack, and sets EAX. False when there is none.
fn guest_unix_call(caller: &mut Caller<'_, HostState>) -> Result<bool> {
    let hook = unix_dispatcher(caller.data(), 3, 0);
    if hook == 0 {
        return Ok(false);
    }
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let ctx_addr = caller.data().thread.ctx_addr;
    let f = crate::ftab::table_func(caller, hook)?;
    let typed = f.typed::<i32, ()>(&*caller).context("the guest Unix-call hook is not void(int)")?;
    let sp = native_sp(caller.data());
    let saved = match &sp {
        Some(g) if !gex_abi::mem64() => {
            let cur = sp_get(&mut *caller, g);
            let esp = hook_stack(&*caller, memory.bytes(), ctx_addr);
            sp_set(&mut *caller, g, (cur.min(esp).saturating_sub(256)) & !15)?;
            Some(cur)
        }
        _ => None,
    };
    let r = typed.call(&mut *caller, ctx_addr as i32);
    if let (Some(g), Some(cur)) = (&sp, saved) {
        sp_set(&mut *caller, g, cur)?;
    }
    r?;
    Ok(true)
}

/// NTSTATUS codes the hook is given.
pub(crate) mod fault_code {
    pub const ACCESS_VIOLATION: u32 = 0xc000_0005;
    pub const ILLEGAL_INSTRUCTION: u32 = 0xc000_001d;
    pub const BREAKPOINT: u32 = 0x8000_0003;
    pub const INT_DIVIDE_BY_ZERO: u32 = 0xc000_0094;
    pub const INT_OVERFLOW: u32 = 0xc000_0095;
}

/// Deliver a guest fault to the process's hook (see [`FAULT_HOOKS`]).
/// Returns false when there is none. On true, `resume_at` holds where the
/// guest goes on.
pub(crate) fn deliver_guest_fault(caller: &mut Caller<'_, HostState>, code: u32, pc: u64, addr: u64) -> Result<bool> {
    deliver_guest_fault_kind(caller, code, pc, addr, 0)
}

/// [`deliver_guest_fault`] with an access violation's kind (Windows'
/// ExceptionInformation[0]: 0 read, 1 write, 8 execute).
pub(crate) fn deliver_guest_fault_kind(caller: &mut Caller<'_, HostState>, code: u32, pc: u64, addr: u64, kind: u32) -> Result<bool> {
    let Some(hook) = fault_hook_of(caller.data()) else { return Ok(false) };
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let ctx_addr = caller.data().thread.ctx_addr;
    // GEX_TRACE_GUEST_FAULT: each fault the hook is given, with the
    // thread's mode and stack, and the wasm frames that raised it.
    if trace_on::guest_fault() {
        let gm = GuestMem::new(memory.bytes());
        let cs = gm.read_u32(ctx_addr + ctx::CS as u64).unwrap_or(0);
        let sp = gm.read_u64(ctx_addr + ctx::SP as u64).unwrap_or(0);
        let r14 = gm.read_u64(ctx_addr + ctx::X as u64 + 8 * 14).unwrap_or(0);
        let src = gm.read_u64(ctx_addr + ctx::LAST_SOURCE as u64).unwrap_or(0);
        let last = gm.read_u64(ctx_addr + ctx::LAST_TARGET as u64).unwrap_or(0);
        eprintln!("gex: guest fault {code:#x} at {pc:#x} (address {addr:#x}, kind {kind}), cs {cs:#x}, sp {sp:#x}, r14 {r14:#x}, last target {last:#x} from block {src:#x}");
        let bt = wasmtime::WasmBacktrace::force_capture(&*caller);
        for fr in bt.frames().iter().take(12) {
            eprintln!("gex:   {}", fr.func_name().unwrap_or("?"));
        }
    }
    {
        let mut gm = GuestMem::new(memory.bytes());
        let _ = gm.write_u64(ctx_addr + ctx::PC as u64, pc);
    }
    drop_dead_teb_frames(caller, &memory, ctx_addr);
    let f = crate::ftab::table_func(caller, hook)?;
    // 64-bit Wine's hook (signal_wasm64.c) takes the address as 64 bits, 32-bit Wine's
    // (signal_wasm32.c) as 32.
    let wide = f.typed::<(i32, i32, i64, i32), ()>(&*caller).ok();
    let narrow = if wide.is_none() {
        Some(f.typed::<(i32, i32, i32, i32), ()>(&*caller).context("gex.fault_hook: the hook is not void(int, unsigned, address, unsigned)")?)
    } else {
        None
    };
    // The hook's C frames go below the guest's stack pointer, as a signal
    // frame does: the shared shadow stack pointer may be wherever a native
    // call from the guest last left it, above the live guest stack. The
    // red zone leaves the hook room to build the guest's exception frame
    // under that stack pointer (i386's is under a KiB).
    let sp = native_sp(caller.data());
    let saved = match &sp {
        Some(g) if !gex_abi::mem64() => {
            let cur = sp_get(&mut *caller, g);
            let esp = hook_stack(&*caller, memory.bytes(), ctx_addr);
            let new = (cur.min(esp).saturating_sub(4096)) & !15;
            sp_set(&mut *caller, g, new)?;
            Some(cur)
        }
        _ => None,
    };
    let r = match (wide, narrow) {
        (Some(w), _) => w.call(&mut *caller, (ctx_addr as i32, code as i32, addr as i64, kind as i32)),
        (None, Some(n)) => n.call(&mut *caller, (ctx_addr as i32, code as i32, addr as u32 as i32, kind as i32)),
        (None, None) => unreachable!(),
    };
    if let (Some(g), Some(cur)) = (&sp, saved) {
        sp_set(&mut *caller, g, cur)?;
    }
    r?;
    let next = read_u64(memory.bytes(), (ctx_addr + ctx::PC as u64) as usize);
    caller.data_mut().resume_cause = Some(format!("guest fault {code:#x}"));
    caller.data_mut().resume_at = Some(next);
    Ok(true)
}

/// A fault in 64-bit Wine's native PE code ends the call-out's wasm frames
/// but not the TEB exception frames they pushed: unlinked before the hook
/// (`gex_kernel::win::first_live_teb_frame`). Dispatched with them, the
/// exception ran a clobbered frame's handler (a Notepad++ dialog
/// procedure's fault in a user callback called handler 0, that of
/// dispatch_user_callback's own frame).
fn drop_dead_teb_frames(caller: &Caller<'_, HostState>, memory: &gex_mem::GuestMemory, ctx_addr: u64) {
    let wine64 = caller.data().jit.as_ref().and_then(|j| j.ftab.as_ref()).is_some_and(|s| s.provider_sp64.is_some());
    if !wine64 || thread_alt(caller) {
        return;
    }
    let mut gm = GuestMem::new(memory.bytes());
    let teb = gm.read_u64(ctx_addr + ctx::GS_BASE as u64).unwrap_or(0);
    let rsp = gm.read_u64(ctx_addr + ctx::SP as u64).unwrap_or(0);
    let (Ok(head), true) = (gm.read_u64(teb), teb != 0 && rsp != 0) else { return };
    if let Some(live) = gex_kernel::win::first_live_teb_frame(head, rsp, |f| gm.read_u64(f).ok()) {
        if trace_on::guest_fault() {
            eprintln!("gex: guest fault: TEB exception frames {head:#x}..{live:#x} below rsp {rsp:#x} unlinked");
        }
        let _ = gm.write_u64(teb, live);
    }
}

/// A branch to `pc`, which is not executable guest memory: the process's own fault hook takes it as an access
/// violation, executing (Wine's ntdll.so); else it is a SIGSEGV, for the
/// program's handler if it has one. Always stops the guest call.
pub(crate) fn branch_not_executable(caller: &mut Caller<'_, HostState>, pc: u64) -> Result<i32> {
    // The process's own fault hook (Wine's ntdll.so, 32-bit Wine):
    // an access violation, executing (DEP).
    if trace_on::wine32() {
        if let Some(memory) = caller.data().memory.clone() {
            let gm = GuestMem::new(memory.bytes());
            let base = caller.data().thread.ctx_addr;
            let src = gm.read_u64(base + ctx::LAST_SOURCE as u64).unwrap_or(0);
            let esp = gm.read_u64(base + ctx::x(4) as u64).unwrap_or(0) & 0xffff_ffff;
            let st: Vec<String> = (0..6).map(|i| format!("{:#x}", gm.read_u32(esp + 4 * i).unwrap_or(0))).collect();
            eprintln!("gex-wine32: execute at {pc:#x} from block {src:#x}, esp {esp:#x} [{}]", st.join(" "));
            let bt = wasmtime::WasmBacktrace::force_capture(&*caller);
            for fr in bt.frames().iter().take(24) {
                eprintln!("gex-wine32:   {}", fr.func_name().unwrap_or("?"));
            }
        }
    }
    if trace_on::guest_fault() {
        // Where the branch came from: the block of the last indirect branch,
        // what is there now, and whether its translation still matches its
        // page (a JIT's code cache reused under an old translation).
        if let Some(memory) = caller.data().memory.clone() {
            let gm = GuestMem::new(memory.bytes());
            let base = caller.data().thread.ctx_addr;
            let last = gm.read_u64(base + ctx::LAST_TARGET as u64).unwrap_or(0);
            let src = gm.read_u64(base + ctx::LAST_SOURCE as u64).unwrap_or(0);
            let lr = gm.read_u64(base + ctx::x(30) as u64).unwrap_or(0);
            let code: Vec<String> = (0..8).map(|i| format!("{:08x}", gm.read_u32(src + 4 * i).unwrap_or(0))).collect();
            let alt = thread_alt(&*caller);
            let page = gex_abi::page_key(src, alt);
            let (provider, base_now, retired) = caller.data().jit.as_ref().map_or((None, None, 0), |j| {
                let sh = j.shared.lock().unwrap_or_else(|e| e.into_inner());
                (sh.provider.get(&gex_abi::addr_key(src, alt)).copied(), sh.page_table.lookup(page), sh.retired_pages.get(&page).copied().unwrap_or(0))
            });
            let alt_dir = if alt { other_dir(&*caller) } else { 0 };
            let dir = gex_abi::dir_entry_addr(page, alt_dir).and_then(|a| gm.read_u32(a).ok());
            eprintln!(
                "gex: branch to {pc:#x}, which cannot be run: x30 {lr:#x}; last indirect target {last:#x} from block {src:#x} [{}]; provider {provider:x?}; page {page:#x} has base {base_now:?}, directory entry {dir:?}, retired {retired} times",
                code.join(" ")
            );
        }
    }
    if deliver_guest_fault_kind(caller, fault_code::ACCESS_VIOLATION, pc, pc, 8)? {
        return Err(StopExecution.into());
    }
    // Code an ejected project was built without: say so,
    // rather than let it read as the guest's own crash.
    if let Some(detail) = aot::unseen_code(caller, pc) {
        caller.data_mut().exit = Some(Exit::Signal {
            signal: signal::SIGSEGV,
            pc,
            detail,
            internal: true,
        });
        return Err(StopExecution.into());
    }
    // The program's own handler, at the branch's target: for the fault an
    // AArch64 program takes there (nothing mapped, a page that may not be
    // run, an address off its four bytes), else SIGSEGV.
    let mut signo = signal::SIGSEGV;
    if let Some(memory) = caller.data().memory.clone() {
        let mut gm = GuestMem::new(memory.bytes());
        let state = caller.data_mut();
        let delivery = state.with_kernel(|k| match k.exec_fault(&mut gm, pc) {
            Some((delivery, s)) => {
                signo = s as i32;
                delivery
            }
            None => k.raise_fault(&mut gm, signal::SIGSEGV as u32, pc, pc),
        });
        if let gex_kernel::signal::Delivery::Resume(target) = delivery {
            state.resume_cause = Some("a branch that cannot be run".into());
            state.resume_at = Some(target);
            return Err(StopExecution.into());
        }
    }
    // What the target is in: the mapping that holds it (its range,
    // protection and name), or the ones either side of it when none does.
    let place = place_of(caller.data_mut(), pc);
    // A wild branch is nearly always a bad return address or
    // function pointer: say where the last indirect branch
    // was aimed and what the stack holds, so the caller can
    // be found without a full trace.
    let detail = {
        let memory = caller.data().memory.clone();
        let state = caller.data();
        let base = state.thread.ctx_addr;
        match memory {
            Some(memory) => {
                let gm = GuestMem::new(memory.bytes());
                let last = gm.read_u64(base + ctx::LAST_TARGET as u64).unwrap_or(0);
                let src = gm.read_u64(base + ctx::LAST_SOURCE as u64).unwrap_or(0);
                let code: Vec<String> = gm
                    .read(src, 24)
                    .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
                    .unwrap_or_default();
                let sp = gm.read_u64(base + ctx::SP as u64).unwrap_or(0);
                let stack: Vec<String> = (0..8)
                    .map(|i| format!("{:#x}", gm.read_u64(sp + i * 8).unwrap_or(0)))
                    .collect();
                format!(
                    "branch to 0x{pc:x}, which is not executable guest memory ({place}; last indirect target {last:#x} from block {src:#x} [{}]; sp={sp:#x} stack=[{}])",
                    code.join(" "),
                    stack.join(", ")
                )
            }
            None => format!("branch to 0x{pc:x}, which is not executable guest memory ({place})"),
        }
    };
    caller.data_mut().exit = Some(Exit::Signal {
        signal: signo,
        pc,
        detail,
        internal: false,
    });
    Err(StopExecution.into())
}

/// `gex.call_out`: run the guest from `target`
/// until it returns to `ret` with the stack pointer at `sp_want` (or what a
/// callee popped above it), then let the C caller carry on (1); 0 when that
/// cannot be done, and the caller leaves as before. `need` is the caller's
/// (`ftab::need_args` bounds a guest call from native Wine).
fn call_out(caller: &mut Caller<'_, HostState>, ctx_i: i32, target: u64, ret: u64, sp_want: u64, need: u32) -> Result<i32> {
    // Native Wine's guest call (its return pad) cannot be left: its C caller
    // would never run again and the guest's return to the pad find no
    // call-out. Those nest as deep as the program's callbacks do. Nor can a
    // WoW64 stop's (wow64cpu's run of the 32-bit code, one for each user
    // callback into it: a window procedure sending a message whose
    // procedure sends one ... nests four call-outs a message, and a modal
    // loop in a window procedure every message it dispatches): left, its C
    // caller throws, past the frames of every callback still open.
    let pad = ret == gex_kernel::win::tramp::NATIVE_RETURN_PAD;
    let stop = gex_kernel::win::tramp::any_stack(ret);
    if let Some(what) = (pad || stop).then(|| native_call_spent(caller, ctx_i as u32 as u64, pad.then_some(sp_want))).flatten() {
        eprintln!("gex: native Wine's guest calls nest deeper than {what} has room for: the process ends (stack overflow)");
        caller.data_mut().exit = Some(Exit::Status(0xfd));
        return Err(StopExecution.into());
    }
    if (!pad && !stop && caller.data().callouts.len() >= CALLOUT_MAX_DEPTH) || caller.data().jit.is_none() {
        if crate::stall::on() {
            crate::stall::callout(target, ret | 1 << 63, true);
        }
        return Ok(0);
    }
    // A table index native code took for a guest address: one at or past
    // its thread's ICALL bound, a module another thread installed since
    // (`gex_abi::ftab::ICALL_LIMIT64`). In this thread's table before the
    // entry thunk bound at that index runs.
    if target < gex_abi::ftab::NATIVE_FN_TOP {
        ftab::catch_up(&mut *caller)?;
    }
    let Some(enter) = any_enter(caller) else { return Ok(0) };
    let memory = caller.data().memory.clone().ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let ctx_addr = ctx_i as u32 as u64;
    let args = gex_abi::ftab::need_args(need).filter(|_| pad);
    let mut unwound = args.unwrap_or(if pad { NATIVE_UNWOUND } else { CALLOUT_UNWOUND });
    let mut span = args.unwrap_or(CALLOUT_UNWOUND);
    // WoW64's stops: reached with the stack anywhere, never unwound past.
    let mut sp_want = sp_want;
    if gex_kernel::win::tramp::any_stack(ret) {
        (sp_want, span, unwound) = (0, u64::MAX, u64::MAX);
    }
    // A return address on a page with no directory entry of its own would
    // be watched in the miss slots, which every untranslated page shares:
    // translate it first (32-bit Wine: the trampoline page's NATIVE_RETURN_PAD, which
    // no unit covers). A call-out that never returns
    // (ret 0: Wine's thread loop) is not watched at all (`refresh_callouts`).
    // An AOT-only process translates nothing (`aot_only`).
    if ret != 0 && !crate::aot_only::enabled() {
        let page = ret / gex_abi::DISPATCH_PAGE;
        // (in the directory of the thread's mode: a WoW64 thread's 32-bit
        // native code returns to 32-bit code)
        let alt = thread_alt(caller);
        if alt {
            let shared = caller.data().jit.as_ref().map(|j| Arc::clone(&j.shared)).ok_or_else(|| anyhow!("no translation state"))?;
            ensure_alt_dir(caller, &shared)?;
        }
        let dir = alt.then(|| other_dir(&*caller));
        let entry = |m: &gex_mem::GuestMemory| {
            gex_abi::dir_entry_addr(gex_abi::page_key(ret, alt), dir.unwrap_or(0)).and_then(|a| GuestMem::new(m.bytes()).read_u32(a).ok()).unwrap_or(1)
        };
        if page < gex_abi::dispatch_max_pages() && entry(&memory) == 0 {
            translate_and_install(caller, ret)?;
            if entry(&memory) == 0 && trace_on::wine32() {
                eprintln!("gex-wine32: call-out return {ret:#x}: its page has still no dispatch entry");
            }
        }
    }
    let alt = thread_alt(caller);
    // (a WoW64 stop's sp_want of 0 is on no stack and never unwound past)
    let stack_top = if gex_abi::X86 && sp_want != 0 {
        let class32 = gex_xlate::default_compat() != alt;
        gex_kernel::x86::callout_stack_top(&GuestMem::new(memory.bytes()), ctx_addr, class32, sp_want)
    } else {
        u64::MAX
    };
    // A guest call from native Wine whose stack is known is left by any
    // jump out of it to a guest frame below (a longjmp or a catch past the
    // native frames, however small they are), not only one past
    // NATIVE_UNWOUND: each jump that lands within it would hold one more
    // call-out open.
    if pad && args.is_none() && stack_top != u64::MAX {
        unwound = 0;
    }
    caller.data_mut().callouts.push(Callout { ret, sp_want, unwound, span, alt, stack_top, slot: None, live: false });
    let me = caller.data().callouts.len() - 1;
    refresh_callouts(&mut *caller)?;
    let mut next: Option<wasmtime::Func> = None;
    let mut pc = target;
    let result = loop {
        let r = match next.take() {
            Some(f) => f.call(&mut *caller, &[Val::I32(ctx_i)], &mut []),
            None => match alt_enter_for(caller, pc) {
                Ok(Some(alt)) => alt.call(&mut *caller, &[Val::I32(ctx_i), Val::I64(pc as i64)], &mut []),
                Ok(None) => enter.call(&mut *caller, &[Val::I32(ctx_i), Val::I64(pc as i64)], &mut []),
                Err(e) => Err(wasmtime::Error::from_anyhow(e)),
            },
        };
        if let Some(child) = caller.data_mut().pending_spawn.take() {
            let cx = caller.data().spawn.clone().ok_or_else(|| anyhow!("thread creation with no spawn context"))?;
            start_guest_thread(cx, child)?;
        }
        // A fork from the guest code a call-out runs (a function-tier
        // unit's libc calling `fork`): made here, as the run loop makes it,
        // for the guest goes on in this loop and may wait for the child.
        if let Some(req) = caller.data_mut().pending_fork.take() {
            fork_process(&*caller, req, false)?;
        }
        let e = match r {
            Ok(()) => break Err(anyhow!("guest code returned out of a call-out")),
            Err(e) => anyhow::Error::from(e),
        };
        if let Some(sig) = caller.data_mut().callout_signal.take() {
            match sig {
                CalloutSignal::Return(i) if i == me => break Ok(1),
                // An outer call-out's return: this one's caller is gone.
                sig @ (CalloutSignal::Return(_) | CalloutSignal::Abort) => {
                    trace_callout_abort(caller, &memory, ctx_addr, target, ret, sp_want, &sig);
                    break Ok(0);
                }
                CalloutSignal::Bypass(f) => {
                    next = Some(f);
                    continue;
                }
            }
        }
        if caller.data().exit.is_some() {
            break Err(anyhow::Error::from(e));
        }
        if let Some(at) = caller.data_mut().resume_at.take() {
            note_resume(caller.data_mut(), at, "call-out");
            pc = at;
            refresh_callouts(&mut *caller)?;
            continue;
        }
        // Only a trap the catch-up answered is retried: with nothing replayed
        // the slot is not stale, and retrying would trap there forever.
        if is_stale_table_trap(&e) && recover_dispatch_in_caller(caller, ctx_addr)? {
            refresh_callouts(&mut *caller)?;
            pc = GuestMem::new(memory.bytes()).read_u64(ctx_addr + ctx::PC as u64).unwrap_or(pc);
            continue;
        }
        // A wild guest access under a process with a fault hook :
        // delivered, and the guest goes on where the hook says. The
        // translated code cannot say which instruction faulted: PC is where
        // the context last had it (the block's start, at best).
        if matches!(e.downcast_ref::<wasmtime::Trap>(), Some(wasmtime::Trap::MemoryOutOfBounds)) {
            let at = GuestMem::new(memory.bytes()).read_u64(ctx_addr + ctx::PC as u64).unwrap_or(pc);
            if trace_on::oob() {
                eprintln!("gex: memory out of bounds at guest pc {at:#x}: {e:?}");
            }
            if deliver_guest_fault(caller, fault_code::ACCESS_VIOLATION, at, 0)? {
                pc = caller.data_mut().resume_at.take().unwrap_or(at);
                refresh_callouts(&mut *caller)?;
                continue;
            }
        }
        break Err(anyhow::Error::from(e));
    };
    // Unwatch: put the slot back unless an install has written over it.
    if let Some(co) = caller.data_mut().callouts.pop() {
        if let Some((s, old)) = co.slot {
            let table = caller.data().jit.as_ref().and_then(|j| j.tables.get(s.table).copied());
            let outer_watches = caller.data().callouts.iter().any(|c| matches!(&c.slot, Some((os, _)) if *os == s));
            if let (Some(table), true, false) = (table, co.live, outer_watches) {
                table.set(&mut *caller, s.index, old)?;
            }
        }
    }
    if crate::stall::on() {
        crate::stall::callout(target, ret, !matches!(result, Ok(1)));
    }
    result
}

/// GEX_TRACE_CALLOUT_ABORTS=N: the first N call-outs that end without
/// their callee returning, with why and where the guest was.
fn trace_callout_abort(
    caller: &Caller<'_, HostState>,
    memory: &gex_mem::GuestMemory,
    ctx_addr: u64,
    target: u64,
    ret: u64,
    sp_want: u64,
    sig: &CalloutSignal,
) {
    static LEFT: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    let left = LEFT.get_or_init(|| {
        std::sync::atomic::AtomicU64::new(std::env::var("GEX_TRACE_CALLOUT_ABORTS").ok().and_then(|v| v.parse().ok()).unwrap_or(0))
    });
    if left.load(std::sync::atomic::Ordering::Relaxed) == 0
        || left.fetch_sub(1, std::sync::atomic::Ordering::Relaxed) == 0
    {
        return;
    }
    let gm = GuestMem::new(memory.bytes());
    let pc = gm.read_u64(ctx_addr + ctx::PC as u64).unwrap_or(0);
    let sp = gm.read_u64(ctx_addr + ctx::x(sp_index()) as u64).unwrap_or(0);
    let why = match sig {
        CalloutSignal::Return(i) => format!("an outer call-out's return ({i})"),
        CalloutSignal::Abort => "abort".to_string(),
        _ => "?".to_string(),
    };
    let outer: Vec<String> = caller.data().callouts.iter().map(|c| format!("{:#x}@{:#x}+{:#x}", c.ret, c.sp_want, c.unwound)).collect();
    eprintln!(
        "gex: tid {} call-out to {target:#x} ret {ret:#x} sp_want {sp_want:#x} left: {why}; pc {pc:#x} sp {sp:#x}; call-outs {outer:?}",
        caller.data().thread.tid
    );
}

/// `GEX_DISPATCH_TABLE_SLOTS=N` (debugging): each dispatch table full after
/// N slots, and the pages numbered at run time start in the second table,
/// so a small program's bridges, call-out returns and tier-1 pages are all
/// past the first. Whether the cap is on.
fn dispatch_tables_capped() -> bool {
    static CAPPED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAPPED.get_or_init(|| match std::env::var("GEX_DISPATCH_TABLE_SLOTS").ok().and_then(|v| v.parse::<u64>().ok()) {
        Some(n) => {
            gex_xlate::PageTable::set_slots_per_table(n);
            eprintln!("gex: dispatch tables of {} slots (GEX_DISPATCH_TABLE_SLOTS)", gex_xlate::PageTable::slots_per_table());
            true
        }
        None => false,
    })
}

/// Where a process's run-time page numbering starts: after the image
/// module's pages (`next`), in the second table under the debugging cap.
/// This store's `blocks`, when dispatch is dense (`dense`): the image
/// instance's, its entry 0 the miss stub made an entry.
fn store_blocks(store: &mut Store<HostState>, instance: &wasmtime::Instance) -> Result<()> {
    if !dense::on() {
        return Ok(());
    }
    let Some(jit) = store.data().jit.as_ref() else { return Ok(()) };
    let (engine, maps, t0) = (jit.engine.clone(), jit.shared.lock().unwrap_or_else(|e| e.into_inner()).dense.clone(), jit.tables[0]);
    let miss = match t0.get(&mut *store, 0) {
        Some(Ref::Func(Some(f))) => f,
        _ => bail!("dispatch table 0 has no miss stub"),
    };
    let blocks = dense::Blocks::of(&mut *store, &engine, instance, miss, &maps)?;
    store.data_mut().jit.as_mut().unwrap().blocks = blocks;
    Ok(())
}

fn first_runtime_slot(next: u64) -> u64 {
    let next = dense::first_slot(next);
    if dispatch_tables_capped() {
        next.max(gex_xlate::PageTable::slots_per_table())
    } else {
        next
    }
}

/// Every dispatch table a translated image module exports, in index order.
/// Several because V8 caps a table at 10M entries: a page numbered past the
/// first table's slots lands in a later one.
fn dispatch_tables(
    store: &mut Store<HostState>,
    instance: &wasmtime::Instance,
) -> Result<Vec<Table>> {
    dispatch_tables_capped();
    let mut out = Vec::new();
    for i in 0..gex_abi::DISPATCH_TABLES {
        match instance.get_export(&mut *store, exports::dispatch_table(i)) {
            Some(Extern::Table(t)) => out.push(t),
            // A module from before there were several exports only the first.
            // That is fine as long as no page is numbered past it.
            _ if i > 0 => break,
            _ => bail!("translated module does not export its dispatch table"),
        }
    }
    Ok(out)
}

/// The pages of `ranges` no longer mapped executable (an unmapped object,
/// code made non-executable), merged into ranges, as the browser's
/// `gone_code`.
fn gone_code(k: &gex_kernel::Kernel, ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    use gex_kernel::mem::prot;
    let page = gex_abi::DISPATCH_PAGE;
    let mut out: Vec<(u64, u64)> = Vec::new();
    for &(start, end) in ranges {
        let mut a = start / page * page;
        while a < end {
            let vma = k.mem.lock().vma_at(a).map(|v| v.prot);
            // A PE image's page made non-executable for a while keeps its
            // unit (`pe_units::in_pe_image`).
            let dormant = vma.is_some_and(|p| p != 0) && pe_units::in_pe_image(a);
            if !vma.is_some_and(|p| p & prot::EXEC != 0) && !dormant {
                match out.last_mut() {
                    Some(last) if last.1 == a => last.1 = a + page,
                    _ => out.push((a, a + page)),
                }
            }
            a += page;
        }
    }
    out
}

/// Forget the translations of code the guest has unmapped. A dispatch slot
/// answers for an address, not the bytes at it, so after a `dlclose`+`dlopen`
/// reuses the range the guest would run the old library's code.
///
/// Three things go together: the page's directory entry (so a branch misses),
/// its slot assignment (so the next translation gets fresh slots), and its
/// addresses in `translated` (so discovery does not skip them). Old slots are
/// abandoned, not reused: replay safety (newest wins) needs a base to belong
/// to one page for the whole run.
/// Ranges made executable again (`MapLog::recheck_code`): the units' pages
/// there are compared with what they were built from; no translation is
/// forgotten (the write that could have changed them retired them already).
fn recheck_units(caller: &mut impl wasmtime::AsContextMut<Data = HostState>) {
    let recheck = caller.as_context_mut().data_mut().with_kernel(|k| std::mem::take(&mut k.mem.lock().log.recheck_code));
    if recheck.is_empty() {
        return;
    }
    if let Some(memory) = caller.as_context().data().memory.clone() {
        pe_units::on_retire(&memory, &recheck, &[]);
    }
}

/// Drains of retired code taken from the map's log whose translations are
/// not forgotten yet (`retire_translations` in flight).
///
/// The log is shared by the process's threads and any of them may take what
/// another's call put there: a thread that frees code, or makes it writable,
/// can find the log already emptied by a neighbour that is still forgetting
/// those pages, and must not run on until that is done -- it would reuse the
/// address (`VirtualAlloc` after `VirtualFree`) and branch
/// into the old translation, which the dispatch directory still answers for.
/// Raised before the take is visible to anyone else (under the kernel lock,
/// or before swapping [`gex_kernel::CODE_EVENTS`]), lowered once forgotten.
pub(crate) static RETIRING: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Wait out the drains in flight ([`RETIRING`]), on the way back to the guest
/// from a call that may have retired code.
pub(crate) fn await_retires() {
    while RETIRING.load(std::sync::atomic::Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
}

fn retire_translations(
    caller: &mut impl wasmtime::AsContextMut<Data = HostState>,
    ranges: &[(u64, u64)],
) -> Result<()> {
    let Some(shared) = caller
        .as_context()
        .data()
        .jit
        .as_ref()
        .map(|j| Arc::clone(&j.shared))
    else {
        return Ok(());
    };
    let memory = caller
        .as_context()
        .data()
        .memory
        .clone()
        .ok_or_else(|| anyhow!("guest memory unavailable"))?;

    // Pages no longer mapped executable: a unit there is dead whatever its
    // bytes still are (`pe_units::on_retire`).
    let gone = caller.as_context_mut().data_mut().with_kernel(|k| gone_code(k, ranges));
    // Units' rewritten pages first: a lookup after the probe cache is
    // cleared below must already see them (`ftab::current`).
    pe_units::on_retire(&memory, ranges, &gone);
    pe_units::provided_rewrites(&memory, ranges);
    let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
    pe_units::forget_gone(&mut sh.elf_units, &gone);
    let mut pages = 0usize;
    for &(start, end) in ranges {
        sh.translated.retain(|a| (*a & !gex_abi::ALT_ADDR) < start || (*a & !gex_abi::ALT_ADDR) >= end);
        let (first, last) = (
            start / gex_abi::DISPATCH_PAGE,
            (end - 1) / gex_abi::DISPATCH_PAGE,
        );
        {
            let mut c = sh.claims.lock().unwrap_or_else(|e| e.into_inner());
            c.clock += 1;
            let now = c.clock;
            for page in first..=last {
                for key in [page, page | gex_abi::ALT_PAGE] {
                    c.retired.insert(key, now);
                    c.bases.remove(&key);
                }
            }
        }
        for page in first..=last {
            sh.page_hash.remove(&page);
            if sh.page_table.forget(page).is_some() {
                pages += 1;
                *sh.retired_pages.entry(page).or_default() += 1;
                jit_stats::RETIRED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let off = (gex_abi::dispatch_dir() + page * 4) as usize;
            let data = memory.bytes();
            if off + 4 <= data.len() {
                data[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
            }
            // The same page's code in the other mode, if any.
            let key = page | gex_abi::ALT_PAGE;
            if sh.page_table.forget(key).is_some() {
                pages += 1;
                jit_stats::RETIRED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            if let Some(off) = gex_abi::dir_entry_addr(key, sh.alt_dir).map(|a| a as usize) {
                if off + 4 <= data.len() {
                    data[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
                }
            }
        }
    }
    ftab::on_retire(&mut sh, memory.bytes(), ranges, &gone);
    drop(sh);
    refresh_callouts(caller)?;
    if pages > 0 && trace_on::verbose_objects() {
        eprintln!("[gex] retired {pages} dispatch pages the guest unmapped");
    }
    Ok(())
}

/// Publish page-directory entries so translated code becomes reachable.
fn write_dispatch_dir(memory: gex_mem::GuestMemory, entries: &[(u64, u32)], alt_dir: u64) -> Result<()> {
    let data = memory.bytes();
    for (page, base) in entries {
        let Some(off) = gex_abi::dir_entry_addr(*page, alt_dir).map(|a| a as usize) else {
            bail!("dispatch directory entry for page {page:#x} has no directory");
        };
        if off + 4 > data.len() {
            bail!("dispatch directory entry for page {page} is out of range");
        }
        data[off..off + 4].copy_from_slice(&base.to_le_bytes());
    }
    Ok(())
}

/// The exported entry points of the object mapped at `map`, biased to where
/// it actually landed.
///
/// Empty when the file cannot be read or has no symbols, which tells
/// `translate_object` to scan instead.
fn object_seeds(
    caller: &mut impl wasmtime::AsContextMut<Data = HostState>,
    map: &gex_kernel::CodeMap,
) -> Vec<u64> {
    let Some(bytes) = caller
        .as_context_mut()
        .data_mut()
        .with_kernel(|k| k.read_file(&map.path))
    else {
        return Vec::new();
    };
    // Parsed at its own addresses; the bias is worked out from where the
    // executable segment was asked to go against where it ended up.
    let Ok(image) = gex_ld::elf::load(&bytes, 0) else {
        return Vec::new();
    };
    let Some(text) = image.segments.iter().find(|s| s.executable) else {
        return Vec::new();
    };
    let bias = map.start.wrapping_sub(text.vaddr & !0xfff);
    let (lo, hi) = (text.vaddr, text.vaddr + text.bytes.len() as u64);
    let mut seeds: Vec<u64> = image
        .symbols
        .iter()
        .filter(|s| s.value >= lo && s.value < hi)
        .map(|s| s.value.wrapping_add(bias))
        .collect();
    seeds.push(image.entry.wrapping_add(bias));

    // Every word in the object's own data that points into its own text.
    // Symbols and discovery miss a function whose address was only taken (a
    // vtable, jump table, callback), which is exactly what indirect branches
    // reach. Values are unrelocated, so the same bias applies.
    for seg in &image.segments {
        if seg.executable {
            continue;
        }
        for (i, chunk) in seg.bytes.chunks_exact(8).enumerate() {
            if !(seg.vaddr as usize + i * 8).is_multiple_of(8) {
                continue;
            }
            let v = u64::from_le_bytes(chunk.try_into().unwrap());
            if v >= lo && v < hi && v % gex_abi::INST_ALIGN == 0 {
                seeds.push(v.wrapping_add(bias));
            }
        }
    }
    seeds.sort_unstable();
    seeds.dedup();
    seeds
}

/// A mapping larger than this is not a shared library, and recompiling it
/// would be a long pause for nothing.
const MAX_OBJECT_BYTES: u64 = 64 << 20;

/// A runaway guard on one object, high enough not to bind on anything real: it
/// exists only so a range that decodes as code but is not cannot translate
/// forever. Objects split across as many modules as they need
/// ([`gex_xlate::MAX_FUNCS_PER_MODULE`]), so this no longer bounds a real
/// object's size.
const MAX_OBJECT_BLOCKS: usize = 4_000_000;

/// Statically recompile a shared library the guest has just mapped. Doing the
/// whole object at once makes the output depend only on the library and its
/// load address (unlike the demand-driven path, whose result varied with which
/// address was reached first), so it caches and settles.
fn recompile_object(
    caller: &mut impl wasmtime::AsContextMut<Data = HostState>,
    map: &gex_kernel::CodeMap,
    seeds: &[u64],
) -> Result<()> {
    if caller.as_context().data().jit.is_none() || cfg!(not(feature = "translate")) {
        return Ok(());
    }
    // The interpreter maps its own segments before it has a kernel to ask, so
    // a range with nothing decodable in it is normal and not worth reporting.
    let span = map.end.saturating_sub(map.start);
    if span == 0 || span > MAX_OBJECT_BYTES {
        return Ok(());
    }
    let (limits, shared) = {
        let jit = caller.as_context().data().jit.as_ref().unwrap();
        (jit.limits, Arc::clone(&jit.shared))
    };
    let (page_table, _) = {
        let sh = shared.lock().unwrap_or_else(|e| e.into_inner());
        snapshot(&sh)
    };
    // What is already translated, asked of the shared state per address
    // rather than copied: a copy of the set (half a million entries for
    // a large game) per miss was 0.7% of tier-1's CPU in memcpy alone.
    let known = |a: u64| shared.lock().unwrap_or_else(|e| e.into_inner()).translated.contains(&a);
    let memory = caller
        .as_context()
        .data()
        .memory
        .clone()
        .ok_or_else(|| anyhow!("guest memory unavailable"))?;
    let exec_ranges: Vec<(u64, u64)> = caller.as_context_mut().data_mut().with_kernel(|k| {
        k.mem
            .lock()
            .vmas()
            .iter()
            .filter(|v| v.prot & prot::EXEC != 0)
            .map(|v| (v.start, v.end))
            .collect()
    });
    // Start from the library's exported functions (`.dynsym` survives
    // stripping): those are the addresses anything outside can call, and
    // discovery does the rest. Scanning every decodable address is complete
    // but finds ~200,000 interior blocks in libc that entry blocks cover.
    let started = std::time::Instant::now();
    let (modules, stats) = gex_emit::with_instantiation_globals(|| {
        let data = memory.bytes();
        gex_xlate::translate_object(
            data,
            map.start,
            map.end,
            seeds,
            &|a| exec_ranges.iter().any(|(s, e)| a >= *s && a + gex_abi::INST_ALIGN <= *e),
            &known,
            page_table,
            limits,
            MAX_OBJECT_BLOCKS,
            true,
            &Default::default(),
        )
    });
    if modules.iter().all(|m| m.exported_blocks.is_empty()) {
        return Ok(());
    }
    let engine = caller.as_context().data().jit.as_ref().unwrap().engine.clone();
    let cache = caller
        .as_context()
        .data()
        .jit
        .as_ref()
        .and_then(|j| j.cache.clone());
    // An object too large for one wasm module comes back as several, in
    // address order. They are published in that order because each one's page
    // assignments are the next one's starting point.
    let n_modules = modules.len();
    let mut wasm_bytes = 0usize;
    let lifted = started.elapsed();
    for translated in &modules {
        if translated.exported_blocks.is_empty() {
            continue;
        }
        wasm_bytes += translated.wasm.len();
        let module = match &cache {
            Some((dir, build)) => {
                let key = gex_cache::key(build, [translated.wasm.as_slice()]);
                let wasm = translated.wasm.clone();
                gex_cache::load_or_compile(&engine, dir, &key, move || Ok((wasm, Vec::new())))
                    .context("compiling a statically recompiled object")?
                    .module
            }
            None => gex_cache::compile(&engine, &translated.wasm)
                .context("validating a statically recompiled object")?,
        };
        let unit = publish_unit(&shared, translated, module, translated.n_blocks)?;
        install_unit(caller.as_context_mut(), &unit)?;
        caller.as_context_mut().data_mut().jit.as_mut().unwrap().replayed += 1;
    }
    if trace_on::verbose_objects() {
        eprintln!(
            "[gex] recompiled {} [{:#x}..{:#x}): {} blocks in {:.2}s \
             ({:.2}s to wasm, {:.2}s in cranelift), {:.1} MB of wasm{}",
            map.path,
            map.start,
            map.end,
            stats.blocks,
            started.elapsed().as_secs_f64(),
            lifted.as_secs_f64(),
            (started.elapsed() - lifted).as_secs_f64(),
            wasm_bytes as f64 / (1 << 20) as f64,
            if n_modules > 1 {
                format!(" across {n_modules} modules")
            } else {
                String::new()
            }
        );
    }
    Ok(())
}

/// Whether a trap is a dispatch through a table slot that is not there yet.
///
/// Both shapes mean the same thing: the slot is past the end of this store's
/// table, or within it but never filled.
fn is_stale_table_trap(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<wasmtime::Trap>(),
        Some(wasmtime::Trap::TableOutOfBounds) | Some(wasmtime::Trap::IndirectCallToNull)
    )
}

/// Replay what other threads have translated and say where to resume.
///
/// `None` when there was nothing to replay, which means the trap was not a
/// stale table after all and the caller should report it.
fn catch_up_and_resume(store: &mut Store<HostState>, ctx_addr: u64) -> Result<Option<u64>> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::FILL);
    let behind = match store.data().jit.as_ref() {
        Some(jit) => {
            let sh = jit.shared.lock().unwrap_or_else(|e| e.into_inner());
            sh.registry.len() > jit.replayed || !jit.deferred.is_empty()
        }
        None => return Ok(None),
    };
    let Some(memory) = store.data().memory.clone() else {
        return Ok(None);
    };
    // Where the transfer was going: both kinds write it into the context
    // before they take it.
    let pc = read_u64(memory.bytes(), (ctx_addr + ctx::PC as u64) as usize);
    // What has code there; else, an empty slot, given the miss stub; else
    // all there is, so that a trap nothing answers is reported and not
    // taken again for ever.
    let answered = (behind && replay_into(&mut *store, Take::at(pc))?)
        || fill_empty_slot(&mut *store, ctx_addr)?
        || (behind && replay_into(&mut *store, Take::All)?)
        || dispatch_moved(store, &memory, pc);
    Ok((answered && pc != 0).then_some(pc))
}

/// A hash of guest page `page`'s bytes (`DISPATCH_PAGE` of them); `None`
/// for a page past the guest memory.
fn page_hash(memory: &Option<gex_mem::GuestMemory>, page: u64) -> Option<u64> {
    use std::hash::Hasher;
    let m = memory.as_ref()?;
    let start = (page * gex_abi::DISPATCH_PAGE) as usize;
    let bytes = m.bytes().get(start..start + gex_abi::DISPATCH_PAGE as usize)?;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    h.write(bytes);
    Some(h.finish())
}

fn memory_of(cx: &impl wasmtime::AsContext<Data = HostState>) -> Option<gex_mem::GuestMemory> {
    cx.as_context().data().memory.clone()
}

/// Whether a dispatch to `pc` made now would find something, though the
/// one that trapped did not: another thread retired the page in between
/// (a JIT's code cache written again and its instruction cache flushed),
/// and the directory entry the dispatch read, whose slot this thread had
/// nothing in, has gone. The page's directory entry now names the miss
/// span, or a slot that is filled: the dispatch is made again. The same
/// target taken so 10,000 times running with nothing else between is a
/// trap this cannot answer, and is reported.
fn dispatch_moved(cx: &mut impl wasmtime::AsContextMut<Data = HostState>, memory: &gex_mem::GuestMemory, pc: u64) -> bool {
    if gex_abi::X86 || pc == 0 {
        return false;
    }
    thread_local! {
        static AGAIN: std::cell::Cell<(u64, u32)> = const { std::cell::Cell::new((0, 0)) };
    }
    let n = AGAIN.with(|c| {
        let (at, n) = c.get();
        let n = if at == pc { n + 1 } else { 1 };
        c.set((pc, n));
        n
    });
    if n >= 10_000 {
        return false;
    }
    let Some(slot) = dispatch_slot_of(memory, pc, None) else { return false };
    if slot.is_miss() {
        return true;
    }
    let Some(t) = cx.as_context().data().jit.as_ref().and_then(|j| j.tables.get(slot.table).copied()) else { return false };
    slot.index < t.size(cx.as_context_mut()) && !matches!(t.get(cx.as_context_mut(), slot.index), Some(Ref::Func(None)) | None)
}

/// A dispatch that reached a slot this thread's table has nothing in.
///
/// Dispatch tables grow with empty slots, which cost nothing until written
/// (the engine reserves a dispatch table's maximum as zeroed memory and
/// grows it by its length), where they once grew holding the miss stub in
/// every slot. Slot numbers are handed out system-wide, so a thread's table
/// reaches the highest slot any process has taken: with every slot
/// written, each thread of each process held eight bytes for every slot
/// the whole system had numbered, tens of megabytes a thread late in an
/// Android boot. Now an empty slot a dispatch reaches is given the stub,
/// and the dispatch made again translates where it was going, as the stub
/// always did; a table too short for the slot is grown to the end of its
/// page first. Whether the slot was empty (and is the stub's now).
fn fill_empty_slot(cx: &mut impl wasmtime::AsContextMut<Data = HostState>, ctx_addr: u64) -> Result<bool> {
    let _tag = gex_mem::alloc_tag::enter(gex_mem::alloc_tag::FILL);
    if gex_abi::X86 {
        return Ok(false);
    }
    let (memory, tables, blocks) = {
        let data = cx.as_context().data();
        let Some(jit) = data.jit.as_ref() else { return Ok(false) };
        // A wasm32 program's null call is its own null function pointer,
        // not a dispatch: a fault.
        if jit.shared.lock().unwrap_or_else(|e| e.into_inner()).wasm_program {
            return Ok(false);
        }
        (data.memory.clone(), jit.tables.clone(), jit.blocks.clone())
    };
    let Some(memory) = memory else { return Ok(false) };
    // The dispatch's target, as the dispatcher recorded it (as for a
    // watched slot: inline dispatch leaves only the PC).
    let at = if !gex_emit::tier1::inline_dispatch() { ctx::LAST_TARGET } else { ctx::PC };
    let target = read_u64(memory.bytes(), (ctx_addr + at as u64) as usize);
    let Some(slot) = dispatch_slot_of(&memory, target, None) else { return Ok(false) };
    // The miss span is the stub's from the start.
    if slot.is_miss() {
        return Ok(false);
    }
    // A dense slot: its word names an entry of `blocks` this store has
    // nothing in, or has not got.
    if let Some(b) = &blocks {
        if let Some(w) = b.word_at(&memory, slot.table, slot.index) {
            let filled = dense::fill(cx.as_context_mut(), b, w)?;
            if filled {
                jit_stats::FILLED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(filled);
        }
    }
    let Some(t) = tables.get(slot.table).copied() else { return Ok(false) };
    let size = t.size(cx.as_context_mut());
    if slot.index >= size {
        let end = (slot.index / gex_abi::SLOTS_PER_PAGE + 1) * gex_abi::SLOTS_PER_PAGE;
        t.grow(cx.as_context_mut(), end - size, Ref::Func(None))
            .with_context(|| format!("growing dispatch table {} to slot {}", slot.table, slot.index))?;
    } else if !matches!(t.get(cx.as_context_mut(), slot.index), Some(Ref::Func(None))) {
        return Ok(false);
    }
    let miss = tables[0].get(cx.as_context_mut(), 0).ok_or_else(|| anyhow!("dispatch table is empty"))?;
    t.set(cx.as_context_mut(), slot.index, miss)?;
    jit_stats::FILLED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

/// The signal Linux raises for the fault a trap in guest code stands for:
/// SIGSEGV for an access out of bounds, a call through a null or
/// mismatched function pointer or past the table (a wasm32 program's
/// indirect call) and a stack overflow; SIGFPE for an integer division by
/// zero or overflow; SIGILL for `unreachable` (`__builtin_trap`, as `ud2`);
/// SIGBUS for a misaligned atomic. None for anything else. Every trap is the
/// guest's here: the runtime's own code is the host's, not wasm.
fn trap_signal(e: &anyhow::Error) -> Option<u32> {
    use wasmtime::Trap as T;
    Some(match e.downcast_ref::<T>()? {
        T::MemoryOutOfBounds | T::BadSignature | T::TableOutOfBounds | T::IndirectCallToNull | T::StackOverflow => {
            signal::SIGSEGV as u32
        }
        T::IntegerDivisionByZero | T::IntegerOverflow => signal::SIGFPE as u32,
        T::UnreachableCodeReached => signal::SIGILL as u32,
        T::HeapMisaligned => 7,
        _ => return None,
    })
}

fn classify_trap(e: anyhow::Error, store: &Store<HostState>) -> anyhow::Error {
    let pc = store.data().memory.as_ref().map(|_| 0u64).unwrap_or(0);
    if let Some(trap) = e.downcast_ref::<wasmtime::Trap>() {
        let detail = match trap {
            // The guard in tier-1 codegen steers a too-large effective
            // address into the unmapped top page, so this is exactly a guest
            // wild pointer.
            wasmtime::Trap::MemoryOutOfBounds => {
                "guest memory access out of bounds (SIGSEGV)".to_string()
            }
            wasmtime::Trap::HeapMisaligned => {
                "unaligned atomic access (SIGBUS on hardware)".to_string()
            }
            wasmtime::Trap::IntegerDivisionByZero => {
                "integer division by zero escaped the lifter's guard".to_string()
            }
            // A Windows program's own `unreachable` (its fault hook takes
            // access violations only): the program aborted, as a Rust panic
            // under panic=abort, abort() or __builtin_trap end one.
            wasmtime::Trap::UnreachableCodeReached => {
                "the program aborted: its own code reached an unreachable instruction (an abort: a Rust panic under panic=abort, abort(), __builtin_trap)".to_string()
            }
            wasmtime::Trap::BadSignature | wasmtime::Trap::TableOutOfBounds | wasmtime::Trap::IndirectCallToNull
                if crate::dylink::behind(store.data()) =>
            {
                format!("wasm trap: {trap}: called a function from a dlopen this thread had not caught up with (handed over with no system call since)")
            }
            other => format!("wasm trap: {other}"),
        };
        // The wasm frames, when the engine kept them (GEX_WASM_BACKTRACE=1).
        let bt = e.downcast_ref::<wasmtime::WasmBacktrace>().map(|b| format!("\n{b:?}")).unwrap_or_default();
        let at = if pc != 0 { format!(" (pc≈0x{pc:x})") } else { String::new() };
        return anyhow::Error::new(GuestTrap(format!("{detail}{at}{bt}")));
    }
    e
}

/// A trap in the program's code, as [`classify_trap`] words it: the
/// program's failure ([`program_failed`]), not gex's.
#[derive(Debug)]
struct GuestTrap(String);

impl std::fmt::Display for GuestTrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GuestTrap {}

/// A taken resume: its cause (set with `resume_at`) is done with. (Nothing
/// keeps the causes now; `target` and `taker` say where and which loop.)
pub(crate) fn note_resume(state: &mut HostState, target: u64, taker: &str) {
    let _ = (state.resume_cause.take(), target, taker);
}

/// The wasm stack each guest thread may use (`GEX_WASM_STACK_MB`, default
/// 64 MiB; wasmtime's own default is 512 KiB): units are call-returning, so
/// guest call depth is wasm stack depth. Natively the units' depth guard is
/// what keeps them inside it.
pub fn wasm_stack_bytes() -> usize {
    std::env::var("GEX_WASM_STACK_MB").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(64) << 20
}

/// The host stack for a thread that runs guest code: the wasm stack plus
/// room for the host's own frames below and above it (reserved, touched
/// only as used).
pub fn guest_thread_stack() -> usize {
    wasm_stack_bytes() + (16 << 20)
}

/// `GEX_CHECK_I386_HIGH=1`: after a host function that writes guest
/// registers, an i386 process's GPR slots must have zero high halves
/// (`gex_kernel::gpr`), which compiled code may rely on. A slot that does
/// not is reported with where it was found (the first 32).
pub(crate) fn check_i386_high(cx: &impl wasmtime::AsContext<Data = HostState>, site: &str) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static SAID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if !*ON.get_or_init(|| std::env::var("GEX_CHECK_I386_HIGH").as_deref() == Ok("1")) || !gex_kernel::compat32() {
        return;
    }
    let d = cx.as_context().data();
    let Some(memory) = d.memory.as_ref() else { return };
    let base = d.thread.ctx_addr as usize;
    for i in 0..8u8 {
        let v = read_u64(memory.bytes(), base + ctx::x(i));
        if v >> 32 != 0 && SAID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 32 {
            let pc = read_u64(memory.bytes(), base + ctx::PC);
            eprintln!("gex: GEX_CHECK_I386_HIGH: x{i} = {v:#x} after {site} (pc {pc:#x})");
        }
    }
}

/// The bytes around a faulting pc and the top of the guest stack (NT
/// faults; RW debugging of JIT code).
fn trace_ring_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("GEX_TRACE_RING").is_some())
}

thread_local! {
    /// `GEX_TRACE_RING=1`: the last blocks this thread entered among those
    /// traced (`GEX_TRACE_RANGE`): pc, rsp, [rsp], last target, last source.
    static TRACE_RING: std::cell::RefCell<std::collections::VecDeque<[u64; 5]>> = Default::default();
}

/// The PE images Wine mapped in this process (`gex.image_mapped`): base,
/// end and file name. Wine maps an image into anonymous memory, so the
/// memory map has no name for its code; the KUSER lines name it from here.
static WINE32_IMAGES: std::sync::Mutex<Vec<(u64, u64, String)>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn note_wine32_image(base: u64, size: u64, path: &str) {
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    let mut g = WINE32_IMAGES.lock().unwrap_or_else(|e| e.into_inner());
    // A range mapped again (an image unloaded, another in its place).
    g.retain(|&(b, e, _)| e <= base || base + size <= b);
    g.push((base, base + size, name));
}

/// The 32-bit Wine image holding `pc` and the offset into it.
fn wine32_image_at(pc: u64) -> Option<(String, u64)> {
    let g = WINE32_IMAGES.lock().unwrap_or_else(|e| e.into_inner());
    g.iter().find(|&&(b, e, _)| b <= pc && pc < e).map(|(b, _, n)| (n.clone(), pc - b))
}
