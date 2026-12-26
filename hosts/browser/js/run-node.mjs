// Run the browser runtime under Node: the same `gex.mjs` a page loads, with
// Node supplying the file reads and a console. If this works, the browser path
// works -- nothing below is Node-specific.
//
//   node hosts/browser/js/run-node.mjs [opts] <guest.wasm> <program.elf> [args...]
//
//     --file <guest>=<host>     bundle a host file into the guest's filesystem
//     --dir <guest>=<host>      a whole directory tree: files under 64 KiB
//                               bundled, larger ones lazy (as --lazy: read
//                               as the guest reads them, as a page fetches
//                               its rest bundle); GEX_DIR_EAGER=1 bundles
//                               every file
//     --extract <guest>=<host>  write a file back out when the program ends
//     --lazy <guest>=<host>     a lazy file (the page's lazy.json files),
//                               fetched as it is read: here read from the
//                               host file, each fetch GEX_LAZY_DELAY_MS late
//                               (default 0), a slow link's (lazy-fetch.mjs)
//     --tar <host.tar>          a root filesystem tar (runtime/src/host/tar.js, as the
//                               page unpacks one): files, modes, empty
//                               directories, hard and symbolic links
//     --busybox <host>          a wasm32 busybox as /bin/busybox, hard-linked
//                               as /bin/<applet> and /usr/bin/<applet> for
//                               toolchain/busybox/busybox.applets
//     --argv0 <name>            what the guest sees as argv[0]
//     --cwd <dir>               the directory the guest starts in
//     --env <KEY=VALUE>         an environment variable (repeatable); none
//                               leaves the shim's default environment
//     --strace               narrate every syscall to stderr
//     --providers            export providers from <web dir>/cgen (the
//                            page's default), no units
//     --cgen                 function-tier units from GEX_CGEN_CACHE (default
//                            ~/.cache/gex/cgen), required for a Windows
//                            program image; --cgen-prefer: used where found
//     --no-jit               translate nothing at run time (an ejected
//                            project's AOT-only run): a miss stops the run
//     --aot                  an ejected project's run with translation (its
//                            training run): everything else as --no-jit
//
// GEX_GL_CHANNEL=1: the guest has /dev/gex-gl, a ring nothing serves (no Mesa
// under Node): enough to see the device, not to draw.
//
// GEX_WEB_DIR: the directory holding the shim, kernel and seed (default
// runtime/files/out/gex of this tree; an ejected project's runtime/web).

import { accessSync, appendFileSync, chmodSync, closeSync, constants as fsc, cpSync, existsSync, ftruncateSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, realpathSync, renameSync, rmdirSync, rmSync, statfsSync, statSync, symlinkSync, truncateSync, unlinkSync, utimesSync, writeFileSync, writeSync } from 'node:fs';
import { readFile as readFileAsync, rm as rmAsync } from 'node:fs/promises';
import { createConnection, createServer } from 'node:net';
import { basename, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { ProcessHost } from './host.mjs';
import { enableSingle, FiberWorker, sched } from './single.mjs';
import { helperStackTop, kernelThread, lazyFetch, processMemories, spareMemories, wasmMemoryGone } from './lazy-fetch.mjs';
import { blockIo } from './blocks.mjs';
import { pageFs, setPageFs } from './page-fs.mjs';
import { PageFsHost } from '../../../runtime/src/mount.js';
import { pageHosts } from './page-host.mjs';
import { envOptions } from './options.mjs';
import { makeGlChannel, serveGl } from './gl-bridge.mjs';
import { makeGfxstreamChannel, serveGfxstream, waitGfxstreamIdle } from './gfxstream-bridge.mjs';
import { serveGfxstreamWorker } from './gfxstream-host.mjs';
import { makeVportChannel, serveVports, VPORT_BLUETOOTH, VPORT_MODEM } from './vport-bridge.mjs';
import { xcCacheName, xcPrune } from './xcache.mjs';

/** GEX_PAGE_HOSTS's `name=DIR_OR_URL,...` as page-host.mjs's `pageHosts`,
 *  a directory against this one. */
/** GEX_DEBUG_EXIT's account of a process's runtime heap: what the arena
 *  gave it and its largest single claim (`gex_arena_spent_mib`), and its
 *  command line. */
/** The memory grown beyond what was asked, ahead of need (lib.rs
 *  `grow_memory_to`'s headroom), said after the rest: address space only. */
function headroomSaid(m) {
  return m.headroomMib ? ` (headroom ${m.headroomMib} MiB)` : '';
}

function arenaSaid(m) {
  return (m.touchedMib !== undefined ? `, resident ${m.touchedMib} MiB` : '') + (m.guestMib !== undefined ? `, guest maps ${m.guestMib} MiB` : '') + (m.arena ? `, arena heap ${m.arena[1]} MiB, largest claim ${m.arena[3] ?? '?'} MiB` : '') + (m.cmdline ? ` {${m.cmdline}}` : '');
}

function pageHostsFromEnv(v) {
  if (!v) return undefined;
  const map = {};
  for (const item of v.split(',')) {
    const at = item.indexOf('=');
    if (at > 0) map[item.slice(0, at)] = item.slice(at + 1);
  }
  return pageHosts(map, pathToFileURL(`${process.cwd()}/`)) ?? undefined;
}

/** GEX_PROVIDER_DIRS as the shim takes it (`gex_provider_sources`). */
function providerSources(dirs) {
  if (!dirs) return undefined;
  const out = [];
  for (const d of dirs.split(':').filter(Boolean)) {
    for (const f of readdirSync(d).filter((f) => f.endsWith('.c')).sort()) {
      out.push(`${f.slice(0, -2)}\n${readFileSync(join(d, f), 'utf8')}`);
    }
  }
  return out.join('\0') || undefined;
}
// GEX_SINGLE=1: the single-thread build -- every
// process and thread a fiber on this thread, no SharedArrayBuffer, the shared
// build's binaries on plain memories. Before anything is compiled.
const SINGLE = !!process.env.GEX_SINGLE;
if (SINGLE) {
  enableSingle();
  await import('./worker.mjs');
}
// `GEX_ARCH=x86` runs the x86-64 guest: the `.x86`-infixed shim and kernel
// (see hosts/browser/build.sh), and `globalThis.GEX_ARCH` for the glue.
const ARCH_INFIX = process.env.GEX_ARCH === 'x86' ? '.x86' : '';
if (process.env.GEX_ARCH === 'x86') globalThis.GEX_ARCH = 'x86';
// `GEX_MEM64=1` (with GEX_ARCH=x86 and GEX_SHARED=1): a 64-bit guest memory,
// the `.m64` shim and seed built by `GEX_MEM64=1 hosts/browser/build.sh`.
const MEM64 = !!process.env.GEX_MEM64;
if (MEM64) globalThis.GEX_MEM64 = 1;
const BIG64 = process.env.GEX_BIG64 === '1';
if (BIG64) globalThis.GEX_BIG64 = 1;
const SHIM_INFIX = ARCH_INFIX + (MEM64 ? '.m64' : '');

// The host runs on the main thread; give it the attach-trace flag too so
// thread spawn/adopt timing is visible from the host side, not just the Worker.
if (process.env.GEX_ATTACH_TRACE) globalThis.GEX_ATTACH_TRACE = 1;
if (process.env.GEX_DENSE_DEBUG) globalThis.GEX_DENSE_DEBUG = 1;
// GEX_TEST_MEMORIES=ADDR (a test-only switch; with GEX_MEMORIES=1 and
// node --expose-gc): twice a second, after a collection, the 32-bit word at
// ADDR in each memory `__gexMemories` holds, as a page leg reads a game's
// frame counter; and at exit how many it still holds.
if (process.env.GEX_TEST_MEMORIES) {
  const at = Number(process.env.GEX_TEST_MEMORIES);
  setInterval(() => {
    globalThis.gc?.();
    const all = globalThis.__gexMemories;
    if (!all?.size) console.error('[test] memories: none');
    for (const [pid, mem] of all ?? []) {
      const v = mem.buffer.byteLength >= at + 4 ? new DataView(mem.buffer).getUint32(at, true) : -1;
      console.error(`[test] memories: pid ${pid} word ${v}`);
    }
  }, 500).unref();
  process.on('exit', () => console.error(`[test] memories at exit: ${globalThis.__gexMemories?.size ?? 0}`));
}

// Options come first and are named, so a guest argument that happens to
// contain an `=` -- `lua -e 'local x=1'`, say -- reaches the guest intact.
const files = {};
// Lazy files (`--lazy`): [guest path, size, host path without its leading
// slash] (the kernel puts the slash back: `k_fs_add_lazy`).
const lazy = [];
// Each bundled file's modification time, as the host has it (seconds).
const mtimes = {};
// The host files the bundle came from (`--file`, `--tar`, `--busybox`;
// a `--dir`'s files by `mtimes`), for a snapshot's identity of it.
const inputs = [];
// Extended attributes from a `--tar`'s pax headers: path to { name: bytes }.
const xattrs = {};
let strace = false;
let cwd = null;
let sysroot = null;
let bootconfig = null;
const bindDirs = [];
const extract = [];
let argv0 = null;
const env = [];
// Hard links (guest path -> the bundled file it names) and modes.
const hard = {};
const modes = {};
let cgenMode = 0;
let providersRoot = false;
let noJit = false;
let aotRun = false;
const dirs = [];
// `--dir`'s files from this size up are lazy, unless GEX_DIR_EAGER=1.
const DIR_LAZY_MIN = 64 << 10;
const dirEager = process.env.GEX_DIR_EAGER === '1';
// Symbolic links, path -> target text (`--tar`).
const symlinks = {};
const rest = [];
{
  const av = process.argv.slice(2);
  let i = 0;
  for (; i < av.length; i++) {
    if (av[i] === '--file') {
      const spec = av[++i] ?? '';
      const eq = spec.indexOf('=');
      if (eq <= 0) { console.error('--file wants <guest>=<host>'); process.exit(2); }
      const gpath = spec.slice(0, eq), hpath = spec.slice(eq + 1);
      files[gpath] = readFileSync(hpath);
      inputs.push(hpath);
      const st = statSync(hpath);
      mtimes[gpath] = Math.trunc(st.mtimeMs / 1000);
      modes[gpath] = st.mode & 0o7777;
    } else if (av[i] === '--sysroot') {
      sysroot = resolve(av[++i] ?? '');
    } else if (av[i] === '--bootconfig') {
      bootconfig = readFileSync(av[++i] ?? '', 'utf8');
    } else if (av[i] === '--bind-dir') {
      const spec = av[++i] ?? '';
      const eq = spec.indexOf('=');
      if (eq <= 0) { console.error('--bind-dir wants <guest>=<host>'); process.exit(2); }
      bindDirs.push([spec.slice(0, eq), resolve(spec.slice(eq + 1))]);
    } else if (av[i] === '--dir') {
      // A whole directory tree, which is what a program that reads headers or
      // data files needs and what a page would bundle up front.
      const spec = av[++i] ?? '';
      const eq = spec.indexOf('=');
      if (eq <= 0) { console.error('--dir wants <guest>=<host>'); process.exit(2); }
      const [guestRoot, hostRoot] = [spec.slice(0, eq), spec.slice(eq + 1)];
      const walk = (guest, host) => {
        // Unreadable directories are ordinary in a rootfs (mode 0700, root),
        // and one must not take the whole run down.
        let names;
        try {
          names = readdirSync(host);
        } catch {
          return;
        }
        // Every directory: files bring their parents with them, but a Wine
        // prefix's `Temp` and profile folders arrive empty, and an empty
        // one's parents need not hold a file either (an ejected project's
        // sparse prefix: `users/gex/AppData/Local/Temp` alone).
        if (guest) {
          dirs.push(guest);
          // And its time, as a file's: a file manager lists folders by it.
          try {
            mtimes[guest] = Math.trunc(statSync(host).mtimeMs / 1000);
          } catch {
            // Its entries date it (the kernel's `date_parents`).
          }
        }
        for (const name of names) {
          const h = `${host}/${name}`, g = `${guest}/${name}`;
          // A rootfs has dangling symlinks (Debian's /usr/bin/ld.so), and
          // `stat` follows links so it throws on them. Skipping matches what a
          // guest sees: the link resolves to nothing there too.
          let st;
          try {
            st = statSync(h);
          } catch {
            continue;
          }
          // A directory *symlink* is not descended into: Debian's
          // `/usr/bin/X11 -> .` reads as a directory, so this walked into it
          // forever until a too-long path blew up. The target is already
          // walked under its real name.
          if (st.isDirectory()) {
            let link;
            try {
              link = lstatSync(h);
            } catch {
              continue;
            }
            // It arrives as the link it is instead (a Wine prefix's
            // `dosdevices/c: -> ../drive_c`, which Wine opens by that name).
            if (!link.isSymbolicLink()) walk(g, h);
            else symlinks[g] = readlinkSync(h);
          } else {
            try {
              // A large file is read only as far as the guest reads it: a
              // test's Wine dist is a gigabyte, mostly DLLs no run loads,
              // and reading it all up front was every page case's start.
              if (st.size >= DIR_LAZY_MIN && !dirEager) {
                accessSync(h, fsc.R_OK);
                lazy.push([g, st.size, resolve(h).replace(/^\/+/, '')]);
                process.env.GEX_NODE_LAZY = '1';
              } else {
                files[g] = readFileSync(h);
              }
              mtimes[g] = Math.trunc(st.mtimeMs / 1000);
            } catch {
              // Unreadable, or a name the host rejects. One file is not the
              // run.
            }
          }
        }
      };
      walk(guestRoot.replace(/\/$/, ''), hostRoot.replace(/\/$/, ''));
      // Its lazy files skip GEX_LAZY_DELAY_MS (lazy-fetch.mjs `nodeFetch`).
      if (!dirEager) {
        const roots = (process.env.GEX_DIR_LAZY_ROOTS ?? '').split('\n').filter(Boolean);
        process.env.GEX_DIR_LAZY_ROOTS = [...roots, resolve(hostRoot)].join('\n');
      }
    } else if (av[i] === '--lazy') {
      const spec = av[++i] ?? '';
      const eq = spec.indexOf('=');
      if (eq <= 0) { console.error('--lazy wants <guest>=<host>'); process.exit(2); }
      const host = resolve(spec.slice(eq + 1)).replace(/^\/+/, '');
      lazy.push([spec.slice(0, eq), statSync('/' + host).size, host]);
      process.env.GEX_NODE_LAZY = '1';
    } else if (av[i] === '--extract') {
      const spec = av[++i] ?? '';
      const eq = spec.indexOf('=');
      if (eq <= 0) { console.error('--extract wants <guest>=<host>'); process.exit(2); }
      extract.push([spec.slice(0, eq), spec.slice(eq + 1)]);
    } else if (av[i] === '--tar') {
      const { untar } = await import('../../../runtime/src/host/tar.js');
      inputs.push(av[i + 1] ?? '');
      const buf = readFileSync(av[++i] ?? '');
      const tree = untar(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
      Object.assign(files, tree.files);
      Object.assign(modes, tree.modes ?? {});
      Object.assign(xattrs, tree.xattrs ?? {});
      Object.assign(hard, tree.hard ?? {});
      Object.assign(symlinks, tree.links ?? {});
      dirs.push(...(tree.dirs ?? []));
    } else if (av[i] === '--busybox') {
      const host = av[++i] ?? '';
      files['/bin/busybox'] = readFileSync(host);
      inputs.push(host);
      modes['/bin/busybox'] = 0o755;
      const list = readFileSync(new URL('../../../toolchain/busybox/busybox.applets', import.meta.url), 'utf8');
      for (const name of list.split('\n').filter(Boolean)) {
        for (const dir of ['/bin', '/usr/bin']) hard[`${dir}/${name}`] = '/bin/busybox';
      }
    } else if (av[i] === '--cwd') cwd = av[++i];
    else if (av[i] === '--env') env.push(av[++i] ?? '');
    else if (av[i] === '--strace') strace = true;
    else if (av[i] === '--cgen') cgenMode = 2;
    else if (av[i] === '--cgen-prefer') cgenMode = 1;
    // the page's default: export providers from the dist's gex/cgen, no units
    else if (av[i] === '--providers') { cgenMode = 8; providersRoot = true; }
    else if (av[i] === '--no-jit') noJit = true;
    else if (av[i] === '--aot') aotRun = true;
    else if (av[i] === '--argv0') argv0 = av[++i];
    else break;
  }
  rest.push(...av.slice(i));
}

const [guestPath, elfPath, ...guestArgs] = rest;
if (!guestPath || !elfPath) {
  console.error('usage: run-node.mjs [opts] <guest.wasm> <program.elf> [args...]');
  process.exit(2);
}

// Everything on stdin up front -- the browser host cannot block for more
// later. Nothing on a terminal, so an interactive run does not wait forever.
function readStdin() {
  try {
    return process.stdin.isTTY ? null : readFileSync(0);
  } catch {
    return null;
  }
}

// The same file the page fetches -- `hosts/browser/build.sh` installs it here,
// so the harness tests what ships rather than a separately-built copy.
//
// `GEX_SHARED=1` picks the shared-memory pair instead: a memory import's
// `shared` flag is part of its type, so the shim, seed, kernel and every
// closure module must be the shared ones together. That is the configuration
// the page ships and the one a fork breaks in.
const SHARED = !!process.env.GEX_SHARED || SINGLE;
const PUB = process.env.GEX_WEB_DIR
  ? new URL(`file://${process.env.GEX_WEB_DIR.replace(/\/?$/, '/')}`)
  : new URL('../../../runtime/files/out/gex/', import.meta.url);
const shimWasm = readFileSync(
  new URL(
    SHARED ? `gex_browser${SHIM_INFIX}.shared.wasm` : `gex_browser${ARCH_INFIX}.wasm`,
    PUB,
  ),
);

// The global kernel: the process table, filesystem and pipes every process
// shares, in a module every Worker instantiates against one shared memory.
// Optional -- a single-process run needs none of it, but a program that forks
// gets as far as the fork and no further without it.
let kernel = null;
let kernelWasmBytes = null;
try {
  const path = new URL(
    SHARED ? `gex_kernel${SHIM_INFIX}.wasm` : `gex_kernel${ARCH_INFIX}.plain.wasm`,
    PUB,
  );
  kernelWasmBytes = readFileSync(path);
  kernel = {
    module: await WebAssembly.compile(kernelWasmBytes),
    // Four gigabytes, all a wasm32 memory can be. The rootfs lives here (the
    // filesystem belongs to the kernel), so this ceiling is the largest rootfs
    // a run can have -- at one gigabyte a full Debian arm64 image did not
    // fit. `maximum` reserves address space, not pages, so raising it is free.
    // GEX_KERNEL_MAX_MIB (a test-only switch): a smaller
    // ceiling, so the kernel's memory runs out the way an engine's does.
    memory: new WebAssembly.Memory({ initial: 2048, maximum: process.env.GEX_KERNEL_MAX_MIB ? Math.max(2048, Math.min(65536, Number(process.env.GEX_KERNEL_MAX_MIB) * 16)) : 65536, shared: true }),
    // Made once for every Worker (lazy-fetch.mjs `spareMemories`).
    spare: spareMemories(),
  };
} catch {
  // Not built. `hosts/kernel/build.sh` makes it; a run that never forks will
  // not notice, and one that does will say so when it tries.
}

// Everything past here is the host -- `host.mjs`, the same file the page uses,
// with a Node `Worker` in place of a Web one. Pid 1 runs in a Worker, not on
// the main thread: `k_park` is `Atomics.wait`, and a guest parking on the main
// thread would stop the loop that starts its children (`bash -c 'echo $(echo
// hi)'` hung this way). No guest is on the thread the host runs on.
const guestWasm = readFileSync(guestPath);
const elf = readFileSync(elfPath);
const args = [argv0 ?? elfPath, ...guestArgs];

/// Read a `.pins` manifest into `{ path: { base, span } }`.
///
/// The same file `gexc run --pin` takes, and the same format the closure
/// build writes: a hex base, a space, a guest path.
function readPins() {
  const path = process.env.GEX_PINS;
  if (!path) return undefined;
  const out = {};
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    // `base span path`: the span stops the placer handing out an address
    // inside a pinned object.
    const f = line.split(' ');
    if (f.length < 3) continue;
    const base = Number(f[0]);
    const span = Number(f[1]);
    if (!Number.isFinite(base) || base <= 0) continue;
    out[f.slice(2).join(' ').trim()] = { base, span: Number.isFinite(span) ? span : 0 };
  }
  return out;
}

/// Every library module of a closure build, in build order (the order `gexc`
/// allocated slots in; the modules themselves are independent).
function readClosure() {
  const stem = process.env.GEX_CLOSURE;
  if (!stem) return undefined;
  const dir = dirname(stem);
  const base = basename(stem);
  const names = readdirSync(dir)
    // Not the image module itself: that is the guest, not a library.
    .filter((n) => n.startsWith(base + '.') && n.endsWith('.wasm') && n !== base + '.wasm')
    .sort();
  return names.map((n) => readFileSync(join(dir, n)));
}

// With GEX_MEM64, the 32-bit memory's runtime too, for a process whose
// program cannot run in a 64-bit one (host.mjs `#other`: a wasm32 module,
// such as 64-bit Wine's wineserver, or a 32-bit ELF). Optional, as the kernel.
let other = null;
if (MEM64 && SHARED && kernel) {
  try {
    other = {
      shim: readFileSync(new URL(`gex_browser${ARCH_INFIX}.shared.wasm`, PUB)),
      guest: readFileSync(new URL(`seed${ARCH_INFIX}.shared.wasm`, PUB)),
      // the one kernel module serves both flavours (gex-kmem)
      kernel: kernel.module,
    };
  } catch {
    // Not built: such a process says so when it starts.
  }
} else if (SHARED && !SINGLE && kernel && ARCH_INFIX) {
  // Without it, the 64-bit memory's runtime, for a program an exec asks one
  // for (GEX_MEM64=1 in the exec's environment, or the
  // image's user.gex.mem64 record). Read only then.
  other = async () => ({
    shim: readFileSync(new URL(`gex_browser${ARCH_INFIX}.m64.shared.wasm`, PUB)),
    guest: readFileSync(new URL(`seed${ARCH_INFIX}.m64.shared.wasm`, PUB)),
    kernel: kernel.module,
  });
}

// GEX_SNAP_OUT=DIR GEX_SNAP_AT=TEXT: once the guest's output has said TEXT,
// a session snapshot (`ProcessHost.snapshot`) into DIR, after
// GEX_SNAP_DELAY_MS (200); the run then ends (status 0), or goes on with
// GEX_SNAP_RESUME=1. Sending SIGUSR2 to the main Node process when
// GEX_SNAP_OUT is set (and GEX_SNAP_IN is not) triggers a snapshot on demand
// (no-op when run-node.mjs itself runs inside a Worker). GEX_SNAP_IN=DIR: the
// run is DIR's snapshot, restored (`ProcessHost.restore`), in place of the
// program. A refused snapshot ends the run with status 3, as does asking a
// restored run for one (both set).
const SNAP_OUT = process.env.GEX_SNAP_OUT, SNAP_AT = process.env.GEX_SNAP_AT, SNAP_IN = process.env.GEX_SNAP_IN;
const SNAP_AFTER_MS = process.env.GEX_SNAP_AFTER_MS !== undefined && process.env.GEX_SNAP_AFTER_MS !== ''
  ? Number(process.env.GEX_SNAP_AFTER_MS)
  : null;
let snapSeen = '', snapInFlight = false, snapAutoDone = false, snapCompleted = false, snapAfterTimer = null;
function runSnapTake() {
  const resume = process.env.GEX_SNAP_RESUME === '1';
  snapInFlight = true;
  snapTake().catch((e) => {
    process.stderr.write(`[gex] snapshot failed${resume ? ' (resuming)' : ''}: ${e?.stack ?? e}\n`);
    if (!resume) process.exit(3);
  }).finally(() => {
    snapInFlight = false;
  });
}
function triggerSnap(fromSignal = false) {
  const resume = process.env.GEX_SNAP_RESUME === '1';
  if (!SNAP_OUT) return;
  if (snapInFlight) {
    if (fromSignal) process.stderr.write('[gex] snapshot: SIGUSR2 ignored (snapshot already in flight)\n');
    return;
  }
  if (!fromSignal && snapAutoDone) return;
  if (!resume && snapCompleted) return;
  if (!fromSignal) {
    snapAutoDone = true;
    if (snapAfterTimer) {
      clearTimeout(snapAfterTimer);
      snapAfterTimer = null;
    }
  }
  runSnapTake();
}
function snapWatch(text) {
  if (!SNAP_OUT || !SNAP_AT) return;
  snapSeen = (snapSeen + text).slice(-4096);
  if (snapAutoDone || snapInFlight) return;
  if (!snapSeen.includes(SNAP_AT)) return;
  snapAutoDone = true;
  snapInFlight = true;
  setTimeout(runSnapTake, Number(process.env.GEX_SNAP_DELAY_MS ?? 200));
}
const snapCpFilter = (src) => {
  try {
    const st = lstatSync(src);
    return st.isDirectory() || st.isFile() || st.isSymbolicLink();
  } catch {
    return false;
  }
};
function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return e?.code === 'EPERM'; }
}
function resolveSnapPath(raw) {
  const abs = resolve(raw);
  try { return realpathSync(abs); } catch { return abs; }
}
function sweepStaleSnapDirs(targetDir) {
  const parent = dirname(targetDir);
  const base = basename(targetDir);
  if (!existsSync(parent)) return;
  let entries;
  try { entries = readdirSync(parent); } catch { return; }
  // Recover interrupted swap: target missing while a `.prev.<pid>.<ts>` sibling exists.
  if (!existsSync(targetDir)) {
    const prevs = entries
      .filter((e) => e.startsWith(`${base}.prev.`))
      .sort()
      .reverse();
    for (const p of prevs) {
      const m = p.match(/\.prev\.(\d+)\.\d+$/);
      if (m && pidAlive(Number(m[1]))) continue;
      const prevPath = join(parent, p);
      if (existsSync(join(prevPath, 'meta.json'))) {
        try {
          renameSync(prevPath, targetDir);
          process.stderr.write(`[gex] snapshot: recovered ${targetDir} from interrupted swap ${p}\n`);
          break;
        } catch {}
      }
    }
  }
  for (const e of entries) {
    const m = e.match(/\.(staging|prev)\.(\d+)\.\d+$/);
    if (!m || !e.startsWith(`${base}.`)) continue;
    if (pidAlive(Number(m[2]))) continue;
    try { rmSync(join(parent, e), { recursive: true, force: true }); } catch {}
  }
}
async function snapTake() {
  const resume = process.env.GEX_SNAP_RESUME === '1';
  const targetDir = resolveSnapPath(SNAP_OUT);
  sweepStaleSnapDirs(targetDir);
  const stageDir = `${targetDir}.staging.${process.pid}.${Date.now()}`;
  let gfxBytes = 0, pfHandles = 0, bindCount = 0, vportCount = 0;
  let streamedBytes = 0, byRef = 0, writeMs = 0, dirPrepared = false, swapped = false;
  const prepareDir = () => {
    if (dirPrepared) return;
    dirPrepared = true;
    mkdirSync(dirname(targetDir), { recursive: true });
    rmSync(stageDir, { recursive: true, force: true });
    mkdirSync(stageDir, { recursive: true });
  };
  let r;
  try {
    r = await host.snapshot({
      timeout: Number(process.env.GEX_SNAP_TIMEOUT_MS ?? 10000),
      resume,
      sources: await snapSourcesMake(),
      stream: {
        onKernel(buffer, length, spans, refs, sources, zeroRanges) {
          prepareDir();
          const w0 = performance.now();
          streamedBytes += snapWriteBuffer(join(stageDir, 'kernel'), buffer, length, spans, zeroRanges);
          writeFileSync(join(stageDir, 'kernel.refs.json'), JSON.stringify({ refs, sources }));
          byRef = refs.reduce((n, x) => n + x[1], 0);
          writeMs += performance.now() - w0;
        },
        onMemory(pid, buffer, length, spans) {
          prepareDir();
          const w0 = performance.now();
          streamedBytes += snapWriteBuffer(join(stageDir, `mem-${pid}`), buffer, length, spans, null);
          writeMs += performance.now() - w0;
        },
        onEvictedMemory(pid, img) {
          prepareDir();
          const w0 = performance.now();
          streamedBytes += snapWriteRuns(join(stageDir, `mem-${pid}`), img.length, img.runs);
          writeMs += performance.now() - w0;
        },
        onStore(pid, sab, used) {
          prepareDir();
          const w0 = performance.now();
          streamedBytes += snapWriteRaw(join(stageDir, `store-${pid}.bin`), sab, used);
          writeMs += performance.now() - w0;
        },
      },
      onParked: async () => {
        prepareDir();
        if (gfxstreamChannel && glAddon?.gfxstreamSnapshot) {
          await waitGfxstreamIdle(gfxstreamChannel, Number(process.env.GEX_SNAP_TIMEOUT_MS ?? 10000));
        }
        if (glAddon?.gfxstreamSnapshot) {
          gfxBytes = Number(glAddon.gfxstreamSnapshot(join(stageDir, 'gfxstream.bin')));
        }
        if (pageFsHost) {
          const snapHandles = pageFsHost.snapshotHandles();
          pfHandles = snapHandles.handles.length;
          const savedBinds = [];
          if (process.env.GEX_SNAP_NO_BIND !== '1') {
            for (let i = 0; i < bindDirs.length; i++) {
              const [gpath, hdir] = bindDirs[i];
              const dst = join(stageDir, 'bind', String(i));
              rmSync(dst, { recursive: true, force: true });
              mkdirSync(dst, { recursive: true });
              if (existsSync(hdir)) {
                cpSync(hdir, dst, { recursive: true, force: true, verbatimSymlinks: true, filter: snapCpFilter });
              }
              savedBinds.push({ idx: i, gpath });
              bindCount++;
            }
          }
          writeFileSync(join(stageDir, 'pagefs.json'), JSON.stringify({
            mounts: pageFsMounts,
            bindDirs: savedBinds,
            handles: snapHandles,
          }));
        }
        const vpOut = join(stageDir, 'vports.json');
        if (vportServer) {
          const vp = vportServer.snapshot();
          vportCount = vp.open.length;
          writeFileSync(vpOut, JSON.stringify(vp));
        } else {
          rmSync(vpOut, { force: true });
        }
      },
    });
    if (!r.refused) {
      const tMeta = performance.now();
      prepareDir();
      writeFileSync(join(stageDir, 'meta.json'), JSON.stringify(r.meta, (k, v) => (typeof v === 'bigint' ? `${v}n` : v)));
      writeMs += performance.now() - tMeta;
      const prevDir = `${targetDir}.prev.${process.pid}.${Date.now()}`;
      let movedPrev = false;
      if (existsSync(targetDir)) {
        renameSync(targetDir, prevDir);
        movedPrev = true;
      }
      try {
        renameSync(stageDir, targetDir);
        swapped = true;
      } catch (err) {
        if (movedPrev) {
          try { renameSync(prevDir, targetDir); } catch {}
        }
        throw err;
      }
      if (movedPrev) {
        rmSync(prevDir, { recursive: true, force: true });
      }
    }
  } finally {
    if (!swapped && dirPrepared) {
      try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
    }
  }
  if (r.refused) {
    process.stderr.write(`[gex] snapshot refused after ${r.stopMs.toFixed(1)} ms${resume ? ' (resuming)' : ''}: ${r.refused}\n`);
    if (!resume) process.exit(3);
    return;
  }
  const scanMs = Math.max(0, r.copyMs - writeMs);
  snapCompleted = true;
  const bytes = streamedBytes + gfxBytes;
  process.stderr.write(`[gex] snapshot: ${r.meta.threads.length} threads of ${r.procCount} processes, `
    + `stop ${r.stopMs.toFixed(1)} ms, copy ${scanMs.toFixed(1)} ms, write ${writeMs.toFixed(1)} ms, ${(bytes / 1048576).toFixed(1)} MiB`
    + ` (and ${(byRef / 1048576).toFixed(1)} MiB of the kernel's by reference`
    + `${gfxBytes ? `, gfxstream ${(gfxBytes / 1048576).toFixed(1)} MiB` : ''}`
    + `${pfHandles || bindCount ? `, pagefs ${pfHandles} handles / ${bindCount} bind dirs` : ''}`
    + `${vportCount ? `, vports ${vportCount}` : ''})\n`);
  if (!resume) process.exit(0);
}
// A memory as the snapshot holds it (its nonzero runs): NAME.bin the runs'
// bytes one after another, NAME.map `{ length, runs: [[offset, length]] }`.
// Chunked at 64 MiB so single runs above 2 GiB stay under Node's syscall cap.
const SNAP_IO_CHUNK = 64 << 20;
const SNAP_ZEROS = new Uint8Array(4096);
function writeDirect(fd, buffer, offset, len) {
  let written = 0;
  while (written < len) {
    const chunk = Math.min(len - written, SNAP_IO_CHUNK);
    const view = new Uint8Array(buffer, offset + written, chunk);
    let pos = 0;
    while (pos < chunk) {
      const n = writeSync(fd, view, pos, chunk - pos);
      if (n <= 0) throw new Error(`snapshot: short write at offset ${offset + written + pos}`);
      pos += n;
    }
    written += chunk;
  }
  return written;
}
function writeZeros(fd, len) {
  let rem = len;
  while (rem > 0) {
    const chunk = Math.min(rem, SNAP_ZEROS.length);
    let pos = 0;
    while (pos < chunk) {
      const n = writeSync(fd, SNAP_ZEROS, pos, chunk - pos);
      if (n <= 0) throw new Error('snapshot: short zero write');
      pos += n;
    }
    rem -= chunk;
  }
  return len;
}
function snapWriteRaw(filePath, buffer, len) {
  const fd = openSync(filePath, 'w');
  try {
    return writeDirect(fd, buffer, 0, len);
  } finally {
    closeSync(fd);
  }
}
function snapWriteRuns(name, length, runs) {
  const fd = openSync(`${name}.bin`, 'w');
  let n = 0;
  try {
    for (const [, bytes] of runs) {
      if (bytes.byteLength) {
        writeDirect(fd, bytes.buffer, bytes.byteOffset, bytes.byteLength);
        n += bytes.byteLength;
      }
    }
  } finally {
    closeSync(fd);
  }
  writeFileSync(`${name}.map`, JSON.stringify({
    length: Number(length),
    runs: runs.map(([at, bytes]) => [Number(at), bytes.byteLength]),
  }));
  return n;
}
function snapWriteBuffer(name, buffer, length, spans, zeroRanges) {
  const fd = openSync(`${name}.bin`, 'w');
  let n = 0;
  try {
    for (const [at, len] of spans) {
      if (zeroRanges?.length) {
        let cur = at;
        const runEnd = at + len;
        for (const [zAt, zLen] of zeroRanges) {
          const zEnd = zAt + zLen;
          if (zEnd <= cur || zAt >= runEnd) continue;
          const ovStart = Math.max(cur, zAt);
          const ovEnd = Math.min(runEnd, zEnd);
          if (ovStart > cur) writeDirect(fd, buffer, cur, ovStart - cur);
          writeZeros(fd, ovEnd - ovStart);
          cur = ovEnd;
        }
        if (cur < runEnd) writeDirect(fd, buffer, cur, runEnd - cur);
      } else {
        writeDirect(fd, buffer, at, len);
      }
      n += len;
    }
  } finally {
    closeSync(fd);
  }
  writeFileSync(`${name}.map`, JSON.stringify({
    length: Number(length),
    runs: spans.map(([at, len]) => [Number(at), len]),
  }));
  return n;
}
function snapMemLazy(name) {
  const map = JSON.parse(readFileSync(`${name}.map`, 'utf8'));
  const length = Number(map.length);
  const expectedBytes = map.runs.reduce((sum, [, rawLen]) => sum + Number(rawLen), 0);
  const actualBytes = statSync(`${name}.bin`).size;
  if (actualBytes !== expectedBytes) {
    throw new Error(`snapshot: ${name}.bin size mismatch (got ${actualBytes} bytes, expected ${expectedBytes})`);
  }
  return {
    length,
    fillInto(memory, sources = null) {
      const fd = openSync(`${name}.bin`, 'r');
      try {
        let off = 0;
        for (const [rawAt, rawLen] of map.runs) {
          const at = Number(rawAt);
          const len = Number(rawLen);
          for (let got = 0; got < len;) {
            const chunk = Math.min(len - got, SNAP_IO_CHUNK);
            const view = new Uint8Array(memory.buffer, at + got, chunk);
            const n = readSync(fd, view, 0, chunk, off + got);
            if (n <= 0) throw new Error(`snapshot: truncated ${name}.bin at offset ${off + got} (expected ${len - got} more bytes)`);
            got += n;
          }
          off += len;
        }
      } finally {
        closeSync(fd);
      }
      for (const [rawAt, rawLen, si, rawOff] of this.refs ?? []) {
        const at = Number(rawAt), len = Number(rawLen), off = Number(rawOff);
        const [kind, srcName] = this.sources[si];
        const b = sources?.read(kind, srcName, off, len);
        if (!b || b.length !== len) throw new Error(`restore: ${srcName} has no ${len} bytes at ${off} (the snapshot's source)`);
        new Uint8Array(memory.buffer, at, len).set(b);
      }
    },
  };
}
function snapStoreLazy(filePath) {
  const length = statSync(filePath).size;
  return {
    length,
    fillInto(moduleStore) {
      const fd = openSync(filePath, 'r');
      try {
        for (let got = 0; got < length;) {
          const chunk = Math.min(length - got, SNAP_IO_CHUNK);
          const view = new Uint8Array(moduleStore, got, chunk);
          const n = readSync(fd, view, 0, chunk, got);
          if (n <= 0) throw new Error(`snapshot: truncated ${filePath} at offset ${got} (expected ${length - got} more bytes)`);
          got += n;
        }
      } finally {
        closeSync(fd);
      }
    },
  };
}
// What a snapshot's kernel pages may be by reference to (host.mjs
// `snapRefs`): this run's bundled files (kind 0, by guest path) and its lazy
// files (kind 1, by host path), under an identity of all of them made from
// names, sizes and modification times (the host files the bundle came from,
// each bundled file, each lazy one), never their bytes: it is made while
// the session is stopped, and again before a restore.
let snapSources = null;
async function snapSourcesMake() {
  if (snapSources) return snapSources;
  const { createHash } = await import('node:crypto');
  const h = createHash('sha256');
  for (const p of inputs) {
    let st = null;
    try { st = statSync(p); } catch {}
    h.update(`${resolve(p)}\0${st?.size ?? -1}\0${st?.mtimeMs ?? 0}\0`);
  }
  for (const p of Object.keys(files).sort()) h.update(`${p}\0${files[p].length}\0${mtimes[p] ?? 0}\0`);
  for (const [g, size, host] of [...lazy].sort((x, y) => (x[0] < y[0] ? -1 : 1))) {
    let mt = 0;
    try { mt = statSync('/' + host).mtimeMs; } catch {}
    h.update(`${g}\0${size}\0${host}\0${mt}\0`);
  }
  const id = h.digest('hex');
  snapSources = {
    id,
    read(kind, name, off, len) {
      if (kind === 0) {
        const b = files[name];
        return b && off + len <= b.length ? new Uint8Array(b.buffer, b.byteOffset + off, len) : null;
      }
      if (kind !== 1) return null;
      const fd = openSync(name.startsWith('/') ? name : `/${name}`, 'r');
      try {
        const b = new Uint8Array(len);
        return readSync(fd, b, 0, len, off) === len ? b : null;
      } finally { closeSync(fd); }
    },
  };
  return snapSources;
}
function snapRead(dir) {
  const meta = JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8'), (k, v) => (typeof v === 'string' && /^-?\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v));
  const memories = new Map(), stores = new Map();
  for (const f of readdirSync(dir)) {
    const m = /^(mem|store)-(\d+)\.(bin|map)$/.exec(f);
    if (!m) continue;
    if (m[1] === 'mem' && m[3] === 'map') memories.set(Number(m[2]), snapMemLazy(join(dir, `mem-${m[2]}`)));
    if (m[1] === 'store') stores.set(Number(m[2]), snapStoreLazy(join(dir, f)));
  }
  const kernel = snapMemLazy(join(dir, 'kernel'));
  const refsPath = join(dir, 'kernel.refs.json');
  if (existsSync(refsPath)) {
    Object.assign(kernel, JSON.parse(readFileSync(refsPath, 'utf8')));
  }
  return { kernel, memories, stores, meta };
}

// GEX_GL_ADDON=<path> (or GEX_GL_NATIVE=1): serve /dev/gex-gl in-process
// through `gex_node_gl.node` (metalgldrv on macOS, Mesa on Linux).
// Even when GL is off, resolve the addon path if present so Workers can call
// its host page-discard (`memDiscard`) and `mincore` (`memResident`) hooks
// (disabled by `GEX_NO_DISCARD=1`, matching the native host).
const defaultAddonPath = resolve(process.env.CARGO_TARGET_DIR || 'target', 'release/gex_node_gl.node');
const candidateAddonPath = process.env.GEX_GL_ADDON || (existsSync(defaultAddonPath) ? defaultAddonPath : undefined);
const noDiscard = process.env.GEX_NO_DISCARD !== undefined;
const noCow = process.env.GEX_NO_COW !== undefined;
const censusSecs = process.env.GEX_MEM_CENSUS_SECS ? Number(process.env.GEX_MEM_CENSUS_SECS) : 0;
let glAddon = null;
let hostAddon = null;
let glChannel = undefined;
let glServer = null;
let gfxstreamChannel = undefined;
let gfxstreamServer = null;
let gfxDeadReject = null;
const gfxDeadPromise = new Promise((_, reject) => { gfxDeadReject = reject; });
gfxDeadPromise.catch(() => {});
let hostAddonPath = undefined;
if (process.env.GEX_GL_ADDON || process.env.GEX_GL_NATIVE === '1') {
  const addonPath = process.env.GEX_GL_ADDON || defaultAddonPath;
  const mod = { exports: {} };
  process.dlopen(mod, addonPath);
  glAddon = mod.exports;
  hostAddon = glAddon;
  if (typeof glAddon.memPage === 'function' && typeof glAddon.memDiscard === 'function') {
    hostAddonPath = addonPath;
  } else if (!noDiscard) {
    process.stderr.write(`[gex] host addon ${addonPath} lacks memPage/memDiscard exports; rebuild gex-node-gl to enable host page discard\n`);
  }
  glChannel = makeGlChannel();
  glServer = serveGl({
    submit(asMemory, ring, client) {
      return glAddon.glSubmit(new Uint8Array(asMemory.buffer), ring, client);
    },
  }, glChannel);
  gfxstreamChannel = makeGfxstreamChannel();
  if (!SINGLE && process.env.GEX_GFXSTREAM_MAIN !== '1') {
    gfxstreamServer = serveGfxstreamWorker(addonPath, gfxstreamChannel, {
      onDead(err) {
        process.stderr.write(`[gex] fatal: gfxstream worker died: ${err?.stack ?? err}\n`);
        gfxDeadReject(err);
      },
    });
    try {
      await gfxstreamServer.ready;
    } catch (err) {
      process.stderr.write(`gex: gfxstream worker failed to start: ${err?.message ?? err}\n`);
      process.exit(1);
    }
  } else {
    gfxstreamServer = serveGfxstream(glAddon, gfxstreamChannel);
  }
  if (SNAP_OUT && !SNAP_IN && glAddon.gfxstreamRecordStart) {
    const spillDir = dirname(resolveSnapPath(SNAP_OUT));
    mkdirSync(spillDir, { recursive: true });
    try {
      if (process.platform === 'linux' && statfsSync(spillDir).type === 0x01021994) {
        process.stderr.write(`[gex] warning: gfxstream journal spill dir ${spillDir} is on tmpfs; spill pages count toward RAM/cgroup\n`);
      }
    } catch {}
    glAddon.gfxstreamRecordStart(spillDir);
  }
} else {
  if (candidateAddonPath) {
    try {
      const mod = { exports: {} };
      process.dlopen(mod, candidateAddonPath);
      hostAddon = mod.exports;
      if (typeof mod.exports.memPage === 'function' && typeof mod.exports.memDiscard === 'function') {
        hostAddonPath = candidateAddonPath;
      } else if (!noDiscard) {
        process.stderr.write(`[gex] host addon ${candidateAddonPath} lacks memPage/memDiscard exports; rebuild gex-node-gl to enable host page discard\n`);
      }
    } catch (err) {
      if (!noDiscard) {
        process.stderr.write(`[gex] could not load host addon ${candidateAddonPath} for page discard: ${err?.message ?? err}\n`);
      }
    }
  }
  if (process.env.GEX_GL_CHANNEL === '1') {
    glChannel = makeGlChannel();
  }
}

// GEX_EMULATOR_MODEM=<unix-sock> / GEX_EMULATOR_BLUETOOTH=<host:port>: bridge
// virtio-serial ports (`vport0pN`) when `GEX_EMULATOR_HOST=1`.
let vportChannel = undefined;
let vportMask = 0;
let vportServer = null;
if (process.env.GEX_EMULATOR_HOST === '1') {
  const modem = process.env.GEX_EMULATOR_MODEM || undefined;
  const bluetooth = process.env.GEX_EMULATOR_BLUETOOTH || undefined;
  if (modem) vportMask |= VPORT_MODEM;
  if (bluetooth) vportMask |= VPORT_BLUETOOTH;
  if (vportMask) {
    if (SINGLE) {
      process.stderr.write('gex: GEX_EMULATOR_MODEM / GEX_EMULATOR_BLUETOOTH require worker threads (not GEX_SINGLE=1)\n');
      process.exit(2);
    }
    vportChannel = makeVportChannel();
    vportServer = serveVports({ modem, bluetooth }, vportChannel, { createConnection });
  }
}

// --sysroot <hostDir> / --bind-dir <guest>=<host>: serve host directories on
// demand via PageFsHost so large trees (such as an Android 17 system image) and
// writable host bind mounts (/gexlog, /gexdata) work without copying into wasm.
let pageFsHost = null;
const pageFsMounts = [];
let hostKExp = null;
if ((sysroot || bindDirs.length > 0) && kernel) {
  pageFsHost = new PageFsHost(null, { shared: SHARED });
  setPageFs(pageFsHost.control);
  const SKIP_TOP = new Set(['proc', 'dev', 'sys', 'lost+found', '~']);
  const WRITABLE_TOP = new Set(['tmp', 'data', 'cache', 'mnt', 'metadata', 'config', 'debug_ramdisk', 'storage', 'run', 'var']);
  const xattrScratch = new Uint8Array(4096);
  const readHostXattr = (fullPath, name) => {
    if (!glAddon?.fsLgetxattr) return null;
    const n = glAddon.fsLgetxattr(fullPath, name, xattrScratch);
    if (n >= 0) return xattrScratch.slice(0, n);
    return null;
  };
  const isHostRoot = typeof process.getuid === 'function' && process.getuid() === 0;
  const ownerOf = (st, fullPath) => {
    if (fullPath) {
      const b = readHostXattr(fullPath, 'user.gex.owner');
      if (b) {
        const parts = new TextDecoder().decode(b).trim().split(/\s+/);
        if (parts.length >= 2) {
          const u = Number(parts[0]), g = Number(parts[1]);
          if (Number.isInteger(u) && Number.isInteger(g)) return { uid: u, gid: g };
        }
      }
    }
    return isHostRoot ? { uid: st.uid, gid: st.gid } : { uid: 0xffffffff, gid: 0xffffffff };
  };
  const statOf = (st, fullPath = null) => {
    const { uid, gid } = ownerOf(st, fullPath);
    return {
      type: st.isDirectory() ? 'directory' : st.isSymbolicLink() ? 'symlink' : 'file',
      mode: st.mode & 0o7777,
      size: st.size,
      mtimeMs: st.mtimeMs,
      ino: st.ino,
      uid,
      gid,
    };
  };
  const makeNodeDirProvider = (baseDir, rootDir, writable = false, overlays = null) => {
    const linkCache = new Map();
    const baseResolved = resolve(baseDir);
    const jail = resolve(rootDir || baseDir);
    const assertInside = (absPath, root) => {
      const r = resolve(absPath);
      if (r !== root && !r.startsWith(root + '/')) {
        throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
      }
      return r;
    };
    const normRel = (p) => `/${(p || '').replace(/^\/+/, '').replace(/\/+$/, '')}`;
    const toPath = (rel) => {
      const clean = (rel || '/').replace(/^\/+/, '');
      return assertInside(clean ? join(baseResolved, clean) : baseResolved, baseResolved);
    };
    const resolveInside = (rel) => {
      let cur = toPath(rel);
      for (let hops = 0; hops < 40; hops++) {
        cur = assertInside(cur, jail);
        const st = lstatSync(cur);
        if (!st.isSymbolicLink()) return { path: cur, st };
        const target = readlinkSync(cur);
        cur = target.startsWith('/')
          ? assertInside(join(jail, target.replace(/^\/+/, '')), jail)
          : assertInside(resolve(dirname(cur), target), jail);
      }
      throw Object.assign(new Error('ELOOP'), { code: 'ELOOP' });
    };
    const overlayOf = (p) => overlays?.get(normRel(p)) ?? null;
    return {
      lstat(p) {
        const ov = overlayOf(p);
        if (ov) return { type: 'file', mode: ov.mode, size: ov.bytes.length, mtimeMs: ov.mtimeMs, ino: ov.ino, uid: 0, gid: 0 };
        const full = toPath(p);
        return statOf(lstatSync(full), full);
      },
      stat(p) {
        const ov = overlayOf(p);
        if (ov) return { type: 'file', mode: ov.mode, size: ov.bytes.length, mtimeMs: ov.mtimeMs, ino: ov.ino, uid: 0, gid: 0 };
        const res = resolveInside(p);
        return statOf(res.st, res.path);
      },
      getxattr(p, name) {
        if (overlayOf(p)) return null;
        const full = toPath(p);
        // Mirror `hostfs::xattr` on unprivileged hosts (e.g. non-root Linux)
        // where `security.*` / `system.*` xattrs are stored under `user.gex.*`.
        if (name === 'security.selinux') {
          return readHostXattr(full, 'user.gex.selinux') ?? readHostXattr(full, name);
        }
        if (name === 'system.posix_acl_access') {
          return readHostXattr(full, 'user.gex.posix_acl_access');
        }
        if (name === 'system.posix_acl_default') {
          return readHostXattr(full, 'user.gex.posix_acl_default');
        }
        if (
          name === 'user.gex.selinux' ||
          name === 'user.gex.posix_acl_access' ||
          name === 'user.gex.posix_acl_default' ||
          name === 'user.gex.owner' ||
          name === 'user.gex.fileattr' ||
          name === 'user.gex.fsverity'
        ) {
          return null;
        }
        return readHostXattr(full, name);
      },
      readlink(p) {
        if (overlayOf(p)) throw Object.assign(new Error('EINVAL'), { code: 'EINVAL' });
        if (!writable && linkCache.has(p)) {
          const v = linkCache.get(p);
          if (v === null) throw Object.assign(new Error('EINVAL'), { code: 'EINVAL' });
          return v;
        }
        const full = toPath(p);
        const st = lstatSync(full);
        if (!st.isSymbolicLink()) {
          if (!writable) linkCache.set(p, null);
          throw Object.assign(new Error('EINVAL'), { code: 'EINVAL' });
        }
        const t = readlinkSync(full);
        if (!writable) linkCache.set(p, t);
        return t;
      },
      readdir(p) {
        const full = resolveInside(p).path;
        const list = readdirSync(full, { withFileTypes: true }).map((d) => ({
          name: d.name,
          type: d.isDirectory() ? 'directory' : d.isSymbolicLink() ? 'symlink' : 'file',
        }));
        if (overlays) {
          const dir = normRel(p);
          const prefix = dir === '/' ? '/' : `${dir}/`;
          const seen = new Set(list.map((d) => d.name));
          for (const k of overlays.keys()) {
            if (!k.startsWith(prefix)) continue;
            const rest = k.slice(prefix.length);
            const name = rest.includes('/') ? rest.slice(0, rest.indexOf('/')) : rest;
            if (name && !seen.has(name)) {
              seen.add(name);
              list.push({ name, type: rest.includes('/') ? 'directory' : 'file' });
            }
          }
        }
        return list;
      },
      open(p, opts) {
        const ov = overlayOf(p);
        if (ov) {
          if (opts?.create && opts?.exclusive) {
            throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' });
          }
          if (opts?.write || opts?.truncate || opts?.append) {
            throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
          }
          return { bytes: ov.bytes };
        }
        const wantWrite = !!(opts?.write || opts?.truncate || opts?.append);
        if (!writable) {
          let real;
          try {
            real = resolveInside(p).path;
          } catch (e) {
            if (opts?.create && e?.code === 'ENOENT') {
              // Missing parent is ENOENT; missing leaf in existing parent is EROFS.
              try {
                lstatSync(dirname(toPath(p)));
              } catch {
                throw e;
              }
              throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
            }
            throw e;
          }
          if (opts?.create && opts?.exclusive) {
            throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' });
          }
          if (wantWrite) {
            throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
          }
          return { fd: openSync(real, 'r') };
        }
        let f = opts?.write ? (opts?.read ? fsc.O_RDWR : fsc.O_WRONLY) : fsc.O_RDONLY;
        if (opts?.create) f |= fsc.O_CREAT;
        if (opts?.exclusive) f |= fsc.O_EXCL;
        if (opts?.truncate) f |= fsc.O_TRUNC;
        if (opts?.append) f |= fsc.O_APPEND;
        return { fd: openSync(toPath(p), f, opts?.mode ?? 0o644) };
      },
      read(h, off, len) {
        if (h.bytes) {
          return off >= h.bytes.length ? new Uint8Array(0) : h.bytes.subarray(off, Math.min(h.bytes.length, off + len));
        }
        const buf = Buffer.allocUnsafe(len);
        const n = readSync(h.fd, buf, 0, len, off);
        return buf.subarray(0, n);
      },
      write(h, off, data) {
        if (!writable || h.bytes) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        return writeSync(h.fd, data, 0, data.length, off);
      },
      close(h) {
        if (!h.bytes) closeSync(h.fd);
      },
      mkdir(p, mode) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        mkdirSync(toPath(p), { mode });
      },
      unlink(p) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        unlinkSync(toPath(p));
      },
      rmdir(p) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        rmdirSync(toPath(p));
      },
      rename(a, b) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        renameSync(toPath(a), toPath(b));
      },
      truncate(p, len, h) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        if (h && !h.bytes) ftruncateSync(h.fd, len);
        else truncateSync(toPath(p), len);
      },
      chmod(p, mode) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        chmodSync(toPath(p), mode);
      },
      utimes(p, mt) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        utimesSync(toPath(p), mt, mt);
      },
      symlink(target, p) {
        if (!writable) throw Object.assign(new Error('EROFS'), { code: 'EROFS' });
        symlinkSync(target, toPath(p));
      },
    };
  };
  let nextOverlayIno = 0x70000000;
  if (sysroot) {
    for (const name of readdirSync(sysroot)) {
      if (SKIP_TOP.has(name)) continue;
      const full = join(sysroot, name);
      let st;
      try { st = lstatSync(full); } catch { continue; }
      const gpath = `/${name}`;
      if (st.isSymbolicLink()) {
        if (!(gpath in symlinks)) symlinks[gpath] = readlinkSync(full);
      } else if (st.isDirectory()) {
        if (WRITABLE_TOP.has(name)) {
          dirs.push(gpath);
        } else {
          // Move any `--file` entries that fall inside this read-only partition
          // into its overlay map so `--bind fstab.gex=/vendor/etc/fstab.ranchu`
          // overrides the host sysroot file cleanly.
          const prefix = `${gpath}/`;
          let overlays = null;
          for (const gp of Object.keys(files)) {
            if (gp.startsWith(prefix)) {
              overlays ??= new Map();
              const rel = gp.slice(gpath.length);
              overlays.set(rel, {
                bytes: files[gp],
                mode: modes[gp] ?? 0o644,
                mtimeMs: (mtimes[gp] ?? 0) * 1000,
                ino: nextOverlayIno++,
              });
              delete files[gp];
            }
          }
          const id = pageFsHost.add(makeNodeDirProvider(full, sysroot, false, overlays));
          pageFsMounts.push([gpath, id, true]);
        }
      } else if (st.isFile()) {
        if (!(gpath in files)) {
          try {
            if (st.size >= DIR_LAZY_MIN && !dirEager) {
              accessSync(full, fsc.R_OK);
              lazy.push([gpath, st.size, full.replace(/^\/+/, '')]);
              process.env.GEX_NODE_LAZY = '1';
            } else {
              files[gpath] = readFileSync(full);
            }
            mtimes[gpath] = Math.trunc(st.mtimeMs / 1000);
            modes[gpath] = st.mode & 0o7777;
          } catch {}
        }
      }
    }
    // Ensure writable /data/local/tmp exists and carry any small fixtures there
    // (e.g. hello.jar placed by tests/android/oracle/art.sh).
    dirs.push('/data/local', '/data/local/tmp');
    const localTmp = join(sysroot, 'data/local/tmp');
    try {
      for (const f of readdirSync(localTmp)) {
        const full = join(localTmp, f);
        const st = lstatSync(full);
        if (st.isFile() && st.size < (4 << 20)) {
          const gp = `/data/local/tmp/${f}`;
          if (!(gp in files)) {
            files[gp] = readFileSync(full);
            mtimes[gp] = Math.trunc(st.mtimeMs / 1000);
            modes[gp] = st.mode & 0o7777;
          }
        }
      }
    } catch {}
  }
  for (const [gpath, hdir] of bindDirs) {
    const id = pageFsHost.add(makeNodeDirProvider(hdir, null, true, null));
    pageFsMounts.push([gpath, id, false]);
  }
  // Mount each pagefs directory into the global kernel before pid 1 starts.
  const scratch = new WebAssembly.Memory(MEM64
    ? { address: 'i64', initial: 1n, maximum: 1n, shared: SHARED }
    : { initial: 1, maximum: 1, shared: SHARED });
  const kInst = new WebAssembly.Instance(kernel.module, {
    env: {
      memory: kernel.memory,
      ...processMemories(scratch, MEM64, kernel.spare),
      lazy_fetch: lazyFetch(kernel.memory),
      block_io: blockIo(kernel.memory),
      page_fs: pageFs(kernel.memory),
    },
  });
  const kExp = kInst.exports;
  hostKExp = kExp;
  kernelThread(kExp, helperStackTop(kExp, 'hostFwd'));
  const enc = new TextEncoder();
  const sptr = MEM64 ? 0n : 0;
  for (const [gpath, id, ro] of pageFsMounts) {
    const b = enc.encode(gpath);
    new Uint8Array(scratch.buffer, 0, b.length).set(b);
    if (ro && kExp.k_pagefs_mount_ro) kExp.k_pagefs_mount_ro(sptr, b.length, id);
    else kExp.k_pagefs_mount(sptr, b.length, id);
  }
}
if (!hostKExp && kernel && process.env.GEX_XCACHE_CHECKPOINT === '1' && process.env.GEX_XCACHE) {
  const scratch = new WebAssembly.Memory(MEM64
    ? { address: 'i64', initial: 1n, maximum: 1n, shared: SHARED }
    : { initial: 1, maximum: 1, shared: SHARED });
  const kInst = new WebAssembly.Instance(kernel.module, {
    env: {
      memory: kernel.memory,
      ...processMemories(scratch, MEM64, kernel.spare),
      lazy_fetch: lazyFetch(kernel.memory),
      block_io: blockIo(kernel.memory),
      page_fs: pageFs(kernel.memory),
    },
  });
  hostKExp = kInst.exports;
  kernelThread(hostKExp, helperStackTop(hostKExp, 'hostFwd'));
}

const workerOptions = (() => {
  const opts = {};
  // GEX_CPU_PROF=<dir>: write a V8 CPU profile per Worker, to see where the
  // guest's time actually goes (which translated library functions, JS
  // overhead, GC). Off by default -- it slows the run and writes a file each.
  if (process.env.GEX_CPU_PROF) {
    opts.execArgv = ['--cpu-prof', '--cpu-prof-dir', process.env.GEX_CPU_PROF, '--cpu-prof-interval', '2000'];
  }
  const limits = {};
  // GEX_WORKER_YOUNG_MB=<n>: cap each Worker's V8 young generation in MiB
  // (default 4; 0 = Node default). Node's default 16-32 MiB semi-space per
  // Worker costs 8-16 GiB of RSS across 500+ Android guest threads.
  const youngRaw = process.env.GEX_WORKER_YOUNG_MB;
  const parsedYoung = youngRaw === undefined || youngRaw === '' ? 4 : Number(youngRaw);
  const youngMb = Number.isFinite(parsedYoung) && parsedYoung >= 0 ? parsedYoung : 4;
  if (youngMb > 0) {
    limits.maxYoungGenerationSizeMb = youngMb;
  }
  // GEX_WORKER_STACK_MB=<n>: each Worker's stack, in MiB (Node's default
  // is larger than a browser's), to see code that runs out of it here.
  if (process.env.GEX_WORKER_STACK_MB) {
    const stackMb = Number(process.env.GEX_WORKER_STACK_MB);
    if (Number.isFinite(stackMb) && stackMb > 0) {
      limits.stackSizeMb = stackMb;
    }
  }
  if (Object.keys(limits).length > 0) {
    opts.resourceLimits = limits;
  }
  return Object.keys(opts).length > 0 ? opts : undefined;
})();

const resolvedXcacheName = (() => {
  const raw = process.env.GEX_XCACHE;
  if (!raw) return undefined;
  if (process.env.GEX_XCACHE_CHECKPOINT === '1' && process.env.GEX_XCACHE_RAW !== '1') {
    const sw = [
      `m64=${MEM64 ? 1 : 0}`,
      `big64=${process.env.GEX_BIG64 === '1' ? 1 : 0}`,
      `fjit=${process.env.GEX_FJIT || 0}`,
      `ng=${process.env.GEX_NULL_GUARD || 0}`,
      `dense=${process.env.GEX_DENSE === '0' ? 0 : 1}`,
      `cgen=${cgenMode}`,
      `elfu=${process.env.GEX_ELF_UNITS || ''}`,
      `cgenc=${process.env.GEX_CGEN_CACHE || ''}`,
    ].join(':');
    return xcCacheName({
      prefix: `${raw}-`,
      manifestEtag: sysroot || '',
      kernelBytes: kernelWasmBytes,
      shimBytes: shimWasm,
      seedBytes: guestWasm,
      switches: sw,
    });
  }
  return raw;
})();

const host = new ProcessHost({
  makeWorker: SINGLE ? () => new FiberWorker() : () => new Worker(new URL('./worker.mjs', import.meta.url), workerOptions),
  shim: shimWasm,
  guest: guestWasm,
  kernel,
  other,
  // Merged into every process's start message, because on a real machine
  // every process gets the same of all of this.
  extra: {
    // Function-tier units (--cgen): where their files are, for every Worker.
    cgen: cgenMode
      ? { mode: cgenMode | (process.env.GEX_CGEN_UNGUARDED === '1' ? 4 : 0), root: providersRoot ? new URL('cgen', PUB).pathname : process.env.GEX_CGEN_CACHE ?? join(process.env.HOME ?? '', '.cache/gex/cgen') }
      : undefined,
    // --no-jit: nothing is translated at run time, in any Worker.
    jit: noJit ? false : undefined,
    // --aot (implied by --no-jit): an ejected project's run, translation
    // allowed or not (its training run).
    aot: noJit || aotRun ? true : undefined,
    // Bytes, not a string: a command line is a pipe, and `gzip -c` writes a
    // deflate stream that a UTF-8 round trip would fill with U+FFFD.
    rawOutput: true,
    // The switches run-node.mjs takes from the environment, as the page from its
    // URL (options.mjs).
    ...envOptions(process.env, 'extra'),
    // Which memory every process gets; must match the artefacts chosen above.
    shared: SHARED,
    // GEX_CLOSURE names the stem a closure build wrote; each
    // `<stem>.NN.<name>.wasm` is one prebuilt library. In `extra` so a forked
    // child gets it too: a child's own dispatch tables start empty, so it must
    // instantiate the modules itself.
    closure: readClosure(),
    // GEX_NETWORK gives the guest a network of real TCP sockets. Inherited:
    // apt fetches in a forked helper, so the one process needing a network was
    // the only one without one when this was not carried.
    network: !!(process.env.GEX_NETWORK || process.env.GEX_PAGE_HOSTS),
    tcp: !!process.env.GEX_NETWORK,
    // GEX_PAGE_HOSTS=name=DIR_OR_URL,...: hosts answered from those files
    // (page-host.mjs), as a page's `pageHosts`; with no GEX_NETWORK, the
    // guest reaches only these.
    pageHosts: pageHostsFromEnv(process.env.GEX_PAGE_HOSTS),
    // GEX_WL_STUB: run the shim's gex-wayland compositor with a headless present
    // (no canvas), so a native-wayland guest connects and inits under node --
    // for reproducing the browser-only native-wayland thread deadlock with node
    // tooling. Every process gets it (gtk3-demo is a forked child of the shell).
    wlStub: !!process.env.GEX_WL_STUB,
    // GEX_WL_TRACE: narrate the wayland protocol (the wasm shim has no env, so
    // the host flips the switch via gex_set_wl_trace in the worker).
    wlTrace: process.env.GEX_WL_TRACE ? 1 : undefined,
    // GEX_DENSE=0: classic per-slot dispatch tables (gex_emit::dense off).
    dense: process.env.GEX_DENSE === '0' ? false : process.env.GEX_DENSE === '2' ? 2 : undefined,
    mem64: MEM64,
    // Native addon path for host page discard (`memDiscard`) and `mincore`
    // resident accounting (`memResident`); `GEX_NO_DISCARD` (any value,
    // matching the native host) disables only page discard.
    hostAddon: hostAddonPath,
    noDiscard: noDiscard || undefined,
    noCow: noCow || undefined,
    census: censusSecs > 0 || undefined,
    // GEX_GL_CHANNEL=1: every process gets a GL ring; GEX_GL_ADDON / GEX_GL_NATIVE=1
    // serves it on the host GPU (metalgldrv on macOS, Mesa on Linux).
    glChannel,
    gfxstreamChannel,
    vportChannel,
    vportMask: vportMask || undefined,
    pageFs: pageFsHost?.control,
    bootconfig: bootconfig || undefined,
    emulatorHost: process.env.GEX_EMULATOR_HOST === '1' || undefined,
    // GEX_TEST_BREAK_STACK_GUARD=1: each Worker's shim stack guard broken at
    // its start (a test-only switch).
    testBreakStackGuard: process.env.GEX_TEST_BREAK_STACK_GUARD === '1' || undefined,
    // GEX_TEST_UD2_ENTRY=1: 64-bit Wine's every system and Unix call by the
    // fault hook's route, none by the direct entry (a test-only switch).
    testUd2Entry: process.env.GEX_TEST_UD2_ENTRY === '1' || undefined,
    inPlace: process.env.GEX_IN_PLACE === '0' ? 0 : undefined,
    excTrace: !!process.env.GEX_EXC_TRACE,
    // GEX_DISCOVER_SKIP=bits: edges discovery does not follow (1 call returns,
    // 2 folded call targets, 4 successors).
    discoverSkip: process.env.GEX_DISCOVER_SKIP ? Number(process.env.GEX_DISCOVER_SKIP) : undefined,
    // Compiled translation units shared by every process, unless GEX_UNIT_CACHE=0.
    unitCache: process.env.GEX_UNIT_CACHE === '0' ? undefined : 1,
    // GEX_SHARE_TRACE=1: how compiled modules are shared, host side too.
    shareTrace: process.env.GEX_SHARE_TRACE ? 1 : undefined,
    // GEX_LOG=1: gex's debug output (log.mjs); Workers see the environment too.
    log: process.env.GEX_LOG || undefined,
    // GEX_FJIT=1: the function JIT (gexc run --fjit's browser half), at each
    // first miss; GEX_FJIT=hot (hotsync): driven by the safepoint's samples,
    // translated on a helper Worker (inline), as the page's `?fjit=`.
    fjit: process.env.GEX_FJIT ? ({ hot: 3, hotsync: 5 }[process.env.GEX_FJIT] ?? (Number(process.env.GEX_FJIT) || 1)) : undefined,
    // GEX_XCACHE=name (with GEX_XCACHE_DIR): the translation cache across
    // runs, saved under that name (fingerprinted by kernel/shim/seed/switches
    // when GEX_XCACHE_CHECKPOINT=1 unless GEX_XCACHE_RAW=1).
    xcache: resolvedXcacheName,
    // GEX_XCACHE_CHECKPOINT=1: host owns debounced growth checkpoints instead of per-exit saves.
    xcacheHostManaged: process.env.GEX_XCACHE_CHECKPOINT === '1' ? true : undefined,
    // GEX_FIXED_RANDOM=seed: repeatable per-program/per-fork entropy (passed as string to preserve 64-bit precision).
    fixedRandom: process.env.GEX_FIXED_RANDOM || undefined,
    // GEX_XCACHE_MIN=bytes: save when the store grew by this much (default 1 MiB).
    xcacheMin: process.env.GEX_XCACHE_MIN ? Number(process.env.GEX_XCACHE_MIN) : undefined,
    // GEX_XCACHE_DELAY_MS=ms: each save waits this long before it writes (tests: a slow disk).
    xcacheDelay: process.env.GEX_XCACHE_DELAY_MS ? Number(process.env.GEX_XCACHE_DELAY_MS) : undefined,
    fjitMax: process.env.GEX_FJIT_MAX ? Number(process.env.GEX_FJIT_MAX) : undefined,
    fjitOnly: process.env.GEX_FJIT_ONLY ? Number(process.env.GEX_FJIT_ONLY) : undefined,
    // GEX_PROVIDERS=0: no ELF export providers (A/B runs; cgen/elfprov.rs).
    providers: process.env.GEX_PROVIDERS === '0' ? 0 : undefined,
    // GEX_ELF_UNITS=name,...: shared objects that get their function-tier
    // unit from the cache at the bias they map at (the page's `?elfunits=`).
    elfUnits: process.env.GEX_ELF_UNITS || undefined,
    fillTime: !!process.env.GEX_FILL_TIME,
    // GEX_PROVIDER_DIRS=dir[:dir...]: provider sources from outside gex, as
    // natively (gex-cgen `add_sources`): every dir's *.c, named by stem.
    providerSources: providerSources(process.env.GEX_PROVIDER_DIRS),
    // GEX_STATEFUL=dll=file,...: stateful providers replacing Windows
    // libraries, their modules under the unit cache (cgen.rs `set_stateful`).
    stateful: process.env.GEX_STATEFUL || undefined,
    debugExit: !!process.env.GEX_DEBUG_EXIT,
    // Its own line per process exit (`onExit` below), not the host's.
    ownExitLines: true,
    // GEX_HEARTBEAT: say where the guest is every N safepoints and every 200
    // dispatch misses, so a slow run can be told from a stuck one.
    heartbeat: process.env.GEX_HEARTBEAT ? Number(process.env.GEX_HEARTBEAT) : 0,
    // GEX_PHASES=1: a stat's time by phase, from entry to return (gex_kernel::phase).
    phases: process.env.GEX_PHASES ? (Number(process.env.GEX_PHASES) || 1) : undefined,
    // GEX_RECOMPILE_OBJECTS statically recompiles each shared object once it
    // proves hot -- the feature this project exists for. The value is a cap in
    // KiB of mapped text; 8 MB is the largest that works (Mesa's rasteriser
    // above it brings the run down inside ld.so).
    recompileObjects: process.env.GEX_RECOMPILE_OBJECTS
      ? Number(process.env.GEX_RECOMPILE_OBJECTS) || 8192
      : 0,
    // GEX_LINK keeps the address space the guest's `ld.so` produced and hands
    // it to the next process of the same program, relocations already applied.
    link: Number(process.env.GEX_LINK || 0),
    // GEX_TRACE is the syscall log, large enough to want a question already
    // narrowed to a few seconds of guest time.
    trace: !!process.env.GEX_TRACE,
    // GEX_DL_CHECKED_CALLS=1: guard wasm32 modules' indirect calls (cgen/dylink.rs `checked`).
    dlChecked: process.env.GEX_DL_CHECKED_CALLS === '1',
    // GEX_JIT_DIAG: retire counts by page and call, and the watch on a page that keeps translating.
    jitDiag: !!process.env.GEX_JIT_DIAG,
    // GEX_TRACE_BLOCKS: the per-block register trace, as natively.
    traceBlocks: !!process.env.GEX_TRACE_BLOCKS,
    watchMem: process.env.GEX_WATCH_MEM || undefined,
    // GEX_CHECK_SP checks `sp` at the top of every block: a corrupt `sp` is
    // invisible until dereferenced, so this names the block that arrives with
    // the bad value, not the one that dies on it.
    checkSp: !!process.env.GEX_CHECK_SP,
    // GEX_COHERENT_LOADS emits guest scalar loads/stores as atomic-when-aligned
    // so shared reads stay coherent under true parallelism (V8 can't hoist a
    // plain wasm load across a guest fence). Tests whether the GTK startup race
    // is plain-load coherence at guest fences. Default off.
    // GEX_TEAR=1|2: count plain misaligned 8-byte guest accesses; 2 also
    // splits each into 4-byte halves (tier1.rs `TEAR`). Debug, default off.
    tear: Number(process.env.GEX_TEAR) || 0,
    coherentLoads: process.env.GEX_TSO === "2" ? 2 : !!(process.env.GEX_COHERENT_LOADS || (process.env.GEX_TSO && process.env.GEX_TSO !== "0")),
    // GEX_SP_GUARD: at each safepoint, catch a worker thread whose SP has strayed
    // into the MAIN thread's stack (it would smash a canary the main thread only
    // detects later -- the complex-Qt/designer stack smash). Loud when it fires.
    spGuard: !!process.env.GEX_SP_GUARD,
    // TEST: GEX_DEBUG_PANIC=plain|nested|long makes the shim panic on purpose
    // before the guest runs.
    debugPanic: { plain: 1, nested: 2, long: 3, prctl: 4 }[process.env.GEX_DEBUG_PANIC ?? ''] ?? 0,
    // GEX_TRAP_PC=0xADDR: plant a diagnostic breakpoint at that guest pc that
    // dumps the live registers (x30 = caller) and continues. Aimed at
    // __stack_chk_fail to name the smashed function.
    trapPc: process.env.GEX_TRAP_PC || 0,
    // GEX_PREGROW: grow guest memory to a large floor up front so runtime
    // memory.grow stops during startup -- probes the stale-bound-after-grow race.
    pregrow: !!process.env.GEX_PREGROW,
    // GEX_NO_HEADROOM: the shared memory grows to what is asked only, with no
    // headroom ahead (lib.rs `headroom`), for a test that reads its size.
    noHeadroom: !!process.env.GEX_NO_HEADROOM,
    // GEX_HOT dumps the guest's hottest back edges on exit -- the browser's
    // answer to `--sample`, since a host profile is all `wasm-function[N]`.
    hot: !!process.env.GEX_HOT,
    // GEX_NO_INTRINSICS translates glibc's own memcpy/memcmp/memset instead of
    // serving them, the only way to price the substitution.
    noIntrinsics: !!process.env.GEX_NO_INTRINSICS,
    // GEX_INTRINSIC_MASK bisects which family corrupts memory: bit0=memcpy,
    // bit1=memset, bit2=memcmp. e.g. 1 = memcpy only, 2 = memset only.
    intrinsicMask: process.env.GEX_INTRINSIC_MASK
      ? parseInt(process.env.GEX_INTRINSIC_MASK, 10) >>> 0
      : undefined,
    // GEX_FMA_COUNT: how many fused multiply-adds crossed out of the guest
    // module. wasm has no FMA, so each is a call into the shim's.
    fmaCount: !!process.env.GEX_FMA_COUNT,
    // Anything the program leaves behind, read out by the Worker that owns its
    // address space -- this thread has no view of it.
    extract: extract.map(([guest]) => guest),
  },
  onMemGone: (lo, len, memId, cowMem) => {
    if (cowMem) {
      const span = BigInt(MEM64 ? (process.env.GEX_BIG64 === '1' ? 64 : 16) : 4) * (1n << 30n);
      try { hostAddon?.memForget?.(new Uint8Array(cowMem.buffer), memId ?? 0n, span); } catch {}
      wasmMemoryGone('a process memory64', kernel?.spare);
      return;
    }
    if (lo > 0n && len > 0n) {
      try { hostAddon?.memForgetAddr?.(lo, len, memId ?? 0n); } catch {}
    }
  },
  onOutput: (fd, text, pid, m) => {
    snapWatch(m?.bytes ? Buffer.from(m.bytes).toString() : String(text));
    // Through `process.stdout`, not `writeSync(1, ...)`: this runner is itself
    // sometimes inside a Worker, whose fd 1 is the process's fd 1 -- writing it
    // directly interleaved with the parent's output out of order.
    const bytes = m?.bytes ? Buffer.from(m.bytes) : text;
    const s = fd === 1 ? process.stdout : fd === 2 ? process.stderr : null;
    // Anything above 2 is a real descriptor and still goes to the fd.
    if (s) s.write(bytes);
    else writeSync(fd, typeof bytes === 'string' ? Buffer.from(bytes) : bytes);
  },
  onExit: (m, pid) => {
    // A process that threw has no exit numbers to report (`#onExit`).
    if (m.threw) return;
    // GEX_DL_FILE=PATH: the discovery log (GEX_DISCOVER_SKIP=256), to PATH.PID.
    if (process.env.GEX_DL_FILE && m.dl) appendFileSync(`${process.env.GEX_DL_FILE}.${pid}`, m.dl);
    // How much of the run was translating vs. running translated code. Per
    // process, because a program that forks pays it again.
    if (process.env.GEX_TIME_JIT) {
      process.stderr.write(
        // `guestMillis` is the whole time inside the guest (load, install,
        // run); `millis` is only the translator.
        `[gex] pid ${pid}: ${m.guestMillis ?? '?'}ms total, ${m.millis}ms translating ${m.blocks} blocks` +
          // Why misses translated rather than being filled, and where: a
          // Worker whose table lacks an install it should have shows here
          // as nofill.
          (m.liftWhy && m.liftWhy.some((n) => n) ? ` why[nofill=${m.liftWhy[0]} unowned=${m.liftWhy[1]} asked=${m.liftWhy[2]} fresh=${m.liftWhy[3]}]` : '') +
          (m.byObject ? ` [${m.byObject}]` : '') +
          (m.fill?.denseLeft ? `, dense modules ${m.fill.denseWanted} wanted of ${m.fill.denseLeft} left (${m.fill.denseAsks} asks, ${m.fill.denseFillMs.toFixed(1)} ms, worst ${m.fill.denseFillWorst.toFixed(2)} ms)` : '') +
          (m.fill ? `, tables blocks ${m.fill.blocksLen} ftab ${m.fill.ftabLen}` : '') +
          // The page's runtime dispatch slots still unspent (a budget, and
          // what an image loaded again at its base must not spend).
          (m.slotsLeftK >= 0 ? `, slots left ${m.slotsLeftK}k` : '') +
          (m.installs ? `, ${m.installMs}ms installing ${m.installs} modules` +
            ` (${m.compileMs}ms compile${m.compiles !== undefined ? ` of ${m.compiles}` : ''}${m.unitHits ? `, ${m.unitHits} from the unit cache` : ''}, ${m.instantiateMs}ms instantiate, ${m.growMs}ms grow)` : '') +
          `, worker start ${(m.shimCompileMs ?? 0) + (m.shimInstMs ?? 0) + (m.guestInstMs ?? 0)}ms` + ` (shim ${m.shimCompileMs}c/${m.shimInstMs}i, guest ${m.guestInstMs}i)` +
          // Where the shared-slot lookup went, to say why a forked and exec'd
          // child lifts its parent's libraries again.
          (m.reuse
            ? `, reuse have=${m.reuse[0]} hit=${m.reuse[1]} miss=${m.reuse[2]} noident=${m.reuse[3]}` +
              ` served=${m.reuse[4]} stored=${m.reuse[5]} refused=${m.reuse[6]} unclaimed=${m.reuse[7]} allmine=${m.reuse[8]}` +
              (m.reuse[11] ? ` servedOtherMode=${m.reuse[11]}` : '') +
              (m.reuse[12] || m.reuse[13] ? ` far=${m.reuse[12]} farSwitch=${m.reuse[13]} farInPlace=${m.reuse[14]}` : '')
            : '') +
          (m.byObject ? ` [${m.byObject}]` : '') +
          (m.xlate ? ` xlate[insns=${m.xlate[0]} wasmKiB=${Math.round(m.xlate[1] / 1024)} units=${m.xlate[2]} smc=${m.xlate[3]} retiredPages=${m.xlate[4]} retires=${m.xlate[5]} relift=${m.xlate[6]}blk/${Math.round((m.xlate[8] ?? 0) / 1024)}KiB anon=${m.xlate[7]}blk/${Math.round((m.xlate[9] ?? 0) / 1024)}KiB` +
            (m.xlate[10] > 0 ? ` named=${m.xlate[10]}/${Math.round(m.xlate[11] / 1024)}KiB` : '') + ']' : '') +
          '\n',
      );
    }
    if (pid !== 1) {
      if (process.env.GEX_DEBUG_EXIT) {
        const mem = m.memoryMib === undefined ? '' : `, memory ${m.memoryMib} MiB`;
        process.stderr.write(`[gex] process ${pid} exited ${m.status}${mem}${arenaSaid(m)}${headroomSaid(m)}\n`);
      }
      return;
    }
    // GEX_TIME_GUEST prints how long the guest itself ran, not how long the
    // process took: a third of the total is V8 compiling the module, which
    // buries a codegen A/B. A/B scripts read this line.
    if (process.env.GEX_TIME_GUEST) {
      process.stderr.write(`[gex] guest ran in ${m.guestMillis}ms\n`);
    }
    // What this process's memory grew to; a run costs this times its process count.
    if (process.env.GEX_DEBUG_EXIT && m.memoryMib !== undefined) {
      process.stderr.write(`[gex] memory ${m.memoryMib} MiB${arenaSaid(m)}${headroomSaid(m)}\n`);
    }
    if (process.env.GEX_HOT) {
      // An empty answer is a question about the run, not a crash.
      if (!m.hot?.length) {
        process.stderr.write(
          '[hot] nothing counted. The shim may predate `gex_set_hot`; rebuild it.\n',
        );
      }
      for (const line of m.hot ?? []) process.stderr.write(`[hot] ${line}\n`);
    }
    if (process.env.GEX_FMA_COUNT && m.fmaCalls !== undefined) {
      process.stderr.write(`[gex] fma calls: ${m.fmaCalls}\n`);
    }
    const got = new Map(m.extracted ?? []);
    for (const [guest, hostPath] of extract) {
      const bytes = got.get(guest);
      if (bytes) writeFileSync(hostPath, Buffer.from(bytes));
    }
  },
  onMessage: (m, pid) => {
    if (m?.kind === 'audio') audioRing ??= m;
    // Memory before the guest runs an instruction: whether the cost is placing
    // the image or running it.
    if (m?.kind === 'loaded' && pid === 1 && process.env.GEX_DEBUG_EXIT) {
      process.stderr.write(`[gex] memory after load: ${m.memoryMib.toFixed(0)} MiB\n`);
    }
  },
});

// `/dev/dsp`'s rings in the global kernel (hosts/kernel/src/audio.rs,
// layout 2), as the page plays them (runtime/src/host/audio.js). GEX_AUDIO_TAP=1
// reports, at exit, what the newest quarter second of the slot written last
// sounds like: its rate, generation, RMS and frequency (left channel, by
// the spacing of its zero crossings), and how many slots were ever used.
let audioRing = null;
const AU_HDR = 32, AU_SW = 16, AU_OFF = (AU_HDR + 8 * AU_SW) * 4;
function audioWords() {
  return new Uint32Array(audioRing.memory.buffer, audioRing.at, AU_HDR + 8 * AU_SW);
}
function audioTap() {
  if (!audioRing) { process.stderr.write('[audio] no ring\n'); return; }
  const { memory, at } = audioRing;
  const W = audioWords(), cap = W[3];
  if (process.env.GEX_AUDIO_TAP === '2') process.stderr.write(`[audio] words ${Array.from(W.slice(0, 48)).join(' ')}\n`);
  // The slot written last: the one with the newest write time.
  let best = -1, used = 0;
  for (let s = 0; s < W[2]; s++) {
    const b = AU_HDR + s * AU_SW;
    if (W[b + 3] || W[b + 2]) used++;
    if (W[b + 2] && (best < 0 || ((W[b + 5] - W[AU_HDR + best * AU_SW + 5]) | 0) >= 0)) best = s;
  }
  if (best < 0) { process.stderr.write('[audio] nothing written\n'); return; }
  const b = AU_HDR + best * AU_SW;
  const w = W[b + 3], rate = W[b + 1], owner = W[b], gen = W[b + 2];
  const n = Math.min(w, cap, Math.floor(rate / 4));
  const f = new Float32Array(memory.buffer, at + AU_OFF + best * cap * 8, cap * 2);
  let sq = 0, last = 0, prev = -1;
  const gaps = [];
  for (let i = w - n; i < w; i++) {
    const l = f[((i >>> 0) % cap) * 2];
    sq += l * l;
    if (i > w - n && (l >= 0) !== (last >= 0)) {
      if (prev >= 0) gaps.push(i - prev);
      prev = i;
    }
    last = l;
  }
  // The frequency from the spacing of the crossings, those within a quarter
  // of the median averaged: a writer that fell behind under load leaves a
  // gap or a splice, a few odd spacings that would add crossings to a plain
  // count.
  const med = gaps.slice().sort((a, b) => a - b)[gaps.length >> 1];
  const mid = gaps.filter((g) => Math.abs(g - med) <= med / 4);
  const half = mid.length ? mid.reduce((a, b) => a + b, 0) / mid.length : 0;
  const rms = n ? Math.sqrt(sq / n) : 0, hz = half ? rate / (2 * half) : 0;
  process.stderr.write(`[audio] written ${w} rate ${rate} stream ${owner} gen ${gen} rms ${rms.toFixed(3)} hz ${hz.toFixed(0)} slots ${used}\n`);
}

// GEX_AUDIO_PLAYER=SPEED: a stand-in for the page's AudioWorklet that plays
// every slot at SPEED times its rate (1: real time), publishing read
// positions and a heartbeat as the worklet does, so the OSS device paces
// its writers to it. It plays at a
// context rate of GEX_AUDIO_RATE (48000), quanta of 128 frames, and with
// GEX_AUDIO_LOOP=1 mixes the slots (nearest frame) into the capture ring,
// as `?audioloop=1` does: the round trip (dsp-impulse).
if (process.env.GEX_AUDIO_PLAYER) {
  const speed = Number(process.env.GEX_AUDIO_PLAYER) || 1;
  const ctxRate = Number(process.env.GEX_AUDIO_RATE) || 48000;
  const loop = process.env.GEX_AUDIO_LOOP === '1';
  let t = performance.now(), acc = 0;
  const st = [];
  setInterval(() => {
    const now = performance.now(), dt = now - t;
    t = now;
    if (!audioRing) return;
    const W = audioWords(), cap = W[3], ccap = W[8];
    if (!W[5]) { Atomics.store(W, 5, ctxRate); Atomics.store(W, 9, 128); Atomics.store(W, 6, 10000); }
    // Whole quanta of the context's rate, as the worklet runs.
    acc += dt / 1000 * ctxRate * speed;
    const q = Math.floor(acc / 128);
    acc -= q * 128;
    if (!q) return;
    const k = q * 128;
    const mix = loop ? new Float32Array(k * 2) : null;
    for (let s = 0; s < W[2]; s++) {
      const b = AU_HDR + s * AU_SW;
      const w = Atomics.load(W, b + 3), g = Atomics.load(W, b + 2), rate = W[b + 1] || ctxRate;
      st[s] ??= { gen: -1, ri: 0, fr: 0 };
      const x = st[s];
      if (g !== x.gen) { x.gen = g; x.ri = w; x.fr = 0; }
      const f = loop ? new Float32Array(audioRing.memory.buffer, audioRing.at + AU_OFF + s * cap * 8, cap * 2) : null;
      for (let i = 0; i < k && x.ri !== w; i++) {
        if (mix) { mix[i * 2] += f[(x.ri % cap) * 2]; mix[i * 2 + 1] += f[(x.ri % cap) * 2 + 1]; }
        x.fr += rate / ctxRate;
        while (x.fr >= 1 && x.ri !== w) { x.fr -= 1; x.ri = (x.ri + 1) >>> 0; }
      }
      Atomics.store(W, b + 4, x.ri);
    }
    if (mix) {
      const C = new Float32Array(audioRing.memory.buffer, audioRing.at + AU_OFF + W[2] * cap * 8, ccap * 2);
      let cw = W[7];
      for (let i = 0; i < k; i++) { C[(cw % ccap) * 2] = mix[i * 2]; C[(cw % ccap) * 2 + 1] = mix[i * 2 + 1]; cw = (cw + 1) >>> 0; }
      Atomics.store(W, 7, cw);
    }
    Atomics.add(W, 4, 1);
  }, 2).unref();
}

let status;
// GEX_MEMSTATS=<seconds>: report process memory every so often -- the whole
// process (every Worker) in `rss`, this isolate's wasm memories in
// `arrayBuffers` -- to see what a run's footprint is made of.
if (process.env.GEX_MEMSTATS) {
  const every = Number(process.env.GEX_MEMSTATS) * 1000 || 10000;
  const t0 = Date.now();
  setInterval(() => {
    const m = process.memoryUsage();
    const mib = (n) => (n / 1048576).toFixed(0);
    process.stderr.write(`[memstats] t=${((Date.now() - t0) / 1000).toFixed(0)}s rss=${mib(m.rss)}MiB heap=${mib(m.heapUsed)}MiB external=${mib(m.external)}MiB arrayBuffers=${mib(m.arrayBuffers)}MiB\n`);
  }, every).unref();
}

// GEX_HOST_FORWARD=PORT[:GUEST_PORT],...: listen on 127.0.0.1:PORT and forward
// each host TCP connection to the guest's loopback listener (`\0gex-tcp:PORT`)
// in the global kernel.
const hostForwards = [];
const hostForwardConns = new Set();
if (process.env.GEX_HOST_FORWARD && kernel) {
  let fwdK = null;
  let fwdScratch = null;
  const ptr = (off) => (MEM64 ? BigInt(off) : off);
  const ensureKernel = () => {
    if (fwdK) return fwdK;
    fwdScratch = new WebAssembly.Memory(MEM64
      ? { address: 'i64', initial: 2n, maximum: 2n, shared: SHARED }
      : { initial: 2, maximum: 2, shared: SHARED });
    const inst = new WebAssembly.Instance(kernel.module, {
      env: {
        memory: kernel.memory,
        ...processMemories(fwdScratch, MEM64, kernel.spare),
        lazy_fetch: lazyFetch(kernel.memory),
        block_io: blockIo(kernel.memory),
        page_fs: pageFs(kernel.memory),
      },
    });
    fwdK = inst.exports;
    kernelThread(fwdK, helperStackTop(fwdK, 'hostFwd'));
    return fwdK;
  };
  for (const item of process.env.GEX_HOST_FORWARD.split(',').filter(Boolean)) {
    const [hStr, gStr] = item.includes(':') ? item.split(':', 2) : [item, item];
    const hostPort = Number(hStr);
    const guestPort = Number(gStr);
    if (!Number.isInteger(hostPort) || !Number.isInteger(guestPort) || hostPort <= 0 || guestPort <= 0) {
      throw new Error(`GEX_HOST_FORWARD: '${item}' is not PORT or PORT:GUEST_PORT`);
    }
    const srv = createServer({ allowHalfOpen: true }, (socket) => {
      const k = ensureKernel();
      const name = new TextEncoder().encode(`\0gex-tcp:${guestPort}`);
      new Uint8Array(fwdScratch.buffer, 0, name.length).set(name);
      const peerPort = (socket.remotePort || 40000) >>> 0;
      const id = k.k_sock_connect(ptr(0), name.length, 0, 0, 0, 0x7f000001, peerPort);
      if (id < 0) {
        socket.destroy();
        return;
      }
      const IO_OFF = 4096;
      const IO_CAP = 65536;
      const toGuest = [];
      let hostDone = false;
      let guestDone = false;
      let shutSent = false;
      let closed = false;
      const drainToGuest = () => {
        while (toGuest.length > 0) {
          const head = toGuest[0];
          const n = Math.min(head.length, IO_CAP);
          new Uint8Array(fwdScratch.buffer, IO_OFF, n).set(head.subarray(0, n));
          const w = k.k_sock_write(id, ptr(IO_OFF), n);
          if (w > 0) {
            if (w >= head.length) toGuest.shift();
            else toGuest[0] = head.subarray(w);
          } else if (w === -11) {
            break;
          } else {
            finish();
            return;
          }
        }
        if (hostDone && toGuest.length === 0 && !shutSent) {
          shutSent = true;
          k.k_sock_shutdown(id, 1);
        }
      };
      const drainToHost = () => {
        for (;;) {
          const r = k.k_sock_read(id, ptr(IO_OFF), IO_CAP);
          if (r > 0) {
            socket.write(Buffer.from(new Uint8Array(fwdScratch.buffer, IO_OFF, r)));
          } else if (r === 0) {
            guestDone = true;
            socket.end();
            break;
          } else if (r === -11) {
            break;
          } else {
            finish();
            return;
          }
        }
      };
      const pump = () => {
        if (closed) return;
        drainToGuest();
        if (closed) return;
        drainToHost();
        if (hostDone && guestDone && toGuest.length === 0) finish();
      };
      const finish = () => {
        if (closed) return;
        closed = true;
        clearInterval(timer);
        hostForwardConns.delete(conn);
        k.k_sock_close(id);
        if (!socket.destroyed) socket.end();
      };
      const timer = setInterval(pump, 2);
      timer.unref();
      const conn = {
        flushAndClose: () => new Promise((resolve) => {
          if (!closed) {
            drainToHost();
            finish();
          }
          if (socket.writableFinished || socket.destroyed) {
            resolve();
          } else {
            socket.once('finish', resolve);
            socket.once('close', resolve);
            setTimeout(resolve, 500).unref();
          }
        }),
      };
      hostForwardConns.add(conn);
      socket.on('data', (chunk) => {
        if (closed) return;
        toGuest.push(chunk);
        pump();
      });
      socket.on('end', () => {
        hostDone = true;
        if (!closed) pump();
      });
      socket.on('error', () => finish());
      socket.on('close', () => {
        hostDone = true;
        if (guestDone) finish();
      });
    });
    srv.listen(hostPort, '127.0.0.1');
    srv.unref();
    hostForwards.push(srv);
  }
}

const onSnapSignal = () => {
  process.stderr.write('[gex] snapshot: SIGUSR2 received\n');
  triggerSnap(true);
};

let censusTimer = null;
let censusInFlight = false;
const censusAbort = new AbortController();
let lastTrim = null;
const formatMemAudit = () => {
  const ma = host.memAuditSummary;
  const cs = host.sharedColdStoreStats;
  const csStr = cs
    ? ` coldSab=${(cs.usedBytes / 1048576).toFixed(1)}/${(cs.capBytes / 1048576).toFixed(0)}M(h=${cs.hits}/m=${cs.misses}/s1=${cs.seenOnce ?? 0}/sav=${(cs.savedBytes / 1048576).toFixed(1)}M/f=${cs.full})`
    : '';
  const c = ma.cum;
  const u = ma.unit;
  let out = `[mem-audit] rep=${ma.reported}(m=${ma.mainRep}/fk=${ma.forkedMain},t=${ma.thrRep}) `
    + `comp=${ma.compiled}(ev=${ma.evictable},pNE=${ma.pureNonEvict},nP=${ma.nonPure}) `
    + `stash=${ma.stashed} evict=${ma.evicted} rest=${ma.restored} `
    + `lazy=${ma.lazyInh}(inst=${ma.lazyInst}) procLazy=${ma.procLazyProcs}/${ma.procLazyEntries}(u=${ma.procLazyUniq}) refLazy=${ma.procRefProcs ?? 0}/${ma.procRefEntries ?? 0} `
    + `sh=${ma.shared} reg=${ma.regCnt}(heap=${ma.regHeapM}M,ext=${ma.regExtM}M,st=${ma.withStore}) `
    + `cold=${ma.coldCnt}/${(ma.coldKiB / 1024).toFixed(1)}M(ref=${ma.coldRefills})${csStr} `
    + `tblLen=${ma.blocks} cmp=${ma.compiles} uhit=${ma.unitHits} fillMs=${ma.fillMs ?? 0}\n`;
  if (c) {
    const xl = c.xlate;
    const sysStr = (c.sysCalls > 0 || c.sysUs > 0)
      ? `sys=${c.sysCalls}x/${(c.sysUs / 1000).toFixed(0)}ms(inclWait)`
      : 'sys=off';
    out += `[mem-audit] cum>= (depW=${c.departedWorkers},p=${c.liveProcs}+${c.departedProcs}dep): `
      + `cmp=${c.compiles} uhit=${c.unitHits} ev=${c.evicted} rest=${c.restored} coldRef=${c.coldRefills} `
      + `wallMs(overlap)[fill=${c.fillMs} iComp=${c.iComp} iInst=${c.iInst} iGrow=${c.iGrow}] `
      + `xlate[insns=${xl[0]} wasmKiB=${Math.round(xl[1] / 1024)} units=${xl[2]} smc=${xl[3]} retP=${xl[4]} relift=${xl[6]} anon=${xl[7]}] ${sysStr}\n`;
  }
  if (u) {
    const kb = (b) => Math.round(b / 1024);
    out += `[unit-audit] cache=${u.cacheMods}/${(u.cacheBytes / 1048576).toFixed(1)}M `
      + `adds=${u.adds} reoffers=${u.reoffers} capEv=${u.capEvictions} dropDel=${u.dropDeletes} skip=${u.relaySkipped} `
      + `hist[<16K:${u.histC[0]}/${kb(u.histB[0])}K 16-64K:${u.histC[1]}/${kb(u.histB[1])}K 64-256K:${u.histC[2]}/${kb(u.histB[2])}K >=256K:${u.histC[3]}/${kb(u.histB[3])}K]\n`;
  }
  if (ma.top.length) {
    const topW = ma.top.map((w) => `${w.k}(f${w.forked}:c${w.compiled}[e${w.evictable}/p${w.pureNonEvict}/n${w.nonPure}],st${w.stashed}/ev${w.evicted},lz${w.lazyInh},sh${w.shared},r${w.regCnt}/${w.regHeapM}h+${w.regExtM}x)`).join(' ');
    out += `[mem-audit] topW: ${topW}\n`;
  }
  if (ma.topEv?.length) {
    const topEv = ma.topEv.map((w) => `${w.k}(ev${w.evicted}/rst${w.restored}/fm${w.fillMs ?? 0}ms/c${w.compiled}/st${w.stashed})`).join(' ');
    out += `[mem-audit] topEv: ${topEv}\n`;
  }
  return out;
};

const logMemCensus = async () => {
  if (censusInFlight || censusAbort.signal.aborted) return;
  censusInFlight = true;
  const signal = censusAbort.signal;
  try {
    const mu = process.memoryUsage();
    const ws = host.workerStats;
    const mib = (b) => (b / 1048576).toFixed(0);
    const gfxJStr = typeof glAddon?.gfxstreamJournalBytes === 'function'
      ? ` gfxJ=${mib(glAddon.gfxstreamJournalBytes())}M`
      : '';
    const hr = ws.hibRespawns;
    const hrStr = hr ? ` hibR=${hr.notify}/${hr.timer}/${hr.immediate}/${hr.cantHib ?? 0}/${hr.snap}` : '';
    const hsEntries = ws.hibSkips ? Object.entries(ws.hibSkips).sort((a, b) => b[1] - a[1]).slice(0, 6) : [];
    const hsStr = hsEntries.length ? ` hibSkip=${hsEntries.map(([k, v]) => `${k}:${v}`).join(',')}` : '';
    if (process.platform !== 'linux') {
      const maStr = process.env.GEX_MEM_AUDIT === '1' ? formatMemAudit() : '';
      process.stderr.write(
        `[census] rss=${mib(mu.rss)}M heap=${mib(mu.heapUsed)}M ext=${mib(mu.external)}M ab=${mib(mu.arrayBuffers)}M${gfxJStr} `
        + `workers=${ws.total} hib=${ws.hib ?? 0}${hrStr}${hsStr} spares=${ws.spares} warm=${ws.warm}\n`
        + maStr,
      );
      return;
    }
    const beforeMem = new Map();
    for (const [pid, r] of host.memRanges.entries()) beforeMem.set(pid, { ...r });
    const beforeStore = new Map();
    for (const [pid, r] of host.storeRanges.entries()) beforeStore.set(pid, { ...r });
    const tRead0 = performance.now();
    const [rollup, smaps] = await Promise.all([
      readFileAsync('/proc/self/smaps_rollup', { encoding: 'utf8', signal }),
      readFileAsync('/proc/self/smaps', { encoding: 'utf8', signal }),
    ]);
    const readMs = performance.now() - tRead0;
    if (signal.aborted) return;
    // Keep only ranges whose process & memId remained stable across the async read
    // so an exited/reused mapping cannot be misattributed.
    const ranges = [];
    const stablePids = new Set();
    for (const [pid, r] of beforeMem.entries()) {
      const cur = host.memRanges.get(pid);
      if (cur && cur.memId === r.memId && cur.lo === r.lo && cur.hi === r.hi) {
        ranges.push({ pid, ...r, rssKb: 0, swapKb: 0, pssKb: 0 });
        stablePids.add(pid);
      }
    }
    const storeRanges = [];
    for (const [pid, s] of beforeStore.entries()) {
      const cur = host.storeRanges.get(pid);
      if (cur && stablePids.has(pid) && cur.lo === s.lo && cur.hi === s.hi) {
        storeRanges.push({ pid, ...s });
      }
    }
    const rk = (name) => {
      const m = rollup.match(new RegExp(`^${name}:\\s+(\\d+)\\s+kB`, 'm'));
      return m ? Number(m[1]) : 0;
    };
    let kLo = 0n, kHi = 0n;
    if (kernel?.memory && typeof hostAddon?.memBase === 'function') {
      try {
        const b = hostAddon.memBase(new Uint8Array(kernel.memory.buffer, 0, 4096));
        if (b > 0n) { kLo = b; kHi = b + (4n << 30n); }
      } catch {}
    }
    let coldLo = 0n, coldHi = 0n;
    if (host.sharedColdStore && typeof hostAddon?.memBase === 'function') {
      try {
        const b = hostAddon.memBase(new Uint8Array(host.sharedColdStore, 0, 4096));
        if (b > 0n) { coldLo = b; coldHi = b + BigInt(host.sharedColdStore.maxByteLength); }
      } catch {}
    }
    const hibDiag = process.env.GEX_HIB_DIAG === '1';
    const anonVmas = hibDiag ? [] : null;
    let curLo = 0n, curHi = 0n, curPerms = '', curName = '', curProc = null, curKind = '';
    let wasmCodeKb = 0, memfdKb = 0, v8AnonKb = 0, fileKb = 0, guestRssKb = 0, guestPssKb = 0, guestSwapKb = 0;
    let kMemKb = 0, modStoreKb = 0, coldSabKb = 0;
    let v8HeapKb = 0, v8P256Kb = 0, v8MidKb = 0, v8BigKb = 0, v8SmallKb = 0;
    let curRss = 0, curPss = 0, curSwap = 0;
    const flushVma = () => {
      if (curHi <= curLo) return;
      if (curName.includes('memfd:gex-fork')) memfdKb += curPss;
      if (curProc) {
        curProc.rssKb += curRss;
        curProc.pssKb += curPss;
        curProc.swapKb += curSwap;
        guestRssKb += curRss;
        guestPssKb += curPss;
        guestSwapKb += curSwap;
      } else if (curKind === 'kmem') {
        kMemKb += curRss;
      } else if (curKind === 'coldSab') {
        coldSabKb += curRss;
      } else if (curKind === 'store') {
        modStoreKb += curRss;
      } else if (curPerms.includes('x') && (!curName || curName.startsWith('['))) {
        wasmCodeKb += curRss;
      } else if (curName && !curName.startsWith('[')) {
        fileKb += curRss;
      } else {
        v8AnonKb += curRss;
        const sz = curHi - curLo;
        if (curName === '[heap]') v8HeapKb += curRss;
        else if (sz === 262144n) v8P256Kb += curRss;
        else if (sz > 67108864n) v8BigKb += curRss;
        else if (sz > 262144n) v8MidKb += curRss;
        else v8SmallKb += curRss;
        if (anonVmas && curRss >= 4096) {
          anonVmas.push({ szM: Number(sz / 1048576n), rssKb: curRss, perms: curPerms, name: curName || 'anon' });
        }
      }
    };
    const VMA_HDR_RE = /^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\d+\s*(.*)$/;
    let parseMs = 0;
    let chunkT0 = performance.now();
    let linesInChunk = 0;
    let pos = 0;
    const slen = smaps.length;
    while (pos < slen) {
      let nl = smaps.indexOf('\n', pos);
      if (nl < 0) nl = slen;
      const line = smaps.slice(pos, nl);
      pos = nl + 1;
      const c0 = line.charCodeAt(0);
      if ((c0 >= 48 && c0 <= 57) || (c0 >= 97 && c0 <= 102)) {
        const hdr = VMA_HDR_RE.exec(line);
        if (hdr) {
          flushVma();
          curLo = BigInt('0x' + hdr[1]);
          curHi = BigInt('0x' + hdr[2]);
          curPerms = hdr[3];
          curName = hdr[4].trim();
          curRss = 0; curPss = 0; curSwap = 0;
          curProc = null;
          curKind = '';
          for (const r of ranges) {
            if (curLo >= r.lo && curHi <= r.hi) { curProc = r; break; }
          }
          if (!curProc && kHi > kLo && curLo >= kLo && curHi <= kHi) {
            curKind = 'kmem';
          } else if (!curProc && coldHi > coldLo && curLo >= coldLo && curHi <= coldHi) {
            curKind = 'coldSab';
          } else if (!curProc) {
            for (const s of storeRanges) {
              if (curLo >= s.lo && curHi <= s.hi) { curKind = 'store'; break; }
            }
          }
        }
      } else if (line.startsWith('Rss:')) {
        curRss = parseInt(line.slice(4), 10) || 0;
      } else if (line.startsWith('Pss:')) {
        curPss = parseInt(line.slice(4), 10) || 0;
      } else if (line.startsWith('Swap:')) {
        curSwap = parseInt(line.slice(5), 10) || 0;
      }
      if (++linesInChunk >= 4000) {
        parseMs += performance.now() - chunkT0;
        linesInChunk = 0;
        await new Promise((r) => setImmediate(r));
        if (signal.aborted) return;
        chunkT0 = performance.now();
      }
    }
    flushVma();
    parseMs += performance.now() - chunkT0;
    if (signal.aborted) return;
    const kbM = (k) => (k / 1024).toFixed(0);
    ranges.sort((a, b) => (b.rssKb + b.swapKb) - (a.rssKb + a.swapKb));
    const top = ranges.slice(0, 12).map((r) => {
      const tag = (r.label.split('/').pop() || '?').slice(0, 20);
      return `${r.pid}:${tag}=${kbM(r.rssKb)}M${r.swapKb ? `+${kbM(r.swapKb)}S` : ''}(pss${kbM(r.pssKb)}M)`;
    }).join(' ');
    const bM = (b) => kbM(b / 1024);
    const mi = typeof hostAddon?.memMallinfo === 'function' ? hostAddon.memMallinfo() : null;
    const miStr = mi
      ? ` glibc=u${bM(mi.uordblks)}/f${bM(mi.fordblks)}/a${bM(mi.arena)}/m${bM(mi.hblkhd)}/k${bM(mi.keepcost)}M`
      : '';
    const trimStr = lastTrim ? ` trim=${lastTrim.r}/${lastTrim.ms}ms` : '';
    const censusMsStr = ` smaps=${Math.round(readMs)}r/${Math.round(parseMs)}pms`;
    const wsNow = host.workerStats;
    const hrNow = wsNow.hibRespawns;
    const hrNowStr = hrNow ? ` hibR=${hrNow.notify}/${hrNow.timer}/${hrNow.immediate}/${hrNow.cantHib ?? 0}/${hrNow.snap}` : '';
    const hsNowEntries = wsNow.hibSkips ? Object.entries(wsNow.hibSkips).sort((a, b) => b[1] - a[1]).slice(0, 6) : [];
    const hsNowStr = hsNowEntries.length ? ` hibSkip=${hsNowEntries.map(([k, v]) => `${k}:${v}`).join(',')}` : '';
    const ms = host.moduleStats;
    const modStr = ` mods=p${ms.page}/c${ms.cgen}/l${ms.late}/pl${ms.plan}/u${ms.units}/pm${ms.procMods}`;
    let diagStr = '';
    if (hibDiag && wsNow.hibDiag) {
      const hd = wsNow.hibDiag;
      const bkStr = Object.entries(hd.hibByBackoff).map(([k, v]) => `b${k}:${v}`).join(',');
      const ikStr = Object.entries(hd.imm.byKind).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => `${k}:${v}`).join(',');
      diagStr += `[hib-diag] main=${hd.mainLive} thr=${hd.threadLive} hibBk={${bkStr}} imm=${hd.imm.count}(avgDt=${hd.imm.avgDt}ms,maxDt=${hd.imm.maxDt}ms,avgD=${hd.imm.avgDelta},byKind=${ikStr})\n`;
      if (anonVmas?.length) {
        anonVmas.sort((a, b) => b.rssKb - a.rssKb);
        const topVma = anonVmas.slice(0, 14).map((v) => `${kbM(v.rssKb)}M/${v.szM}M(${v.perms},${v.name})`).join(' ');
        diagStr += `[hib-diag] topAnon: ${topVma}\n`;
      }
    }
    if (process.env.GEX_MEM_AUDIT === '1') {
      diagStr += formatMemAudit();
    }
    process.stderr.write(
      `[census] rss=${kbM(rk('Rss'))}M pss=${kbM(rk('Pss'))}M privDirty=${kbM(rk('Private_Dirty'))}M `
      + `sharedClean=${kbM(rk('Shared_Clean'))}M swap=${kbM(rk('Swap'))}M swapPss=${kbM(rk('SwapPss'))}M | `
      + `guest=${kbM(guestRssKb)}M(pss=${kbM(guestPssKb)}M,cowPss=${kbM(memfdKb)}M)+${kbM(guestSwapKb)}S `
      + `kMem=${kbM(kMemKb)}M modStore=${kbM(modStoreKb)}M(n=${storeRanges.length})${coldHi > coldLo ? ` coldSab=${kbM(coldSabKb)}M` : ''} wasmCode=${kbM(wasmCodeKb)}M `
      + `v8Anon=${kbM(v8AnonKb)}M(heap=${kbM(v8HeapKb)},256k=${kbM(v8P256Kb)},mid=${kbM(v8MidKb)},big=${kbM(v8BigKb)},sm=${kbM(v8SmallKb)}) `
      + `file=${kbM(fileKb)}M${miStr}${trimStr}${censusMsStr}${modStr}${gfxJStr} | `
      + `workers=${wsNow.total} hib=${wsNow.hib ?? 0}${hrNowStr}${hsNowStr} spares=${wsNow.spares} warm=${wsNow.warm} procs=${ranges.length}\n`
      + (top ? `[census] top: ${top}\n` : '')
      + diagStr,
    );
  } catch (err) {
    if (signal.aborted || err?.name === 'AbortError' || err?.code === 'ABORT_ERR') return;
    process.stderr.write(`[census] error: ${err?.message ?? err}\n`);
  } finally {
    censusInFlight = false;
  }
};
if (censusSecs > 0 && Number.isFinite(censusSecs)) {
  censusTimer = setInterval(logMemCensus, Math.max(5, censusSecs) * 1000);
  censusTimer.unref?.();
}
const trimSecsRaw = process.env.GEX_MALLOC_TRIM_SECS;
const trimSecs = trimSecsRaw === undefined || trimSecsRaw === ''
  ? (process.platform === 'linux' ? 30 : 0)
  : Number(trimSecsRaw);
let trimTimer = null;
if (process.platform === 'linux' && trimSecs > 0 && Number.isFinite(trimSecs) && typeof hostAddon?.memTrim === 'function') {
  trimTimer = setInterval(() => {
    try {
      const t0 = performance.now();
      const r = hostAddon.memTrim();
      lastTrim = { r, ms: Math.round(performance.now() - t0) };
    } catch {}
  }, Math.max(5, trimSecs) * 1000);
  trimTimer.unref?.();
}
try {
  if (SNAP_IN) {
    const t0 = performance.now();
    const snapInDir = resolveSnapPath(SNAP_IN);
    sweepStaleSnapDirs(snapInDir);
    const snap = snapRead(snapInDir);
    // Preflight-validate snapshot metadata, bundle references, per-process images,
    // sidecar JSON files, and GPU state BEFORE clearing or modifying any host bind dirs.
    const restoreSources = snap.kernel.refs?.length ? await snapSourcesMake() : null;
    if (snap.kernel.refs?.length && (!restoreSources || (restoreSources.id ?? null) !== snap.meta.bundle)) {
      throw new Error(`restore: the snapshot's pages are by reference to bundle ${snap.meta.bundle}, and this session's is ${restoreSources?.id ?? 'none'}`);
    }
    if (!Array.isArray(snap.meta?.threads) || !snap.meta.threads.length) {
      throw new Error('restore: snapshot meta.json has no threads');
    }
    const threadsByPid = new Map();
    for (const t of snap.meta.threads) {
      if (!threadsByPid.has(t.pid)) threadsByPid.set(t.pid, []);
      threadsByPid.get(t.pid).push(t);
    }
    if (!threadsByPid.has(1)) {
      throw new Error('restore: no pid 1');
    }
    for (const [pid, ts] of threadsByPid) {
      if (!ts.some((t) => t.main)) throw new Error(`restore: pid ${pid} has no first thread`);
      if (!snap.memories.has(pid)) throw new Error(`restore: pid ${pid} is missing its memory image`);
    }
    const pfPath = join(snapInDir, 'pagefs.json');
    const pf = pageFsHost && existsSync(pfPath) ? JSON.parse(readFileSync(pfPath, 'utf8')) : null;
    const bindPlan = [];
    if (pf && process.env.GEX_SNAP_KEEP_BIND !== '1') {
      const byGuest = new Map(bindDirs);
      for (const b of pf.bindDirs ?? []) {
        if (!byGuest.has(b.gpath)) continue;
        const src = join(snapInDir, 'bind', String(b.idx));
        if (!existsSync(src)) {
          throw new Error(`restore: snapshot is missing bind dir ${src} for ${b.gpath}`);
        }
        const rawDst = byGuest.get(b.gpath);
        const absDst = resolve(rawDst);
        let realDst = absDst;
        let isMountPoint = false;
        const existed = existsSync(absDst);
        if (existed) {
          realDst = realpathSync(absDst);
          try {
            const st = statSync(realDst);
            const pst = statSync(dirname(realDst));
            if (st.dev !== pst.dev) isMountPoint = true;
          } catch {}
        }
        bindPlan.push({ src, rawDst, realDst, existed, isMountPoint });
      }
      // Refuse nested host bind directories so staging/backup siblings cannot
      // collide or become visible inside another restored bind mount.
      for (let i = 0; i < bindPlan.length; i++) {
        for (let j = i + 1; j < bindPlan.length; j++) {
          const a = bindPlan[i].realDst, b = bindPlan[j].realDst;
          if (a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)) {
            throw new Error(`restore: overlapping or nested bind directories are unsupported (${a} vs ${b})`);
          }
        }
      }
    }
    const vpPath = join(snapInDir, 'vports.json');
    const vp = existsSync(vpPath) ? JSON.parse(readFileSync(vpPath, 'utf8')) : null;
    const gfxPath = join(snapInDir, 'gfxstream.bin');
    const hasGfx = existsSync(gfxPath);
    if (hasGfx) {
      if (glAddon?.gfxstreamRestore) {
        const g0 = performance.now();
        glAddon.gfxstreamRestore(gfxPath);
        process.stderr.write(`[gex] restore: gfxstream replayed in ${(performance.now() - g0).toFixed(1)} ms\n`);
      } else {
        // Empty gfxstream.bin layout (crates/gex-node-gl/src/lib.rs):
        // magic(8) + display(1+12) + pipe_id(4) + proc_id(8) + dma_changes(8)
        // + jlen(8) + nblocks(4) + npipes(4) = 57 bytes.
        const st = statSync(gfxPath);
        let activeGfx = st.size !== 57;
        if (!activeGfx) {
          const hdr = Buffer.alloc(57);
          const fd = openSync(gfxPath, 'r');
          try {
            activeGfx = readSync(fd, hdr, 0, 57, 0) !== 57
              || hdr[8] !== 0
              || hdr.readBigUInt64LE(41) !== 0n
              || hdr.readUInt32LE(49) !== 0
              || hdr.readUInt32LE(53) !== 0;
          } finally { closeSync(fd); }
        }
        if (activeGfx || process.env.GEX_GFXSTREAM === '1') {
          throw new Error(`restore: snapshot contains active gfxstream state (${gfxPath}), but GL addon is not loaded`);
        }
      }
    } else if (process.env.GEX_GFXSTREAM === '1') {
      throw new Error(`restore: GEX_GFXSTREAM=1 is set, but snapshot is missing ${gfxPath}`);
    }
    // Restore host-side PageFs bind-dir contents, mount ID mapping, and open file
    // handles after preflight and GPU replay succeed, staging every copy first
    // and rolling back if restore fails before guest execution begins.
    const stagedBinds = [];
    const swappedBinds = [];
    let restoreRunning = false;
    const rollbackBinds = () => {
      for (const s of [...swappedBinds].reverse()) {
        try {
          if (s.inPlace) {
            if (existsSync(s.realDst)) {
              for (const entry of readdirSync(s.realDst)) rmSync(join(s.realDst, entry), { recursive: true, force: true });
            } else {
              mkdirSync(s.realDst, { recursive: true });
            }
            if (s.bakDst && existsSync(s.bakDst)) {
              cpSync(s.bakDst, s.realDst, { recursive: true, force: true, verbatimSymlinks: true, filter: snapCpFilter });
              rmSync(s.bakDst, { recursive: true, force: true });
            }
          } else {
            rmSync(s.realDst, { recursive: true, force: true });
            if (s.bakDst && existsSync(s.bakDst)) renameSync(s.bakDst, s.realDst);
          }
        } catch (err) {
          process.stderr.write(`[gex] restore: warning: bind rollback failed for ${s.realDst}: ${err?.message ?? err}\n`);
        }
      }
      for (const p of stagedBinds) {
        try { rmSync(p, { recursive: true, force: true }); } catch {}
      }
    };
    const cleanupBindBackups = () => {
      for (const s of swappedBinds) {
        if (s.bakDst) rmAsync(s.bakDst, { recursive: true, force: true }).catch(() => {});
      }
    };
    try {
      if (pf) {
        // Remap current mount IDs to the saved mount IDs by guest path so
        // reordered --bind-dir flags match the restored global kernel's MOUNTS
        // and open PageFile structs.
        if (Array.isArray(pf.mounts) && pf.mounts.length) {
          const savedByPath = new Map(pf.mounts.map(([gpath, id]) => [gpath, id]));
          const curToSaved = new Map();
          for (const [gpath, curId] of pageFsMounts) {
            const savedId = savedByPath.get(gpath);
            if (savedId !== undefined) curToSaved.set(curId, savedId);
          }
          pageFsHost.remapMounts(curToSaved);
        }
        const tag = `${process.pid}.${Date.now()}`;
        // Phase 1: copy all snapshotted bind dirs into staging dirs before
        // touching any live destination.
        for (const item of bindPlan) {
          const stageDst = `${item.realDst}.snap-new.${tag}`;
          rmSync(stageDst, { recursive: true, force: true });
          mkdirSync(dirname(stageDst), { recursive: true });
          mkdirSync(stageDst, { recursive: true });
          stagedBinds.push(stageDst);
          cpSync(item.src, stageDst, { recursive: true, force: true, verbatimSymlinks: true, filter: snapCpFilter });
          item.stageDst = stageDst;
        }
        // Phase 2: swap each staged tree into place, keeping a backup until
        // `onRunning` confirms the restored session started.
        for (const item of bindPlan) {
          const bakDst = item.existed ? `${item.realDst}.snap-bak.${tag}` : null;
          let swappedInPlace = item.isMountPoint;
          if (!swappedInPlace) {
            try {
              if (bakDst) {
                rmSync(bakDst, { recursive: true, force: true });
                renameSync(item.realDst, bakDst);
              }
              try {
                renameSync(item.stageDst, item.realDst);
              } catch (err) {
                if (bakDst && existsSync(bakDst)) {
                  try { renameSync(bakDst, item.realDst); } catch {}
                }
                throw err;
              }
              swappedBinds.push({ realDst: item.realDst, bakDst, inPlace: false });
              continue;
            } catch (err) {
              if (!['EXDEV', 'EBUSY', 'EACCES', 'EPERM'].includes(err?.code)) throw err;
              swappedInPlace = true;
            }
          }
          // Mount-point or non-renameable destination: copy backup first, then
          // replace contents in place from the verified staged copy.
          if (bakDst) {
            rmSync(bakDst, { recursive: true, force: true });
            mkdirSync(bakDst, { recursive: true });
            cpSync(item.realDst, bakDst, { recursive: true, force: true, verbatimSymlinks: true, filter: snapCpFilter });
          }
          mkdirSync(item.realDst, { recursive: true });
          for (const entry of readdirSync(item.realDst)) {
            rmSync(join(item.realDst, entry), { recursive: true, force: true });
          }
          cpSync(item.stageDst, item.realDst, { recursive: true, force: true, verbatimSymlinks: true, filter: snapCpFilter });
          rmSync(item.stageDst, { recursive: true, force: true });
          swappedBinds.push({ realDst: item.realDst, bakDst, inPlace: true });
        }
        const res = await pageFsHost.restoreHandles(pf.handles);
        process.stderr.write(`[gex] restore: pagefs ${res.restored} open handles restored${res.skipped ? ` (${res.skipped} skipped)` : ''}\n`);
      }
      if (vp) {
        if (vportServer) {
          const res = await vportServer.restore(vp);
          if (res.restored || res.skipped) {
            process.stderr.write(`[gex] restore: vports ${res.restored} reconnected${res.skipped ? ` (${res.skipped} skipped)` : ''}\n`);
          }
        } else if ((vp?.open?.length ?? 0) > 0) {
          process.stderr.write(`[gex] restore: warning: snapshot had ${vp.open.length} open virtio port(s), but GEX_EMULATOR_MODEM/BLUETOOTH is not configured\n`);
        }
      }
      process.stderr.write(`[gex] restore: read in ${(performance.now() - t0).toFixed(1)} ms\n`);
      status = await Promise.race([
        host.restore(snap, {
          sources: restoreSources,
          onRunning: (ms) => {
            restoreRunning = true;
            cleanupBindBackups();
            process.stderr.write(`[gex] restore: ${snap.meta.threads.length} threads running ${ms.toFixed(1)} ms after the read\n`);
          },
        }),
        gfxDeadPromise,
      ]);
    } catch (err) {
      if (!restoreRunning) {
        await host.stop();
        rollbackBinds();
      }
      throw err;
    }
  } else {
  if (SNAP_OUT) {
    process.on('SIGUSR2', onSnapSignal);
  }
  if (SNAP_OUT && !SNAP_AT && SNAP_AFTER_MS !== null && Number.isFinite(SNAP_AFTER_MS) && SNAP_AFTER_MS >= 0) {
    snapAfterTimer = setTimeout(() => {
      triggerSnap();
    }, SNAP_AFTER_MS);
    snapAfterTimer.unref?.();
  }
  let xcCpTimer = null;
  let xcCpInFlight = false;
  let xcCpLastSaved = 0;
  let xcCpPruned = false;
  let xcCpDisabled = false;
  let xcCpBackoffMs = 15000;
  let xcCpNextAt = 0;
  let sigShuttingDown = false;
  const activeXcName = resolvedXcacheName;
  const activeXcPrefix = process.env.GEX_XCACHE ? `${process.env.GEX_XCACHE}-` : '';
  const runFinalXcacheCheckpoint = async (label) => {
    if (!hostKExp || !activeXcName || process.env.GEX_XCACHE_CHECKPOINT !== '1' || xcCpInFlight || xcCpDisabled) return;
    xcCpInFlight = true;
    let cpTimer = null;
    try {
      const minB = process.env.GEX_XCACHE_MIN ? Number(process.env.GEX_XCACHE_MIN) : (2 << 20);
      const res = await Promise.race([
        host.xcacheCheckpoint(hostKExp, { name: activeXcName, minBytes: minB, label }),
        new Promise((r) => {
          cpTimer = setTimeout(() => r(null), 8000);
          cpTimer.unref?.();
        }),
      ]);
      if (res?.saved && !xcCpPruned && activeXcPrefix && activeXcName.startsWith(activeXcPrefix)) {
        xcCpPruned = true;
        xcPrune(activeXcPrefix, activeXcName).catch(() => {});
      }
    } catch {} finally {
      if (cpTimer) clearTimeout(cpTimer);
      xcCpInFlight = false;
    }
  };
  const onTermSignal = async (sig) => {
    const code = sig === 'SIGINT' ? 130 : 143;
    if (sigShuttingDown) {
      process.exit(code);
    }
    sigShuttingDown = true;
    if (xcCpTimer) { clearInterval(xcCpTimer); xcCpTimer = null; }
    await runFinalXcacheCheckpoint(sig);
    let stopTimer = null;
    try {
      await Promise.race([
        host.stop(),
        new Promise((r) => {
          stopTimer = setTimeout(r, 5000);
          stopTimer.unref?.();
        }),
      ]);
    } catch {} finally {
      if (stopTimer) clearTimeout(stopTimer);
    }
    process.exit(code);
  };
  if (process.env.GEX_XCACHE_CHECKPOINT === '1' && activeXcName && hostKExp?.k_store_unsaved_bytes) {
    process.on('SIGINT', onTermSignal);
    process.on('SIGTERM', onTermSignal);
    xcCpTimer = setInterval(async () => {
      if (xcCpInFlight || sigShuttingDown || xcCpDisabled) return;
      if (Date.now() < xcCpNextAt) return;
      const unsaved = hostKExp.k_store_unsaved_bytes() >>> 0;
      const baseMin = process.env.GEX_XCACHE_MIN ? Number(process.env.GEX_XCACHE_MIN) : (8 << 20);
      const threshold = Math.max(baseMin, Math.floor(xcCpLastSaved * 0.25));
      if (unsaved < threshold) return;
      xcCpInFlight = true;
      try {
        const res = await host.xcacheCheckpoint(hostKExp, { name: activeXcName, minBytes: threshold, label: 'growth' });
        if (res?.saved) {
          xcCpLastSaved = res.bytes;
          xcCpBackoffMs = 15000;
          xcCpNextAt = 0;
          if (!xcCpPruned && activeXcPrefix && activeXcName.startsWith(activeXcPrefix)) {
            xcCpPruned = true;
            xcPrune(activeXcPrefix, activeXcName).catch(() => {});
          }
        } else if (res?.reason === 'over_mark_limit') {
          xcCpDisabled = true;
        } else if (res?.reason === 'error' || res?.reason === 'oom') {
          xcCpBackoffMs = Math.min(600_000, xcCpBackoffMs * 4);
          xcCpNextAt = Date.now() + xcCpBackoffMs;
        }
      } catch {
        xcCpBackoffMs = Math.min(600_000, xcCpBackoffMs * 4);
        xcCpNextAt = Date.now() + xcCpBackoffMs;
      } finally {
        xcCpInFlight = false;
      }
    }, 15000);
    xcCpTimer.unref?.();
  }
  status = await Promise.race([
    host.start({
      elf,
      files,
      args,
      opts: {
        strace,
        lazy,
        // GEX_STRACE_PID=N: narrate that one process (a forked child too; options.mjs).
        ...envOptions(process.env, 'opts'),
        mtimes,
        xattrs,
        // The debugging switches, in the run's own options as well as the boot
        // message: `opts` is what a fork record carries to a child's Worker.
        traceBlocks: !!process.env.GEX_TRACE_BLOCKS,
        traceMisses: !!process.env.GEX_TRACE_MISSES,
        dlChecked: process.env.GEX_DL_CHECKED_CALLS === '1',
        jitDiag: !!process.env.GEX_JIT_DIAG,
        checkSp: !!process.env.GEX_CHECK_SP,
        watchMem: process.env.GEX_WATCH_MEM || undefined,
        noIntrinsics: !!process.env.GEX_NO_INTRINSICS,
        intrinsicMask: process.env.GEX_INTRINSIC_MASK ? Number(process.env.GEX_INTRINSIC_MASK) : undefined,
        // The suite compares this run against QEMU on the same machine, and QEMU
        // reports the real user.
        // GEX_UID=0 runs the guest as root (a rootfs's dpkg wants it).
        uid: process.env.GEX_UID !== undefined ? Number(process.env.GEX_UID) : process.getuid?.(),
        gid: process.env.GEX_UID !== undefined ? Number(process.env.GEX_UID) : process.getgid?.(),
        stdin: readStdin(),
        cwd,
        env: env.length ? env : undefined,
        dirs,
        hard,
        symlinks,
        modes,
        // GEX_PINS names a layout written by `gexc build --closure`. Every
        // object in it is placed exactly where the build assumed, which is
        // what makes a module built against those addresses correct -- and it
        // goes into the *global* placement table too, so every process of the
        // run agrees rather than only the first.
        pins: readPins(),
      },
    }),
    gfxDeadPromise,
  ]);
  if (xcCpTimer) { clearInterval(xcCpTimer); xcCpTimer = null; }
  process.off('SIGINT', onTermSignal);
  process.off('SIGTERM', onTermSignal);
  await runFinalXcacheCheckpoint('exit');
  }
} catch (e) {
  process.stderr.write(`gex: ${e?.message ?? e}\n`);
  status = 1;
  // `start` stops the Workers only when pid 1 exits; one that threw would
  // otherwise keep node alive until the caller's timeout.
  await host.stop();
} finally {
  if (trimTimer) clearInterval(trimTimer);
  if (censusTimer) clearInterval(censusTimer);
  censusAbort.abort();
  if (snapAfterTimer) clearTimeout(snapAfterTimer);
  if (SNAP_OUT && !SNAP_IN) process.off('SIGUSR2', onSnapSignal);
}
// `process.exitCode`, not `process.exit`: the guest's output goes through
// `process.stdout`/`process.stderr` (async when a pipe), and `process.exit`
// does not wait for them to drain. Setting the code lets node finish the writes.
if (glServer) glServer.stop();
if (gfxstreamServer) gfxstreamServer.stop();
if (vportServer) vportServer.stop();
if (pageFsHost) pageFsHost.stop();
if (hostForwardConns.size > 0) {
  await Promise.all([...hostForwardConns].map((c) => c.flushAndClose()));
}
for (const s of hostForwards) { try { s.close(); } catch {} }
if (SINGLE && process.env.GEX_SINGLE_STATS) {
  process.stderr.write(`[single] fibers ${FiberWorker.count}, sched ${JSON.stringify(sched.stats)}\n`);
}
if (process.env.GEX_MEM_AUDIT === '1') {
  process.stderr.write(`[mem-audit-final]\n${formatMemAudit()}`);
}
if (process.env.GEX_AUDIO_TAP) audioTap();
process.exitCode = status;
