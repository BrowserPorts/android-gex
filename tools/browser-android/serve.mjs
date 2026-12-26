#!/usr/bin/env node
// Local COOP/COEP + HTTP Range + WebSocket vport server for booting Android 17
// inside stock Chrome (`tools/browser-android/`).
//
// Strictly binds to 127.0.0.1, jails sysroot paths via realpath, verifies
// Origin on /ws/vport/<name>, and precomputes an immutable sysroot metadata
// manifest (with xattrs: user.gex.owner, security.selinux, posix_acl_*) once
// at startup so the browser PageFs Worker serves all metadata in 0 ms.

import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';
import { pipeline } from 'node:stream';
import { createRequire } from 'node:module';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const require = createRequire(import.meta.url);

// --- CLI parsing ---
let port = 8787;
let sysroot = process.env.GEX_ANDROID_SYSROOT || '/Volumes/GexBuild/android-oracle/root';
let modemDir = process.env.GEX_MODEM || '/Volumes/GexBuild/gex-modem';
let glAddonPath = process.env.GEX_GL_ADDON || '/Volumes/GexBuild/gex-test-target/release/gex_node_gl.node';
let displayWidth = 1080;
let displayHeight = 1920;
let displayDpi = 420;
let useModem = true;
let artUseJit = process.env.GEX_ART_USEJIT !== '0';
let cgenDir = process.env.GEX_CGEN_DIR ? path.resolve(process.env.GEX_CGEN_DIR) : '';
let elfUnits = process.env.GEX_ELF_UNITS || '';

const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--port' && argv[i + 1]) port = Number(argv[++i]);
  else if (a === '--sysroot' && argv[i + 1]) sysroot = path.resolve(argv[++i]);
  else if (a === '--modem' && argv[i + 1]) modemDir = path.resolve(argv[++i]);
  else if (a === '--no-modem') useModem = false;
  else if (a === '--no-art-jit') artUseJit = false;
  else if (a === '--cgen-dir' && argv[i + 1]) cgenDir = path.resolve(argv[++i]);
  else if (a === '--elf-units' && argv[i + 1]) elfUnits = argv[++i];
  else if (a === '--gl-addon' && argv[i + 1]) glAddonPath = path.resolve(argv[++i]);
  else if (a === '--size' && argv[i + 1]) {
    const [w, h] = argv[++i].split('x').map(Number);
    if (w > 0 && h > 0) { displayWidth = w; displayHeight = h; }
  } else if (a === '--dpi' && argv[i + 1]) displayDpi = Number(argv[++i]) || 420;
}

const cgenLoggedHits = new Set();
const CGEN_REAL = cgenDir && fs.existsSync(cgenDir) ? fs.realpathSync(cgenDir) : '';
const CGEN_DIGEST = (() => {
  if (!CGEN_REAL) return '';
  const h = crypto.createHash('sha256');
  const entries = fs.readdirSync(CGEN_REAL).sort();
  for (const name of entries) {
    const full = path.join(CGEN_REAL, name);
    try {
      const st = fs.statSync(full);
      if (st.isDirectory()) {
        for (const sub of ['c.wasm', 'c.entries']) {
          const sf = path.join(full, sub);
          if (fs.existsSync(sf)) {
            const sst = fs.statSync(sf);
            h.update(`${name}/${sub}:${sst.size}:${Math.trunc(sst.mtimeMs)}\n`);
          }
        }
      }
    } catch {}
  }
  return h.digest('hex').slice(0, 16);
})();

const SYSROOT_REAL = fs.realpathSync(sysroot);
if (!fs.existsSync(path.join(SYSROOT_REAL, 'system/bin'))) {
  console.error(`[browser-android] Invalid Android sysroot: ${SYSROOT_REAL}`);
  process.exit(1);
}

// --- Native xattr reader (`gex_node_gl.node` fsLgetxattr, or macOS/Linux fallback) ---
let fsLgetxattr = null;
if (glAddonPath && fs.existsSync(glAddonPath)) {
  try {
    const addon = require(glAddonPath);
    if (typeof addon?.fsLgetxattr === 'function') {
      fsLgetxattr = addon.fsLgetxattr;
      console.log(`[browser-android] Loaded native fsLgetxattr from ${glAddonPath}`);
    }
  } catch (e) {
    console.warn(`[browser-android] Could not load ${glAddonPath} for xattrs (${e.message}); falling back to Python/CLI xattr reader`);
  }
}

const xattrScratch = new Uint8Array(4096);
const dec = new TextDecoder();

function readXattrNative(fullPath, name) {
  if (!fsLgetxattr) return null;
  const n = fsLgetxattr(fullPath, name, xattrScratch);
  if (n >= 0) return Buffer.from(xattrScratch.subarray(0, n));
  return null;
}

// Fast single-process Python bulk xattr reader fallback if native addon is unavailable.
let bulkXattrMap = null;
function buildBulkXattrMap() {
  if (fsLgetxattr) return;
  const py = spawnSync('python3', ['-c', `
import os, sys, json, base64, ctypes
root = sys.argv[1]
names = [b"user.gex.owner", b"user.gex.selinux", b"security.selinux", b"user.gex.posix_acl_access", b"user.gex.posix_acl_default"]
out = {}
if sys.platform == "darwin":
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
    libc.getxattr.restype = ctypes.c_ssize_t
    XATTR_NOFOLLOW = 0x0001
    buf = ctypes.create_string_buffer(4096)
    def getx(p, nm):
        n = libc.getxattr(p, nm, buf, 4096, 0, XATTR_NOFOLLOW)
        return buf.raw[:n] if n >= 0 else None
else:
    def getx(p, nm):
        try:
            return os.getxattr(p, nm, follow_symlinks=False)
        except OSError:
            return None
for dirpath, dirs, files in os.walk(root):
    for entry in [dirpath] + [os.path.join(dirpath, d) for d in dirs] + [os.path.join(dirpath, f) for f in files]:
        rel = os.path.relpath(entry, root)
        pb = entry.encode("utf-8", "surrogateescape")
        rec = {}
        for nm in names:
            v = getx(pb, nm)
            if v is not None:
                rec[nm.decode()] = base64.b64encode(v).decode("ascii")
        if rec:
            out[rel] = rec
sys.stdout.write(json.dumps(out))
`, SYSROOT_REAL], { maxBuffer: 64 * 1024 * 1024 });
  if (py.status !== 0) {
    console.error(`[browser-android] FATAL: failed to read sysroot xattrs: ${py.stderr?.toString()}`);
    process.exit(1);
  }
  bulkXattrMap = JSON.parse(py.stdout.toString('utf8'));
  console.log(`[browser-android] Read xattrs for ${Object.keys(bulkXattrMap).length} entries via ctypes`);
}

function getXattr(fullPath, relFromSysroot, name) {
  if (fsLgetxattr) return readXattrNative(fullPath, name);
  const b64 = bulkXattrMap?.[relFromSysroot]?.[name];
  return b64 ? Buffer.from(b64, 'base64') : null;
}

// --- Precompute immutable sysroot manifest ---
const SKIP_TOP = new Set(['proc', 'dev', 'sys', 'lost+found', '~']);
const WRITABLE_TOP = new Set(['tmp', 'data', 'cache', 'mnt', 'metadata', 'config', 'debug_ramdisk', 'storage', 'run', 'var']);

function buildSysrootManifest() {
  const t0 = performance.now();
  buildBulkXattrMap();

  const partitions = {}; // partName -> { "/rel": node }
  const topSymlinks = {};
  const topFiles = []; // [{ path, mode, mtime, b64 }]
  const writableDirs = [];
  let ownerHits = 0;
  let selinuxHits = 0;
  let totalNodes = 0;

  const isHostRoot = typeof process.getuid === 'function' && process.getuid() === 0;

  const statNode = (fullPath, relFromSysroot, st) => {
    let uid = isHostRoot ? st.uid : 0xffffffff;
    let gid = isHostRoot ? st.gid : 0xffffffff;
    const ownerBuf = getXattr(fullPath, relFromSysroot, 'user.gex.owner');
    if (ownerBuf) {
      const parts = dec.decode(ownerBuf).trim().split(/\s+/);
      if (parts.length >= 2) {
        const u = Number(parts[0]), g = Number(parts[1]);
        if (Number.isInteger(u) && Number.isInteger(g)) {
          uid = u;
          gid = g;
          ownerHits++;
        }
      }
    }
    const xattrs = {};
    const sel = getXattr(fullPath, relFromSysroot, 'user.gex.selinux') ?? getXattr(fullPath, relFromSysroot, 'security.selinux');
    if (sel) {
      xattrs['security.selinux'] = sel.toString('base64');
      selinuxHits++;
    }
    const aclA = getXattr(fullPath, relFromSysroot, 'user.gex.posix_acl_access');
    if (aclA) xattrs['system.posix_acl_access'] = aclA.toString('base64');
    const aclD = getXattr(fullPath, relFromSysroot, 'user.gex.posix_acl_default');
    if (aclD) xattrs['system.posix_acl_default'] = aclD.toString('base64');

    const node = {
      t: st.isDirectory() ? 'd' : st.isSymbolicLink() ? 'l' : 'f',
      m: st.mode & 0o7777,
      s: st.size,
      mt: Math.trunc(st.mtimeMs),
      i: st.ino,
      u: uid,
      g: gid,
    };
    if (st.isSymbolicLink()) node.l = fs.readlinkSync(fullPath);
    if (Object.keys(xattrs).length > 0) node.x = xattrs;
    totalNodes++;
    return node;
  };

  for (const name of fs.readdirSync(SYSROOT_REAL)) {
    if (SKIP_TOP.has(name)) continue;
    const full = path.join(SYSROOT_REAL, name);
    let st;
    try { st = fs.lstatSync(full); } catch { continue; }
    const gpath = `/${name}`;
    if (st.isSymbolicLink()) {
      topSymlinks[gpath] = fs.readlinkSync(full);
    } else if (st.isDirectory()) {
      if (WRITABLE_TOP.has(name)) {
        writableDirs.push(gpath);
      } else {
        const nodes = {};
        const walk = (absDir, relInPart) => {
          const dirRelRoot = relInPart === '/' ? name : `${name}${relInPart}`;
          const dst = fs.lstatSync(absDir);
          const dirNode = statNode(absDir, dirRelRoot, dst);
          const entries = fs.readdirSync(absDir, { withFileTypes: true });
          const children = [];
          for (const ent of entries) {
            const childAbs = path.join(absDir, ent.name);
            const childRel = relInPart === '/' ? `/${ent.name}` : `${relInPart}/${ent.name}`;
            const childRelRoot = `${name}${childRel}`;
            let cst;
            try { cst = fs.lstatSync(childAbs); } catch { continue; }
            const ct = cst.isDirectory() ? 'd' : cst.isSymbolicLink() ? 'l' : 'f';
            children.push([ent.name, ct]);
            if (cst.isDirectory()) {
              walk(childAbs, childRel);
            } else {
              nodes[childRel] = statNode(childAbs, childRelRoot, cst);
            }
          }
          dirNode.c = children;
          nodes[relInPart] = dirNode;
        };
        walk(full, '/');
        partitions[name] = nodes;
      }
    } else if (st.isFile()) {
      topFiles.push({
        path: gpath,
        mode: st.mode & 0o7777,
        mtime: Math.trunc(st.mtimeMs / 1000),
        b64: fs.readFileSync(full).toString('base64'),
      });
    }
  }

  if (ownerHits === 0 || selinuxHits === 0) {
    console.error(`[browser-android] FATAL: sysroot xattrs missing (owners=${ownerHits}, selinux=${selinuxHits})! Refusing to boot broken image.`);
    process.exit(1);
  }
  const json = JSON.stringify({ partitions });
  const manifestJson = Buffer.from(json);
  const manifestEtag = `"${crypto.createHash('sha256').update(manifestJson).digest('hex').slice(0, 16)}"`;
  const elapsed = (performance.now() - t0).toFixed(0);
  console.log(
    `[browser-android] Manifest built in ${elapsed}ms: ${Object.keys(partitions).length} RO partitions, `
    + `${totalNodes} nodes (${ownerHits} owners, ${selinuxHits} selinux labels), ${(json.length / 1024).toFixed(0)} KiB JSON`,
  );
  return { manifestJson, manifestEtag, partitionNames: Object.keys(partitions), topSymlinks, topFiles, writableDirs };
}

const manifest = buildSysrootManifest();

// --- Allowlisted static roots (realpath-confined) ---
const ALLOWED_STATIC_ROOTS = [
  'tools/browser-android',
  'hosts/browser/js',
  'runtime/src',
  'runtime/vendor',
  'runtime/files/out/gex',
].flatMap((prefix) => {
  const abs = path.join(REPO_ROOT, prefix);
  try {
    return [{ prefix: `${prefix}/`, real: fs.realpathSync(abs) }];
  } catch {
    return [];
  }
});

// --- Android boot overlays & browser-tuned ES 3.0 bootconfig ---
const ORACLE_DIR = path.join(REPO_ROOT, 'tests/android/oracle');
const FIRSTSTAGE_PATH = path.join(REPO_ROOT, 'tests/android/bin/firststage');
if (!fs.existsSync(FIRSTSTAGE_PATH)) {
  console.error(`[browser-android] Missing ${FIRSTSTAGE_PATH} (run tests/android/build.sh first)`);
  process.exit(1);
}

// Use OpenGL ES 3.0 (196608 = 0x30000) to match WebGL2's ANDROID_EMU_gles_max_version_3_0.
const baseBootconfig = fs.readFileSync(path.join(ORACLE_DIR, 'bootconfig'), 'utf8');
const OPENGLES_RE = /androidboot\.opengles\.version\s*=\s*"\d+"/;
if (!OPENGLES_RE.test(baseBootconfig)) {
  throw new Error(`Missing androidboot.opengles.version in ${path.join(ORACLE_DIR, 'bootconfig')}`);
}
let browserBootconfig = baseBootconfig.replace(OPENGLES_RE, 'androidboot.opengles.version = "196608"');
if (!artUseJit) {
  if (!browserBootconfig.endsWith('\n')) browserBootconfig += '\n';
  browserBootconfig += 'androidboot.gex.usejit = "false"\n';
}
const fstabKeepPath = path.join(ORACLE_DIR, 'fstab.gex-keep');
const fstabKeepBytes = fs.readFileSync(fstabKeepPath);
const fstabKeepMtime = Math.trunc(fs.statSync(fstabKeepPath).mtimeMs / 1000);
const initRcPath = path.join(ORACLE_DIR, 'init.gex.rc');
const baseInitRc = fs.readFileSync(initRcPath, 'utf8');
const initRcMtime = Math.trunc(fs.statSync(initRcPath).mtimeMs / 1000);
const initRcBytes = Buffer.from(
  baseInitRc.replace(/setprop\s+qemu\.sf\.lcd_density\s+\d+/, `setprop qemu.sf.lcd_density ${displayDpi}`),
  'utf8',
);
const firststageBytes = fs.readFileSync(FIRSTSTAGE_PATH);
const firststageMtime = Math.trunc(fs.statSync(FIRSTSTAGE_PATH).mtimeMs / 1000);

// --- Optional gex-modem daemon for radio HAL ---
let modemProc = null;
let modemSockPath = null;
let modemTmpDir = null;
const configuredVports = new Map();

function startModemIfAvailable() {
  if (!useModem) return;
  const modemBin = path.join(modemDir, 'gex-modem');
  const artifactsDir = path.join(modemDir, 'artifacts');
  if (!fs.existsSync(modemBin)) {
    console.warn(`[browser-android] gex-modem not found at ${modemBin}; booting without modem vport`);
    return;
  }
  modemTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gexmodem-web-'));
  modemSockPath = path.join(modemTmpDir, 's');
  const stateDir = path.join(modemTmpDir, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  modemProc = spawn(modemBin, [modemSockPath], {
    env: { ...process.env, GEX_MODEM_ARTIFACTS: artifactsDir, GEX_MODEM_STATE: stateDir },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  modemProc.stderr.on('data', (d) => {
    const line = d.toString().trim();
    if (line) console.log(`[gex-modem] ${line}`);
  });
  modemProc.on('error', (err) => {
    console.error(`[gex-modem] spawn error: ${err.message}`);
    configuredVports.delete('modem');
  });
  modemProc.on('exit', (code, sig) => {
    console.log(`[gex-modem] exited code=${code} sig=${sig}`);
  });
  configuredVports.set('modem', { path: modemSockPath });
  console.log(`[browser-android] Started gex-modem on ${modemSockPath}`);
}

startModemIfAvailable();

function cleanup() {
  if (modemProc) {
    try { modemProc.kill('SIGTERM'); } catch {}
    modemProc = null;
  }
  if (modemTmpDir) {
    try { fs.rmSync(modemTmpDir, { recursive: true, force: true }); } catch {}
    modemTmpDir = null;
  }
}
process.on('SIGINT', () => { cleanup(); process.exit(0); });
process.on('SIGTERM', () => { cleanup(); process.exit(0); });
process.on('exit', cleanup);

// --- Minimal zero-dependency RFC 6455 WebSocket binary frame codec ---
const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const WS_MAX_FRAME_BYTES = 16 * 1024 * 1024;

function encodeWsClose(code) {
  const p = Buffer.allocUnsafe(2);
  p.writeUInt16BE(code, 0);
  return encodeWsFrame(0x8, p);
}

function encodeWsFrame(opcode, payload) {
  const len = payload.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.allocUnsafe(2);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = len;
  } else if (len < 65536) {
    hdr = Buffer.allocUnsafe(4);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.allocUnsafe(10);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, payload]);
}

function attachWsBridge(clientSock, head, backendSock) {
  let buf = head?.length ? Buffer.from(head) : Buffer.alloc(0);
  let closed = false;
  const closeBoth = (graceful = false) => {
    if (closed) return;
    closed = true;
    if (graceful) {
      try { clientSock.end(); } catch {}
      try { backendSock.end(); } catch {}
      const t = setTimeout(() => {
        try { clientSock.destroy(); } catch {}
        try { backendSock.destroy(); } catch {}
      }, 1000);
      t.unref?.();
    } else {
      try { clientSock.destroy(); } catch {}
      try { backendSock.destroy(); } catch {}
    }
  };

  backendSock.on('data', (chunk) => {
    if (closed || !chunk.length) return;
    const ok = clientSock.write(encodeWsFrame(0x2, chunk));
    if (!ok) backendSock.pause();
  });
  clientSock.on('drain', () => {
    if (!closed) backendSock.resume();
  });
  backendSock.on('end', () => {
    if (!closed) {
      try { clientSock.write(encodeWsClose(1000)); } catch {}
      closeBoth(true);
    }
  });
  backendSock.on('error', () => closeBoth(false));
  backendSock.on('close', () => closeBoth(false));

  const processBuffer = () => {
    while (!closed && buf.length >= 2) {
      const b0 = buf[0], b1 = buf[1];
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      if (rsv !== 0 || !masked) {
        try { clientSock.write(encodeWsClose(1002)); } catch {}
        closeBoth(true);
        return;
      }
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > BigInt(WS_MAX_FRAME_BYTES)) {
          try { clientSock.write(encodeWsClose(1009)); } catch {}
          closeBoth(true);
          return;
        }
        len = Number(bigLen);
        off = 10;
      }
      if (len > WS_MAX_FRAME_BYTES) {
        try { clientSock.write(encodeWsClose(1009)); } catch {}
        closeBoth(true);
        return;
      }
      const need = off + 4 + len;
      if (buf.length < need) return;
      const mask = buf.subarray(off, off + 4);
      const payload = Buffer.allocUnsafe(len);
      const src = buf.subarray(off + 4, need);
      for (let i = 0; i < len; i++) payload[i] = src[i] ^ mask[i & 3];
      buf = buf.subarray(need);
      if (opcode === 0x8) { // close
        try { clientSock.write(encodeWsClose(1000)); } catch {}
        closeBoth(true);
        return;
      } else if (opcode === 0x9) { // ping -> pong
        clientSock.write(encodeWsFrame(0xA, payload));
      } else if (opcode === 0xA) { // pong
        // ignore unsolicited pong
      } else if (opcode === 0x1 || opcode === 0x2 || opcode === 0x0) {
        if (payload.length) {
          const ok = backendSock.write(payload);
          if (!ok) clientSock.pause();
        }
      } else {
        try { clientSock.write(encodeWsClose(1002)); } catch {}
        closeBoth(true);
        return;
      }
    }
  };

  clientSock.on('data', (chunk) => {
    if (closed) return;
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    processBuffer();
  });
  backendSock.on('drain', () => {
    if (!closed) clientSock.resume();
  });
  clientSock.on('error', () => closeBoth(false));
  clientSock.on('close', () => closeBoth(false));
  if (buf.length) processBuffer();
}

// --- HTTP server ---
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
};

const COOP_HEADERS = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

function isAllowedHost(req) {
  const addr = server.address();
  if (!addr || typeof addr === 'string') return false;
  const host = String(req.headers.host || '').toLowerCase();
  return host === `127.0.0.1:${addr.port}` || host === `localhost:${addr.port}`;
}

function serveFileRange(req, res, absPath, contentType, cacheControl) {
  let st;
  try { st = fs.statSync(absPath); } catch {
    res.writeHead(404, COOP_HEADERS);
    res.end('not found');
    return;
  }
  if (!st.isFile()) {
    res.writeHead(404, COOP_HEADERS);
    res.end('not found');
    return;
  }
  const size = st.size;
  const etag = `W/"${size}-${Math.trunc(st.mtimeMs)}"`;
  const rangeHdr = req.headers.range;
  if (!rangeHdr && req.headers['if-none-match'] === etag) {
    res.writeHead(304, { ...COOP_HEADERS, ETag: etag, 'Cache-Control': cacheControl });
    res.end();
    return;
  }
  if (rangeHdr && rangeHdr.startsWith('bytes=')) {
    let start, end;
    const suffix = rangeHdr.match(/^bytes=-(\d+)$/);
    const explicit = rangeHdr.match(/^bytes=(\d+)-(\d*)$/);
    if (suffix) {
      const want = Number(suffix[1]);
      if (want <= 0 || size === 0) {
        res.writeHead(416, { ...COOP_HEADERS, 'Content-Range': `bytes */${size}` });
        res.end();
        return;
      }
      start = Math.max(0, size - want);
      end = size - 1;
    } else if (explicit) {
      start = Number(explicit[1]);
      end = explicit[2] ? Math.min(Number(explicit[2]), size - 1) : size - 1;
    } else {
      res.writeHead(416, { ...COOP_HEADERS, 'Content-Range': `bytes */${size}` });
      res.end();
      return;
    }
    if (start > end || start >= size) {
      res.writeHead(416, { ...COOP_HEADERS, 'Content-Range': `bytes */${size}` });
      res.end();
      return;
    }
    const len = end - start + 1;
    res.writeHead(206, {
      ...COOP_HEADERS,
      'Content-Type': contentType,
      'Content-Length': len,
      'Content-Range': `bytes ${start}-${end}/${size}`,
      'Accept-Ranges': 'bytes',
      ETag: etag,
      'Cache-Control': cacheControl,
    });
    if (req.method === 'HEAD') { res.end(); return; }
    pipeline(fs.createReadStream(absPath, { start, end }), res, () => {});
    return;
  }
  res.writeHead(200, {
    ...COOP_HEADERS,
    'Content-Type': contentType,
    'Content-Length': size,
    'Accept-Ranges': 'bytes',
    ETag: etag,
    'Cache-Control': cacheControl,
  });
  if (req.method === 'HEAD') { res.end(); return; }
  pipeline(fs.createReadStream(absPath), res, () => {});
}

const server = http.createServer((req, res) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { ...COOP_HEADERS, Allow: 'GET, HEAD' });
    res.end('method not allowed');
    return;
  }
  if (!isAllowedHost(req)) {
    res.writeHead(403, COOP_HEADERS);
    res.end('forbidden host');
    return;
  }
  let pathname;
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    pathname = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400, COOP_HEADERS);
    res.end('bad request');
    return;
  }

  if (pathname === '/' || pathname === '/index.html') {
    serveFileRange(req, res, path.join(HERE, 'index.html'), 'text/html; charset=utf-8', 'no-store');
    return;
  }

  if (pathname === '/api/boot-config') {
    const payload = JSON.stringify({
      display: { width: displayWidth, height: displayHeight, dpi: displayDpi },
      manifestEtag: manifest.manifestEtag,
      bootconfig: browserBootconfig,
      partitions: manifest.partitionNames,
      topSymlinks: manifest.topSymlinks,
      topFiles: manifest.topFiles,
      writableDirs: manifest.writableDirs,
      overlays: {
        '/firststage': { mode: 0o755, mtime: firststageMtime, b64: firststageBytes.toString('base64') },
        '/vendor/etc/fstab.ranchu': { mode: 0o644, mtime: fstabKeepMtime, b64: fstabKeepBytes.toString('base64') },
        '/init.ranchu.rc': { mode: 0o644, mtime: initRcMtime, b64: initRcBytes.toString('base64') },
      },
      vports: {
        modem: configuredVports.has('modem'),
        bluetooth: configuredVports.has('bluetooth'),
      },
      cgenUrl: CGEN_REAL ? '/cgen' : '',
      cgenDigest: CGEN_DIGEST,
      elfUnits: CGEN_REAL ? elfUnits : '',
    });
    res.writeHead(200, {
      ...COOP_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(payload),
      'Cache-Control': 'no-store',
    });
    res.end(payload);
    return;
  }

  if (pathname === '/api/sysroot-manifest') {
    if (req.headers['if-none-match'] === manifest.manifestEtag) {
      res.writeHead(304, { ...COOP_HEADERS, ETag: manifest.manifestEtag, 'Cache-Control': 'no-cache' });
      res.end();
      return;
    }
    res.writeHead(200, {
      ...COOP_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': manifest.manifestJson.length,
      ETag: manifest.manifestEtag,
      'Cache-Control': 'no-cache',
    });
    res.end(manifest.manifestJson);
    return;
  }

  if (pathname.startsWith('/sysroot/')) {
    const rel = pathname.slice('/sysroot/'.length).replace(/^\/+/, '');
    const candidate = path.resolve(SYSROOT_REAL, rel);
    if (candidate !== SYSROOT_REAL && !candidate.startsWith(SYSROOT_REAL + path.sep)) {
      res.writeHead(403, COOP_HEADERS);
      res.end('forbidden');
      return;
    }
    let real;
    try { real = fs.realpathSync(candidate); } catch {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    if (real !== SYSROOT_REAL && !real.startsWith(SYSROOT_REAL + path.sep)) {
      res.writeHead(403, COOP_HEADERS);
      res.end('forbidden');
      return;
    }
    serveFileRange(req, res, real, 'application/octet-stream', 'no-cache');
    return;
  }

  if (pathname.startsWith('/cgen/')) {
    if (!CGEN_REAL) {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    const rel = pathname.slice('/cgen/'.length).replace(/^\/+/, '');
    const candidate = path.resolve(CGEN_REAL, rel);
    if (candidate !== CGEN_REAL && !candidate.startsWith(CGEN_REAL + path.sep)) {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    let real;
    try { real = fs.realpathSync(candidate); } catch {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    if (real !== CGEN_REAL && !real.startsWith(CGEN_REAL + path.sep)) {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    let st;
    try { st = fs.statSync(real); } catch {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    if (!st.isFile()) {
      res.writeHead(404, COOP_HEADERS);
      res.end('not found');
      return;
    }
    const ct = real.endsWith('.wasm') ? 'application/wasm' : 'application/octet-stream';
    if (real.endsWith('.wasm') && !cgenLoggedHits.has(rel)) {
      cgenLoggedHits.add(rel);
      console.log(`[browser-android] Served AOT unit /cgen/${rel} (${(st.size / 1048576).toFixed(2)} MiB)`);
    }
    serveFileRange(req, res, real, ct, 'no-cache');
    return;
  }

  // Static files under allowlisted repo subdirectories (realpath-confined).
  const rel = pathname.replace(/^\/+/, '');
  const allowedRoot = ALLOWED_STATIC_ROOTS.find((r) => rel.startsWith(r.prefix));
  if (!allowedRoot) {
    res.writeHead(403, COOP_HEADERS);
    res.end('forbidden');
    return;
  }
  const subRel = rel.slice(allowedRoot.prefix.length);
  const candidate = path.resolve(allowedRoot.real, subRel);
  if (candidate !== allowedRoot.real && !candidate.startsWith(allowedRoot.real + path.sep)) {
    res.writeHead(403, COOP_HEADERS);
    res.end('forbidden');
    return;
  }
  let real;
  try { real = fs.realpathSync(candidate); } catch {
    res.writeHead(404, COOP_HEADERS);
    res.end('not found');
    return;
  }
  if (real !== allowedRoot.real && !real.startsWith(allowedRoot.real + path.sep)) {
    res.writeHead(403, COOP_HEADERS);
    res.end('forbidden');
    return;
  }
  const ext = path.extname(real);
  const cacheControl = (ext === '.wasm' || ext === '.mjs' || ext === '.js')
    ? 'no-cache'
    : 'no-store';
  serveFileRange(req, res, real, MIME[ext] || 'application/octet-stream', cacheControl);
});

server.on('upgrade', (req, socket, head) => {
  if (!isAllowedHost(req)) {
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    return;
  }
  if (String(req.headers.upgrade || '').toLowerCase() !== 'websocket') {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    return;
  }
  if (req.headers['sec-websocket-version'] !== '13') {
    socket.end('HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\n\r\n');
    return;
  }
  let pathname;
  let name;
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    pathname = url.pathname;
    if (!pathname.startsWith('/ws/vport/')) {
      socket.end('HTTP/1.1 404 Not Found\r\n\r\n');
      return;
    }
    name = decodeURIComponent(pathname.slice('/ws/vport/'.length));
  } catch {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    return;
  }
  const origin = req.headers.origin;
  const addr = server.address();
  const allowedOrigins = new Set([
    `http://127.0.0.1:${addr.port}`,
    `http://localhost:${addr.port}`,
  ]);
  if (!origin || !allowedOrigins.has(origin)) {
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    return;
  }
  const target = configuredVports.get(name);
  if (!target) {
    socket.end('HTTP/1.1 404 Not Found\r\n\r\n');
    return;
  }
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    return;
  }

  // Connect to the backend Unix/TCP socket before accepting the WebSocket upgrade.
  const backend = net.createConnection(target);
  let upgraded = false;
  const failBeforeUpgrade = () => {
    if (upgraded) return;
    upgraded = true;
    try { socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {}
    try { backend.destroy(); } catch {}
  };
  const cancelBeforeUpgrade = () => {
    if (upgraded) return;
    upgraded = true;
    try { backend.destroy(); } catch {}
  };
  backend.once('error', failBeforeUpgrade);
  socket.once('error', cancelBeforeUpgrade);
  socket.once('close', cancelBeforeUpgrade);
  backend.once('connect', () => {
    if (upgraded) return;
    upgraded = true;
    backend.off('error', failBeforeUpgrade);
    socket.off('error', cancelBeforeUpgrade);
    socket.off('close', cancelBeforeUpgrade);
    const accept = crypto.createHash('sha1').update(key + WS_MAGIC).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    attachWsBridge(socket, head, backend);
  });
});

server.listen(port, '127.0.0.1', () => {
  const addr = server.address();
  console.log(`[browser-android] Serving Android 17 at http://127.0.0.1:${addr.port}/`);
  console.log(`[browser-android] Sysroot: ${SYSROOT_REAL}`);
});
