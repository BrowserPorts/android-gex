// Local verification suite for Android 17 (memory64 + AArch64 + PageFs +
// gfxstream) session snapshot and restore under Node.
//
// Run directly with:
//   GEX_NODE=/path/to/node $GEX_NODE test/snapshot/mem64-aarch64.test.mjs
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { snapFill, snapLength, snapTake } from '../../hosts/browser/js/host.mjs';
import { GfxstreamProxy, makeGfxstreamChannel, waitGfxstreamIdle } from '../../hosts/browser/js/gfxstream-bridge.mjs';
import { serveGfxstreamWorker } from '../../hosts/browser/js/gfxstream-host.mjs';
import { PageFsHost } from '../../runtime/src/mount.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const NODE = process.env.GEX_NODE || process.execPath;
const RUN_NODE = join(ROOT, 'hosts/browser/js/run-node.mjs');
const SEED64 = join(ROOT, 'runtime/files/out/gex/seed.m64.shared.wasm');

let passed = 0;
async function test(name, fn) {
  const t0 = performance.now();
  await fn();
  passed++;
  console.log(`PASS [${(performance.now() - t0).toFixed(1)} ms] ${name}`);
}

// --- Helper: build a minimal static AArch64 ELF64 binary ---
// Maps a 64 MiB PROT_NONE high-arena reservation, writes a sentinel into a
// 64 KiB RW mapping, opens /gexdata/state.txt and writes "before\n", prints
// "parked\n" to stdout, sleeps 1.5s via nanosleep, checks the RW sentinel and
// writes "after\n" to the open fd, prints "done\n", and exits 0.
function buildAArch64Elf() {
  const BASE = 0x400000n;
  const CODE_OFF = 0x1000;
  const DATA_OFF = 0x2000;
  const CODE_VA = BASE + BigInt(CODE_OFF);
  const DATA_VA = BASE + BigInt(DATA_OFF);

  // Data layout at DATA_VA:
  // +0x00: "parked\n" (7 bytes)
  // +0x10: "done\n" (5 bytes)
  // +0x20: "/gexdata/state.txt\0" (19 bytes)
  // +0x40: "before\n" (7 bytes)
  // +0x50: "after\n" (6 bytes)
  // +0x60: struct timespec { tv_sec = 1, tv_nsec = 500_000_000 } (16 bytes)
  const data = Buffer.alloc(0x100);
  data.write('parked\n', 0x00);
  data.write('done\n', 0x10);
  data.write('/gexdata/state.txt\0', 0x20);
  data.write('before\n', 0x40);
  data.write('after\n', 0x50);
  data.writeBigUInt64LE(1n, 0x60);
  data.writeBigUInt64LE(500_000_000n, 0x68);

  const insns = [];
  const emit = (w) => insns.push(w >>> 0);
  // MOVZ Xd, #imm16, LSL #(shift*16)
  const movz = (rd, imm16, shift = 0) => emit((0xd2800000 | ((shift & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0);
  // MOVK Xd, #imm16, LSL #(shift*16)
  const movk = (rd, imm16, shift = 0) => emit((0xf2800000 | ((shift & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0);
  // MOVN Xd, #imm16 (gives ~imm16)
  const movn = (rd, imm16) => emit((0x92800000 | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0);
  // MOV Xd, Xm -> ORR Xd, XZR, Xm
  const mov = (rd, rm) => emit((0xaa0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0);
  // SVC #0
  const svc = () => emit(0xd4000001);
  // STR Xt, [Xn]
  const str64 = (rt, rn) => emit((0xf9000000 | ((rn & 31) << 5) | (rt & 31)) >>> 0);
  // LDR Xt, [Xn]
  const ldr64 = (rt, rn) => emit((0xf9400000 | ((rn & 31) << 5) | (rt & 31)) >>> 0);
  // SUBS XZR, Xn, Xm (CMP Xn, Xm)
  const cmp = (rn, rm) => emit((0xeb00001f | ((rm & 31) << 16) | ((rn & 31) << 5)) >>> 0);
  // B.EQ #imm19 (offset in instructions)
  const beq = (off) => emit((0x54000000 | (((off & 0x7ffff) << 5) | 0)) >>> 0);
  const mov64 = (rd, val) => {
    const v = BigInt.asUintN(64, val);
    movz(rd, Number(v & 0xffffn), 0);
    if ((v >> 16n) & 0xffffn) movk(rd, Number((v >> 16n) & 0xffffn), 1);
    if ((v >> 32n) & 0xffffn) movk(rd, Number((v >> 32n) & 0xffffn), 2);
    if ((v >> 48n) & 0xffffn) movk(rd, Number((v >> 48n) & 0xffffn), 3);
  };

  // 1. mmap(0, 64 MiB, PROT_NONE=0, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)
  movz(0, 0);
  movz(1, 0x0400, 1); // 64 MiB = 0x0400_0000
  movz(2, 0);         // PROT_NONE
  movz(3, 0x22);      // MAP_PRIVATE | MAP_ANONYMOUS
  movn(4, 0);         // -1
  movz(5, 0);
  movz(8, 222);       // __NR_mmap
  svc();

  // 2. mmap(0, 64 KiB, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)
  movz(0, 0);
  movz(1, 1, 1);      // 64 KiB = 0x10000
  movz(2, 3);         // PROT_READ | PROT_WRITE
  movz(3, 0x22);
  movn(4, 0);
  movz(5, 0);
  movz(8, 222);
  svc();
  mov(19, 0);         // x19 = RW high-arena buffer address

  // Write sentinel 0x1122334455667788 into [x19], and keep magic in x4 to verify
  // AArch64 x4 is never clobbered by snapshot restore!
  mov64(20, 0x1122334455667788n);
  str64(20, 19);
  mov64(4, 0x0badc0de12345678n);

  // 3. openat(AT_FDCWD=-100, "/gexdata/state.txt", O_RDWR|O_CREAT|O_TRUNC=0x242, 0o644)
  movn(0, 99);        // ~99 = -100 (AT_FDCWD)
  mov64(1, DATA_VA + 0x20n);
  movz(2, 0x242);     // O_RDWR | O_CREAT | O_TRUNC
  movz(3, 0o644);
  movz(8, 56);        // __NR_openat
  svc();
  mov(21, 0);         // x21 = fd

  // 4. write(fd, "before\n", 7)
  mov(0, 21);
  mov64(1, DATA_VA + 0x40n);
  movz(2, 7);
  movz(8, 64);
  svc();

  // 5. write(1, "parked\n", 7)
  movz(0, 1);
  mov64(1, DATA_VA + 0x00n);
  movz(2, 7);
  movz(8, 64);
  svc();

  // 6. nanosleep(&ts, NULL)
  mov64(0, DATA_VA + 0x60n);
  movz(1, 0);
  movz(8, 101);       // __NR_nanosleep
  svc();

  // 7. Verify [x19] == x20 and x4 == 0x0badc0de12345678
  ldr64(22, 19);
  cmp(22, 20);
  beq(3);             // ok -> skip exit(11)
  movz(0, 11);
  movz(8, 94);
  svc();

  mov64(23, 0x0badc0de12345678n);
  cmp(4, 23);
  beq(3);             // ok -> skip exit(12)
  movz(0, 12);
  movz(8, 94);
  svc();

  // 8. write(fd, "after\n", 6)
  mov(0, 21);
  mov64(1, DATA_VA + 0x50n);
  movz(2, 6);
  movz(8, 64);
  svc();

  // 9. write(1, "done\n", 5)
  movz(0, 1);
  mov64(1, DATA_VA + 0x10n);
  movz(2, 5);
  movz(8, 64);
  svc();

  // 10. exit_group(0)
  movz(0, 0);
  movz(8, 94);
  svc();

  const fileSize = DATA_OFF + 0x1000;
  const elf = Buffer.alloc(fileSize);
  // ELF64 header
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0); // EI_MAG, ELFCLASS64, ELFDATA2LSB, EV_CURRENT
  elf.writeUInt16LE(2, 16);       // ET_EXEC
  elf.writeUInt16LE(183, 18);     // EM_AARCH64
  elf.writeUInt32LE(1, 20);       // EV_CURRENT
  elf.writeBigUInt64LE(CODE_VA, 24); // e_entry
  elf.writeBigUInt64LE(64n, 32);  // e_phoff
  elf.writeBigUInt64LE(0n, 40);   // e_shoff
  elf.writeUInt32LE(0, 48);       // e_flags
  elf.writeUInt16LE(64, 52);      // e_ehsize
  elf.writeUInt16LE(56, 54);      // e_phentsize
  elf.writeUInt16LE(2, 56);       // e_phnum

  // PT_LOAD #0: code (R+X)
  let p = 64;
  elf.writeUInt32LE(1, p);        // PT_LOAD
  elf.writeUInt32LE(5, p + 4);    // PF_R | PF_X
  elf.writeBigUInt64LE(BigInt(CODE_OFF), p + 8);
  elf.writeBigUInt64LE(CODE_VA, p + 16);
  elf.writeBigUInt64LE(CODE_VA, p + 24);
  elf.writeBigUInt64LE(0x1000n, p + 32);
  elf.writeBigUInt64LE(0x1000n, p + 40);
  elf.writeBigUInt64LE(0x1000n, p + 48);

  // PT_LOAD #1: data (R+W)
  p += 56;
  elf.writeUInt32LE(1, p);        // PT_LOAD
  elf.writeUInt32LE(6, p + 4);    // PF_R | PF_W
  elf.writeBigUInt64LE(BigInt(DATA_OFF), p + 8);
  elf.writeBigUInt64LE(DATA_VA, p + 16);
  elf.writeBigUInt64LE(DATA_VA, p + 24);
  elf.writeBigUInt64LE(0x1000n, p + 32);
  elf.writeBigUInt64LE(0x1000n, p + 40);
  elf.writeBigUInt64LE(0x1000n, p + 48);

  for (let i = 0; i < insns.length; i++) elf.writeUInt32LE(insns[i], CODE_OFF + i * 4);
  data.copy(elf, DATA_OFF);
  return elf;
}

await test('memory64 sparse snapTake / snapFill above 4 GiB without linear scan', async () => {
  let pages = 1048576n; // 64 GiB when host supports big64
  let src;
  try {
    src = new WebAssembly.Memory({ address: 'i64', initial: pages, maximum: pages, shared: true });
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    pages = 262144n; // 16 GiB on stock V8 / Chrome
    src = new WebAssembly.Memory({ address: 'i64', initial: pages, maximum: pages, shared: true });
  }
  const hiSpot = pages >= 1048576n ? 0x4_0000_3000 : 0x3_0000_3000; // 16 GiB or 12 GiB
  const hiHint = pages >= 1048576n ? 0x4_0000_0000 : 0x3_0000_0000;
  const spots = [
    [0x20000, [0xaa, 0xbb, 0xcc, 0xdd]],
    [0x1_0000_1000, [0x11, 0x22, 0x33, 0x44]], // 4 GiB + 4 KiB
    [0x2_0000_2000, [0x55, 0x66, 0x77, 0x88]], // 8 GiB + 8 KiB
    [hiSpot, [0x99, 0x00, 0xfe, 0xed]],
  ];
  for (const [at, bytes] of spots) {
    new Uint8Array(src.buffer, at, bytes.length).set(bytes);
  }
  const dirtyHints = [
    [0, 0x40000],
    [0x1_0000_0000, 0x10000],
    [0x2_0000_0000, 0x10000],
    [hiHint, 0x10000],
  ];
  const t0 = performance.now();
  const snap = snapTake(src.buffer, null, dirtyHints);
  const scanMs = performance.now() - t0;
  assert.equal(snapLength(snap), Number(pages * 65536n));
  assert.equal(snap.runs.length, 4);
  assert.ok(scanMs < 200, `sparse ${Number(pages / 16384n)} GiB scan took ${scanMs.toFixed(1)} ms (expected < 200 ms)`);

  const dst = new WebAssembly.Memory({ address: 'i64', initial: pages, maximum: pages, shared: true });
  snapFill(dst, snap);
  for (const [at, bytes] of spots) {
    assert.deepEqual([...new Uint8Array(dst.buffer, at, bytes.length)], bytes, `mismatch at 0x${at.toString(16)}`);
  }
  // Neighboring clean page must remain zero.
  assert.equal(new Uint8Array(dst.buffer, 0x1_0000_2000, 1)[0], 0);
});

await test('PageFsHost snapshotHandles / restoreHandles roundtrip', async () => {
  const work = mkdtempSync(join(tmpdir(), 'gex-pagefs-snap-'));
  try {
    writeFileSync(join(work, 'a.txt'), 'alpha');
    writeFileSync(join(work, 'b.txt'), 'beta');
    const makeProv = (dir) => {
      const fds = new Map();
      let next = 1;
      return {
        stat: (p) => ({ type: 'file', size: readFileSync(join(dir, p)).length, mode: 0o644, mtimeMs: 0, ino: 1 }),
        open: (p, opts) => {
          const full = join(dir, p);
          const id = next++;
          fds.set(id, { full, opts });
          return id;
        },
        read: (h, off, len) => {
          const buf = readFileSync(fds.get(h).full);
          return buf.subarray(off, Math.min(buf.length, off + len));
        },
        write: (h, off, data) => {
          const full = fds.get(h).full;
          const prev = existsSync(full) ? readFileSync(full) : Buffer.alloc(0);
          const out = Buffer.alloc(Math.max(prev.length, off + data.length));
          prev.copy(out);
          Buffer.from(data).copy(out, off);
          writeFileSync(full, out);
          return data.length;
        },
        rename: (from, to) => {
          renameSync(join(dir, from), join(dir, to));
        },
        close: (h) => fds.delete(h),
      };
    };

    const host1 = new PageFsHost(null, { shared: false });
    const mid = host1.add(makeProv(work));
    const openReq = (mountId, path, flags) => {
      const p = new TextEncoder().encode(path);
      const b = new Uint8Array(32 + 4 + p.length);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, 4, true); // OP.OPEN
      dv.setUint32(4, mountId, true);
      dv.setUint32(12, flags, true);
      dv.setUint32(32, p.length, true);
      b.set(p, 36);
      return b;
    };
    const renameReq = (mountId, from, to) => {
      const p1 = new TextEncoder().encode(from);
      const p2 = new TextEncoder().encode(to);
      const b = new Uint8Array(32 + 4 + p1.length + 4 + p2.length);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, 11, true); // OP.RENAME
      dv.setUint32(4, mountId, true);
      dv.setUint32(32, p1.length, true);
      b.set(p1, 36);
      dv.setUint32(36 + p1.length, p2.length, true);
      b.set(p2, 40 + p1.length);
      return b;
    };
    const [r1, out1] = await host1.request(openReq(mid, '/a.txt', 0), 128);
    assert.equal(r1, 0);
    const h1 = new DataView(out1.buffer, out1.byteOffset).getInt32(out1.length - 4, true);
    const [r2, out2] = await host1.request(openReq(mid, '/b.txt', 2), 128);
    assert.equal(r2, 0);
    const h2 = new DataView(out2.buffer, out2.byteOffset).getInt32(out2.length - 4, true);
    assert.equal(h1, 1);
    assert.equal(h2, 2);

    // Rename open file /a.txt -> /a-renamed.txt and verify snapshotTracks new path.
    const [rr] = await host1.request(renameReq(mid, '/a.txt', '/a-renamed.txt'), 64);
    assert.equal(rr, 0);

    const saved = host1.snapshotHandles();
    assert.equal(saved.nextHandle, 3);
    assert.equal(saved.handles.length, 2);
    assert.equal(saved.handles.find((h) => h.n === h1).path, '/a-renamed.txt');
    host1.stop();

    // Restore with reordered mounts and remap the restored mount id back to `mid`.
    const dummyDir = join(work, 'dummy');
    mkdirSync(dummyDir, { recursive: true });
    const host2 = new PageFsHost(null, { shared: false });
    const dummyId = host2.add(makeProv(dummyDir));
    const curId = host2.add(makeProv(work));
    assert.notEqual(curId, mid);
    host2.remapMounts(new Map([[dummyId, 99], [curId, mid]]));
    const res = await host2.restoreHandles(saved);
    assert.deepEqual(res, { restored: 2, skipped: 0 });

    const readReq = (handle, len) => {
      const b = new Uint8Array(32);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, 5, true); // OP.READ
      dv.setUint32(8, handle, true);
      dv.setUint32(20, len, true);
      return b;
    };
    const [n1, d1] = await host2.request(readReq(h1, 16), 64);
    assert.equal(n1, 5);
    assert.equal(Buffer.from(d1).toString(), 'alpha');
    const [n2, d2] = await host2.request(readReq(h2, 16), 64);
    assert.equal(n2, 4);
    assert.equal(Buffer.from(d2).toString(), 'beta');
    host2.stop();
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

await test('AArch64 memory64 translated ELF snapshot (gex_image_runs64 + /gexdata PageFs)', async () => {
  if (!existsSync(SEED64)) {
    console.log('SKIP: seed.m64.shared.wasm not found');
    return;
  }
  const work = mkdtempSync(join(tmpdir(), 'gex-aarch64-snap-'));
  try {
    const elfPath = join(work, 'guest.elf');
    const gexdata = join(work, 'gexdata');
    const snapDir = join(work, 'snap');
    mkdirSync(gexdata, { recursive: true });
    writeFileSync(elfPath, buildAArch64Elf());

    const baseEnv = {
      ...process.env,
      GEX_MEM64: '1',
      GEX_SHARED: '1',
      GEX_LOG: 'off',
    };
    delete baseEnv.GEX_WASM_CACHE_DIR;

    // 1. Whole run sanity check (without snapshot)
    const wholeOut = execFileSync(NODE, [
      RUN_NODE,
      '--bind-dir', `/gexdata=${gexdata}`,
      SEED64, elfPath,
    ], { env: baseEnv, encoding: 'utf8', timeout: 60000 });
    assert.equal(wholeOut, 'parked\ndone\n');
    assert.equal(readFileSync(join(gexdata, 'state.txt'), 'utf8'), 'before\nafter\n');

    // 2. Snapshot run: park during nanosleep, scan dirty mem64 runs via
    // gex_image_runs64 (skipping the 64 MiB PROT_NONE reservation!), and
    // capture /gexdata + PageFs open handle.
    rmSync(join(gexdata, 'state.txt'), { force: true });
    const snapRes = execFileSync(NODE, [
      RUN_NODE,
      '--bind-dir', `/gexdata=${gexdata}`,
      SEED64, elfPath,
    ], {
      env: {
        ...baseEnv,
        GEX_SNAP_OUT: snapDir,
        GEX_SNAP_AT: 'parked',
        GEX_SNAP_DELAY_MS: '250',
        GEX_SNAP_TIMEOUT_MS: '10000',
      },
      encoding: 'utf8',
      timeout: 60000,
    });
    assert.equal(snapRes, 'parked\n');
    assert.ok(existsSync(join(snapDir, 'meta.json')), 'meta.json written');
    assert.ok(existsSync(join(snapDir, 'mem-1.map')), 'mem-1.map written');
    assert.ok(existsSync(join(snapDir, 'pagefs.json')), 'pagefs.json written');

    const meta = JSON.parse(readFileSync(join(snapDir, 'meta.json'), 'utf8'));
    assert.equal(meta.mem64, true);
    assert.equal(meta.procMem64['1'], true);
    assert.equal(meta.threads.length, 1);
    assert.equal(meta.threads[0].mode, 'blocked');

    const memMap = JSON.parse(readFileSync(join(snapDir, 'mem-1.map'), 'utf8'));
    const totalWritten = memMap.runs.reduce((a, r) => a + r[1], 0);
    // Verify the 64 MiB PROT_NONE reservation was NOT written into mem-1.bin!
    assert.ok(totalWritten < 32 * 1024 * 1024, `expected sparse mem64 < 32 MiB, got ${(totalWritten / 1048576).toFixed(1)} MiB`);

    const pf = JSON.parse(readFileSync(join(snapDir, 'pagefs.json'), 'utf8'));
    assert.ok(pf.handles.handles.length >= 1, 'open /gexdata/state.txt handle captured');
    assert.equal(readFileSync(join(snapDir, 'bind/0/state.txt'), 'utf8'), 'before\n');

    // Verify if the loaded wasm shim already exports gex_snap_thread_ex;
    // if so, also verify full end-to-end restore.
    const shimMod = new WebAssembly.Module(readFileSync(join(ROOT, 'runtime/files/out/gex/gex_browser.m64.shared.wasm')));
    const hasEx = WebAssembly.Module.exports(shimMod).some((e) => e.name === 'gex_snap_thread_ex');
    if (hasEx) {
      // Mutate /gexdata before restore to verify bind-dir restoration.
      writeFileSync(join(gexdata, 'state.txt'), 'corrupted\n');
      writeFileSync(join(gexdata, 'stale.txt'), 'should-be-removed\n');
      const restoreOut = execFileSync(NODE, [
        RUN_NODE,
        '--bind-dir', `/gexdata=${gexdata}`,
        SEED64, elfPath,
      ], {
        env: { ...baseEnv, GEX_SNAP_IN: snapDir },
        encoding: 'utf8',
        timeout: 60000,
      });
      assert.equal(restoreOut, 'done\n');
      assert.equal(readFileSync(join(gexdata, 'state.txt'), 'utf8'), 'before\nafter\n');
      assert.ok(!existsSync(join(gexdata, 'stale.txt')), 'stale bind-dir file removed on restore');
    } else {
      console.log('NOTE: gex_browser.m64.shared.wasm lacks gex_snap_thread_ex (rebuild wasm artifacts for full translated restore)');
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

// Optional live gex_node_gl addon gfxstream snapshot/restore test (when addon
// exports gfxstreamSnapshot / gfxstreamRestore).
if (process.env.GEX_SNAP_GL_ADDON && existsSync(process.env.GEX_SNAP_GL_ADDON)) {
  const spillDir = mkdtempSync(join(tmpdir(), 'gex-gfx-spill-'));
  try {
  await test('gex_node_gl addon gfxstream + DMA + pipes snapshot/restore roundtrip', async () => {
    const work = mkdtempSync(join(tmpdir(), 'gex-gfx-snap-'));
    try {
      const mod = { exports: {} };
      process.dlopen(mod, process.env.GEX_SNAP_GL_ADDON);
      const gl = mod.exports;
      assert.equal(typeof gl.gfxstreamRecordStart, 'function');
      assert.equal(typeof gl.gfxstreamSnapshot, 'function');
      assert.equal(typeof gl.gfxstreamRestore, 'function');
      // Exercise file-backed unlinked spill directory via N-API (same path as run-node.mjs)
      gl.gfxstreamRecordStart(spillDir);
      assert.equal(readdirSync(spillDir).length, 0, 'spill file must be unlinked immediately');
      const off = gl.gfxstreamDmaAlloc(4096);
      assert.ok(off >= 0);
      const payload = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
      assert.equal(gl.gfxstreamDmaWrite(off + 32, payload), 1);
      const changes = gl.gfxstreamDmaChanges();
      // Also exercise live gfxstream renderer + pipes when host EGL/metalgldrv is available.
      let haveRenderer = false;
      let procHandle = 0, refHandle = 0, glesHandle = 0;
      try {
        assert.equal(gl.gfxstreamInit(640, 480, 320), 'ok');
        haveRenderer = true;
        procHandle = gl.gfxstreamOpen('GLProcessPipe');
        refHandle = gl.gfxstreamOpen('refcount');
        glesHandle = gl.gfxstreamOpen('opengles');
        assert.ok(procHandle > 0 && refHandle > 0 && glesHandle > 0);
        // Write to GLProcessPipe (arms its 8-byte process id read) without reading yet.
        assert.equal(gl.gfxstreamWrite(procHandle, new Uint8Array([1])), 1);
      } catch (e) {
        console.log(`NOTE: skipping live EGL renderer check (${e.message})`);
      }
      const snapFile = join(work, 'gfxstream.bin');
      const written = gl.gfxstreamSnapshot(snapFile);
      assert.ok(written > 0);
      // Corrupt DMA, free block, and close pipes before restoring.
      assert.equal(gl.gfxstreamDmaWrite(off + 32, new Uint8Array(8)), 1);
      gl.gfxstreamDmaFree(off);
      assert.equal(gl.gfxstreamDmaRead(off + 32, new Uint8Array(8)), 0);
      if (haveRenderer) {
        gl.gfxstreamClose(procHandle);
        gl.gfxstreamClose(refHandle);
        gl.gfxstreamClose(glesHandle);
        assert.equal(gl.gfxstreamPipeCount(), 0);
      }
      // Restore!
      assert.equal(gl.gfxstreamRestore(snapFile), 0);
      const back = new Uint8Array(8);
      assert.equal(gl.gfxstreamDmaRead(off + 32, back), 1);
      assert.deepEqual([...back], [...payload]);
      assert.equal(gl.gfxstreamDmaChanges(), changes);
      if (haveRenderer) {
        assert.equal(gl.gfxstreamPipeCount(), 3);
        // Verify restored GLProcessPipe still yields its original 8-byte id!
        const idBuf = new Uint8Array(8);
        assert.equal(gl.gfxstreamRead(procHandle, idBuf), 8);
        const procId = new DataView(idBuf.buffer).getBigUint64(0, true);
        assert.ok(procId >= 1n);
        gl.gfxstreamClose(procHandle);
        gl.gfxstreamClose(refHandle);
        gl.gfxstreamClose(glesHandle);
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  await test('gex_node_gl gfxstream worker channel + main snapshot/restore roundtrip', async () => {
    const work = mkdtempSync(join(tmpdir(), 'gex-gfx-worker-snap-'));
    const mod = { exports: {} };
    process.dlopen(mod, process.env.GEX_SNAP_GL_ADDON);
    const gl = mod.exports;
    const channel = makeGfxstreamChannel();
    let deadErr = null;
    const srv = serveGfxstreamWorker(process.env.GEX_SNAP_GL_ADDON, channel, {
      onDead(err) { deadErr = err; },
    });
    try {
      await srv.ready;
      const proxy = new GfxstreamProxy(channel);
      const mem = new WebAssembly.Memory({ initial: 1, maximum: 1 });
      const u8 = new Uint8Array(mem.buffer);
      const enc = new TextEncoder();
      const openPipe = (name) => {
        const b = enc.encode(name);
        u8.set(b, 0);
        return proxy.open(mem, 0, b.length);
      };

      gl.gfxstreamRecordStart();
      const off = proxy.dmaAlloc(4096);
      assert.ok(off >= 0);
      const payload = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]);
      u8.set(payload, 64);
      assert.equal(proxy.dmaWrite(mem, off + 16, 64, payload.length), 1);
      const changes = proxy.dmaChanges();

      let haveRenderer = false;
      let procHandle = 0, refHandle = 0, glesHandle = 0;
      try {
        assert.equal(gl.gfxstreamInit(640, 480, 320), 'ok');
        haveRenderer = true;
        procHandle = openPipe('GLProcessPipe');
        refHandle = openPipe('refcount');
        glesHandle = openPipe('opengles');
        assert.ok(procHandle > 0 && refHandle > 0 && glesHandle > 0, `open failed: ${procHandle},${refHandle},${glesHandle}`);
        u8[128] = 1;
        assert.equal(proxy.write(mem, procHandle, 128, 1), 1);
      } catch (e) {
        assert.ok(!String(e?.message ?? e).includes('root context could not be made current'), `EGL root context error: ${e?.message ?? e}`);
        console.log(`NOTE: skipping live EGL renderer check (${e.message})`);
      }

      await waitGfxstreamIdle(channel, 5000);
      const snapFile = join(work, 'gfxstream.bin');
      const written = gl.gfxstreamSnapshot(snapFile);
      assert.ok(written > 0);

      u8.fill(0, 64, 72);
      assert.equal(proxy.dmaWrite(mem, off + 16, 64, 8), 1);
      proxy.dmaFree(off);
      assert.equal(proxy.dmaRead(mem, off + 16, 256, 8), 0);
      if (haveRenderer) {
        proxy.close(procHandle);
        proxy.close(refHandle);
        proxy.close(glesHandle);
        assert.equal(gl.gfxstreamPipeCount(), 0);
      }

      assert.equal(gl.gfxstreamRestore(snapFile), 0);
      assert.equal(proxy.dmaRead(mem, off + 16, 256, 8), 1);
      assert.deepEqual([...u8.subarray(256, 264)], [...payload]);
      assert.equal(proxy.dmaChanges(), changes);
      if (haveRenderer) {
        assert.equal(gl.gfxstreamPipeCount(), 3);
        assert.equal(proxy.read(mem, procHandle, 320, 8), 8);
        const procId = new DataView(mem.buffer, 320, 8).getBigUint64(0, true);
        assert.ok(procId >= 1n);
        u8[384] = 1;
        assert.equal(proxy.write(mem, procHandle, 384, 1), 1);
        assert.equal(proxy.read(mem, procHandle, 392, 8), 8);
        proxy.close(procHandle);
        proxy.close(refHandle);
        proxy.close(glesHandle);
        assert.equal(gl.gfxstreamPipeCount(), 0);
      }
      assert.equal(deadErr, null);
    } finally {
      srv.stop();
      rmSync(work, { recursive: true, force: true });
    }
  });
  } finally {
    rmSync(spillDir, { recursive: true, force: true });
  }
}

console.log(`ALL ${passed} TESTS PASSED`);
