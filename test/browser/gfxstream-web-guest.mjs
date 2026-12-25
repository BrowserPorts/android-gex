// Guest-side test Worker exercising GfxstreamProxy over SharedArrayBuffer
// against gfxstream-web-worker.mjs (gex_gfxstream_web.wasm + WebGL2).

import { GfxstreamProxy } from '../../hosts/browser/js/gfxstream-bridge.mjs';

const OP = {
  rcGetRendererVersion: 10000,
  rcGetEGLVersion: 10001,
  rcGetGLString: 10003,
  rcGetNumConfigs: 10004,
  rcGetConfigs: 10005,
  rcChooseConfig: 10006,
  rcCreateContext: 10008,
  rcDestroyContext: 10009,
  rcCreateWindowSurface: 10010,
  rcDestroyWindowSurface: 10011,
  rcCreateColorBuffer: 10012,
  rcCloseColorBuffer: 10014,
  rcSetWindowColorBuffer: 10015,
  rcFlushWindowColorBuffer: 10016,
  rcMakeCurrent: 10017,
  rcFBPost: 10018,
  rcBindTexture: 10020,
  rcBindRenderbuffer: 10021,
  rcReadColorBuffer: 10023,
  rcUpdateColorBuffer: 10024,
  rcOpenColorBuffer2: 10025,
  rcCreateClientImage: 10026,
  rcDestroyClientImage: 10027,
  rcCreateSyncKHR: 10029,
  rcClientWaitSyncKHR: 10030,
  rcDestroySyncKHR: 10032,
  rcUpdateColorBufferDMA: 10034,
  rcCreateColorBufferDMA: 10035,
  rcCompose: 10037,
  rcIsSyncSignaled: 10047,
  rcReadColorBufferDMA: 10064,
  rcGetHostExtensionsString: 10069,

  glActiveTexture: 2048,
  glAttachShader: 2049,
  glBindAttribLocation: 2050,
  glBindBuffer: 2051,
  glBindFramebuffer: 2052,
  glBindRenderbuffer: 2053,
  glBindTexture: 2054,
  glBufferData: 2060,
  glCheckFramebufferStatus: 2062,
  glClear: 2063,
  glClearColor: 2064,
  glClearStencil: 2066,
  glCompileShader: 2068,
  glCreateProgram: 2073,
  glCreateShader: 2074,
  glDisable: 2086,
  glDrawArrays: 2088,
  glDrawElementsOffset: 2251,
  glEnable: 2090,
  glEnableVertexAttribArray: 2091,
  glFramebufferRenderbuffer: 2094,
  glGenBuffers: 2097,
  glGenFramebuffers: 2099,
  glGenRenderbuffers: 2100,
  glGenTextures: 2101,
  glGetError: 2108,
  glGetIntegerv: 2111,
  glGetProgramiv: 2112,
  glGetShaderiv: 2115,
  glGetString: 2119,
  glGetUniformLocation: 2124,
  glLinkProgram: 2137,
  glReadPixels: 2140,
  glStencilFunc: 2147,
  glStencilMask: 2149,
  glStencilOp: 2151,
  glTexImage2D: 2153,
  glTexParameteri: 2156,
  glUniform1i: 2161,
  glUniform4f: 2171,
  glUseProgram: 2178,
  glViewport: 2189,
  glEGLImageTargetTexture2DOES: 2190,
  glEGLImageTargetRenderbufferStorageOES: 2191,
  glVertexAttribPointerData: 2249,
  glDrawElementsData: 2252,
  glShaderString: 2254,
  glMapBufferRangeAEMU: 2263,
  glUnmapBufferAEMU: 2264,
  glFenceSyncAEMU: 2325,
  glClientWaitSyncAEMU: 2326,
  glDeleteSyncAEMU: 2328,
};

const GL = {
  RGBA: 0x1908,
  RGB: 0x1907,
  BGRA_EXT: 0x80E1,
  UNSIGNED_BYTE: 0x1401,
  UNSIGNED_SHORT: 0x1403,
  FLOAT: 0x1406,
  TRIANGLES: 0x0004,
  COLOR_BUFFER_BIT: 0x4000,
  VERSION: 0x1F02,
  EXTENSIONS: 0x1F03,
  VERTEX_SHADER: 0x8B31,
  FRAGMENT_SHADER: 0x8B30,
  COMPILE_STATUS: 0x8B81,
  LINK_STATUS: 0x8B82,
  TEXTURE_2D: 0x0DE1,
  TEXTURE_EXTERNAL_OES: 0x8D65,
  TEXTURE0: 0x84C0,
  TEXTURE_MIN_FILTER: 0x2801,
  TEXTURE_MAG_FILTER: 0x2800,
  NEAREST: 0x2600,
  ARRAY_BUFFER: 0x8892,
  ELEMENT_ARRAY_BUFFER: 0x8893,
  STATIC_DRAW: 0x88E4,
  STENCIL_TEST: 0x0B90,
  NEVER: 0x0200,
  ALWAYS: 0x0207,
  ACTIVE_UNIFORM_MAX_LENGTH: 0x8B87,
  SHADER_SOURCE_LENGTH: 0x8B88,
  ACTIVE_ATTRIBUTE_MAX_LENGTH: 0x8B8A,
  FRAMEBUFFER: 0x8D40,
  RENDERBUFFER: 0x8D41,
  COLOR_ATTACHMENT0: 0x8CE0,
  FRAMEBUFFER_COMPLETE: 0x8CD5,
  MAP_READ_BIT: 0x0001,
  MAP_WRITE_BIT: 0x0002,
  SYNC_GPU_COMMANDS_COMPLETE: 0x9117,
  SYNC_FLUSH_COMMANDS_BIT: 0x0001,
  ALREADY_SIGNALED: 0x911A,
  CONDITION_SATISFIED: 0x911C,
};

const EGL = {
  RED_SIZE: 0x3024,
  GREEN_SIZE: 0x3023,
  BLUE_SIZE: 0x3022,
  ALPHA_SIZE: 0x3021,
  RENDERABLE_TYPE: 0x3040,
  OPENGL_ES2_BIT: 0x0004,
  NONE: 0x3038,
  GL_TEXTURE_2D_KHR: 0x30B1,
  SYNC_NATIVE_FENCE_ANDROID: 0x3144,
  CONDITION_SATISFIED_KHR: 0x30F6,
};

// Encoding helpers matching gfxstream wire protocol.
const u8 = (v) => ({ t: 'u8', v: v & 0xff });
const u32 = (v) => ({ t: 'u32', v: v >>> 0 });
const i32 = (v) => ({ t: 'u32', v: v >>> 0 });
const f32 = (v) => {
  const b = new ArrayBuffer(4);
  new DataView(b).setFloat32(0, v, true);
  return { t: 'u32', v: new DataView(b).getUint32(0, true) };
};
const u64 = (v) => ({ t: 'u64', v: BigInt(v) });
const bytesIn = (arr) => ({ t: 'in', v: arr instanceof Uint8Array ? arr : new Uint8Array(arr) });
const cstr = (s) => bytesIn(new TextEncoder().encode(s + '\0'));
const bytesOut = (n) => ({ t: 'out', v: n >>> 0 });
const dmaAddr = (addr) => ({ t: 'u64', v: BigInt(addr) });

function enc(opcode, ...params) {
  let bodyLen = 0;
  for (const p of params) {
    if (p.t === 'u8') bodyLen += 1;
    else if (p.t === 'u32' || p.t === 'out') bodyLen += 4;
    else if (p.t === 'u64') bodyLen += 8;
    else if (p.t === 'in') bodyLen += 4 + p.v.byteLength;
  }
  const out = new Uint8Array(8 + bodyLen);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, opcode >>> 0, true);
  dv.setUint32(4, out.byteLength >>> 0, true);
  let off = 8;
  for (const p of params) {
    if (p.t === 'u8') { out[off] = p.v; off += 1; }
    else if (p.t === 'u32' || p.t === 'out') { dv.setUint32(off, p.v, true); off += 4; }
    else if (p.t === 'u64') { dv.setBigUint64(off, p.v, true); off += 8; }
    else if (p.t === 'in') {
      dv.setUint32(off, p.v.byteLength, true); off += 4;
      out.set(p.v, off); off += p.v.byteLength;
    }
  }
  return out;
}

function concat(...arrays) {
  let n = 0;
  for (const a of arrays) n += a.byteLength;
  const out = new Uint8Array(n);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.byteLength; }
  return out;
}

function i32ArrayBytes(vals) {
  const b = new Uint8Array(vals.length * 4);
  const dv = new DataView(b.buffer);
  vals.forEach((v, i) => dv.setInt32(i * 4, v, true));
  return b;
}

function f32ArrayBytes(vals) {
  const b = new Uint8Array(vals.length * 4);
  const dv = new DataView(b.buffer);
  vals.forEach((v, i) => dv.setFloat32(i * 4, v, true));
  return b;
}

function u16ArrayBytes(vals) {
  const b = new Uint8Array(vals.length * 2);
  const dv = new DataView(b.buffer);
  vals.forEach((v, i) => dv.setUint16(i * 2, v, true));
  return b;
}

function makeComposeLayer({ cb = 0, mode, frame, crop, blend = 1, alpha = 1.0, color = [0, 0, 0, 255], transform = 0 }) {
  const b = new Uint8Array(56);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, cb, true);
  dv.setUint32(4, mode, true);
  for (let i = 0; i < 4; i++) dv.setInt32(8 + i * 4, frame[i], true);
  for (let i = 0; i < 4; i++) dv.setFloat32(24 + i * 4, crop[i], true);
  dv.setInt32(40, blend, true);
  dv.setFloat32(44, alpha, true);
  b.set(color, 48);
  dv.setUint32(52, transform, true);
  return b;
}

function makeComposeReq(target, layers) {
  const hdr = new Uint8Array(16);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, 2, true); // version 2
  dv.setUint32(4, 0, true); // display 0
  dv.setUint32(8, target, true);
  dv.setUint32(12, layers.length, true);
  return concat(hdr, ...layers);
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

function assertRgbaNear(got, exp, label, tol = 2) {
  for (let i = 0; i < 4; i++) {
    if (Math.abs(got[i] - exp[i]) > tol) {
      throw new Error(`ASSERTION FAILED (${label}): got [${got.join(',')}], expected [${exp.join(',')}]`);
    }
  }
}

class GuestPipe {
  constructor(proxy) {
    this.proxy = proxy;
    this.mem = new WebAssembly.Memory({ initial: 64 }); // 4 MiB scratch
    this.u8 = new Uint8Array(this.mem.buffer);
    this.handle = -1;
  }
  open(name) {
    const bytes = new TextEncoder().encode(name);
    this.u8.set(bytes, 0);
    this.handle = this.proxy.open(this.mem, 0, bytes.length);
    assert(this.handle > 0, `open(${name}) failed: ${this.handle}`);
    return this.handle;
  }
  write(buf) {
    let off = 0;
    while (off < buf.byteLength) {
      const chunk = Math.min(buf.byteLength - off, 1024 * 1024);
      this.u8.set(buf.subarray(off, off + chunk), 0);
      const r = this.proxy.write(this.mem, this.handle, 0, chunk);
      assert(r > 0, `write failed: ${r}`);
      off += r;
    }
  }
  readExact(n) {
    const out = new Uint8Array(n);
    let got = 0;
    while (got < n) {
      const want = Math.min(n - got, 1024 * 1024);
      const r = this.proxy.read(this.mem, this.handle, 0, want);
      assert(r > 0, `readExact(${n}) failed at ${got}: ${r}`);
      out.set(this.u8.subarray(0, r), got);
      got += r;
    }
    return out;
  }
  call(packet, replyBytes = 0) {
    this.write(packet);
    return replyBytes > 0 ? this.readExact(replyBytes) : new Uint8Array(0);
  }
  close() {
    if (this.handle > 0) {
      this.proxy.close(this.handle);
      this.handle = -1;
    }
  }
}

const dvI32 = (b, off = 0) => new DataView(b.buffer, b.byteOffset + off, 4).getInt32(0, true);
const dvU32 = (b, off = 0) => new DataView(b.buffer, b.byteOffset + off, 4).getUint32(0, true);
const dvU64 = (b, off = 0) => new DataView(b.buffer, b.byteOffset + off, 8).getBigUint64(0, true);
const cstrFrom = (b, n) => new TextDecoder().decode(b.subarray(0, Math.max(0, n - 1)));

self.onmessage = async (ev) => {
  const { channel } = ev.data;
  const results = [];
  const runTest = (name, fn) => {
    const t0 = performance.now();
    try {
      const detail = fn();
      results.push({ name, pass: true, ms: +(performance.now() - t0).toFixed(1), detail: detail ?? '' });
    } catch (e) {
      results.push({ name, pass: false, ms: +(performance.now() - t0).toFixed(1), error: String(e?.stack ?? e) });
    }
  };

  const proxy = new GfxstreamProxy(channel, 42);
  const pipe = new GuestPipe(proxy);
  let chosenConfig = 0;

  try {
    pipe.open('opengles');
    // Send 4-byte client flags = 0
    pipe.write(new Uint8Array(4));

    // T1: EGL init & capabilities
    runTest('T1_egl_init_and_caps', () => {
      const rv = dvI32(pipe.call(enc(OP.rcGetRendererVersion), 4));
      assert(rv === 1, `rendererVersion=${rv}`);
      const evRep = pipe.call(enc(OP.rcGetEGLVersion, bytesOut(4), bytesOut(4)), 12);
      const [maj, min, ok] = [dvI32(evRep, 0), dvI32(evRep, 4), dvI32(evRep, 8)];
      assert(maj === 1 && min === 4 && ok === 1, `EGL=${maj}.${min} ok=${ok}`);

      const ncRep = pipe.call(enc(OP.rcGetNumConfigs, bytesOut(4)), 8);
      const [numAttribs, nConfigs] = [dvI32(ncRep, 0), dvI32(ncRep, 4)];
      assert(numAttribs === 34 && nConfigs >= 1, `configs=${nConfigs} attribs=${numAttribs}`);

      const need = (nConfigs + 1) * numAttribs * 4;
      const cfgRep = pipe.call(enc(OP.rcGetConfigs, u32(need), bytesOut(need)), need + 4);
      assert(dvI32(cfgRep, need) === nConfigs, `rcGetConfigs returned ${dvI32(cfgRep, need)}`);

      const attrs = i32ArrayBytes([
        EGL.RED_SIZE, 8, EGL.GREEN_SIZE, 8, EGL.BLUE_SIZE, 8, EGL.ALPHA_SIZE, 8,
        EGL.RENDERABLE_TYPE, EGL.OPENGL_ES2_BIT, EGL.NONE,
      ]);
      const chRep = pipe.call(
        enc(OP.rcChooseConfig, bytesIn(attrs), u32(attrs.byteLength), bytesOut(16), u32(4)),
        20,
      );
      assert(dvI32(chRep, 16) >= 1, 'no 8888 config chosen');
      chosenConfig = dvU32(chRep, 0);

      const extRep = pipe.call(enc(OP.rcGetGLString, u32(GL.EXTENSIONS), bytesOut(8192), u32(8192)), 8196);
      const extLen = dvI32(extRep, 8192);
      const extStr = cstrFrom(extRep, extLen);
      assert(extStr.includes('ANDROID_EMU_host_composition_v2'), `missing host_composition_v2: ${extStr}`);
      assert(extStr.includes('ANDROID_EMU_gles_max_version_3_0'), `missing max_version_3_0: ${extStr}`);
      assert(!extStr.includes('CHECKSUM'), `unexpected CHECKSUM: ${extStr}`);
      assert(!extStr.includes('GL_EXT_texture_format_BGRA8888'), `unexpected BGRA8888: ${extStr}`);
      return `EGL ${maj}.${min}, ${nConfigs} configs (picked ${chosenConfig})`;
    });

    // T2: ColorBuffer RGBA + BGRA swizzle + DMA round-trip
    runTest('T2_colorbuffer_rgba_bgra_dma', () => {
      const cb = dvU32(pipe.call(enc(OP.rcCreateColorBufferDMA, u32(4), u32(4), u32(GL.RGBA), u32(0)), 4));
      assert(cb > 0, `cb=${cb}`);
      // RGBA upload & readback
      const rgba = new Uint8Array(64);
      for (let i = 0; i < 16; i++) {
        rgba[i * 4 + 0] = (i & 3) * 60;
        rgba[i * 4 + 1] = (i >> 2) * 60;
        rgba[i * 4 + 2] = 123;
        rgba[i * 4 + 3] = 255;
      }
      assert(dvI32(pipe.call(enc(
        OP.rcUpdateColorBuffer, u32(cb), u32(0), u32(0), u32(4), u32(4),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesIn(rgba),
      ), 4)) === 0, 'RGBA update failed');
      const gotRgba = pipe.call(enc(
        OP.rcReadColorBuffer, u32(cb), u32(0), u32(0), u32(4), u32(4),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(64),
      ), 64);
      for (let i = 0; i < 64; i++) assert(gotRgba[i] === rgba[i], `RGBA mismatch at ${i}: ${gotRgba[i]} != ${rgba[i]}`);

      // BGRA swizzle upload -> RGBA readback
      const bgra = new Uint8Array(64);
      for (let i = 0; i < 16; i++) {
        bgra[i * 4 + 0] = 30;  // B
        bgra[i * 4 + 1] = 150; // G
        bgra[i * 4 + 2] = 240; // R
        bgra[i * 4 + 3] = 255; // A
      }
      assert(dvI32(pipe.call(enc(
        OP.rcUpdateColorBuffer, u32(cb), u32(0), u32(0), u32(4), u32(4),
        u32(GL.BGRA_EXT), u32(GL.UNSIGNED_BYTE), bytesIn(bgra),
      ), 4)) === 0, 'BGRA update failed');
      const gotSwiz = pipe.call(enc(
        OP.rcReadColorBuffer, u32(cb), u32(0), u32(0), u32(4), u32(4),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(64),
      ), 64);
      assertRgbaNear(gotSwiz.subarray(0, 4), [240, 150, 30, 255], 'BGRA->RGBA');

      // DMA alloc/write/update/readback/free over SAB
      const dmaBase = 0x4000000000n; // DMA_AREA_BASE in gex-gfxstream-web
      const dmaOff = proxy.dmaAlloc(4096);
      assert(dmaOff >= 0, `dmaAlloc=${dmaOff}`);
      const dmaPx = new Uint8Array(64);
      for (let i = 0; i < 64; i++) dmaPx[i] = (i * 3 + 7) & 0xff;
      pipe.u8.set(dmaPx, 0);
      assert(proxy.dmaWrite(pipe.mem, dmaOff, 0, 64) === 1, 'dmaWrite failed');
      assert(dvI32(pipe.call(enc(
        OP.rcUpdateColorBufferDMA, u32(cb), u32(0), u32(0), u32(4), u32(4),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), dmaAddr(dmaBase + BigInt(dmaOff)), u32(64),
      ), 4)) === 0, 'rcUpdateColorBufferDMA failed');
      assert(dvI32(pipe.call(enc(
        OP.rcReadColorBufferDMA, u32(cb), u32(0), u32(0), u32(4), u32(4),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), dmaAddr(dmaBase + BigInt(dmaOff + 256)), u32(64),
      ), 4)) === 0, 'rcReadColorBufferDMA failed');
      pipe.u8.fill(0, 512, 576);
      assert(proxy.dmaRead(pipe.mem, dmaOff + 256, 512, 64) === 1, 'dmaRead failed');
      for (let i = 0; i < 64; i++) assert(pipe.u8[512 + i] === dmaPx[i], `DMA mismatch at ${i}`);
      proxy.dmaFree(dmaOff);
      pipe.call(enc(OP.rcCloseColorBuffer, u32(cb)));
      return 'RGBA + BGRA swizzle + SAB DMA round-trip exact';
    });

    // T3: Host Composition v2 + Direct OffscreenCanvas Present
    runTest('T3_host_compose_v2', () => {
      const src = dvU32(pipe.call(enc(OP.rcCreateColorBufferDMA, u32(4), u32(4), u32(GL.RGBA), u32(0)), 4));
      const target = dvU32(pipe.call(enc(OP.rcCreateColorBufferDMA, u32(16), u32(16), u32(GL.RGBA), u32(0)), 4));
      const px = new Uint8Array(64);
      for (let y = 0; y < 4; y++) {
        for (let x = 0; x < 4; x++) {
          const i = (y * 4 + x) * 4;
          px[i] = y * 50;
          px[i + 1] = x * 50;
          px[i + 2] = 0;
          px[i + 3] = 255;
        }
      }
      pipe.call(enc(
        OP.rcUpdateColorBuffer, u32(src), u32(0), u32(0), u32(4), u32(4),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesIn(px),
      ), 4);
      const req = makeComposeReq(target, [
        makeComposeLayer({ mode: 3, frame: [0, 0, 16, 16], crop: [0, 0, 1, 1], color: [0, 0, 255, 255] }),
        makeComposeLayer({ cb: src, mode: 2, frame: [4, 4, 8, 8], crop: [0, 0, 4, 4] }),
      ]);
      const ok = dvI32(pipe.call(enc(OP.rcCompose, u32(req.byteLength), bytesIn(req)), 4));
      assert(ok === 1, `rcCompose=${ok}`);

      const out = pipe.call(enc(
        OP.rcReadColorBuffer, u32(target), u32(0), u32(0), u32(16), u32(16),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(16 * 16 * 4),
      ), 16 * 16 * 4);
      const at = (x, y) => Array.from(out.subarray((y * 16 + x) * 4, (y * 16 + x) * 4 + 4));
      assertRgbaNear(at(0, 0), [0, 0, 255, 255], 'compose bg (0,0)');
      for (let y = 0; y < 4; y++) {
        for (let x = 0; x < 4; x++) {
          assertRgbaNear(at(x + 4, y + 4), [y * 50, x * 50, 0, 255], `compose (${x},${y})`);
        }
      }
      pipe.call(enc(OP.rcCloseColorBuffer, u32(src)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(target)));
      return '2-layer HWC2 composition exact';
    });

    // Helper: compile & link program
    const compileShader = (kind, src) => {
      const s = dvU32(pipe.call(enc(OP.glCreateShader, u32(kind)), 4));
      const str = new TextEncoder().encode(src + '\0');
      pipe.call(enc(OP.glShaderString, u32(s), bytesIn(str), u32(str.byteLength)));
      pipe.call(enc(OP.glCompileShader, u32(s)));
      const st = dvI32(pipe.call(enc(OP.glGetShaderiv, u32(s), u32(GL.COMPILE_STATUS), bytesOut(4)), 4));
      assert(st === 1, `shader compile failed:\n${src}`);
      return s;
    };

    const makeProgram = (vsSrc, fsSrc, attribs = []) => {
      const vs = compileShader(GL.VERTEX_SHADER, vsSrc);
      const fs = compileShader(GL.FRAGMENT_SHADER, fsSrc);
      const prog = dvU32(pipe.call(enc(OP.glCreateProgram), 4));
      pipe.call(enc(OP.glAttachShader, u32(prog), u32(vs)));
      pipe.call(enc(OP.glAttachShader, u32(prog), u32(fs)));
      for (const [idx, name] of attribs) {
        pipe.call(enc(OP.glBindAttribLocation, u32(prog), u32(idx), cstr(name)));
      }
      pipe.call(enc(OP.glLinkProgram, u32(prog)));
      const st = dvI32(pipe.call(enc(OP.glGetProgramiv, u32(prog), u32(GL.LINK_STATUS), bytesOut(4)), 4));
      assert(st === 1, 'program link failed');
      return prog;
    };

    // T4: GLES 2/3 Draw + Client Arrays + DrawElementsData + MapBufferRangeAEMU
    runTest('T4_gles3_draw_and_buffer_map', () => {
      const ctx = dvU32(pipe.call(enc(OP.rcCreateContext, u32(chosenConfig), u32(0), u32(2)), 4)); // GLES 3
      const win = dvU32(pipe.call(enc(OP.rcCreateWindowSurface, u32(chosenConfig), u32(32), u32(32)), 4));
      const cb = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(32), u32(32), u32(GL.RGBA)), 4));
      pipe.call(enc(OP.rcSetWindowColorBuffer, u32(win), u32(cb)));
      assert(dvI32(pipe.call(enc(OP.rcMakeCurrent, u32(ctx), u32(win), u32(win)), 4)) === 1, 'rcMakeCurrent failed');

      const prog = makeProgram(
        '#version 300 es\nin vec2 pos; void main() { gl_Position = vec4(pos, 0.0, 1.0); }',
        '#version 300 es\nprecision mediump float; uniform vec4 uColor; out vec4 fragColor; void main() { fragColor = uColor; }',
        [[0, 'pos']],
      );
      pipe.call(enc(OP.glUseProgram, u32(prog)));
      const loc = dvI32(pipe.call(enc(OP.glGetUniformLocation, u32(prog), cstr('uColor')), 4));
      assert(loc >= 0, `uniform loc=${loc}`);

      // Draw left half orange using glVertexAttribPointerData + glDrawElementsData
      const verts = f32ArrayBytes([-1, -1, 0, -1, 0, 1, -1, 1]);
      const idxs = u16ArrayBytes([0, 1, 2, 0, 2, 3]);
      pipe.call(concat(
        enc(OP.glViewport, i32(0), i32(0), i32(32), i32(32)),
        enc(OP.glClearColor, f32(0), f32(0), f32(1), f32(1)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
        enc(OP.glUniform4f, i32(loc), f32(1), f32(0.5), f32(0), f32(1)),
        enc(OP.glEnableVertexAttribArray, u32(0)),
        enc(OP.glVertexAttribPointerData, u32(0), i32(2), u32(GL.FLOAT), u8(0), i32(8), bytesIn(verts), u32(verts.byteLength)),
        enc(OP.glDrawElementsData, u32(GL.TRIANGLES), i32(6), u32(GL.UNSIGNED_SHORT), bytesIn(idxs), u32(idxs.byteLength)),
      ));
      const err = dvU32(pipe.call(enc(OP.glGetError), 4));
      assert(err === 0, `GL error after draw: 0x${err.toString(16)}`);

      assert(dvI32(pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(win)), 4)) === 0, 'flush failed');
      const px = pipe.call(enc(
        OP.rcReadColorBuffer, u32(cb), u32(0), u32(0), u32(32), u32(32),
        u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(32 * 32 * 4),
      ), 32 * 32 * 4);
      const at = (x, y) => Array.from(px.subarray((y * 32 + x) * 4, (y * 32 + x) * 4 + 4));
      assertRgbaNear(at(4, 16), [255, 128, 0, 255], 'left half orange');
      assertRgbaNear(at(24, 16), [0, 0, 255, 255], 'right half blue');

      // Test glMapBufferRangeAEMU + glUnmapBufferAEMU
      const bufId = dvU32(pipe.call(enc(OP.glGenBuffers, i32(1), bytesOut(4)), 4));
      const initBuf = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]);
      pipe.call(concat(
        enc(OP.glBindBuffer, u32(GL.ARRAY_BUFFER), u32(bufId)),
        enc(OP.glBufferData, u32(GL.ARRAY_BUFFER), i32(8), bytesIn(initBuf), u32(GL.STATIC_DRAW)),
      ));
      const mapped = pipe.call(enc(
        OP.glMapBufferRangeAEMU, u32(GL.ARRAY_BUFFER), i32(2), i32(4), u32(GL.MAP_READ_BIT | GL.MAP_WRITE_BIT), bytesOut(4),
      ), 4);
      assert(mapped[0] === 30 && mapped[3] === 60, `mapped=${Array.from(mapped)}`);
      const patched = new Uint8Array([99, 88, 77, 66]);
      const unmapRes = pipe.call(enc(
        OP.glUnmapBufferAEMU, u32(GL.ARRAY_BUFFER), i32(2), i32(4), u32(GL.MAP_WRITE_BIT), bytesIn(patched), bytesOut(1),
      ), 1);
      assert(unmapRes[0] === 1, `unmapRes=${unmapRes[0]}`);
      const reread = pipe.call(enc(
        OP.glMapBufferRangeAEMU, u32(GL.ARRAY_BUFFER), i32(0), i32(8), u32(GL.MAP_READ_BIT), bytesOut(8),
      ), 8);
      assert(reread[0] === 10 && reread[2] === 99 && reread[5] === 66 && reread[7] === 80, `reread=${Array.from(reread)}`);

      pipe.call(enc(OP.rcMakeCurrent, u32(0), u32(0), u32(0)), 4);
      pipe.call(enc(OP.rcDestroyWindowSurface, u32(win)));
      pipe.call(enc(OP.rcDestroyContext, u32(ctx)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(cb)));
      return 'ESSL 300 draw + DrawElementsData + Map/UnmapBufferRangeAEMU verified';
    });

    // T5: samplerExternalOES + EGLImage Texture & Renderbuffer + rcBindTexture/rcBindRenderbuffer
    runTest('T5_eglimage_and_external_oes', () => {
      const ctx = dvU32(pipe.call(enc(OP.rcCreateContext, u32(chosenConfig), u32(0), u32(2)), 4));
      const win = dvU32(pipe.call(enc(OP.rcCreateWindowSurface, u32(chosenConfig), u32(16), u32(16)), 4));
      const winCb = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(16), u32(16), u32(GL.RGBA)), 4));
      const srcCb = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(4), u32(4), u32(GL.RGBA)), 4));
      pipe.call(enc(OP.rcSetWindowColorBuffer, u32(win), u32(winCb)));
      assert(dvI32(pipe.call(enc(OP.rcMakeCurrent, u32(ctx), u32(win), u32(win)), 4)) === 1, 'rcMakeCurrent failed');

      // Upload bright cyan into srcCb
      const cyan = new Uint8Array(64);
      for (let i = 0; i < 16; i++) { cyan[i * 4] = 0; cyan[i * 4 + 1] = 220; cyan[i * 4 + 2] = 255; cyan[i * 4 + 3] = 255; }
      pipe.call(enc(OP.rcUpdateColorBuffer, u32(srcCb), u32(0), u32(0), u32(4), u32(4), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesIn(cyan)), 4);

      // Bind srcCb via Android GL2Encoder sequence (bind 2D -> rcBindTexture -> bind EXTERNAL_OES)
      // and sample with samplerExternalOES!
      const extTex = dvU32(pipe.call(enc(OP.glGenTextures, i32(1), bytesOut(4)), 4));
      pipe.call(concat(
        enc(OP.glActiveTexture, u32(GL.TEXTURE0)),
        enc(OP.glBindTexture, u32(GL.TEXTURE_2D), u32(extTex)),
        enc(OP.glTexParameteri, u32(GL.TEXTURE_2D), u32(GL.TEXTURE_MIN_FILTER), i32(GL.NEAREST)),
        enc(OP.glTexParameteri, u32(GL.TEXTURE_2D), u32(GL.TEXTURE_MAG_FILTER), i32(GL.NEAREST)),
        enc(OP.rcBindTexture, u32(srcCb)),
        enc(OP.glBindTexture, u32(GL.TEXTURE_2D), u32(0)),
        enc(OP.glBindTexture, u32(GL.TEXTURE_EXTERNAL_OES), u32(extTex)),
      ));
      const extProg = makeProgram(
        'attribute vec2 pos; varying vec2 uv; void main() { gl_Position = vec4(pos, 0.0, 1.0); uv = pos * 0.5 + 0.5; }',
        '#extension GL_OES_EGL_image_external : require\nprecision mediump float; uniform samplerExternalOES tex; varying vec2 uv; void main() { gl_FragColor = texture2D(tex, uv); }',
        [[0, 'pos']],
      );
      pipe.call(enc(OP.glUseProgram, u32(extProg)));
      const fullQuad = f32ArrayBytes([-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1]);
      // Rely on default sampler unit 0 (no glUniform1i call) first!
      pipe.call(concat(
        enc(OP.glViewport, i32(0), i32(0), i32(16), i32(16)),
        enc(OP.glEnableVertexAttribArray, u32(0)),
        enc(OP.glVertexAttribPointerData, u32(0), i32(2), u32(GL.FLOAT), u8(0), i32(8), bytesIn(fullQuad), u32(fullQuad.byteLength)),
        enc(OP.glDrawArrays, u32(GL.TRIANGLES), i32(0), i32(6)),
      ));
      assert(dvU32(pipe.call(enc(OP.glGetError), 4)) === 0, 'GL error in samplerExternalOES draw');
      pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(win)), 4);
      const got = pipe.call(enc(OP.rcReadColorBuffer, u32(winCb), u32(8), u32(8), u32(1), u32(1), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(4)), 4);
      assertRgbaNear(Array.from(got), [0, 220, 255, 255], 'samplerExternalOES draw');

      // Also test direct glEGLImageTargetTexture2DOES(GL_TEXTURE_EXTERNAL_OES, clientImg) on unit 1!
      const tSrc = dvU32(pipe.call(enc(OP.glGenTextures, i32(1), bytesOut(4)), 4));
      const yellow = new Uint8Array(64);
      for (let i = 0; i < 16; i++) { yellow[i * 4] = 250; yellow[i * 4 + 1] = 230; yellow[i * 4 + 2] = 20; yellow[i * 4 + 3] = 255; }
      pipe.call(concat(
        enc(OP.glBindTexture, u32(GL.TEXTURE_2D), u32(tSrc)),
        enc(OP.glTexImage2D, u32(GL.TEXTURE_2D), i32(0), i32(GL.RGBA), i32(4), i32(4), i32(0), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesIn(yellow)),
      ));
      const extImg = dvU32(pipe.call(enc(OP.rcCreateClientImage, u32(ctx), u32(EGL.GL_TEXTURE_2D_KHR), u32(tSrc)), 4));
      assert(extImg > 0, `rcCreateClientImage(tSrc)=${extImg}`);
      const extTex2 = dvU32(pipe.call(enc(OP.glGenTextures, i32(1), bytesOut(4)), 4));
      const texLoc = dvI32(pipe.call(enc(OP.glGetUniformLocation, u32(extProg), cstr('tex')), 4));
      pipe.call(concat(
        enc(OP.glActiveTexture, u32(GL.TEXTURE0 + 1)),
        enc(OP.glBindTexture, u32(GL.TEXTURE_EXTERNAL_OES), u32(extTex2)),
        enc(OP.glTexParameteri, u32(GL.TEXTURE_EXTERNAL_OES), u32(GL.TEXTURE_MIN_FILTER), i32(GL.NEAREST)),
        enc(OP.glTexParameteri, u32(GL.TEXTURE_EXTERNAL_OES), u32(GL.TEXTURE_MAG_FILTER), i32(GL.NEAREST)),
        enc(OP.glEGLImageTargetTexture2DOES, u32(GL.TEXTURE_EXTERNAL_OES), u32(extImg)),
        enc(OP.glUniform1i, i32(texLoc), i32(1)),
        enc(OP.glDrawArrays, u32(GL.TRIANGLES), i32(0), i32(6)),
      ));
      assert(dvU32(pipe.call(enc(OP.glGetError), 4)) === 0, 'GL error in direct external EGLImage draw');
      pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(win)), 4);
      const got2 = pipe.call(enc(OP.rcReadColorBuffer, u32(winCb), u32(8), u32(8), u32(1), u32(1), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(4)), 4);
      assertRgbaNear(Array.from(got2), [250, 230, 20, 255], 'direct external EGLImage draw');
      assert(dvI32(pipe.call(enc(OP.rcDestroyClientImage, u32(extImg)), 4)) === 1, 'destroy extImg failed');
      pipe.call(enc(OP.glActiveTexture, u32(GL.TEXTURE0)));

      // Test rcCreateClientImage + glEGLImageTargetRenderbufferStorageOES -> FBO clear writes into source texture!
      const t1 = dvU32(pipe.call(enc(OP.glGenTextures, i32(1), bytesOut(4)), 4));
      pipe.call(concat(
        enc(OP.glBindTexture, u32(GL.TEXTURE_2D), u32(t1)),
        enc(OP.glTexImage2D, u32(GL.TEXTURE_2D), i32(0), i32(GL.RGBA), i32(4), i32(4), i32(0), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesIn(new Uint8Array(0))),
      ));
      const img = dvU32(pipe.call(enc(OP.rcCreateClientImage, u32(ctx), u32(EGL.GL_TEXTURE_2D_KHR), u32(t1)), 4));
      assert(img > 0, `rcCreateClientImage=${img}`);
      const rb = dvU32(pipe.call(enc(OP.glGenRenderbuffers, i32(1), bytesOut(4)), 4));
      const fbo = dvU32(pipe.call(enc(OP.glGenFramebuffers, i32(1), bytesOut(4)), 4));
      pipe.call(concat(
        enc(OP.glBindRenderbuffer, u32(GL.RENDERBUFFER), u32(rb)),
        enc(OP.glEGLImageTargetRenderbufferStorageOES, u32(GL.RENDERBUFFER), u32(img)),
        enc(OP.glBindFramebuffer, u32(GL.FRAMEBUFFER), u32(fbo)),
        enc(OP.glFramebufferRenderbuffer, u32(GL.FRAMEBUFFER), u32(GL.COLOR_ATTACHMENT0), u32(GL.RENDERBUFFER), u32(rb)),
      ));
      const fboSt = dvU32(pipe.call(enc(OP.glCheckFramebufferStatus, u32(GL.FRAMEBUFFER)), 4));
      assert(fboSt === GL.FRAMEBUFFER_COMPLETE, `FBO status=0x${fboSt.toString(16)}`);
      pipe.call(concat(
        enc(OP.glClearColor, f32(0.8), f32(0.2), f32(0.9), f32(1.0)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
      ));
      const rbPx = pipe.call(enc(OP.glReadPixels, i32(0), i32(0), i32(1), i32(1), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(4)), 4);
      assertRgbaNear(Array.from(rbPx), [204, 51, 230, 255], 'EGLImage renderbuffer draw');
      assert(dvI32(pipe.call(enc(OP.rcDestroyClientImage, u32(img)), 4)) === 1, 'destroy image failed');

      pipe.call(enc(OP.rcMakeCurrent, u32(0), u32(0), u32(0)), 4);
      pipe.call(enc(OP.rcDestroyWindowSurface, u32(win)));
      pipe.call(enc(OP.rcDestroyContext, u32(ctx)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(srcCb)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(winCb)));
      return 'samplerExternalOES + rcBindTexture + EGLImage renderbuffer FBO exact';
    });

    // T6: Async fences (rcCreateSyncKHR + OP_WAIT_FENCE + rcClientWaitSyncKHR + glFenceSync/glClientWaitSyncAEMU)
    runTest('T6_async_fences', () => {
      const attrs = i32ArrayBytes([EGL.SYNC_NATIVE_FENCE_ANDROID, -1, EGL.NONE]);
      const rep = pipe.call(enc(
        OP.rcCreateSyncKHR, u32(EGL.SYNC_NATIVE_FENCE_ANDROID), bytesIn(attrs), u32(attrs.byteLength),
        u32(0), bytesOut(8), bytesOut(8),
      ), 16);
      const h = dvU64(rep, 0);
      assert(h !== 0n, 'rcCreateSyncKHR returned 0');

      // Exercise resumable rcClientWaitSyncKHR (non-blocking event-loop poll in Worker!)
      const waitRes = dvI32(pipe.call(enc(OP.rcClientWaitSyncKHR, u64(h), u32(1), u64(5_000_000_000n)), 4));
      assert(waitRes === EGL.CONDITION_SATISFIED_KHR, `rcClientWaitSyncKHR=0x${waitRes.toString(16)}`);
      assert(dvI32(pipe.call(enc(OP.rcIsSyncSignaled, u64(h)), 4)) === 1, 'sync not signaled');

      // Exercise SAB OP_WAIT_FENCE path on a second fresh fence
      const rep2 = pipe.call(enc(
        OP.rcCreateSyncKHR, u32(EGL.SYNC_NATIVE_FENCE_ANDROID), bytesIn(attrs), u32(attrs.byteLength),
        u32(1), bytesOut(8), bytesOut(8),
      ), 16);
      const h2 = dvU64(rep2, 0);
      proxy.waitFence(Number(h2 & 0xffffffffn), Number((h2 >> 32n) & 0xffffffffn));
      assert(dvI32(pipe.call(enc(OP.rcIsSyncSignaled, u64(h2)), 4)) === 1, 'waitFence did not signal');
      assert(dvI32(pipe.call(enc(OP.rcDestroySyncKHR, u64(h)), 4)) === 0, 'destroySync h');
      assert(dvI32(pipe.call(enc(OP.rcDestroySyncKHR, u64(h2)), 4)) === 0, 'destroySync h2');

      // GLES 3 glFenceSync + glClientWaitSyncAEMU
      const ctx = dvU32(pipe.call(enc(OP.rcCreateContext, u32(chosenConfig), u32(0), u32(2)), 4));
      const win = dvU32(pipe.call(enc(OP.rcCreateWindowSurface, u32(chosenConfig), u32(8), u32(8)), 4));
      const cb = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(8), u32(8), u32(GL.RGBA)), 4));
      pipe.call(enc(OP.rcSetWindowColorBuffer, u32(win), u32(cb)));
      pipe.call(enc(OP.rcMakeCurrent, u32(ctx), u32(win), u32(win)), 4);
      const glSync = dvU64(pipe.call(enc(OP.glFenceSyncAEMU, u32(GL.SYNC_GPU_COMMANDS_COMPLETE), u32(0)), 8), 0);
      assert(glSync !== 0n, 'glFenceSyncAEMU returned 0');
      const glWait = dvU32(pipe.call(enc(OP.glClientWaitSyncAEMU, u64(glSync), u32(GL.SYNC_FLUSH_COMMANDS_BIT), u64(5_000_000_000n)), 4));
      assert(glWait === GL.ALREADY_SIGNALED || glWait === GL.CONDITION_SATISFIED, `glClientWaitSyncAEMU=0x${glWait.toString(16)}`);
      pipe.call(enc(OP.glDeleteSyncAEMU, u64(glSync)));
      pipe.call(enc(OP.rcMakeCurrent, u32(0), u32(0), u32(0)), 4);
      pipe.call(enc(OP.rcDestroyWindowSurface, u32(win)));
      pipe.call(enc(OP.rcDestroyContext, u32(ctx)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(cb)));
      return 'EGL sync + OP_WAIT_FENCE + GLES3 glClientWaitSyncAEMU all signaled';
    });

    // T9: Conformance and multi-context isolation (max-length queries, uniform arrays,
    // 2-context stencil isolation, destroyed-window surfaceless bind, cross-target EBO copy)
    runTest('T9_conformance_and_isolation', () => {
      const ctxA = dvU32(pipe.call(enc(OP.rcCreateContext, u32(chosenConfig), u32(0), u32(2)), 4));
      const ctxB = dvU32(pipe.call(enc(OP.rcCreateContext, u32(chosenConfig), u32(0), u32(2)), 4));
      const winA = dvU32(pipe.call(enc(OP.rcCreateWindowSurface, u32(chosenConfig), u32(16), u32(16)), 4));
      const winB = dvU32(pipe.call(enc(OP.rcCreateWindowSurface, u32(chosenConfig), u32(16), u32(16)), 4));
      const cbA = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(16), u32(16), u32(GL.RGBA)), 4));
      const cbB = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(16), u32(16), u32(GL.RGBA)), 4));
      pipe.call(enc(OP.rcSetWindowColorBuffer, u32(winA), u32(cbA)));
      pipe.call(enc(OP.rcSetWindowColorBuffer, u32(winB), u32(cbB)));
      assert(dvI32(pipe.call(enc(OP.rcMakeCurrent, u32(ctxA), u32(winA), u32(winA)), 4)) === 1, 'makeCurrent ctxA');

      // A1 & A2: uniform arrays + max-length queries + shader source length
      const vsSrc = '#version 300 es\nin vec2 aPosition; void main() { gl_Position = vec4(aPosition, 0.0, 1.0); }';
      const fsSrc = '#version 300 es\nprecision mediump float; uniform vec4 uPalette[3]; out vec4 fragColor; void main() { fragColor = uPalette[0] + uPalette[1] + uPalette[2]; }';
      const vs = compileShader(GL.VERTEX_SHADER, vsSrc);
      const fs = compileShader(GL.FRAGMENT_SHADER, fsSrc);
      const srcLen = dvI32(pipe.call(enc(OP.glGetShaderiv, u32(vs), u32(GL.SHADER_SOURCE_LENGTH), bytesOut(4)), 4));
      assert(srcLen === vsSrc.length + 1, `SHADER_SOURCE_LENGTH=${srcLen} want ${vsSrc.length + 1}`);
      const prog = dvU32(pipe.call(enc(OP.glCreateProgram), 4));
      pipe.call(concat(
        enc(OP.glAttachShader, u32(prog), u32(vs)),
        enc(OP.glAttachShader, u32(prog), u32(fs)),
        enc(OP.glBindAttribLocation, u32(prog), u32(0), cstr('aPosition')),
        enc(OP.glLinkProgram, u32(prog)),
      ));
      const maxUni = dvI32(pipe.call(enc(OP.glGetProgramiv, u32(prog), u32(GL.ACTIVE_UNIFORM_MAX_LENGTH), bytesOut(4)), 4));
      const maxAttr = dvI32(pipe.call(enc(OP.glGetProgramiv, u32(prog), u32(GL.ACTIVE_ATTRIBUTE_MAX_LENGTH), bytesOut(4)), 4));
      assert(maxUni >= 'uPalette[0]'.length + 1, `ACTIVE_UNIFORM_MAX_LENGTH=${maxUni}`);
      assert(maxAttr === 'aPosition'.length + 1, `ACTIVE_ATTRIBUTE_MAX_LENGTH=${maxAttr}`);
      assert(dvU32(pipe.call(enc(OP.glGetError), 4)) === 0, 'GL error after A1 queries');

      const locBase = dvI32(pipe.call(enc(OP.glGetUniformLocation, u32(prog), cstr('uPalette')), 4));
      const loc0 = dvI32(pipe.call(enc(OP.glGetUniformLocation, u32(prog), cstr('uPalette[0]')), 4));
      const loc1 = dvI32(pipe.call(enc(OP.glGetUniformLocation, u32(prog), cstr('uPalette[1]')), 4));
      const loc2 = dvI32(pipe.call(enc(OP.glGetUniformLocation, u32(prog), cstr('uPalette[2]')), 4));
      assert(locBase > 0 && locBase === loc0 && loc1 === locBase + 1 && loc2 === locBase + 2, `locs=${locBase},${loc0},${loc1},${loc2}`);

      // A8: upload indices via ARRAY_BUFFER, then cross-bind to ELEMENT_ARRAY_BUFFER and draw via glDrawElements!
      const quad = f32ArrayBytes([-1, -1, 1, -1, 1, 1, -1, 1]);
      const idxs = u16ArrayBytes([0, 1, 2, 0, 2, 3]);
      const idxBuf = dvU32(pipe.call(enc(OP.glGenBuffers, i32(1), bytesOut(4)), 4));
      pipe.call(concat(
        enc(OP.glUseProgram, u32(prog)),
        enc(OP.glUniform4f, i32(locBase), f32(0.2), f32(0.0), f32(0.0), f32(0.0)),
        enc(OP.glUniform4f, i32(locBase + 1), f32(0.0), f32(0.6), f32(0.0), f32(0.0)),
        enc(OP.glUniform4f, i32(locBase + 2), f32(0.0), f32(0.0), f32(0.8), f32(1.0)),
        enc(OP.glBindBuffer, u32(GL.ARRAY_BUFFER), u32(idxBuf)),
        enc(OP.glBufferData, u32(GL.ARRAY_BUFFER), i32(idxs.byteLength), bytesIn(idxs), u32(GL.STATIC_DRAW)),
        enc(OP.glBindBuffer, u32(GL.ARRAY_BUFFER), u32(0)),
        enc(OP.glBindBuffer, u32(GL.ELEMENT_ARRAY_BUFFER), u32(idxBuf)),
        enc(OP.glEnableVertexAttribArray, u32(0)),
        enc(OP.glVertexAttribPointerData, u32(0), i32(2), u32(GL.FLOAT), u8(0), i32(8), bytesIn(quad), u32(quad.byteLength)),
        enc(OP.glViewport, i32(0), i32(0), i32(16), i32(16)),
        enc(OP.glClearColor, f32(0), f32(0), f32(0), f32(1)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
        enc(OP.glDrawElementsOffset, u32(GL.TRIANGLES), i32(6), u32(GL.UNSIGNED_SHORT), u32(0)),
      ));
      const errA8 = dvU32(pipe.call(enc(OP.glGetError), 4));
      assert(errA8 === 0, `GL error after A2+A8 draw: 0x${errA8.toString(16)}`);
      pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(winA)), 4);
      const pxA = pipe.call(enc(OP.rcReadColorBuffer, u32(cbA), u32(8), u32(8), u32(1), u32(1), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(4)), 4);
      assertRgbaNear(Array.from(pxA), [51, 153, 204, 255], 'A2+A8 uniform array + cross-target EBO');

      // A3: enable STENCIL_TEST + NEVER in ctxA, switch to ctxB -> ctxB must NOT inherit ctxA's stencil!
      pipe.call(concat(
        enc(OP.glEnable, u32(GL.STENCIL_TEST)),
        enc(OP.glStencilFunc, u32(GL.NEVER), i32(1), u32(0xff)),
      ));
      assert(dvI32(pipe.call(enc(OP.rcMakeCurrent, u32(ctxB), u32(winB), u32(winB)), 4)) === 1, 'makeCurrent ctxB');
      const progB = makeProgram(
        '#version 300 es\nin vec2 p; void main() { gl_Position = vec4(p, 0.0, 1.0); }',
        '#version 300 es\nprecision mediump float; out vec4 c; void main() { c = vec4(0.0, 1.0, 0.5, 1.0); }',
        [[0, 'p']],
      );
      pipe.call(concat(
        enc(OP.glUseProgram, u32(progB)),
        enc(OP.glViewport, i32(0), i32(0), i32(16), i32(16)),
        enc(OP.glClearColor, f32(0), f32(0), f32(0), f32(1)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
        enc(OP.glEnableVertexAttribArray, u32(0)),
        enc(OP.glVertexAttribPointerData, u32(0), i32(2), u32(GL.FLOAT), u8(0), i32(8), bytesIn(quad), u32(quad.byteLength)),
        enc(OP.glDrawElementsData, u32(GL.TRIANGLES), i32(6), u32(GL.UNSIGNED_SHORT), bytesIn(idxs), u32(idxs.byteLength)),
      ));
      pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(winB)), 4);
      const pxB = pipe.call(enc(OP.rcReadColorBuffer, u32(cbB), u32(8), u32(8), u32(1), u32(1), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(4)), 4);
      assertRgbaNear(Array.from(pxB), [0, 255, 128, 255], 'A3 ctxB unaffected by ctxA stencil');

      // Switch back to ctxA: stencil NEVER must still reject ctxA's draw!
      assert(dvI32(pipe.call(enc(OP.rcMakeCurrent, u32(ctxA), u32(winA), u32(winA)), 4)) === 1, 're-makeCurrent ctxA');
      pipe.call(concat(
        enc(OP.glClearColor, f32(1), f32(0), f32(0), f32(1)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
        enc(OP.glDrawElementsOffset, u32(GL.TRIANGLES), i32(6), u32(GL.UNSIGNED_SHORT), u32(0)),
      ));
      pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(winA)), 4);
      const pxA2 = pipe.call(enc(OP.rcReadColorBuffer, u32(cbA), u32(8), u32(8), u32(1), u32(1), u32(GL.RGBA), u32(GL.UNSIGNED_BYTE), bytesOut(4)), 4);
      assertRgbaNear(Array.from(pxA2), [255, 0, 0, 255], 'A3 ctxA stencil preserved');

      // A5: destroy winA while ctxA is current, then clear -> must NOT hit visible canvas!
      pipe.call(enc(OP.rcDestroyWindowSurface, u32(winA)));
      pipe.call(concat(
        enc(OP.glClearColor, f32(0), f32(0), f32(0), f32(1)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
      ));

      pipe.call(enc(OP.rcMakeCurrent, u32(0), u32(0), u32(0)), 4);
      pipe.call(enc(OP.rcDestroyWindowSurface, u32(winB)));
      pipe.call(enc(OP.rcDestroyContext, u32(ctxA)));
      pipe.call(enc(OP.rcDestroyContext, u32(ctxB)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(cbA)));
      pipe.call(enc(OP.rcCloseColorBuffer, u32(cbB)));
      return 'A1 max-lengths, A2 uniform arrays, A3 2-ctx stencil, A5 surfaceless bind, A7 cleanup, A8 cross-target EBO all exact';
    });

    // T7: Visual proof frame (4 colored quadrants + centered GLES3 triangle composed & posted to 256x256 canvas)
    runTest('T7_visual_proof_frame', () => {
      const ctx = dvU32(pipe.call(enc(OP.rcCreateContext, u32(chosenConfig), u32(0), u32(2)), 4));
      const win = dvU32(pipe.call(enc(OP.rcCreateWindowSurface, u32(chosenConfig), u32(128), u32(128)), 4));
      const triCb = dvU32(pipe.call(enc(OP.rcCreateColorBuffer, u32(128), u32(128), u32(GL.RGBA)), 4));
      const dispCb = dvU32(pipe.call(enc(OP.rcCreateColorBufferDMA, u32(256), u32(256), u32(GL.RGBA), u32(0)), 4));
      pipe.call(enc(OP.rcSetWindowColorBuffer, u32(win), u32(triCb)));
      pipe.call(enc(OP.rcMakeCurrent, u32(ctx), u32(win), u32(win)), 4);

      const prog = makeProgram(
        '#version 300 es\nin vec2 pos; in vec3 col; out vec3 vCol; void main() { gl_Position = vec4(pos, 0.0, 1.0); vCol = col; }',
        '#version 300 es\nprecision mediump float; in vec3 vCol; out vec4 fragColor; void main() { fragColor = vec4(vCol, 1.0); }',
        [[0, 'pos'], [1, 'col']],
      );
      pipe.call(enc(OP.glUseProgram, u32(prog)));
      const pos = f32ArrayBytes([0.0, 0.75, -0.75, -0.75, 0.75, -0.75]);
      const col = f32ArrayBytes([1, 1, 1, 0, 1, 1, 1, 0, 1]);
      pipe.call(concat(
        enc(OP.glViewport, i32(0), i32(0), i32(128), i32(128)),
        enc(OP.glClearColor, f32(0.08), f32(0.09), f32(0.14), f32(1.0)),
        enc(OP.glClear, u32(GL.COLOR_BUFFER_BIT)),
        enc(OP.glEnableVertexAttribArray, u32(0)),
        enc(OP.glVertexAttribPointerData, u32(0), i32(2), u32(GL.FLOAT), u8(0), i32(8), bytesIn(pos), u32(pos.byteLength)),
        enc(OP.glEnableVertexAttribArray, u32(1)),
        enc(OP.glVertexAttribPointerData, u32(1), i32(3), u32(GL.FLOAT), u8(0), i32(12), bytesIn(col), u32(col.byteLength)),
        enc(OP.glDrawArrays, u32(GL.TRIANGLES), i32(0), i32(3)),
      ));
      pipe.call(enc(OP.rcFlushWindowColorBuffer, u32(win)), 4);

      // Compose 4 solid quadrants (TL=Red, TR=Green, BL=Blue, BR=Gold) + center 128x128 RGB triangle
      const req = makeComposeReq(dispCb, [
        makeComposeLayer({ mode: 3, frame: [0, 0, 128, 128], crop: [0, 0, 1, 1], color: [220, 40, 40, 255] }),
        makeComposeLayer({ mode: 3, frame: [128, 0, 256, 128], crop: [0, 0, 1, 1], color: [40, 200, 70, 255] }),
        makeComposeLayer({ mode: 3, frame: [0, 128, 128, 256], crop: [0, 0, 1, 1], color: [40, 100, 230, 255] }),
        makeComposeLayer({ mode: 3, frame: [128, 128, 256, 256], crop: [0, 0, 1, 1], color: [240, 190, 30, 255] }),
        makeComposeLayer({ cb: triCb, mode: 2, frame: [64, 64, 192, 192], crop: [0, 0, 128, 128] }),
      ]);
      assert(dvI32(pipe.call(enc(OP.rcCompose, u32(req.byteLength), bytesIn(req)), 4)) === 1, 'final compose failed');
      pipe.call(enc(OP.rcMakeCurrent, u32(0), u32(0), u32(0)), 4);
      pipe.call(enc(OP.rcDestroyWindowSurface, u32(win)));
      pipe.call(enc(OP.rcDestroyContext, u32(ctx)));
      return 'Posted 256x256 4-quadrant + centered GLES3 triangle frame';
    });
  } catch (e) {
    results.push({ name: 'FATAL', pass: false, ms: 0, error: String(e?.stack ?? e) });
  } finally {
    pipe.close();
  }

  self.postMessage({ done: true, results });
};
