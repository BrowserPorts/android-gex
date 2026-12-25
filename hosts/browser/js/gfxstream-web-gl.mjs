// Virtual EGL 1.4 + WebGL2 backend for `gex_gfxstream_web.wasm`.
//
// Maps Android's multi-context EGL + OpenGL ES 3.0 gfxstream calls onto a single
// browser WebGL2 context (`OffscreenCanvas`), with:
//   - per-share-group & per-context guest object ID tables
//   - refcounted `TexStorage` for `EGLImage` / `ColorBuffer` sharing
//   - EGLImage-backed renderbuffers attached via `framebufferTexture2D`
//   - virtual pbuffer FBOs remapping guest FBO 0 and `GL_BACK`
//   - `samplerExternalOES` -> `sampler2D` shader rewriting + dual 2D/external unit tracking
//   - per-context scratch VBOs/EBOs for client-side `*Data` vertex/index arrays
//   - `getBufferSubData` / `bufferSubData` for `glMapBufferRangeAEMU` / `glUnmapBufferAEMU`
//   - BGRA / RGB16F / ETC1 RGB8 format conversions
//   - direct GPU presentation of posted ColorBuffers onto the canvas default framebuffer

const EGL_TRUE = 1;
const EGL_FALSE = 0;
const EGL_NONE = 0x3038;
const EGL_SUCCESS = 0x3000;
const EGL_BAD_ACCESS = 0x3002;
const EGL_BAD_CONFIG = 0x3005;
const EGL_BAD_CONTEXT = 0x3006;
const EGL_BAD_MATCH = 0x3009;
const EGL_BAD_PARAMETER = 0x300C;
const EGL_BAD_SURFACE = 0x300D;

const EGL_BUFFER_SIZE = 0x3020;
const EGL_ALPHA_SIZE = 0x3021;
const EGL_BLUE_SIZE = 0x3022;
const EGL_GREEN_SIZE = 0x3023;
const EGL_RED_SIZE = 0x3024;
const EGL_DEPTH_SIZE = 0x3025;
const EGL_STENCIL_SIZE = 0x3026;
const EGL_CONFIG_CAVEAT = 0x3027;
const EGL_CONFIG_ID = 0x3028;
const EGL_LEVEL = 0x3029;
const EGL_MAX_PBUFFER_HEIGHT = 0x302A;
const EGL_MAX_PBUFFER_PIXELS = 0x302B;
const EGL_MAX_PBUFFER_WIDTH = 0x302C;
const EGL_NATIVE_RENDERABLE = 0x302D;
const EGL_NATIVE_VISUAL_ID = 0x302E;
const EGL_NATIVE_VISUAL_TYPE = 0x302F;
const EGL_SAMPLES = 0x3031;
const EGL_SAMPLE_BUFFERS = 0x3032;
const EGL_SURFACE_TYPE = 0x3033;
const EGL_TRANSPARENT_TYPE = 0x3034;
const EGL_TRANSPARENT_BLUE_VALUE = 0x3035;
const EGL_TRANSPARENT_GREEN_VALUE = 0x3036;
const EGL_TRANSPARENT_RED_VALUE = 0x3037;
const EGL_LUMINANCE_SIZE = 0x303D;
const EGL_ALPHA_MASK_SIZE = 0x303E;
const EGL_RENDERABLE_TYPE = 0x3040;
const EGL_WIDTH = 0x3057;
const EGL_HEIGHT = 0x3056;
const EGL_VENDOR = 0x3053;
const EGL_VERSION = 0x3054;
const EGL_EXTENSIONS = 0x3055;
const EGL_DRAW = 0x3059;
const EGL_READ = 0x305A;
const EGL_PBUFFER_BIT = 0x0001;
const EGL_WINDOW_BIT = 0x0004;
const EGL_OPENGL_ES_BIT = 0x0001;
const EGL_OPENGL_ES2_BIT = 0x0004;
const EGL_OPENGL_ES3_BIT = 0x0040;
const EGL_SYNC_STATUS_KHR = 0x30F1;
const EGL_SIGNALED_KHR = 0x30F2;
const EGL_UNSIGNALED_KHR = 0x30F3;
const EGL_TIMEOUT_EXPIRED_KHR = 0x30F5;
const EGL_CONDITION_SATISFIED_KHR = 0x30F6;

const GL_TEXTURE_EXTERNAL_OES = 0x8D65;
const GL_TEXTURE_SWIZZLE_R = 0x8E42;
const GL_TEXTURE_SWIZZLE_G = 0x8E43;
const GL_TEXTURE_SWIZZLE_B = 0x8E44;
const GL_TEXTURE_SWIZZLE_A = 0x8E45;
const GL_BGRA_EXT = 0x80E1;
const GL_BGRA8_EXT = 0x93A1;
const GL_ETC1_RGB8_OES = 0x8D64;
const GL_BACK = 0x0405;
const GL_COLOR = 0x1800;
const GL_DEPTH = 0x1801;
const GL_STENCIL = 0x1802;

const SYNTHETIC_CONFIGS = [
  // RGBA8888, D24S8, 0 samples
  { id: 1, r: 8, g: 8, b: 8, a: 8, depth: 24, stencil: 8, samples: 0 },
  // RGB888, D24S8, 0 samples
  { id: 2, r: 8, g: 8, b: 8, a: 0, depth: 24, stencil: 8, samples: 0 },
  // RGBA8888, D24S8, 4 samples (MSAA)
  { id: 3, r: 8, g: 8, b: 8, a: 8, depth: 24, stencil: 8, samples: 4 },
  // RGB565, D24S8, 0 samples
  { id: 4, r: 5, g: 6, b: 5, a: 0, depth: 24, stencil: 8, samples: 0 },
  // RGBA8888, D0S0, 0 samples
  { id: 5, r: 8, g: 8, b: 8, a: 8, depth: 0, stencil: 0, samples: 0 },
];

const ETC1_MODIFIERS = [
  [2, 8, -2, -8],
  [5, 17, -5, -17],
  [9, 29, -9, -29],
  [13, 42, -13, -42],
  [18, 60, -18, -60],
  [24, 80, -24, -80],
  [33, 106, -33, -106],
  [47, 183, -47, -183],
];

function clamp255(v) {
  return v < 0 ? 0 : (v > 255 ? 255 : v);
}

/** Software ETC1 RGB8 -> RGBA8 decoder for WebGL2 contexts lacking ETC1. */
function decodeEtc1Rgb8(src, width, height) {
  const out = new Uint8Array(width * height * 4);
  const bw = Math.ceil(width / 4);
  const bh = Math.ceil(height / 4);
  let off = 0;
  for (let by = 0; by < bh; by++) {
    for (let bx = 0; bx < bw; bx++) {
      if (off + 8 > src.length) return out;
      const hi = ((src[off] << 24) | (src[off + 1] << 16) | (src[off + 2] << 8) | src[off + 3]) >>> 0;
      const lo = ((src[off + 4] << 24) | (src[off + 5] << 16) | (src[off + 6] << 8) | src[off + 7]) >>> 0;
      off += 8;
      const diff = (hi & 2) !== 0;
      const flip = (hi & 1) !== 0;
      let r1, g1, b1, r2, g2, b2;
      if (diff) {
        const dr = ((hi >>> 24) & 7);
        const dg = ((hi >>> 16) & 7);
        const db = ((hi >>> 8) & 7);
        const s3 = (v) => (v >= 4 ? v - 8 : v);
        const r1_5 = (hi >>> 27) & 31;
        const g1_5 = (hi >>> 19) & 31;
        const b1_5 = (hi >>> 11) & 31;
        const r2_5 = (r1_5 + s3(dr)) & 31;
        const g2_5 = (g1_5 + s3(dg)) & 31;
        const b2_5 = (b1_5 + s3(db)) & 31;
        r1 = (r1_5 << 3) | (r1_5 >>> 2);
        g1 = (g1_5 << 3) | (g1_5 >>> 2);
        b1 = (b1_5 << 3) | (b1_5 >>> 2);
        r2 = (r2_5 << 3) | (r2_5 >>> 2);
        g2 = (g2_5 << 3) | (g2_5 >>> 2);
        b2 = (b2_5 << 3) | (b2_5 >>> 2);
      } else {
        const r1_4 = (hi >>> 28) & 15;
        const r2_4 = (hi >>> 24) & 15;
        const g1_4 = (hi >>> 20) & 15;
        const g2_4 = (hi >>> 16) & 15;
        const b1_4 = (hi >>> 12) & 15;
        const b2_4 = (hi >>> 8) & 15;
        r1 = (r1_4 << 4) | r1_4;
        r2 = (r2_4 << 4) | r2_4;
        g1 = (g1_4 << 4) | g1_4;
        g2 = (g2_4 << 4) | g2_4;
        b1 = (b1_4 << 4) | b1_4;
        b2 = (b2_4 << 4) | b2_4;
      }
      const t1 = ETC1_MODIFIERS[(hi >>> 5) & 7];
      const t2 = ETC1_MODIFIERS[(hi >>> 2) & 7];
      for (let py = 0; py < 4; py++) {
        const y = by * 4 + py;
        if (y >= height) continue;
        for (let px = 0; px < 4; px++) {
          const x = bx * 4 + px;
          if (x >= width) continue;
          const bit = px * 4 + py;
          const idx = (((lo >>> (bit + 16)) & 1) << 1) | ((lo >>> bit) & 1);
          const second = flip ? (py >= 2) : (px >= 2);
          const m = (second ? t2 : t1)[idx];
          const di = (y * width + x) * 4;
          out[di] = clamp255((second ? r2 : r1) + m);
          out[di + 1] = clamp255((second ? g2 : g1) + m);
          out[di + 2] = clamp255((second ? b2 : b1) + m);
          out[di + 3] = 255;
        }
      }
    }
  }
  return out;
}

/** Rewrite Android GLSL ES shaders for WebGL2:
 *  - strip `#extension GL_OES_EGL_image_external...`
 *  - rewrite `samplerExternalOES` -> `sampler2D` and record external sampler uniform names. */
function rewriteShaderSource(src) {
  const externalUniforms = new Set();
  const lines = src.split('\n');
  const out = [];
  for (let line of lines) {
    if (/^\s*#\s*extension\s+GL_OES_EGL_image_external(_essl3)?\b/.test(line)) {
      out.push(`// ${line}`);
      continue;
    }
    if (line.includes('samplerExternalOES')) {
      const re = /\buniform\b[^;]*\bsamplerExternalOES\s+([^;]+);/g;
      let m;
      while ((m = re.exec(line)) !== null) {
        for (const decl of m[1].split(',')) {
          const nm = decl.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)/);
          if (nm) externalUniforms.add(nm[1]);
        }
      }
      line = line.replace(/\bsamplerExternalOES\b/g, 'sampler2D');
    }
    out.push(line);
  }
  return { source: out.join('\n'), externalUniforms };
}

function swizzleRgbaBgra(src) {
  const out = new Uint8Array(src.length);
  for (let i = 0; i + 3 < src.length; i += 4) {
    out[i] = src[i + 2];
    out[i + 1] = src[i + 1];
    out[i + 2] = src[i];
    out[i + 3] = src[i + 3];
  }
  return out;
}

function viewTyped(Ctor, u8, ptr, count) {
  const byteLen = count * Ctor.BYTES_PER_ELEMENT;
  const off = u8.byteOffset + ptr;
  if ((off & (Ctor.BYTES_PER_ELEMENT - 1)) === 0) {
    return new Ctor(u8.buffer, off, count);
  }
  return new Ctor(u8.slice(ptr, ptr + byteLen).buffer);
}

function rgb16fToRgba16f(src) {
  const pixels = Math.floor(src.length / 6);
  const out = new Uint16Array(pixels * 4);
  const in16 = viewTyped(Uint16Array, src, 0, pixels * 3);
  for (let i = 0; i < pixels; i++) {
    out[i * 4] = in16[i * 3];
    out[i * 4 + 1] = in16[i * 3 + 1];
    out[i * 4 + 2] = in16[i * 3 + 2];
    out[i * 4 + 3] = 0x3C00; // 1.0 in IEEE 754 float16
  }
  return out;
}

function typedViewForGlType(gl, type, bytes) {
  const len = bytes.byteLength;
  switch (type) {
    case gl.UNSIGNED_BYTE: return bytes;
    case gl.BYTE: return new Int8Array(bytes.buffer, bytes.byteOffset, len);
    case gl.UNSIGNED_SHORT:
    case gl.UNSIGNED_SHORT_5_6_5:
    case gl.UNSIGNED_SHORT_4_4_4_4:
    case gl.UNSIGNED_SHORT_5_5_5_1:
    case gl.HALF_FLOAT:
      return viewTyped(Uint16Array, bytes, 0, len >>> 1);
    case gl.SHORT:
      return viewTyped(Int16Array, bytes, 0, len >>> 1);
    case gl.UNSIGNED_INT:
    case gl.UNSIGNED_INT_2_10_10_10_REV:
    case gl.UNSIGNED_INT_24_8:
    case gl.UNSIGNED_INT_10F_11F_11F_REV:
    case gl.UNSIGNED_INT_5_9_9_9_REV:
      return viewTyped(Uint32Array, bytes, 0, len >>> 2);
    case gl.INT:
      return viewTyped(Int32Array, bytes, 0, len >>> 2);
    case gl.FLOAT:
      return viewTyped(Float32Array, bytes, 0, len >>> 2);
    default:
      return bytes;
  }
}

export class WebGl2GfxBackend {
  #gl;
  #canvas;
  #wasm = null;
  #memory = null;
  #cachedBuf = null;
  #u8 = null;
  #dv = null;
  #dec = new TextDecoder();
  #enc = new TextEncoder();
  #onLog;
  #onPresent;
  #onContextLost;
  #contextLost = false;

  // Virtual EGL state
  #eglError = EGL_SUCCESS;
  #nextHandle = 1;
  #contexts = new Map();
  #surfaces = new Map();
  #images = new Map();
  #syncs = new Map();
  #curCtx = 0;
  #curDraw = 0;
  #curRead = 0;
  // Private incomplete FBO bound for surfaceless contexts so FBO 0 NEVER hits `null` (the visible canvas).
  #surfacelessFbo = null;
  // High-water marks across virtual contexts so context switches always clear stale state.
  #maxDirtyTexUnit = 0;
  #dirtyUboIndices = new Set();
  #dirtyTfIndices = new Set();
  #dirtyGenericAttribs = new Set();

  // Cached wasm-memory C strings returned by `eglQueryString` / `glGetString`
  #cStrings = new Map();

  // Host capabilities
  #hasColorFloat = false;
  #hasColorHalfFloat = false;
  #hasEtc1 = false;
  #maxTexUnits = 16;

  // Direct canvas presentation program (vertical flip of ColorBuffer onto default FB)
  #presentProg = null;
  #presentVao = null;
  #presentTexLoc = null;

  // Opcode -> handler dispatch table built once after wasm instantiation
  #opHandlers = [];
  #opNames = new Map();
  #unhandledOps = new Set();

  constructor(canvas, { onLog = (s) => console.warn(s), onPresent = null, onContextLost = null } = {}) {
    this.#canvas = canvas;
    this.#onLog = onLog;
    this.#onPresent = onPresent;
    this.#onContextLost = onContextLost;
    const gl = canvas.getContext('webgl2', {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      premultipliedAlpha: false,
      preserveDrawingBuffer: false,
      powerPreference: 'high-performance',
    });
    if (!gl) throw new Error('WebGL2 context could not be created on OffscreenCanvas');
    this.#gl = gl;
    this.#surfacelessFbo = gl.createFramebuffer();
    canvas.addEventListener?.('webglcontextlost', (e) => {
      e.preventDefault?.();
      this.#contextLost = true;
      this.#onLog('[gex] gfxstream-web: FATAL WebGL2 context lost');
      this.#onContextLost?.();
    });
    this.#hasColorFloat = !!gl.getExtension('EXT_color_buffer_float');
    this.#hasColorHalfFloat = !!gl.getExtension('EXT_color_buffer_half_float');
    this.#hasEtc1 = !!gl.getExtension('WEBGL_compressed_texture_etc1');
    gl.getExtension('OES_texture_float_linear');
    gl.getExtension('OES_texture_half_float_linear');
    this.#maxTexUnits = Math.min(32, Math.max(16, gl.getParameter(gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS) || 16));
  }

  get gl() { return this.#gl; }
  get contextLost() { return this.#contextLost; }

  #views() {
    const buf = this.#memory.buffer;
    if (buf !== this.#cachedBuf) {
      this.#cachedBuf = buf;
      this.#u8 = new Uint8Array(buf);
      this.#dv = new DataView(buf);
    }
    return { u8: this.#u8, dv: this.#dv };
  }

  #readCString(ptr) {
    if (!ptr) return '';
    const { u8 } = this.#views();
    let end = ptr;
    while (end < u8.length && u8[end] !== 0) end++;
    return this.#dec.decode(u8.subarray(ptr, end));
  }

  #allocCString(str) {
    const cached = this.#cStrings.get(str);
    if (cached) return cached;
    const bytes = this.#enc.encode(str);
    const ptr = this.#wasm.gfx_alloc(bytes.length + 1) >>> 0;
    const { u8 } = this.#views();
    u8.set(bytes, ptr);
    u8[ptr + bytes.length] = 0;
    this.#cStrings.set(str, ptr);
    return ptr;
  }

  #newShareGroup() {
    return {
      refs: 1,
      nextId: 1,
      textures: new Map(), // guestId -> { storage: { glTex, refs, w, h, internal }, params? }
      buffers: new Map(), // guestId -> { glBuf, isElement, altBuf, size, usage }
      programs: new Map(), // guestId -> { glProg, shaders: Set, externalUniforms: Set, uniformMap: Map, nextLoc: 1, uniformUnits: Map }
      shaders: new Map(), // guestId -> { glShader, type, externalUniforms: Set, source }
      renderbuffers: new Map(), // guestId -> { glRb, backingStorage: null }
      samplers: new Map(), // guestId -> WebGLSampler
    };
  }

  #releaseShareGroup(group) {
    if (!group) return;
    group.refs--;
    if (group.refs > 0) return;
    const gl = this.#gl;
    for (const entry of group.textures.values()) this.#releaseTexStorage(entry.storage);
    group.textures.clear();
    for (const b of group.buffers.values()) {
      gl.deleteBuffer(b.glBuf);
      if (b.altBuf) gl.deleteBuffer(b.altBuf);
    }
    group.buffers.clear();
    for (const rb of group.renderbuffers.values()) {
      gl.deleteRenderbuffer(rb.glRb);
      this.#releaseTexStorage(rb.backingStorage);
    }
    group.renderbuffers.clear();
    for (const p of group.programs.values()) gl.deleteProgram(p.glProg);
    group.programs.clear();
    for (const s of group.shaders.values()) gl.deleteShader(s.glShader);
    group.shaders.clear();
    for (const s of group.samplers.values()) gl.deleteSampler(s);
    group.samplers.clear();
  }

  #newContext(shareGroup, version) {
    const gl = this.#gl;
    const units = this.#maxTexUnits;
    return {
      group: shareGroup,
      version,
      nextLocalId: 1,
      framebuffers: new Map(), // guestId -> { glFbo, color0Tex, color0Rb }
      vaos: new Map(), // guestId -> { glVao, ebo: 0, attribs: Map }
      queries: new Map(),
      transformFeedbacks: new Map(),
      clientVbos: new Map(), // attribIndex -> WebGLBuffer
      clientEbo: null,
      // State mirror
      viewport: [0, 0, 1, 1],
      scissor: [0, 0, 1, 1],
      scissorTest: false,
      blend: false,
      blendSrcRgb: gl.ONE,
      blendDstRgb: gl.ZERO,
      blendSrcAlpha: gl.ONE,
      blendDstAlpha: gl.ZERO,
      blendEqRgb: gl.FUNC_ADD,
      blendEqAlpha: gl.FUNC_ADD,
      blendColor: [0, 0, 0, 0],
      depthTest: false,
      depthFunc: gl.LESS,
      depthMask: true,
      depthRange: [0, 1],
      stencilTest: false,
      stencilFuncFront: [gl.ALWAYS, 0, 0xffffffff],
      stencilFuncBack: [gl.ALWAYS, 0, 0xffffffff],
      stencilOpFront: [gl.KEEP, gl.KEEP, gl.KEEP],
      stencilOpBack: [gl.KEEP, gl.KEEP, gl.KEEP],
      stencilMaskFront: 0xffffffff,
      stencilMaskBack: 0xffffffff,
      cullFace: false,
      cullFaceMode: gl.BACK,
      frontFace: gl.CCW,
      dither: true,
      polygonOffsetFill: false,
      polygonOffset: [0, 0],
      sampleAlphaToCoverage: false,
      sampleCoverageEnabled: false,
      sampleCoverage: [1, false],
      rasterizerDiscard: false,
      primitiveRestartFixedIndex: false,
      lineWidth: 1,
      uboBindings: new Map(), // index -> { id, offset, size }
      tfBindings: new Map(), // index -> { id, offset, size }
      genericAttribs: new Map(), // index -> { kind: 'f'|'i'|'u', v: [0,0,0,1] }
      colorMask: [true, true, true, true],
      clearColor: [0, 0, 0, 0],
      clearDepth: 1,
      clearStencil: 0,
      activeTexture: 0,
      tex2d: new Uint32Array(units),
      texCube: new Uint32Array(units),
      tex3d: new Uint32Array(units),
      tex2dArray: new Uint32Array(units),
      texExternal: new Uint32Array(units),
      program: 0,
      vao: 0,
      defaultVao: gl.createVertexArray(),
      arrayBuffer: 0,
      elementArrayBuffer: 0,
      uniformBuffer: 0,
      copyReadBuffer: 0,
      copyWriteBuffer: 0,
      pixelPackBuffer: 0,
      pixelUnpackBuffer: 0,
      transformFeedbackBuffer: 0,
      renderbuffer: 0,
      drawFbo: 0,
      readFbo: 0,
      unpackAlignment: 4,
      packAlignment: 4,
      unpackRowLength: 0,
      unpackSkipPixels: 0,
      unpackSkipRows: 0,
      unpackImageHeight: 0,
      unpackSkipImages: 0,
      packRowLength: 0,
      packSkipPixels: 0,
      packSkipRows: 0,
      lastError: 0,
      samplerBindings: new Uint32Array(units),
    };
  }

  #ctx() {
    return this.#contexts.get(this.#curCtx) ?? null;
  }

  #createSurface(cfg, width, height) {
    const gl = this.#gl;
    const w = Math.max(1, width | 0);
    const h = Math.max(1, height | 0);
    const fbo = gl.createFramebuffer();
    const colorRb = gl.createRenderbuffer();
    const depthRb = (cfg.depth > 0 || cfg.stencil > 0) ? gl.createRenderbuffer() : null;
    const samples = cfg.samples > 0 ? Math.min(cfg.samples, gl.getParameter(gl.MAX_SAMPLES) || 0) : 0;
    const prevFbo = gl.getParameter(gl.FRAMEBUFFER_BINDING);
    const prevRb = gl.getParameter(gl.RENDERBUFFER_BINDING);
    gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
    gl.bindRenderbuffer(gl.RENDERBUFFER, colorRb);
    if (samples > 0) gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, gl.RGBA8, w, h);
    else gl.renderbufferStorage(gl.RENDERBUFFER, gl.RGBA8, w, h);
    gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.RENDERBUFFER, colorRb);
    if (depthRb) {
      gl.bindRenderbuffer(gl.RENDERBUFFER, depthRb);
      if (samples > 0) gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, gl.DEPTH24_STENCIL8, w, h);
      else gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH24_STENCIL8, w, h);
      gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_STENCIL_ATTACHMENT, gl.RENDERBUFFER, depthRb);
    }
    gl.bindRenderbuffer(gl.RENDERBUFFER, prevRb);
    gl.bindFramebuffer(gl.FRAMEBUFFER, prevFbo);
    return { fbo, colorRb, depthRb, width: w, height: h, samples, cfg };
  }

  #destroySurface(surf) {
    const gl = this.#gl;
    if (surf.fbo) gl.deleteFramebuffer(surf.fbo);
    if (surf.colorRb) gl.deleteRenderbuffer(surf.colorRb);
    if (surf.depthRb) gl.deleteRenderbuffer(surf.depthRb);
  }

  #releaseTexStorage(storage) {
    if (!storage) return;
    storage.refs--;
    if (storage.refs <= 0 && storage.glTex) {
      this.#gl.deleteTexture(storage.glTex);
      storage.glTex = null;
    }
  }

  #getGlTex(ctx, guestId) {
    if (!guestId) return null;
    return ctx.group.textures.get(guestId)?.storage?.glTex ?? null;
  }

  #getGlBuf(ctx, guestId, target) {
    if (!guestId) return null;
    const gl = this.#gl;
    const b = ctx.group.buffers.get(guestId);
    if (!b) return null;
    // WebGL2 allows COPY_READ_BUFFER / COPY_WRITE_BUFFER on either element or non-element buffers.
    if (target === gl.COPY_READ_BUFFER || target === gl.COPY_WRITE_BUFFER) {
      return b.glBuf;
    }
    const isElem = target === gl.ELEMENT_ARRAY_BUFFER;
    if (b.isElement === null) {
      b.isElement = isElem;
      return b.glBuf;
    }
    if (b.isElement === isElem) return b.glBuf;
    // WebGL2 forbids binding an ELEMENT_ARRAY_BUFFER to another target (or vice versa).
    if (!b.altBuf) {
      b.altBuf = gl.createBuffer();
      if (b.size > 0) {
        const tmp = new Uint8Array(b.size);
        const prevRead = gl.getParameter(gl.COPY_READ_BUFFER_BINDING);
        gl.bindBuffer(gl.COPY_READ_BUFFER, b.glBuf);
        gl.getBufferSubData(gl.COPY_READ_BUFFER, 0, tmp);
        gl.bindBuffer(gl.COPY_READ_BUFFER, prevRead);
        gl.bindBuffer(target, b.altBuf);
        gl.bufferData(target, tmp, b.usage || gl.DYNAMIC_DRAW);
      }
    }
    return b.altBuf;
  }

  #mirrorAltBuffer(entry, target, fn) {
    if (!entry?.altBuf) return;
    const gl = this.#gl;
    const isElemTarget = target === gl.ELEMENT_ARRAY_BUFFER;
    const boundIsAlt = (target === gl.COPY_READ_BUFFER || target === gl.COPY_WRITE_BUFFER)
      ? false
      : (entry.isElement !== null && entry.isElement !== isElemTarget);
    const otherBuf = boundIsAlt ? entry.glBuf : entry.altBuf;
    const otherIsElem = boundIsAlt ? (entry.isElement === true) : (entry.isElement !== true);
    const altTarget = otherIsElem ? gl.ELEMENT_ARRAY_BUFFER : gl.COPY_WRITE_BUFFER;
    const prev = gl.getParameter(
      otherIsElem ? gl.ELEMENT_ARRAY_BUFFER_BINDING : gl.COPY_WRITE_BUFFER_BINDING,
    );
    gl.bindBuffer(altTarget, otherBuf);
    fn(altTarget);
    gl.bindBuffer(altTarget, prev);
  }

  #boundBufEntry(ctx, target) {
    if (!ctx) return null;
    const gl = this.#gl;
    let id = 0;
    if (target === gl.ARRAY_BUFFER) id = ctx.arrayBuffer;
    else if (target === gl.ELEMENT_ARRAY_BUFFER) id = ctx.vao ? (ctx.vaos.get(ctx.vao)?.ebo ?? 0) : ctx.elementArrayBuffer;
    else if (target === gl.UNIFORM_BUFFER) id = ctx.uniformBuffer;
    else if (target === gl.COPY_READ_BUFFER) id = ctx.copyReadBuffer;
    else if (target === gl.COPY_WRITE_BUFFER) id = ctx.copyWriteBuffer;
    else if (target === gl.PIXEL_PACK_BUFFER) id = ctx.pixelPackBuffer;
    else if (target === gl.PIXEL_UNPACK_BUFFER) id = ctx.pixelUnpackBuffer;
    else if (target === gl.TRANSFORM_FEEDBACK_BUFFER) id = ctx.transformFeedbackBuffer;
    return id ? (ctx.group.buffers.get(id) ?? null) : null;
  }

  #bindFboReal(ctx, target, guestFbo) {
    const gl = this.#gl;
    const resolveFbo = (id, surfHandle) => {
      if (id === 0) return this.#surfaces.get(surfHandle)?.fbo ?? this.#surfacelessFbo;
      return ctx.framebuffers.get(id)?.glFbo ?? null;
    };
    if (target === gl.FRAMEBUFFER) {
      ctx.drawFbo = guestFbo;
      ctx.readFbo = guestFbo;
      if (guestFbo === 0 && this.#curDraw !== this.#curRead) {
        gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, resolveFbo(0, this.#curDraw));
        gl.bindFramebuffer(gl.READ_FRAMEBUFFER, resolveFbo(0, this.#curRead));
      } else {
        gl.bindFramebuffer(gl.FRAMEBUFFER, resolveFbo(guestFbo, this.#curDraw));
      }
    } else if (target === gl.DRAW_FRAMEBUFFER) {
      ctx.drawFbo = guestFbo;
      gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, resolveFbo(guestFbo, this.#curDraw));
    } else if (target === gl.READ_FRAMEBUFFER) {
      ctx.readFbo = guestFbo;
      gl.bindFramebuffer(gl.READ_FRAMEBUFFER, resolveFbo(guestFbo, this.#curRead));
    }
  }

  #restoreContextState(ctx) {
    const gl = this.#gl;
    const bindFbo = (id, surfHandle) => (
      id === 0
        ? (this.#surfaces.get(surfHandle)?.fbo ?? this.#surfacelessFbo)
        : (ctx.framebuffers.get(id)?.glFbo ?? null)
    );
    gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, bindFbo(ctx.drawFbo, this.#curDraw));
    gl.bindFramebuffer(gl.READ_FRAMEBUFFER, bindFbo(ctx.readFbo, this.#curRead));
    gl.viewport(ctx.viewport[0], ctx.viewport[1], ctx.viewport[2], ctx.viewport[3]);
    gl.scissor(ctx.scissor[0], ctx.scissor[1], ctx.scissor[2], ctx.scissor[3]);
    if (ctx.scissorTest) gl.enable(gl.SCISSOR_TEST); else gl.disable(gl.SCISSOR_TEST);
    if (ctx.blend) gl.enable(gl.BLEND); else gl.disable(gl.BLEND);
    gl.blendFuncSeparate(ctx.blendSrcRgb, ctx.blendDstRgb, ctx.blendSrcAlpha, ctx.blendDstAlpha);
    gl.blendEquationSeparate(ctx.blendEqRgb, ctx.blendEqAlpha);
    gl.blendColor(ctx.blendColor[0], ctx.blendColor[1], ctx.blendColor[2], ctx.blendColor[3]);
    if (ctx.depthTest) gl.enable(gl.DEPTH_TEST); else gl.disable(gl.DEPTH_TEST);
    gl.depthFunc(ctx.depthFunc);
    gl.depthMask(ctx.depthMask);
    gl.depthRange(ctx.depthRange[0], ctx.depthRange[1]);
    if (ctx.stencilTest) gl.enable(gl.STENCIL_TEST); else gl.disable(gl.STENCIL_TEST);
    gl.stencilFuncSeparate(gl.FRONT, ctx.stencilFuncFront[0], ctx.stencilFuncFront[1], ctx.stencilFuncFront[2]);
    gl.stencilFuncSeparate(gl.BACK, ctx.stencilFuncBack[0], ctx.stencilFuncBack[1], ctx.stencilFuncBack[2]);
    gl.stencilOpSeparate(gl.FRONT, ctx.stencilOpFront[0], ctx.stencilOpFront[1], ctx.stencilOpFront[2]);
    gl.stencilOpSeparate(gl.BACK, ctx.stencilOpBack[0], ctx.stencilOpBack[1], ctx.stencilOpBack[2]);
    gl.stencilMaskSeparate(gl.FRONT, ctx.stencilMaskFront);
    gl.stencilMaskSeparate(gl.BACK, ctx.stencilMaskBack);
    if (ctx.cullFace) gl.enable(gl.CULL_FACE); else gl.disable(gl.CULL_FACE);
    gl.cullFace(ctx.cullFaceMode);
    gl.frontFace(ctx.frontFace);
    if (ctx.dither) gl.enable(gl.DITHER); else gl.disable(gl.DITHER);
    if (ctx.polygonOffsetFill) gl.enable(gl.POLYGON_OFFSET_FILL); else gl.disable(gl.POLYGON_OFFSET_FILL);
    gl.polygonOffset(ctx.polygonOffset[0], ctx.polygonOffset[1]);
    if (ctx.sampleAlphaToCoverage) gl.enable(gl.SAMPLE_ALPHA_TO_COVERAGE); else gl.disable(gl.SAMPLE_ALPHA_TO_COVERAGE);
    if (ctx.sampleCoverageEnabled) gl.enable(gl.SAMPLE_COVERAGE); else gl.disable(gl.SAMPLE_COVERAGE);
    gl.sampleCoverage(ctx.sampleCoverage[0], ctx.sampleCoverage[1]);
    if (ctx.rasterizerDiscard) gl.enable(gl.RASTERIZER_DISCARD); else gl.disable(gl.RASTERIZER_DISCARD);
    gl.lineWidth(ctx.lineWidth);
    gl.colorMask(ctx.colorMask[0], ctx.colorMask[1], ctx.colorMask[2], ctx.colorMask[3]);
    gl.clearColor(ctx.clearColor[0], ctx.clearColor[1], ctx.clearColor[2], ctx.clearColor[3]);
    gl.clearDepth(ctx.clearDepth);
    gl.clearStencil(ctx.clearStencil);
    gl.useProgram(ctx.program ? (ctx.group.programs.get(ctx.program)?.glProg ?? null) : null);
    gl.bindVertexArray(ctx.vao ? (ctx.vaos.get(ctx.vao)?.glVao ?? ctx.defaultVao) : ctx.defaultVao);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.#getGlBuf(ctx, ctx.arrayBuffer, gl.ARRAY_BUFFER));
    for (const idx of this.#dirtyUboIndices) {
      const b = ctx.uboBindings.get(idx);
      if (!b || !b.id) gl.bindBufferBase(gl.UNIFORM_BUFFER, idx, null);
      else if (b.size !== undefined) gl.bindBufferRange(gl.UNIFORM_BUFFER, idx, this.#getGlBuf(ctx, b.id, gl.UNIFORM_BUFFER), b.offset, b.size);
      else gl.bindBufferBase(gl.UNIFORM_BUFFER, idx, this.#getGlBuf(ctx, b.id, gl.UNIFORM_BUFFER));
    }
    for (const idx of this.#dirtyTfIndices) {
      const b = ctx.tfBindings.get(idx);
      if (!b || !b.id) gl.bindBufferBase(gl.TRANSFORM_FEEDBACK_BUFFER, idx, null);
      else if (b.size !== undefined) gl.bindBufferRange(gl.TRANSFORM_FEEDBACK_BUFFER, idx, this.#getGlBuf(ctx, b.id, gl.TRANSFORM_FEEDBACK_BUFFER), b.offset, b.size);
      else gl.bindBufferBase(gl.TRANSFORM_FEEDBACK_BUFFER, idx, this.#getGlBuf(ctx, b.id, gl.TRANSFORM_FEEDBACK_BUFFER));
    }
    for (const idx of this.#dirtyGenericAttribs) {
      const a = ctx.genericAttribs.get(idx);
      if (!a) gl.vertexAttrib4f(idx, 0, 0, 0, 1);
      else if (a.kind === 'i') gl.vertexAttribI4i(idx, a.v[0], a.v[1], a.v[2], a.v[3]);
      else if (a.kind === 'u') gl.vertexAttribI4ui(idx, a.v[0], a.v[1], a.v[2], a.v[3]);
      else gl.vertexAttrib4f(idx, a.v[0], a.v[1], a.v[2], a.v[3]);
    }
    gl.bindBuffer(gl.UNIFORM_BUFFER, this.#getGlBuf(ctx, ctx.uniformBuffer, gl.UNIFORM_BUFFER));
    gl.bindBuffer(gl.COPY_READ_BUFFER, this.#getGlBuf(ctx, ctx.copyReadBuffer, gl.COPY_READ_BUFFER));
    gl.bindBuffer(gl.COPY_WRITE_BUFFER, this.#getGlBuf(ctx, ctx.copyWriteBuffer, gl.COPY_WRITE_BUFFER));
    gl.bindBuffer(gl.PIXEL_PACK_BUFFER, this.#getGlBuf(ctx, ctx.pixelPackBuffer, gl.PIXEL_PACK_BUFFER));
    gl.bindBuffer(gl.PIXEL_UNPACK_BUFFER, this.#getGlBuf(ctx, ctx.pixelUnpackBuffer, gl.PIXEL_UNPACK_BUFFER));
    gl.bindBuffer(gl.TRANSFORM_FEEDBACK_BUFFER, this.#getGlBuf(ctx, ctx.transformFeedbackBuffer, gl.TRANSFORM_FEEDBACK_BUFFER));
    gl.bindRenderbuffer(gl.RENDERBUFFER, ctx.renderbuffer ? (ctx.group.renderbuffers.get(ctx.renderbuffer)?.glRb ?? null) : null);
    const maxU = Math.min(this.#maxDirtyTexUnit, ctx.tex2d.length - 1);
    for (let u = 0; u <= maxU; u++) {
      gl.activeTexture(gl.TEXTURE0 + u);
      gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[u]));
      gl.bindTexture(gl.TEXTURE_CUBE_MAP, this.#getGlTex(ctx, ctx.texCube[u]));
      gl.bindTexture(gl.TEXTURE_3D, this.#getGlTex(ctx, ctx.tex3d[u]));
      gl.bindTexture(gl.TEXTURE_2D_ARRAY, this.#getGlTex(ctx, ctx.tex2dArray[u]));
      gl.bindSampler(u, ctx.samplerBindings[u] ? (ctx.group.samplers.get(ctx.samplerBindings[u]) ?? null) : null);
    }
    gl.activeTexture(gl.TEXTURE0 + ctx.activeTexture);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, ctx.unpackAlignment);
    gl.pixelStorei(gl.PACK_ALIGNMENT, ctx.packAlignment);
    gl.pixelStorei(gl.UNPACK_ROW_LENGTH, ctx.unpackRowLength);
    gl.pixelStorei(gl.UNPACK_SKIP_PIXELS, ctx.unpackSkipPixels);
    gl.pixelStorei(gl.UNPACK_SKIP_ROWS, ctx.unpackSkipRows);
    gl.pixelStorei(gl.UNPACK_IMAGE_HEIGHT, ctx.unpackImageHeight);
    gl.pixelStorei(gl.UNPACK_SKIP_IMAGES, ctx.unpackSkipImages);
    gl.pixelStorei(gl.PACK_ROW_LENGTH, ctx.packRowLength);
    gl.pixelStorei(gl.PACK_SKIP_PIXELS, ctx.packSkipPixels);
    gl.pixelStorei(gl.PACK_SKIP_ROWS, ctx.packSkipRows);
  }

  #bindExternalSamplersForDraw(ctx) {
    const prog = ctx.program ? ctx.group.programs.get(ctx.program) : null;
    if (!prog || prog.externalUniforms.size === 0) return null;
    const gl = this.#gl;
    const swapped = [];
    for (const [name, unit] of prog.uniformUnits) {
      if (!prog.externalUniforms.has(name)) continue;
      if (unit < 0 || unit >= ctx.texExternal.length) continue;
      const extId = ctx.texExternal[unit];
      if (!extId) continue;
      gl.activeTexture(gl.TEXTURE0 + unit);
      gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, extId));
      swapped.push(unit);
    }
    if (swapped.length) gl.activeTexture(gl.TEXTURE0 + ctx.activeTexture);
    return swapped.length ? swapped : null;
  }

  #restoreExternalSamplersAfterDraw(ctx, swapped) {
    if (!swapped) return;
    const gl = this.#gl;
    for (const unit of swapped) {
      gl.activeTexture(gl.TEXTURE0 + unit);
      gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[unit]));
    }
    gl.activeTexture(gl.TEXTURE0 + ctx.activeTexture);
  }

  #ensurePresentProgram() {
    if (this.#presentProg) return;
    const gl = this.#gl;
    const vs = gl.createShader(gl.VERTEX_SHADER);
    gl.shaderSource(vs, `#version 300 es
      const vec2 POS[4] = vec2[4](vec2(-1.0, -1.0), vec2(1.0, -1.0), vec2(-1.0, 1.0), vec2(1.0, 1.0));
      const vec2 UV[4]  = vec2[4](vec2(0.0, 1.0),   vec2(1.0, 1.0),  vec2(0.0, 0.0),  vec2(1.0, 0.0));
      out vec2 vUv;
      void main() {
        vUv = UV[gl_VertexID];
        gl_Position = vec4(POS[gl_VertexID], 0.0, 1.0);
      }`);
    gl.compileShader(vs);
    const fs = gl.createShader(gl.FRAGMENT_SHADER);
    gl.shaderSource(fs, `#version 300 es
      precision mediump float;
      uniform sampler2D uTex;
      in vec2 vUv;
      out vec4 oColor;
      void main() {
        oColor = vec4(texture(uTex, vUv).rgb, 1.0);
      }`);
    gl.compileShader(fs);
    const prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    this.#presentProg = prog;
    this.#presentVao = gl.createVertexArray();
    this.#presentTexLoc = gl.getUniformLocation(prog, 'uTex');
  }

  presentTexture(texId, width, height, posts) {
    if (this.#contextLost) return;
    const ctx = this.#ctx();
    if (!ctx) return;
    const glTex = this.#getGlTex(ctx, texId);
    if (!glTex) return;
    const gl = this.#gl;
    this.#ensurePresentProgram();
    if (this.#canvas.width !== width || this.#canvas.height !== height) {
      this.#canvas.width = width;
      this.#canvas.height = height;
    }
    gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    gl.disable(gl.SCISSOR_TEST);
    gl.disable(gl.BLEND);
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.STENCIL_TEST);
    gl.disable(gl.CULL_FACE);
    gl.colorMask(true, true, true, true);
    gl.viewport(0, 0, width, height);
    gl.useProgram(this.#presentProg);
    gl.bindVertexArray(this.#presentVao);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, glTex);
    gl.bindSampler(0, null);
    gl.uniform1i(this.#presentTexLoc, 0);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    gl.flush();
    // Restore the active virtual context state cleanly.
    this.#restoreContextState(ctx);
    this.#onPresent?.({ width, height, posts });
  }

  attachWasm(exports) {
    this.#wasm = exports;
    this.#memory = exports.memory;
    const namePtr = exports.gfx_alloc(128) >>> 0;
    const handlersByName = this.#buildGlHandlers();
    // Scan GLES1 (1024..2048) and GLES2 (2048..4096) opcodes to build O(1) dispatch.
    for (let op = 1024; op < 4096; op++) {
      const n = exports.gfx_opcode_name(op, namePtr, 128) >>> 0;
      if (!n) continue;
      const { u8 } = this.#views();
      const name = this.#dec.decode(u8.subarray(namePtr, namePtr + n));
      this.#opNames.set(op, name);
      if (handlersByName[name]) this.#opHandlers[op] = handlersByName[name];
    }
    exports.gfx_free(namePtr, 128);
  }

  /** Build the wasm import object (`gex_egl` and `gex_gl`) for `gex_gfxstream_web.wasm`. */
  imports() {
    const gl = this.#gl;
    const egl = {
      eglGetPlatformDisplayEXT: () => 1,
      eglInitialize: (_dpy, majorPtr, minorPtr) => {
        const { dv } = this.#views();
        if (majorPtr) dv.setInt32(majorPtr, 1, true);
        if (minorPtr) dv.setInt32(minorPtr, 4, true);
        return EGL_TRUE;
      },
      eglBindAPI: () => EGL_TRUE,
      eglGetConfigs: (_dpy, outPtr, size, numPtr) => {
        const { dv } = this.#views();
        const count = outPtr ? Math.min(size, SYNTHETIC_CONFIGS.length) : SYNTHETIC_CONFIGS.length;
        if (outPtr) {
          for (let i = 0; i < count; i++) dv.setUint32(outPtr + i * 4, SYNTHETIC_CONFIGS[i].id, true);
        }
        if (numPtr) dv.setInt32(numPtr, count, true);
        return EGL_TRUE;
      },
      eglChooseConfig: (_dpy, _attrsPtr, outPtr, size, numPtr) => {
        const { dv } = this.#views();
        const count = outPtr ? Math.min(size, SYNTHETIC_CONFIGS.length) : SYNTHETIC_CONFIGS.length;
        if (outPtr) {
          for (let i = 0; i < count; i++) dv.setUint32(outPtr + i * 4, SYNTHETIC_CONFIGS[i].id, true);
        }
        if (numPtr) dv.setInt32(numPtr, count, true);
        return EGL_TRUE;
      },
      eglGetConfigAttrib: (_dpy, cfgHandle, attr, valPtr) => {
        const cfg = SYNTHETIC_CONFIGS.find((c) => c.id === (cfgHandle >>> 0));
        if (!cfg || !valPtr) {
          this.#eglError = EGL_BAD_CONFIG;
          return EGL_FALSE;
        }
        let v = 0;
        switch (attr) {
          case EGL_CONFIG_ID: v = cfg.id; break;
          case EGL_RED_SIZE: v = cfg.r; break;
          case EGL_GREEN_SIZE: v = cfg.g; break;
          case EGL_BLUE_SIZE: v = cfg.b; break;
          case EGL_ALPHA_SIZE: v = cfg.a; break;
          case EGL_BUFFER_SIZE: v = cfg.r + cfg.g + cfg.b + cfg.a; break;
          case EGL_DEPTH_SIZE: v = cfg.depth; break;
          case EGL_STENCIL_SIZE: v = cfg.stencil; break;
          case EGL_SAMPLES: v = cfg.samples; break;
          case EGL_SAMPLE_BUFFERS: v = cfg.samples > 0 ? 1 : 0; break;
          case EGL_SURFACE_TYPE: v = EGL_PBUFFER_BIT | EGL_WINDOW_BIT; break;
          case EGL_RENDERABLE_TYPE: v = EGL_OPENGL_ES_BIT | EGL_OPENGL_ES2_BIT | EGL_OPENGL_ES3_BIT; break;
          case EGL_CONFIG_CAVEAT: v = EGL_NONE; break;
          case EGL_TRANSPARENT_TYPE: v = EGL_NONE; break;
          case EGL_MAX_PBUFFER_WIDTH: v = 4096; break;
          case EGL_MAX_PBUFFER_HEIGHT: v = 4096; break;
          case EGL_MAX_PBUFFER_PIXELS: v = 4096 * 4096; break;
          case EGL_LEVEL:
          case EGL_LUMINANCE_SIZE:
          case EGL_ALPHA_MASK_SIZE:
          case EGL_NATIVE_RENDERABLE:
          case EGL_NATIVE_VISUAL_ID:
          case EGL_NATIVE_VISUAL_TYPE:
          case EGL_TRANSPARENT_RED_VALUE:
          case EGL_TRANSPARENT_GREEN_VALUE:
          case EGL_TRANSPARENT_BLUE_VALUE:
            v = 0; break;
          default: v = 0; break;
        }
        this.#views().dv.setInt32(valPtr, v, true);
        return EGL_TRUE;
      },
      eglCreateContext: (_dpy, _cfg, shareHandle, attrsPtr) => {
        let version = 2;
        if (attrsPtr) {
          const { dv } = this.#views();
          for (let off = 0; off < 64; off += 8) {
            const k = dv.getInt32(attrsPtr + off, true);
            if (k === EGL_NONE) break;
            if (k === 0x3098) version = dv.getInt32(attrsPtr + off + 4, true);
          }
        }
        if (version === 1) {
          this.#onLog('[gex] gfxstream-web: refusing unsupported OpenGL ES 1.x context');
          this.#eglError = EGL_BAD_CONFIG;
          return 0;
        }
        const shared = shareHandle ? this.#contexts.get(shareHandle >>> 0) : null;
        if (shareHandle && !shared) {
          this.#eglError = EGL_BAD_CONTEXT;
          return 0;
        }
        let group;
        if (shared) {
          group = shared.group;
          group.refs++;
        } else {
          group = this.#newShareGroup();
        }
        const h = this.#nextHandle++;
        this.#contexts.set(h, this.#newContext(group, version));
        return h;
      },
      eglDestroyContext: (_dpy, ctxHandle) => {
        const h = ctxHandle >>> 0;
        const ctx = this.#contexts.get(h);
        if (!ctx) return EGL_FALSE;
        for (const f of ctx.framebuffers.values()) gl.deleteFramebuffer(f.glFbo);
        for (const v of ctx.vaos.values()) gl.deleteVertexArray(v.glVao);
        for (const q of ctx.queries.values()) gl.deleteQuery(q);
        for (const tf of ctx.transformFeedbacks.values()) gl.deleteTransformFeedback(tf);
        for (const b of ctx.clientVbos.values()) gl.deleteBuffer(b);
        if (ctx.clientEbo) gl.deleteBuffer(ctx.clientEbo);
        if (ctx.defaultVao) gl.deleteVertexArray(ctx.defaultVao);
        this.#contexts.delete(h);
        this.#releaseShareGroup(ctx.group);
        if (this.#curCtx === h) {
          this.#curCtx = 0;
          this.#curDraw = 0;
          this.#curRead = 0;
        }
        return EGL_TRUE;
      },
      eglCreatePbufferSurface: (_dpy, cfgHandle, attrsPtr) => {
        const cfg = SYNTHETIC_CONFIGS.find((c) => c.id === (cfgHandle >>> 0)) ?? SYNTHETIC_CONFIGS[0];
        let w = 1, h = 1;
        if (attrsPtr) {
          const { dv } = this.#views();
          for (let off = 0; off < 64; off += 8) {
            const k = dv.getInt32(attrsPtr + off, true);
            if (k === EGL_NONE) break;
            const val = dv.getInt32(attrsPtr + off + 4, true);
            if (k === EGL_WIDTH) w = val;
            else if (k === EGL_HEIGHT) h = val;
          }
        }
        const handle = this.#nextHandle++;
        this.#surfaces.set(handle, this.#createSurface(cfg, w, h));
        return handle;
      },
      eglDestroySurface: (_dpy, surfHandle) => {
        const h = surfHandle >>> 0;
        const surf = this.#surfaces.get(h);
        if (!surf) return EGL_FALSE;
        this.#destroySurface(surf);
        this.#surfaces.delete(h);
        if (this.#curDraw === h) this.#curDraw = 0;
        if (this.#curRead === h) this.#curRead = 0;
        return EGL_TRUE;
      },
      eglMakeCurrent: (_dpy, drawHandle, readHandle, ctxHandle) => {
        const d = drawHandle >>> 0;
        const r = readHandle >>> 0;
        const c = ctxHandle >>> 0;
        if (c === 0) {
          this.#curCtx = 0;
          this.#curDraw = 0;
          this.#curRead = 0;
          return EGL_TRUE;
        }
        const ctx = this.#contexts.get(c);
        const surfaceless = d === 0 && r === 0;
        const drawSurf = surfaceless ? null : this.#surfaces.get(d);
        const readSurf = surfaceless ? null : this.#surfaces.get(r);
        if (!ctx || (!surfaceless && (!drawSurf || !readSurf))) {
          // Never leave another guest's context current on failure!
          this.#curCtx = 0;
          this.#curDraw = 0;
          this.#curRead = 0;
          this.#eglError = !ctx ? EGL_BAD_CONTEXT : EGL_BAD_SURFACE;
          return EGL_FALSE;
        }
        const firstBind = drawSurf && ctx.viewport[2] === 1 && ctx.viewport[3] === 1 && (drawSurf.width > 1 || drawSurf.height > 1);
        this.#curCtx = c;
        this.#curDraw = d;
        this.#curRead = r;
        if (firstBind) {
          ctx.viewport = [0, 0, drawSurf.width, drawSurf.height];
          ctx.scissor = [0, 0, drawSurf.width, drawSurf.height];
        }
        this.#restoreContextState(ctx);
        return EGL_TRUE;
      },
      eglQueryString: (_dpy, name) => {
        if (name === EGL_VENDOR) return this.#allocCString('WebGL2');
        if (name === EGL_VERSION) return this.#allocCString('1.4 WebGL2');
        if (name === EGL_EXTENSIONS) return this.#allocCString('EGL_KHR_image EGL_KHR_image_base EGL_KHR_gl_texture_2D_image EGL_KHR_fence_sync EGL_KHR_wait_sync ');
        return 0;
      },
      eglGetError: () => {
        const e = this.#eglError;
        this.#eglError = EGL_SUCCESS;
        return e;
      },
      eglGetCurrentContext: () => this.#curCtx,
      eglGetCurrentSurface: (which) => (which === EGL_READ ? this.#curRead : this.#curDraw),
      eglCreateImageKHR: (_dpy, ctxHandle, _target, bufHandle, _attrs) => {
        const ctx = this.#contexts.get((ctxHandle >>> 0) || this.#curCtx);
        if (!ctx) {
          this.#eglError = EGL_BAD_CONTEXT;
          return 0;
        }
        const texEntry = ctx.group.textures.get(bufHandle >>> 0);
        if (!texEntry?.storage) {
          this.#eglError = EGL_BAD_PARAMETER;
          return 0;
        }
        texEntry.storage.refs++;
        const h = this.#nextHandle++;
        this.#images.set(h, texEntry.storage);
        return h;
      },
      eglDestroyImageKHR: (_dpy, imgHandle) => {
        const h = imgHandle >>> 0;
        const storage = this.#images.get(h);
        if (!storage) return EGL_FALSE;
        this.#images.delete(h);
        this.#releaseTexStorage(storage);
        return EGL_TRUE;
      },
      eglCreateSyncKHR: (_dpy, _ty, _attrs) => {
        const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
        if (!sync) return 0;
        gl.flush();
        const h = this.#nextHandle++;
        this.#syncs.set(h, sync);
        return h;
      },
      eglDestroySyncKHR: (_dpy, syncHandle) => {
        const h = syncHandle >>> 0;
        const sync = this.#syncs.get(h);
        if (!sync) return EGL_FALSE;
        this.#syncs.delete(h);
        gl.deleteSync(sync);
        return EGL_TRUE;
      },
      eglClientWaitSyncKHR: (_dpy, syncHandle, flags, _timeout) => {
        const sync = this.#syncs.get(syncHandle >>> 0);
        if (!sync) {
          this.#eglError = 0x300C; // EGL_BAD_PARAMETER
          return EGL_FALSE;
        }
        const glFlags = (flags & 1) ? gl.SYNC_FLUSH_COMMANDS_BIT : 0;
        const r = gl.clientWaitSync(sync, glFlags, 0);
        if (r === gl.ALREADY_SIGNALED || r === gl.CONDITION_SATISFIED) return EGL_CONDITION_SATISFIED_KHR;
        if (r === gl.TIMEOUT_EXPIRED) return EGL_TIMEOUT_EXPIRED_KHR;
        this.#eglError = 0x3002; // EGL_BAD_ACCESS
        return EGL_FALSE;
      },
      eglWaitSyncKHR: (_dpy, syncHandle, _flags) => {
        const sync = this.#syncs.get(syncHandle >>> 0);
        if (!sync) {
          this.#eglError = 0x300C; // EGL_BAD_PARAMETER
          return EGL_FALSE;
        }
        gl.waitSync(sync, 0, gl.TIMEOUT_IGNORED);
        return EGL_TRUE;
      },
      eglGetSyncAttribKHR: (_dpy, syncHandle, attr, valPtr) => {
        const sync = this.#syncs.get(syncHandle >>> 0);
        if (!sync || !valPtr) return EGL_FALSE;
        if (attr === EGL_SYNC_STATUS_KHR) {
          const st = gl.getSyncParameter(sync, gl.SYNC_STATUS);
          this.#views().dv.setInt32(valPtr, st === gl.SIGNALED ? EGL_SIGNALED_KHR : EGL_UNSIGNALED_KHR, true);
          return EGL_TRUE;
        }
        return EGL_FALSE;
      },
    };

    const gexGl = {
      gex_gl_log: (ptr, len) => {
        const { u8 } = this.#views();
        this.#onLog(this.#dec.decode(u8.subarray(ptr >>> 0, (ptr >>> 0) + (len >>> 0))));
      },
      gex_gl_present: (tex, w, h, posts) => {
        this.presentTexture(tex >>> 0, w >>> 0, h >>> 0, posts >>> 0);
      },
      gex_gl_get_string: (name) => {
        if (name === gl.VERSION) return this.#allocCString('OpenGL ES 3.0 (WebGL2)');
        if (name === gl.VENDOR) return this.#allocCString('WebGL2');
        if (name === gl.RENDERER) return this.#allocCString('WebGL2 Renderer');
        if (name === gl.SHADING_LANGUAGE_VERSION) return this.#allocCString('OpenGL ES GLSL ES 3.00');
        if (name === gl.EXTENSIONS) {
          let exts = 'GL_OES_texture_half_float GL_OES_packed_depth_stencil GL_OES_vertex_half_float GL_OES_texture_npot GL_OES_rgb8_rgba8 GL_OES_standard_derivatives GL_OES_read_format ';
          if (this.#hasColorFloat) exts += 'GL_EXT_color_buffer_float ';
          if (this.#hasColorHalfFloat) exts += 'GL_EXT_color_buffer_half_float ';
          return this.#allocCString(exts);
        }
        return this.#allocCString('');
      },
      gex_gl_fence_sync: (cond, flags) => {
        const sync = gl.fenceSync(cond >>> 0, flags >>> 0);
        if (!sync) return 0;
        gl.flush();
        const h = this.#nextHandle++;
        this.#syncs.set(h, sync);
        return h;
      },
      gex_gl_client_wait_sync: (syncHandle, flags, _timeout) => {
        const sync = this.#syncs.get(syncHandle >>> 0);
        if (!sync) return gl.WAIT_FAILED;
        return gl.clientWaitSync(sync, flags >>> 0, 0);
      },
      gex_gl_wait_sync: (syncHandle, flags, _timeout) => {
        const sync = this.#syncs.get(syncHandle >>> 0);
        if (sync) gl.waitSync(sync, flags >>> 0, gl.TIMEOUT_IGNORED);
      },
      gex_gl_delete_sync: (syncHandle) => {
        const h = syncHandle >>> 0;
        const sync = this.#syncs.get(h);
        if (sync) {
          this.#syncs.delete(h);
          gl.deleteSync(sync);
        }
      },
      gex_gl_is_sync: (syncHandle) => (this.#syncs.has(syncHandle >>> 0) ? 1 : 0),
      gex_gl_get_synciv: (syncHandle, pname, bufSize, lenPtr, valPtr) => {
        const sync = this.#syncs.get(syncHandle >>> 0);
        if (!sync || bufSize <= 0) return;
        const v = gl.getSyncParameter(sync, pname >>> 0);
        const { dv } = this.#views();
        if (lenPtr) dv.setInt32(lenPtr, 1, true);
        if (valPtr) dv.setInt32(valPtr, Number(v) | 0, true);
      },
      gex_gl_egl_image_target_texture_2d: (target, imgHandle) => {
        const ctx = this.#ctx();
        const storage = this.#images.get(imgHandle >>> 0);
        if (!ctx || !storage) {
          if (ctx) ctx.lastError = gl.INVALID_VALUE;
          return;
        }
        const unit = ctx.activeTexture;
        const isExt = (target >>> 0) === GL_TEXTURE_EXTERNAL_OES;
        const guestId = isExt ? ctx.texExternal[unit] : ctx.tex2d[unit];
        if (!guestId) return;
        let entry = ctx.group.textures.get(guestId);
        if (!entry) {
          entry = { storage: null };
          ctx.group.textures.set(guestId, entry);
        }
        if (entry.storage !== storage) {
          storage.refs++;
          this.#releaseTexStorage(entry.storage);
          entry.storage = storage;
        }
        if (entry.params && entry.params.size > 0) {
          gl.bindTexture(gl.TEXTURE_2D, storage.glTex);
          for (const [pname, val] of entry.params) {
            if (val.isFloat) gl.texParameterf(gl.TEXTURE_2D, pname, val.v);
            else gl.texParameteri(gl.TEXTURE_2D, pname, val.v);
          }
          if (isExt) {
            gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[unit]));
          }
        } else if (!isExt) {
          gl.bindTexture(gl.TEXTURE_2D, storage.glTex);
        }
      },
      gex_gl_egl_image_target_renderbuffer: (_target, imgHandle) => {
        const ctx = this.#ctx();
        const storage = this.#images.get(imgHandle >>> 0);
        if (!ctx || !storage || !ctx.renderbuffer) {
          if (ctx) ctx.lastError = gl.INVALID_VALUE;
          return;
        }
        const rb = ctx.group.renderbuffers.get(ctx.renderbuffer);
        if (!rb) return;
        if (rb.backingStorage !== storage) {
          storage.refs++;
          this.#releaseTexStorage(rb.backingStorage);
          rb.backingStorage = storage;
        }
      },
      gex_gl_vertex_attrib_data: (index, size, type, normalized, stride, dataPtr, dataLen, isInt) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        let vbo = ctx.clientVbos.get(index);
        if (!vbo) {
          vbo = gl.createBuffer();
          ctx.clientVbos.set(index, vbo);
        }
        const { u8 } = this.#views();
        const bytes = u8.subarray(dataPtr >>> 0, (dataPtr >>> 0) + (dataLen >>> 0));
        gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
        gl.bufferData(gl.ARRAY_BUFFER, bytes, gl.STREAM_DRAW);
        if (isInt) gl.vertexAttribIPointer(index >>> 0, size | 0, type >>> 0, stride | 0, 0);
        else gl.vertexAttribPointer(index >>> 0, size | 0, type >>> 0, !!normalized, stride | 0, 0);
        gl.bindBuffer(gl.ARRAY_BUFFER, this.#getGlBuf(ctx, ctx.arrayBuffer, gl.ARRAY_BUFFER));
      },
      gex_gl_draw_elements_data: (mode, count, type, dataPtr, dataLen, primcount, start, end, kind) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        if (!ctx.clientEbo) ctx.clientEbo = gl.createBuffer();
        const { u8 } = this.#views();
        const bytes = u8.subarray(dataPtr >>> 0, (dataPtr >>> 0) + (dataLen >>> 0));
        const prevEbo = gl.getParameter(gl.ELEMENT_ARRAY_BUFFER_BINDING);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ctx.clientEbo);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, bytes, gl.STREAM_DRAW);
        const swapped = this.#bindExternalSamplersForDraw(ctx);
        if (kind === 1) gl.drawElementsInstanced(mode >>> 0, count | 0, type >>> 0, 0, primcount | 0);
        else if (kind === 2) gl.drawRangeElements(mode >>> 0, start >>> 0, end >>> 0, count | 0, type >>> 0, 0);
        else gl.drawElements(mode >>> 0, count | 0, type >>> 0, 0);
        this.#restoreExternalSamplersAfterDraw(ctx, swapped);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, prevEbo);
      },
      gex_gl_get_buffer_sub_data: (target, offset, length, outPtr) => {
        const { u8 } = this.#views();
        const dst = u8.subarray(outPtr >>> 0, (outPtr >>> 0) + (length >>> 0));
        gl.getBufferSubData(target >>> 0, offset | 0, dst);
      },
      gex_gl_buffer_sub_data: (target, offset, length, dataPtr) => {
        const t = target >>> 0;
        const { u8 } = this.#views();
        const src = u8.subarray(dataPtr >>> 0, (dataPtr >>> 0) + (length >>> 0));
        gl.bufferSubData(t, offset | 0, src);
        const entry = this.#boundBufEntry(this.#ctx(), t);
        if (entry?.altBuf) {
          this.#mirrorAltBuffer(entry, t, (altTarget) => {
            gl.bufferSubData(altTarget, offset | 0, src);
          });
        }
      },
      gex_gl_call: (opcode, argsPtr, argc, _retHiPtr) => {
        const op = opcode >>> 0;
        if (!this.#curCtx) return 0;
        const fn = this.#opHandlers[op];
        if (!fn) {
          const name = this.#opNames.get(op) ?? `op_${op}`;
          if (!this.#unhandledOps.has(name)) {
            this.#unhandledOps.add(name);
            this.#onLog(`[gex] gfxstream-web: unhandled GL call ${name} (op=${op})`);
          }
          return 0;
        }
        const { dv } = this.#views();
        const base = argsPtr >>> 0;
        const r = fn(dv, base, argc >>> 0);
        return (r ?? 0) >>> 0;
      },
    };

    // Never allow a JS exception to unwind through wasm across Rust Mutex guards (A6).
    const wrapModule = (mod, isEgl) => {
      const wrapped = {};
      for (const [name, fn] of Object.entries(mod)) {
        wrapped[name] = (...args) => {
          try {
            return fn(...args);
          } catch (e) {
            this.#onLog(`[gex] gfxstream-web: ${name} threw: ${e?.stack ?? e}`);
            if (isEgl) this.#eglError = EGL_BAD_PARAMETER;
            else {
              const ctx = this.#ctx();
              if (ctx) ctx.lastError = gl.INVALID_OPERATION;
            }
            return 0;
          }
        };
      }
      return wrapped;
    };

    return { gex_egl: wrapModule(egl, true), gex_gl: wrapModule(gexGl, false) };
  }

  #buildGlHandlers() {
    const gl = this.#gl;
    const u32 = (dv, base, i) => dv.getUint32(base + i * 8, true);
    const i32 = (dv, base, i) => dv.getInt32(base + i * 8, true);
    const f32 = (dv, base, i) => dv.getFloat32(base + i * 8, true);

    const allocIds = (group, map, n, ptr, factory) => {
      if (!n || !ptr) return;
      const { dv } = this.#views();
      for (let k = 0; k < n; k++) {
        const id = group.nextId++;
        map.set(id, factory(id));
        dv.setUint32(ptr + k * 4, id, true);
      }
    };

    const allocLocalIds = (ctx, map, n, ptr, factory) => {
      if (!n || !ptr) return;
      const { dv } = this.#views();
      for (let k = 0; k < n; k++) {
        const id = ctx.nextLocalId++;
        map.set(id, factory(id));
        dv.setUint32(ptr + k * 4, id, true);
      }
    };

    const getLoc = (ctx, locId) => {
      const prog = ctx.program ? ctx.group.programs.get(ctx.program) : null;
      return prog?.uniformMap.get(locId) ?? null;
    };

    const GL_HALF_FLOAT_OES = 0x8D61;
    const translateInternalFormat = (internal, format, type) => {
      const isHalf = type === gl.HALF_FLOAT || type === GL_HALF_FLOAT_OES;
      if (internal === GL_BGRA_EXT || internal === GL_BGRA8_EXT) return gl.RGBA8;
      if (internal === gl.RGB16F) return gl.RGBA16F;
      if (internal === gl.RGBA && isHalf) return gl.RGBA16F;
      if (internal === gl.RGB && isHalf) return gl.RGBA16F;
      if (internal === gl.RGBA && type === gl.FLOAT) return gl.RGBA32F;
      if (internal === gl.RGBA && type === gl.UNSIGNED_BYTE) return gl.RGBA8;
      if (internal === gl.RGB && type === gl.UNSIGNED_BYTE) return gl.RGB8;
      if (internal === gl.RED && type === gl.UNSIGNED_BYTE) return gl.R8;
      if (internal === gl.RG && type === gl.UNSIGNED_BYTE) return gl.RG8;
      if (internal === gl.RED && isHalf) return gl.R16F;
      if (internal === gl.RG && isHalf) return gl.RG16F;
      if (internal === gl.RGB && type === gl.UNSIGNED_SHORT_5_6_5) return gl.RGB565;
      if (internal === gl.RGBA && type === gl.UNSIGNED_SHORT_4_4_4_4) return gl.RGBA4;
      if (internal === gl.RGBA && type === gl.UNSIGNED_SHORT_5_5_5_1) return gl.RGB5_A1;
      if (internal === gl.LUMINANCE) return gl.LUMINANCE;
      if (internal === gl.LUMINANCE_ALPHA) return gl.LUMINANCE_ALPHA;
      if (internal === gl.ALPHA) return gl.ALPHA;
      return internal;
    };

    const bytesPerPixel = (fmt, ty) => {
      const comps = (fmt === gl.RGBA || fmt === GL_BGRA_EXT || fmt === gl.RGBA_INTEGER) ? 4
        : (fmt === gl.RGB || fmt === gl.RGB_INTEGER) ? 3
        : (fmt === gl.RG || fmt === gl.RG_INTEGER || fmt === gl.LUMINANCE_ALPHA) ? 2 : 1;
      switch (ty) {
        case gl.UNSIGNED_SHORT_5_6_5:
        case gl.UNSIGNED_SHORT_4_4_4_4:
        case gl.UNSIGNED_SHORT_5_5_5_1: return 2;
        case gl.UNSIGNED_INT_2_10_10_10_REV:
        case gl.UNSIGNED_INT_24_8:
        case gl.UNSIGNED_INT_10F_11F_11F_REV:
        case gl.UNSIGNED_INT_5_9_9_9_REV: return 4;
        case gl.FLOAT_32_UNSIGNED_INT_24_8_REV: return 8;
        case gl.HALF_FLOAT:
        case gl.UNSIGNED_SHORT:
        case gl.SHORT: return 2 * comps;
        case gl.FLOAT:
        case gl.UNSIGNED_INT:
        case gl.INT: return 4 * comps;
        default: return comps;
      }
    };

    const texUploadBytes = (w, h, d, fmt, ty, ptr, ctx) => {
      if (!ptr) return null;
      if (ctx.pixelUnpackBuffer) return ptr; // PBO byte offset
      const bpp = bytesPerPixel(fmt, ty);
      const rowPixels = ctx.unpackRowLength > 0 ? ctx.unpackRowLength : w;
      const align = ctx.unpackAlignment || 4;
      const rowStride = Math.ceil((rowPixels * bpp) / align) * align;
      const sliceHeight = ctx.unpackImageHeight > 0 ? ctx.unpackImageHeight : h;
      const total = Math.max(0, rowStride * sliceHeight * Math.max(1, d));
      const { u8 } = this.#views();
      const avail = Math.min(total, u8.length - ptr);
      return u8.subarray(ptr, ptr + avail);
    };

    const resolveBoundTexTarget = (ctx, target) => {
      const u = ctx.activeTexture;
      if (target === GL_TEXTURE_EXTERNAL_OES) return { real: gl.TEXTURE_2D, id: ctx.texExternal[u], ext: true };
      if (target === gl.TEXTURE_2D) return { real: gl.TEXTURE_2D, id: ctx.tex2d[u], ext: false };
      if (target === gl.TEXTURE_CUBE_MAP) return { real: gl.TEXTURE_CUBE_MAP, id: ctx.texCube[u], ext: false };
      if (target === gl.TEXTURE_3D) return { real: gl.TEXTURE_3D, id: ctx.tex3d[u], ext: false };
      if (target === gl.TEXTURE_2D_ARRAY) return { real: gl.TEXTURE_2D_ARRAY, id: ctx.tex2dArray[u], ext: false };
      return { real: target, id: 0, ext: false };
    };

    return {
      // --- Errors & Flush ---
      glGetError: () => {
        const ctx = this.#ctx();
        const err = gl.getError();
        if (ctx && ctx.lastError) {
          const e = ctx.lastError;
          ctx.lastError = 0;
          return e;
        }
        return err;
      },
      glFlush: () => { gl.flush(); },
      glFinish: () => { gl.finish(); },
      glHint: (dv, b) => { gl.hint(u32(dv, b, 0), u32(dv, b, 1)); },

      // --- State & Clear ---
      glViewport: (dv, b) => {
        const x = i32(dv, b, 0), y = i32(dv, b, 1), w = i32(dv, b, 2), h = i32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) ctx.viewport = [x, y, w, h];
        gl.viewport(x, y, w, h);
      },
      glScissor: (dv, b) => {
        const x = i32(dv, b, 0), y = i32(dv, b, 1), w = i32(dv, b, 2), h = i32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) ctx.scissor = [x, y, w, h];
        gl.scissor(x, y, w, h);
      },
      glEnable: (dv, b) => {
        const cap = u32(dv, b, 0);
        if (cap === 0x8D69) return; // GL_PRIMITIVE_RESTART_FIXED_INDEX is always on in WebGL2
        const ctx = this.#ctx();
        if (ctx) {
          if (cap === gl.SCISSOR_TEST) ctx.scissorTest = true;
          else if (cap === gl.BLEND) ctx.blend = true;
          else if (cap === gl.DEPTH_TEST) ctx.depthTest = true;
          else if (cap === gl.STENCIL_TEST) ctx.stencilTest = true;
          else if (cap === gl.CULL_FACE) ctx.cullFace = true;
          else if (cap === gl.DITHER) ctx.dither = true;
          else if (cap === gl.POLYGON_OFFSET_FILL) ctx.polygonOffsetFill = true;
          else if (cap === gl.SAMPLE_ALPHA_TO_COVERAGE) ctx.sampleAlphaToCoverage = true;
          else if (cap === gl.SAMPLE_COVERAGE) ctx.sampleCoverageEnabled = true;
          else if (cap === gl.RASTERIZER_DISCARD) ctx.rasterizerDiscard = true;
        }
        gl.enable(cap);
      },
      glDisable: (dv, b) => {
        const cap = u32(dv, b, 0);
        if (cap === 0x8D69) return; // GL_PRIMITIVE_RESTART_FIXED_INDEX is always on in WebGL2
        const ctx = this.#ctx();
        if (ctx) {
          if (cap === gl.SCISSOR_TEST) ctx.scissorTest = false;
          else if (cap === gl.BLEND) ctx.blend = false;
          else if (cap === gl.DEPTH_TEST) ctx.depthTest = false;
          else if (cap === gl.STENCIL_TEST) ctx.stencilTest = false;
          else if (cap === gl.CULL_FACE) ctx.cullFace = false;
          else if (cap === gl.DITHER) ctx.dither = false;
          else if (cap === gl.POLYGON_OFFSET_FILL) ctx.polygonOffsetFill = false;
          else if (cap === gl.SAMPLE_ALPHA_TO_COVERAGE) ctx.sampleAlphaToCoverage = false;
          else if (cap === gl.SAMPLE_COVERAGE) ctx.sampleCoverageEnabled = false;
          else if (cap === gl.RASTERIZER_DISCARD) ctx.rasterizerDiscard = false;
        }
        gl.disable(cap);
      },
      glIsEnabled: (dv, b) => (gl.isEnabled(u32(dv, b, 0)) ? 1 : 0),
      glClearColor: (dv, b) => {
        const r = f32(dv, b, 0), g = f32(dv, b, 1), bl = f32(dv, b, 2), a = f32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) ctx.clearColor = [r, g, bl, a];
        gl.clearColor(r, g, bl, a);
      },
      glClearDepthf: (dv, b) => {
        const d = f32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.clearDepth = d;
        gl.clearDepth(d);
      },
      glClearStencil: (dv, b) => {
        const s = i32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.clearStencil = s;
        gl.clearStencil(s);
      },
      glClear: (dv, b) => { gl.clear(u32(dv, b, 0)); },
      glClearBufferfv: (dv, b) => {
        const buf = u32(dv, b, 0), db = i32(dv, b, 1), ptr = u32(dv, b, 2);
        const { u8 } = this.#views();
        const cnt = buf === gl.COLOR ? 4 : 1;
        gl.clearBufferfv(buf, db, viewTyped(Float32Array, u8, ptr, cnt));
      },
      glClearBufferiv: (dv, b) => {
        const buf = u32(dv, b, 0), db = i32(dv, b, 1), ptr = u32(dv, b, 2);
        const { u8 } = this.#views();
        const cnt = buf === gl.COLOR ? 4 : 1;
        gl.clearBufferiv(buf, db, viewTyped(Int32Array, u8, ptr, cnt));
      },
      glClearBufferuiv: (dv, b) => {
        const buf = u32(dv, b, 0), db = i32(dv, b, 1), ptr = u32(dv, b, 2);
        const { u8 } = this.#views();
        gl.clearBufferuiv(buf, db, viewTyped(Uint32Array, u8, ptr, 4));
      },
      glClearBufferfi: (dv, b) => { gl.clearBufferfi(u32(dv, b, 0), i32(dv, b, 1), f32(dv, b, 2), i32(dv, b, 3)); },
      glColorMask: (dv, b) => {
        const m = [!!u32(dv, b, 0), !!u32(dv, b, 1), !!u32(dv, b, 2), !!u32(dv, b, 3)];
        const ctx = this.#ctx();
        if (ctx) ctx.colorMask = m;
        gl.colorMask(m[0], m[1], m[2], m[3]);
      },
      glDepthFunc: (dv, b) => {
        const f = u32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.depthFunc = f;
        gl.depthFunc(f);
      },
      glDepthMask: (dv, b) => {
        const m = !!u32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.depthMask = m;
        gl.depthMask(m);
      },
      glDepthRangef: (dv, b) => {
        const n = f32(dv, b, 0), f = f32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) ctx.depthRange = [n, f];
        gl.depthRange(n, f);
      },
      glBlendFunc: (dv, b) => {
        const s = u32(dv, b, 0), d = u32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) { ctx.blendSrcRgb = ctx.blendSrcAlpha = s; ctx.blendDstRgb = ctx.blendDstAlpha = d; }
        gl.blendFunc(s, d);
      },
      glBlendFuncSeparate: (dv, b) => {
        const sr = u32(dv, b, 0), dr = u32(dv, b, 1), sa = u32(dv, b, 2), da = u32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) { ctx.blendSrcRgb = sr; ctx.blendDstRgb = dr; ctx.blendSrcAlpha = sa; ctx.blendDstAlpha = da; }
        gl.blendFuncSeparate(sr, dr, sa, da);
      },
      glBlendEquation: (dv, b) => {
        const m = u32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.blendEqRgb = ctx.blendEqAlpha = m;
        gl.blendEquation(m);
      },
      glBlendEquationSeparate: (dv, b) => {
        const mr = u32(dv, b, 0), ma = u32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) { ctx.blendEqRgb = mr; ctx.blendEqAlpha = ma; }
        gl.blendEquationSeparate(mr, ma);
      },
      glBlendColor: (dv, b) => {
        const c = [f32(dv, b, 0), f32(dv, b, 1), f32(dv, b, 2), f32(dv, b, 3)];
        const ctx = this.#ctx();
        if (ctx) ctx.blendColor = c;
        gl.blendColor(c[0], c[1], c[2], c[3]);
      },
      glStencilFunc: (dv, b) => {
        const fn = u32(dv, b, 0), ref = i32(dv, b, 1), mask = u32(dv, b, 2);
        const ctx = this.#ctx();
        if (ctx) { ctx.stencilFuncFront = [fn, ref, mask]; ctx.stencilFuncBack = [fn, ref, mask]; }
        gl.stencilFunc(fn, ref, mask);
      },
      glStencilFuncSeparate: (dv, b) => {
        const face = u32(dv, b, 0), fn = u32(dv, b, 1), ref = i32(dv, b, 2), mask = u32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) {
          if (face === gl.FRONT || face === gl.FRONT_AND_BACK) ctx.stencilFuncFront = [fn, ref, mask];
          if (face === gl.BACK || face === gl.FRONT_AND_BACK) ctx.stencilFuncBack = [fn, ref, mask];
        }
        gl.stencilFuncSeparate(face, fn, ref, mask);
      },
      glStencilOp: (dv, b) => {
        const sf = u32(dv, b, 0), df = u32(dv, b, 1), dp = u32(dv, b, 2);
        const ctx = this.#ctx();
        if (ctx) { ctx.stencilOpFront = [sf, df, dp]; ctx.stencilOpBack = [sf, df, dp]; }
        gl.stencilOp(sf, df, dp);
      },
      glStencilOpSeparate: (dv, b) => {
        const face = u32(dv, b, 0), sf = u32(dv, b, 1), df = u32(dv, b, 2), dp = u32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) {
          if (face === gl.FRONT || face === gl.FRONT_AND_BACK) ctx.stencilOpFront = [sf, df, dp];
          if (face === gl.BACK || face === gl.FRONT_AND_BACK) ctx.stencilOpBack = [sf, df, dp];
        }
        gl.stencilOpSeparate(face, sf, df, dp);
      },
      glStencilMask: (dv, b) => {
        const m = u32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) { ctx.stencilMaskFront = m; ctx.stencilMaskBack = m; }
        gl.stencilMask(m);
      },
      glStencilMaskSeparate: (dv, b) => {
        const face = u32(dv, b, 0), m = u32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) {
          if (face === gl.FRONT || face === gl.FRONT_AND_BACK) ctx.stencilMaskFront = m;
          if (face === gl.BACK || face === gl.FRONT_AND_BACK) ctx.stencilMaskBack = m;
        }
        gl.stencilMaskSeparate(face, m);
      },
      glCullFace: (dv, b) => {
        const m = u32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.cullFaceMode = m;
        gl.cullFace(m);
      },
      glFrontFace: (dv, b) => {
        const m = u32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.frontFace = m;
        gl.frontFace(m);
      },
      glLineWidth: (dv, b) => {
        const w = f32(dv, b, 0);
        const ctx = this.#ctx();
        if (ctx) ctx.lineWidth = w;
        gl.lineWidth(w);
      },
      glPolygonOffset: (dv, b) => {
        const f = f32(dv, b, 0), u = f32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) ctx.polygonOffset = [f, u];
        gl.polygonOffset(f, u);
      },
      glSampleCoverage: (dv, b) => {
        const v = f32(dv, b, 0), inv = !!u32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) ctx.sampleCoverage = [v, inv];
        gl.sampleCoverage(v, inv);
      },
      glPixelStorei: (dv, b) => {
        const pname = u32(dv, b, 0), val = i32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) {
          if (pname === gl.UNPACK_ALIGNMENT) ctx.unpackAlignment = val;
          else if (pname === gl.PACK_ALIGNMENT) ctx.packAlignment = val;
          else if (pname === gl.UNPACK_ROW_LENGTH) ctx.unpackRowLength = val;
          else if (pname === gl.UNPACK_SKIP_PIXELS) ctx.unpackSkipPixels = val;
          else if (pname === gl.UNPACK_SKIP_ROWS) ctx.unpackSkipRows = val;
          else if (pname === gl.UNPACK_IMAGE_HEIGHT) ctx.unpackImageHeight = val;
          else if (pname === gl.UNPACK_SKIP_IMAGES) ctx.unpackSkipImages = val;
          else if (pname === gl.PACK_ROW_LENGTH) ctx.packRowLength = val;
          else if (pname === gl.PACK_SKIP_PIXELS) ctx.packSkipPixels = val;
          else if (pname === gl.PACK_SKIP_ROWS) ctx.packSkipRows = val;
        }
        gl.pixelStorei(pname, val);
      },

      // --- Queries ---
      glGetIntegerv: (dv, b) => {
        const pname = u32(dv, b, 0), ptr = u32(dv, b, 1);
        if (!ptr) return;
        const ctx = this.#ctx();
        const set1 = (v) => dv.setInt32(ptr, v | 0, true);
        if (ctx) {
          switch (pname) {
            case gl.FRAMEBUFFER_BINDING: // also DRAW_FRAMEBUFFER_BINDING
              return set1(ctx.drawFbo);
            case gl.READ_FRAMEBUFFER_BINDING:
              return set1(ctx.readFbo);
            case gl.RENDERBUFFER_BINDING:
              return set1(ctx.renderbuffer);
            case gl.TEXTURE_BINDING_2D:
              return set1(ctx.tex2d[ctx.activeTexture]);
            case gl.TEXTURE_BINDING_CUBE_MAP:
              return set1(ctx.texCube[ctx.activeTexture]);
            case gl.TEXTURE_BINDING_3D:
              return set1(ctx.tex3d[ctx.activeTexture]);
            case gl.TEXTURE_BINDING_2D_ARRAY:
              return set1(ctx.tex2dArray[ctx.activeTexture]);
            case gl.ARRAY_BUFFER_BINDING:
              return set1(ctx.arrayBuffer);
            case gl.ELEMENT_ARRAY_BUFFER_BINDING:
              return set1(ctx.vao ? (ctx.vaos.get(ctx.vao)?.ebo ?? 0) : ctx.elementArrayBuffer);
            case gl.UNIFORM_BUFFER_BINDING:
              return set1(ctx.uniformBuffer);
            case gl.PIXEL_UNPACK_BUFFER_BINDING:
              return set1(ctx.pixelUnpackBuffer);
            case gl.PIXEL_PACK_BUFFER_BINDING:
              return set1(ctx.pixelPackBuffer);
            case gl.CURRENT_PROGRAM:
              return set1(ctx.program);
            case gl.VERTEX_ARRAY_BINDING:
              return set1(ctx.vao);
            case gl.ACTIVE_TEXTURE:
              return set1(gl.TEXTURE0 + ctx.activeTexture);
            case gl.SAMPLE_BUFFERS: {
              const s = this.#surfaces.get(this.#curRead);
              return set1(ctx.readFbo === 0 && s && s.samples > 0 ? 1 : 0);
            }
            case gl.SAMPLES: {
              const s = this.#surfaces.get(this.#curRead);
              return set1(ctx.readFbo === 0 && s ? s.samples : 0);
            }
            case 0x821B: // GL_MAJOR_VERSION
              return set1(3);
            case 0x821C: // GL_MINOR_VERSION
              return set1(0);
            case 0x821D: // GL_NUM_EXTENSIONS
              return set1(0);
            case 0x86A2: // GL_NUM_COMPRESSED_TEXTURE_FORMATS
              return set1(1);
            case 0x86A3: // GL_COMPRESSED_TEXTURE_FORMATS
              return set1(GL_ETC1_RGB8_OES);
          }
        }
        const val = gl.getParameter(pname);
        if (val == null) return set1(0);
        if (typeof val === 'number' || typeof val === 'boolean') return set1(Number(val));
        if (ArrayBuffer.isView(val) || Array.isArray(val)) {
          for (let i = 0; i < val.length; i++) dv.setInt32(ptr + i * 4, Number(val[i]) | 0, true);
        }
      },
      glGetFloatv: (dv, b) => {
        const pname = u32(dv, b, 0), ptr = u32(dv, b, 1);
        if (!ptr) return;
        const val = gl.getParameter(pname);
        if (typeof val === 'number') dv.setFloat32(ptr, val, true);
        else if (ArrayBuffer.isView(val) || Array.isArray(val)) {
          for (let i = 0; i < val.length; i++) dv.setFloat32(ptr + i * 4, Number(val[i]), true);
        }
      },
      glGetBooleanv: (dv, b) => {
        const pname = u32(dv, b, 0), ptr = u32(dv, b, 1);
        if (!ptr) return;
        const { u8 } = this.#views();
        const val = gl.getParameter(pname);
        if (typeof val === 'boolean' || typeof val === 'number') u8[ptr] = val ? 1 : 0;
        else if (Array.isArray(val) || ArrayBuffer.isView(val)) {
          for (let i = 0; i < val.length; i++) u8[ptr + i] = val[i] ? 1 : 0;
        }
      },
      glGetInteger64v: (dv, b) => {
        const pname = u32(dv, b, 0), ptr = u32(dv, b, 1);
        if (!ptr) return;
        const val = gl.getParameter(pname);
        dv.setBigInt64(ptr, BigInt(Math.trunc(Number(val ?? 0))), true);
      },

      // --- Textures ---
      glActiveTexture: (dv, b) => {
        const unit = (u32(dv, b, 0) - gl.TEXTURE0) | 0;
        const ctx = this.#ctx();
        if (ctx && unit >= 0 && unit < ctx.tex2d.length) ctx.activeTexture = unit;
        gl.activeTexture(u32(dv, b, 0));
      },
      glGenTextures: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        allocIds(ctx.group, ctx.group.textures, i32(dv, b, 0), u32(dv, b, 1), () => ({
          storage: { glTex: gl.createTexture(), refs: 1, w: 0, h: 0, internal: 0 },
        }));
      },
      glDeleteTextures: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const entry = ctx.group.textures.get(id);
          if (!entry) continue;
          ctx.group.textures.delete(id);
          this.#releaseTexStorage(entry.storage);
          for (let u = 0; u < ctx.tex2d.length; u++) {
            if (ctx.tex2d[u] === id) ctx.tex2d[u] = 0;
            if (ctx.texCube[u] === id) ctx.texCube[u] = 0;
            if (ctx.tex3d[u] === id) ctx.tex3d[u] = 0;
            if (ctx.tex2dArray[u] === id) ctx.tex2dArray[u] = 0;
            if (ctx.texExternal[u] === id) ctx.texExternal[u] = 0;
          }
        }
      },
      glIsTexture: (dv, b) => {
        const ctx = this.#ctx();
        return ctx?.group.textures.has(u32(dv, b, 0)) ? 1 : 0;
      },
      glBindTexture: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), id = u32(dv, b, 1);
        if (id && !ctx.group.textures.has(id)) {
          ctx.group.textures.set(id, { storage: { glTex: gl.createTexture(), refs: 1, w: 0, h: 0, internal: 0 } });
        }
        const u = ctx.activeTexture;
        if (u > this.#maxDirtyTexUnit) this.#maxDirtyTexUnit = u;
        if (target === GL_TEXTURE_EXTERNAL_OES) {
          ctx.texExternal[u] = id;
          return;
        }
        if (target === gl.TEXTURE_2D) ctx.tex2d[u] = id;
        else if (target === gl.TEXTURE_CUBE_MAP) ctx.texCube[u] = id;
        else if (target === gl.TEXTURE_3D) ctx.tex3d[u] = id;
        else if (target === gl.TEXTURE_2D_ARRAY) ctx.tex2dArray[u] = id;
        gl.bindTexture(target, this.#getGlTex(ctx, id));
      },
      glTexParameteri: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), pname = u32(dv, b, 1), param = i32(dv, b, 2);
        if (pname >= GL_TEXTURE_SWIZZLE_R && pname <= GL_TEXTURE_SWIZZLE_A) return;
        const { real, id, ext } = resolveBoundTexTarget(ctx, target);
        const entry = id ? ctx.group.textures.get(id) : null;
        if (entry && (ext || target === gl.TEXTURE_2D)) {
          if (!entry.params) entry.params = new Map();
          entry.params.set(pname, { isFloat: false, v: param });
        }
        if (ext) {
          const t = this.#getGlTex(ctx, id);
          if (!t) return;
          gl.bindTexture(gl.TEXTURE_2D, t);
          gl.texParameteri(gl.TEXTURE_2D, pname, param);
          gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[ctx.activeTexture]));
          return;
        }
        gl.texParameteri(real, pname, param);
      },
      glTexParameterf: (dv, b) => {
        const target = u32(dv, b, 0), pname = u32(dv, b, 1), param = f32(dv, b, 2);
        const ctx = this.#ctx();
        if (!ctx || (pname >= GL_TEXTURE_SWIZZLE_R && pname <= GL_TEXTURE_SWIZZLE_A)) return;
        const { real, id, ext } = resolveBoundTexTarget(ctx, target);
        const entry = id ? ctx.group.textures.get(id) : null;
        if (entry && (ext || target === gl.TEXTURE_2D)) {
          if (!entry.params) entry.params = new Map();
          entry.params.set(pname, { isFloat: true, v: param });
        }
        if (ext) {
          const t = this.#getGlTex(ctx, id);
          if (!t) return;
          gl.bindTexture(gl.TEXTURE_2D, t);
          gl.texParameterf(gl.TEXTURE_2D, pname, param);
          gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[ctx.activeTexture]));
          return;
        }
        gl.texParameterf(real, pname, param);
      },
      glTexParameteriv: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ptr || (pname >= GL_TEXTURE_SWIZZLE_R && pname <= GL_TEXTURE_SWIZZLE_A)) return;
        const param = dv.getInt32(ptr, true);
        const { real, id, ext } = resolveBoundTexTarget(ctx, target);
        const entry = id ? ctx.group.textures.get(id) : null;
        if (entry && (ext || target === gl.TEXTURE_2D)) {
          if (!entry.params) entry.params = new Map();
          entry.params.set(pname, { isFloat: false, v: param });
        }
        if (ext) {
          const t = this.#getGlTex(ctx, id);
          if (!t) return;
          gl.bindTexture(gl.TEXTURE_2D, t);
          gl.texParameteri(gl.TEXTURE_2D, pname, param);
          gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[ctx.activeTexture]));
          return;
        }
        gl.texParameteri(real, pname, param);
      },
      glTexParameterfv: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ptr || (pname >= GL_TEXTURE_SWIZZLE_R && pname <= GL_TEXTURE_SWIZZLE_A)) return;
        const param = dv.getFloat32(ptr, true);
        const { real, id, ext } = resolveBoundTexTarget(ctx, target);
        const entry = id ? ctx.group.textures.get(id) : null;
        if (entry && (ext || target === gl.TEXTURE_2D)) {
          if (!entry.params) entry.params = new Map();
          entry.params.set(pname, { isFloat: true, v: param });
        }
        if (ext) {
          const t = this.#getGlTex(ctx, id);
          if (!t) return;
          gl.bindTexture(gl.TEXTURE_2D, t);
          gl.texParameterf(gl.TEXTURE_2D, pname, param);
          gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[ctx.activeTexture]));
          return;
        }
        gl.texParameterf(real, pname, param);
      },
      glTexImage2D: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        let target = u32(dv, b, 0), level = i32(dv, b, 1), internal = i32(dv, b, 2);
        const w = i32(dv, b, 3), h = i32(dv, b, 4), border = i32(dv, b, 5);
        let format = u32(dv, b, 6), type = u32(dv, b, 7), ptr = u32(dv, b, 8);
        if (type === GL_HALF_FLOAT_OES) type = gl.HALF_FLOAT;
        // Orphan EGLImage sibling on respecification so shared ColorBuffers are not clobbered.
        if (target === gl.TEXTURE_2D && level === 0) {
          const boundId = ctx.tex2d[ctx.activeTexture];
          const entry = boundId ? ctx.group.textures.get(boundId) : null;
          if (entry && entry.storage && entry.storage.refs > 1) {
            this.#releaseTexStorage(entry.storage);
            const fresh = { glTex: gl.createTexture(), refs: 1, w, h, internal };
            entry.storage = fresh;
            gl.bindTexture(gl.TEXTURE_2D, fresh.glTex);
          }
        }
        const wasBgra = format === GL_BGRA_EXT || internal === GL_BGRA_EXT || internal === GL_BGRA8_EXT;
        const wasRgb16f = internal === gl.RGB16F || (format === gl.RGB && type === gl.HALF_FLOAT);
        internal = translateInternalFormat(internal, format, type);
        if (wasBgra) format = gl.RGBA;
        if (wasRgb16f) format = gl.RGBA;
        const raw = texUploadBytes(w, h, 1, wasBgra ? GL_BGRA_EXT : (wasRgb16f ? gl.RGB : format), type, ptr, ctx);
        if (typeof raw === 'number') {
          gl.texImage2D(target, level, internal, w, h, border, format, type, raw);
        } else if (raw === null) {
          gl.texImage2D(target, level, internal, w, h, border, format, type, null);
        } else if (wasBgra && type === gl.UNSIGNED_BYTE) {
          gl.texImage2D(target, level, internal, w, h, border, gl.RGBA, gl.UNSIGNED_BYTE, swizzleRgbaBgra(raw));
        } else if (wasRgb16f && type === gl.HALF_FLOAT) {
          gl.texImage2D(target, level, gl.RGBA16F, w, h, border, gl.RGBA, gl.HALF_FLOAT, rgb16fToRgba16f(raw));
        } else {
          gl.texImage2D(target, level, internal, w, h, border, format, type, typedViewForGlType(gl, type, raw));
        }
      },
      glTexSubImage2D: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), level = i32(dv, b, 1), x = i32(dv, b, 2), y = i32(dv, b, 3);
        const w = i32(dv, b, 4), h = i32(dv, b, 5);
        let format = u32(dv, b, 6), type = u32(dv, b, 7), ptr = u32(dv, b, 8);
        if (type === GL_HALF_FLOAT_OES) type = gl.HALF_FLOAT;
        const wasBgra = format === GL_BGRA_EXT;
        const wasRgb16f = format === gl.RGB && type === gl.HALF_FLOAT;
        if (wasBgra || wasRgb16f) format = gl.RGBA;
        const raw = texUploadBytes(w, h, 1, wasBgra ? GL_BGRA_EXT : (wasRgb16f ? gl.RGB : format), type, ptr, ctx);
        if (typeof raw === 'number') {
          gl.texSubImage2D(target, level, x, y, w, h, format, type, raw);
        } else if (raw !== null) {
          const data = (wasBgra && type === gl.UNSIGNED_BYTE)
            ? swizzleRgbaBgra(raw)
            : (wasRgb16f ? rgb16fToRgba16f(raw) : typedViewForGlType(gl, type, raw));
          gl.texSubImage2D(target, level, x, y, w, h, format, type, data);
        }
      },
      glTexStorage2D: (dv, b) => {
        const target = u32(dv, b, 0), levels = i32(dv, b, 1);
        const internal = translateInternalFormat(u32(dv, b, 2), 0, 0);
        gl.texStorage2D(target, levels, internal, i32(dv, b, 3), i32(dv, b, 4));
      },
      glTexImage3D: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), level = i32(dv, b, 1), internal = translateInternalFormat(i32(dv, b, 2), u32(dv, b, 7), u32(dv, b, 8));
        const w = i32(dv, b, 3), h = i32(dv, b, 4), d = i32(dv, b, 5), border = i32(dv, b, 6);
        const format = u32(dv, b, 7), type = u32(dv, b, 8), ptr = u32(dv, b, 9);
        const raw = texUploadBytes(w, h, d, format, type, ptr, ctx);
        if (typeof raw === 'number') gl.texImage3D(target, level, internal, w, h, d, border, format, type, raw);
        else if (raw === null) gl.texImage3D(target, level, internal, w, h, d, border, format, type, null);
        else gl.texImage3D(target, level, internal, w, h, d, border, format, type, typedViewForGlType(gl, type, raw));
      },
      glTexSubImage3D: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), level = i32(dv, b, 1), x = i32(dv, b, 2), y = i32(dv, b, 3), z = i32(dv, b, 4);
        const w = i32(dv, b, 5), h = i32(dv, b, 6), d = i32(dv, b, 7);
        const format = u32(dv, b, 8), type = u32(dv, b, 9), ptr = u32(dv, b, 10);
        const raw = texUploadBytes(w, h, d, format, type, ptr, ctx);
        if (typeof raw === 'number') gl.texSubImage3D(target, level, x, y, z, w, h, d, format, type, raw);
        else if (raw !== null) gl.texSubImage3D(target, level, x, y, z, w, h, d, format, type, typedViewForGlType(gl, type, raw));
      },
      glCompressedTexImage2D: (dv, b) => {
        const target = u32(dv, b, 0), level = i32(dv, b, 1), internal = u32(dv, b, 2);
        const w = i32(dv, b, 3), h = i32(dv, b, 4), border = i32(dv, b, 5), size = i32(dv, b, 6), ptr = u32(dv, b, 7);
        const { u8 } = this.#views();
        const bytes = ptr ? u8.subarray(ptr, ptr + size) : new Uint8Array(0);
        if (internal === GL_ETC1_RGB8_OES && !this.#hasEtc1) {
          const rgba = decodeEtc1Rgb8(bytes, w, h);
          gl.texImage2D(target, level, gl.RGBA8, w, h, border, gl.RGBA, gl.UNSIGNED_BYTE, rgba);
          return;
        }
        gl.compressedTexImage2D(target, level, internal, w, h, border, bytes);
      },
      glCompressedTexSubImage2D: (dv, b) => {
        const target = u32(dv, b, 0), level = i32(dv, b, 1), x = i32(dv, b, 2), y = i32(dv, b, 3);
        const w = i32(dv, b, 4), h = i32(dv, b, 5), format = u32(dv, b, 6), size = i32(dv, b, 7), ptr = u32(dv, b, 8);
        const { u8 } = this.#views();
        const bytes = ptr ? u8.subarray(ptr, ptr + size) : new Uint8Array(0);
        if (format === GL_ETC1_RGB8_OES && !this.#hasEtc1) {
          const rgba = decodeEtc1Rgb8(bytes, w, h);
          gl.texSubImage2D(target, level, x, y, w, h, gl.RGBA, gl.UNSIGNED_BYTE, rgba);
          return;
        }
        gl.compressedTexSubImage2D(target, level, x, y, w, h, format, bytes);
      },
      glCopyTexImage2D: (dv, b) => {
        gl.copyTexImage2D(u32(dv, b, 0), i32(dv, b, 1), translateInternalFormat(u32(dv, b, 2), 0, 0), i32(dv, b, 3), i32(dv, b, 4), i32(dv, b, 5), i32(dv, b, 6), i32(dv, b, 7));
      },
      glCopyTexSubImage2D: (dv, b) => {
        gl.copyTexSubImage2D(u32(dv, b, 0), i32(dv, b, 1), i32(dv, b, 2), i32(dv, b, 3), i32(dv, b, 4), i32(dv, b, 5), i32(dv, b, 6), i32(dv, b, 7));
      },
      glGenerateMipmap: (dv, b) => { gl.generateMipmap(u32(dv, b, 0)); },

      // --- Samplers ---
      glGenSamplers: (dv, b) => {
        const ctx = this.#ctx();
        if (ctx) allocIds(ctx.group, ctx.group.samplers, i32(dv, b, 0), u32(dv, b, 1), () => gl.createSampler());
      },
      glDeleteSamplers: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const s = ctx.group.samplers.get(id);
          if (s) { ctx.group.samplers.delete(id); gl.deleteSampler(s); }
        }
      },
      glBindSampler: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const unit = u32(dv, b, 0), id = u32(dv, b, 1);
        if (unit > this.#maxDirtyTexUnit && unit < ctx.samplerBindings.length) this.#maxDirtyTexUnit = unit;
        if (unit < ctx.samplerBindings.length) ctx.samplerBindings[unit] = id;
        gl.bindSampler(unit, id ? (ctx.group.samplers.get(id) ?? null) : null);
      },
      glSamplerParameteri: (dv, b) => {
        const ctx = this.#ctx();
        const s = ctx?.group.samplers.get(u32(dv, b, 0));
        if (s) gl.samplerParameteri(s, u32(dv, b, 1), i32(dv, b, 2));
      },
      glSamplerParameterf: (dv, b) => {
        const ctx = this.#ctx();
        const s = ctx?.group.samplers.get(u32(dv, b, 0));
        if (s) gl.samplerParameterf(s, u32(dv, b, 1), f32(dv, b, 2));
      },
      glSamplerParameteriv: (dv, b) => {
        const s = this.#ctx()?.group.samplers.get(u32(dv, b, 0));
        const ptr = u32(dv, b, 2);
        if (s && ptr) gl.samplerParameteri(s, u32(dv, b, 1), dv.getInt32(ptr, true));
      },
      glSamplerParameterfv: (dv, b) => {
        const s = this.#ctx()?.group.samplers.get(u32(dv, b, 0));
        const ptr = u32(dv, b, 2);
        if (s && ptr) gl.samplerParameterf(s, u32(dv, b, 1), dv.getFloat32(ptr, true));
      },

      // --- Buffers ---
      glGenBuffers: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        allocIds(ctx.group, ctx.group.buffers, i32(dv, b, 0), u32(dv, b, 1), () => ({
          glBuf: gl.createBuffer(),
          isElement: null,
          altBuf: null,
          size: 0,
          shadow: null,
        }));
      },
      glDeleteBuffers: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const entry = ctx.group.buffers.get(id);
          if (!entry) continue;
          ctx.group.buffers.delete(id);
          gl.deleteBuffer(entry.glBuf);
          if (entry.altBuf) gl.deleteBuffer(entry.altBuf);
          if (ctx.arrayBuffer === id) ctx.arrayBuffer = 0;
          if (ctx.elementArrayBuffer === id) ctx.elementArrayBuffer = 0;
          if (ctx.uniformBuffer === id) ctx.uniformBuffer = 0;
          if (ctx.copyReadBuffer === id) ctx.copyReadBuffer = 0;
          if (ctx.copyWriteBuffer === id) ctx.copyWriteBuffer = 0;
          if (ctx.pixelPackBuffer === id) ctx.pixelPackBuffer = 0;
          if (ctx.pixelUnpackBuffer === id) ctx.pixelUnpackBuffer = 0;
          if (ctx.transformFeedbackBuffer === id) ctx.transformFeedbackBuffer = 0;
        }
      },
      glIsBuffer: (dv, b) => (this.#ctx()?.group.buffers.has(u32(dv, b, 0)) ? 1 : 0),
      glBindBuffer: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), id = u32(dv, b, 1);
        if (id && !ctx.group.buffers.has(id)) {
          ctx.group.buffers.set(id, { glBuf: gl.createBuffer(), isElement: null, altBuf: null, size: 0, shadow: null });
        }
        if (target === gl.ARRAY_BUFFER) ctx.arrayBuffer = id;
        else if (target === gl.ELEMENT_ARRAY_BUFFER) {
          if (ctx.vao) { const v = ctx.vaos.get(ctx.vao); if (v) v.ebo = id; }
          else ctx.elementArrayBuffer = id;
        } else if (target === gl.UNIFORM_BUFFER) ctx.uniformBuffer = id;
        else if (target === gl.COPY_READ_BUFFER) ctx.copyReadBuffer = id;
        else if (target === gl.COPY_WRITE_BUFFER) ctx.copyWriteBuffer = id;
        else if (target === gl.PIXEL_PACK_BUFFER) ctx.pixelPackBuffer = id;
        else if (target === gl.PIXEL_UNPACK_BUFFER) ctx.pixelUnpackBuffer = id;
        else if (target === gl.TRANSFORM_FEEDBACK_BUFFER) ctx.transformFeedbackBuffer = id;
        gl.bindBuffer(target, this.#getGlBuf(ctx, id, target));
      },
      glBindBufferBase: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), index = u32(dv, b, 1), id = u32(dv, b, 2);
        if (target === gl.UNIFORM_BUFFER) {
          ctx.uniformBuffer = id;
          ctx.uboBindings.set(index, { id });
          this.#dirtyUboIndices.add(index);
        } else if (target === gl.TRANSFORM_FEEDBACK_BUFFER) {
          ctx.transformFeedbackBuffer = id;
          ctx.tfBindings.set(index, { id });
          this.#dirtyTfIndices.add(index);
        }
        gl.bindBufferBase(target, index, this.#getGlBuf(ctx, id, target));
      },
      glBindBufferRange: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), index = u32(dv, b, 1), id = u32(dv, b, 2);
        const offset = i32(dv, b, 3), size = i32(dv, b, 4);
        if (target === gl.UNIFORM_BUFFER) {
          ctx.uniformBuffer = id;
          ctx.uboBindings.set(index, { id, offset, size });
          this.#dirtyUboIndices.add(index);
        } else if (target === gl.TRANSFORM_FEEDBACK_BUFFER) {
          ctx.transformFeedbackBuffer = id;
          ctx.tfBindings.set(index, { id, offset, size });
          this.#dirtyTfIndices.add(index);
        }
        gl.bindBufferRange(target, index, this.#getGlBuf(ctx, id, target), offset, size);
      },
      glBufferData: (dv, b) => {
        const target = u32(dv, b, 0), size = Math.max(0, i32(dv, b, 1)), ptr = u32(dv, b, 2), usage = u32(dv, b, 3);
        const slice = ptr ? this.#views().u8.subarray(ptr, ptr + size) : null;
        if (slice) gl.bufferData(target, slice, usage);
        else gl.bufferData(target, size, usage);
        const entry = this.#boundBufEntry(this.#ctx(), target);
        if (entry) {
          entry.size = size;
          entry.usage = usage;
          if (entry.altBuf) {
            this.#mirrorAltBuffer(entry, target, (altTarget) => {
              if (slice) gl.bufferData(altTarget, slice, usage);
              else gl.bufferData(altTarget, size, usage);
            });
          }
        }
      },
      glBufferSubData: (dv, b) => {
        const target = u32(dv, b, 0), off = i32(dv, b, 1), size = i32(dv, b, 2), ptr = u32(dv, b, 3);
        if (!ptr || size <= 0) return;
        const slice = this.#views().u8.subarray(ptr, ptr + size);
        gl.bufferSubData(target, off, slice);
        const entry = this.#boundBufEntry(this.#ctx(), target);
        if (entry?.altBuf) {
          this.#mirrorAltBuffer(entry, target, (altTarget) => {
            gl.bufferSubData(altTarget, off, slice);
          });
        }
      },
      glCopyBufferSubData: (dv, b) => {
        const readTarget = u32(dv, b, 0), writeTarget = u32(dv, b, 1);
        const readOff = i32(dv, b, 2), writeOff = i32(dv, b, 3), size = i32(dv, b, 4);
        gl.copyBufferSubData(readTarget, writeTarget, readOff, writeOff, size);
        const writeEntry = this.#boundBufEntry(this.#ctx(), writeTarget);
        if (writeEntry?.altBuf && size > 0) {
          const tmp = new Uint8Array(size);
          gl.getBufferSubData(readTarget, readOff, tmp);
          this.#mirrorAltBuffer(writeEntry, writeTarget, (altTarget) => {
            gl.bufferSubData(altTarget, writeOff, tmp);
          });
        }
      },

      // --- Framebuffers & Renderbuffers ---
      glGenFramebuffers: (dv, b) => {
        const ctx = this.#ctx();
        if (ctx) allocLocalIds(ctx, ctx.framebuffers, i32(dv, b, 0), u32(dv, b, 1), () => ({ glFbo: gl.createFramebuffer() }));
      },
      glDeleteFramebuffers: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const f = ctx.framebuffers.get(id);
          if (!f) continue;
          ctx.framebuffers.delete(id);
          gl.deleteFramebuffer(f.glFbo);
          if (ctx.drawFbo === id) this.#bindFboReal(ctx, gl.DRAW_FRAMEBUFFER, 0);
          if (ctx.readFbo === id) this.#bindFboReal(ctx, gl.READ_FRAMEBUFFER, 0);
        }
      },
      glIsFramebuffer: (dv, b) => (this.#ctx()?.framebuffers.has(u32(dv, b, 0)) ? 1 : 0),
      glBindFramebuffer: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), id = u32(dv, b, 1);
        if (id && !ctx.framebuffers.has(id)) ctx.framebuffers.set(id, { glFbo: gl.createFramebuffer() });
        this.#bindFboReal(ctx, target, id);
      },
      glFramebufferTexture2D: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), att = u32(dv, b, 1), texTarget = u32(dv, b, 2), texId = u32(dv, b, 3), level = i32(dv, b, 4);
        gl.framebufferTexture2D(target, att, texTarget === GL_TEXTURE_EXTERNAL_OES ? gl.TEXTURE_2D : texTarget, this.#getGlTex(ctx, texId), level);
      },
      glFramebufferTextureLayer: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        gl.framebufferTextureLayer(u32(dv, b, 0), u32(dv, b, 1), this.#getGlTex(ctx, u32(dv, b, 2)), i32(dv, b, 3), i32(dv, b, 4));
      },
      glCheckFramebufferStatus: (dv, b) => gl.checkFramebufferStatus(u32(dv, b, 0)),
      glGenRenderbuffers: (dv, b) => {
        const ctx = this.#ctx();
        if (ctx) allocIds(ctx.group, ctx.group.renderbuffers, i32(dv, b, 0), u32(dv, b, 1), () => ({ glRb: gl.createRenderbuffer(), backingStorage: null }));
      },
      glDeleteRenderbuffers: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const rb = ctx.group.renderbuffers.get(id);
          if (!rb) continue;
          ctx.group.renderbuffers.delete(id);
          gl.deleteRenderbuffer(rb.glRb);
          this.#releaseTexStorage(rb.backingStorage);
          if (ctx.renderbuffer === id) ctx.renderbuffer = 0;
        }
      },
      glBindRenderbuffer: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), id = u32(dv, b, 1);
        if (id && !ctx.group.renderbuffers.has(id)) ctx.group.renderbuffers.set(id, { glRb: gl.createRenderbuffer(), backingStorage: null });
        ctx.renderbuffer = id;
        gl.bindRenderbuffer(target, id ? (ctx.group.renderbuffers.get(id)?.glRb ?? null) : null);
      },
      glRenderbufferStorage: (dv, b) => {
        const ctx = this.#ctx();
        const rb = ctx?.renderbuffer ? ctx.group.renderbuffers.get(ctx.renderbuffer) : null;
        if (rb?.backingStorage) { this.#releaseTexStorage(rb.backingStorage); rb.backingStorage = null; }
        const target = u32(dv, b, 0), internal = translateInternalFormat(u32(dv, b, 1), 0, 0);
        gl.renderbufferStorage(target, internal, i32(dv, b, 2), i32(dv, b, 3));
      },
      glRenderbufferStorageMultisample: (dv, b) => {
        const ctx = this.#ctx();
        const rb = ctx?.renderbuffer ? ctx.group.renderbuffers.get(ctx.renderbuffer) : null;
        if (rb?.backingStorage) { this.#releaseTexStorage(rb.backingStorage); rb.backingStorage = null; }
        const target = u32(dv, b, 0), samples = i32(dv, b, 1), internal = translateInternalFormat(u32(dv, b, 2), 0, 0);
        gl.renderbufferStorageMultisample(target, samples, internal, i32(dv, b, 3), i32(dv, b, 4));
      },
      glFramebufferRenderbuffer: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const target = u32(dv, b, 0), att = u32(dv, b, 1), rbTarget = u32(dv, b, 2), rbId = u32(dv, b, 3);
        const rb = rbId ? ctx.group.renderbuffers.get(rbId) : null;
        if (rb?.backingStorage?.glTex) {
          gl.framebufferTexture2D(target, att, gl.TEXTURE_2D, rb.backingStorage.glTex, 0);
        } else {
          gl.framebufferRenderbuffer(target, att, rbTarget, rb?.glRb ?? null);
        }
      },
      glBlitFramebuffer: (dv, b) => {
        gl.blitFramebuffer(
          i32(dv, b, 0), i32(dv, b, 1), i32(dv, b, 2), i32(dv, b, 3),
          i32(dv, b, 4), i32(dv, b, 5), i32(dv, b, 6), i32(dv, b, 7),
          u32(dv, b, 8), u32(dv, b, 9),
        );
      },
      glDrawBuffers: (dv, b) => {
        const ctx = this.#ctx();
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        const list = [];
        for (let i = 0; i < n; i++) {
          let buf = dv.getUint32(ptr + i * 4, true);
          if (buf === GL_BACK && ctx && ctx.drawFbo === 0) buf = gl.COLOR_ATTACHMENT0;
          list.push(buf);
        }
        gl.drawBuffers(list);
      },
      glReadBuffer: (dv, b) => {
        const ctx = this.#ctx();
        let src = u32(dv, b, 0);
        if (src === GL_BACK && ctx && ctx.readFbo === 0) src = gl.COLOR_ATTACHMENT0;
        gl.readBuffer(src);
      },
      glInvalidateFramebuffer: (dv, b) => {
        const ctx = this.#ctx();
        const target = u32(dv, b, 0), n = i32(dv, b, 1), ptr = u32(dv, b, 2);
        const isDefault = ctx && ((target === gl.READ_FRAMEBUFFER ? ctx.readFbo : ctx.drawFbo) === 0);
        const list = [];
        for (let i = 0; i < n; i++) {
          let a = dv.getUint32(ptr + i * 4, true);
          if (isDefault) {
            if (a === GL_COLOR) a = gl.COLOR_ATTACHMENT0;
            else if (a === GL_DEPTH) a = gl.DEPTH_ATTACHMENT;
            else if (a === GL_STENCIL) a = gl.STENCIL_ATTACHMENT;
          }
          list.push(a);
        }
        gl.invalidateFramebuffer(target, list);
      },
      glReadPixels: (dv, b) => {
        const x = i32(dv, b, 0), y = i32(dv, b, 1), w = i32(dv, b, 2), h = i32(dv, b, 3);
        const format = u32(dv, b, 4), type = u32(dv, b, 5), ptr = u32(dv, b, 6);
        const ctx = this.#ctx();
        if (ctx?.pixelPackBuffer) {
          gl.readPixels(x, y, w, h, format === GL_BGRA_EXT ? gl.RGBA : format, type, ptr);
          return;
        }
        if (!ptr || w <= 0 || h <= 0) return;
        const { u8 } = this.#views();
        if (format === GL_BGRA_EXT && type === gl.UNSIGNED_BYTE) {
          const tmp = new Uint8Array(w * h * 4);
          gl.readPixels(x, y, w, h, gl.RGBA, gl.UNSIGNED_BYTE, tmp);
          u8.set(swizzleRgbaBgra(tmp), ptr);
        } else if (format === gl.RGB && type === gl.UNSIGNED_BYTE) {
          const tmp = new Uint8Array(w * h * 4);
          gl.readPixels(x, y, w, h, gl.RGBA, gl.UNSIGNED_BYTE, tmp);
          for (let i = 0; i < w * h; i++) {
            u8[ptr + i * 3] = tmp[i * 4];
            u8[ptr + i * 3 + 1] = tmp[i * 4 + 1];
            u8[ptr + i * 3 + 2] = tmp[i * 4 + 2];
          }
        } else {
          const bpp = bytesPerPixel(format, type);
          const dst = u8.subarray(ptr, ptr + w * h * bpp);
          gl.readPixels(x, y, w, h, format, type, typedViewForGlType(gl, type, dst));
        }
      },

      // --- Shaders & Programs ---
      glCreateShader: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return 0;
        const type = u32(dv, b, 0);
        const glShader = gl.createShader(type);
        if (!glShader) return 0;
        const id = ctx.group.nextId++;
        ctx.group.shaders.set(id, { glShader, type, externalUniforms: new Set() });
        return id;
      },
      glDeleteShader: (dv, b) => {
        const ctx = this.#ctx();
        const id = u32(dv, b, 0);
        const s = ctx?.group.shaders.get(id);
        if (s) { ctx.group.shaders.delete(id); gl.deleteShader(s.glShader); }
      },
      glShaderSource: (dv, b) => {
        const ctx = this.#ctx();
        const s = ctx?.group.shaders.get(u32(dv, b, 0));
        if (!s) return;
        const count = i32(dv, b, 1), strPtrs = u32(dv, b, 2), lenPtr = u32(dv, b, 3);
        const { u8 } = this.#views();
        let src = '';
        for (let i = 0; i < count; i++) {
          const sp = dv.getUint32(strPtrs + i * 4, true);
          const sl = lenPtr ? dv.getInt32(lenPtr + i * 4, true) : -1;
          if (sl >= 0) src += this.#dec.decode(u8.subarray(sp, sp + sl));
          else src += this.#readCString(sp);
        }
        const rewritten = rewriteShaderSource(src);
        s.externalUniforms = rewritten.externalUniforms;
        s.source = rewritten.source;
        gl.shaderSource(s.glShader, rewritten.source);
      },
      glCompileShader: (dv, b) => {
        const s = this.#ctx()?.group.shaders.get(u32(dv, b, 0));
        if (s) gl.compileShader(s.glShader);
      },
      glGetShaderiv: (dv, b) => {
        const s = this.#ctx()?.group.shaders.get(u32(dv, b, 0));
        const pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!s || !ptr) return;
        if (pname === gl.INFO_LOG_LENGTH) {
          const log = gl.getShaderInfoLog(s.glShader) ?? '';
          dv.setInt32(ptr, log.length ? log.length + 1 : 0, true);
        } else if (pname === 0x8B88) { // GL_SHADER_SOURCE_LENGTH
          const src = s.source ?? gl.getShaderSource(s.glShader) ?? '';
          dv.setInt32(ptr, src.length ? this.#enc.encode(src).length + 1 : 0, true);
        } else {
          dv.setInt32(ptr, Number(gl.getShaderParameter(s.glShader, pname) ?? 0) | 0, true);
        }
      },
      glGetShaderSource: (dv, b) => {
        const s = this.#ctx()?.group.shaders.get(u32(dv, b, 0));
        const maxLen = i32(dv, b, 1), lenPtr = u32(dv, b, 2), bufPtr = u32(dv, b, 3);
        const src = s ? (s.source ?? gl.getShaderSource(s.glShader) ?? '') : '';
        const bytes = this.#enc.encode(src);
        const n = Math.min(bytes.length, Math.max(0, maxLen - 1));
        if (bufPtr && maxLen > 0) {
          const { u8 } = this.#views();
          u8.set(bytes.subarray(0, n), bufPtr);
          u8[bufPtr + n] = 0;
        }
        if (lenPtr) dv.setInt32(lenPtr, n, true);
      },
      glReleaseShaderCompiler: () => {},
      glGetShaderInfoLog: (dv, b) => {
        const s = this.#ctx()?.group.shaders.get(u32(dv, b, 0));
        const maxLen = i32(dv, b, 1), lenPtr = u32(dv, b, 2), bufPtr = u32(dv, b, 3);
        const log = s ? (gl.getShaderInfoLog(s.glShader) ?? '') : '';
        const bytes = this.#enc.encode(log);
        const n = Math.min(bytes.length, Math.max(0, maxLen - 1));
        if (bufPtr && maxLen > 0) {
          const { u8 } = this.#views();
          u8.set(bytes.subarray(0, n), bufPtr);
          u8[bufPtr + n] = 0;
        }
        if (lenPtr) dv.setInt32(lenPtr, n, true);
      },
      glCreateProgram: () => {
        const ctx = this.#ctx();
        if (!ctx) return 0;
        const glProg = gl.createProgram();
        if (!glProg) return 0;
        const id = ctx.group.nextId++;
        ctx.group.programs.set(id, {
          glProg,
          shaders: new Set(),
          externalUniforms: new Set(),
          uniformMap: new Map(),
          locByName: new Map(),
          nameByLoc: new Map(),
          uniformUnits: new Map(),
          nextLoc: 1,
        });
        return id;
      },
      glDeleteProgram: (dv, b) => {
        const ctx = this.#ctx();
        const id = u32(dv, b, 0);
        const p = ctx?.group.programs.get(id);
        if (p) {
          ctx.group.programs.delete(id);
          gl.deleteProgram(p.glProg);
          if (ctx.program === id) ctx.program = 0;
        }
      },
      glAttachShader: (dv, b) => {
        const ctx = this.#ctx();
        const p = ctx?.group.programs.get(u32(dv, b, 0));
        const s = ctx?.group.shaders.get(u32(dv, b, 1));
        if (p && s) {
          p.shaders.add(s);
          for (const u of s.externalUniforms) p.externalUniforms.add(u);
          gl.attachShader(p.glProg, s.glShader);
        }
      },
      glDetachShader: (dv, b) => {
        const ctx = this.#ctx();
        const p = ctx?.group.programs.get(u32(dv, b, 0));
        const s = ctx?.group.shaders.get(u32(dv, b, 1));
        if (p && s) {
          p.shaders.delete(s);
          gl.detachShader(p.glProg, s.glShader);
        }
      },
      glBindAttribLocation: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        if (p) gl.bindAttribLocation(p.glProg, u32(dv, b, 1), this.#readCString(u32(dv, b, 2)));
      },
      glLinkProgram: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        if (!p) return;
        p.externalUniforms.clear();
        for (const s of p.shaders) for (const u of s.externalUniforms) p.externalUniforms.add(u);
        p.uniformMap.clear();
        p.locByName.clear();
        p.nameByLoc.clear();
        p.uniformUnits.clear();
        for (const u of p.externalUniforms) p.uniformUnits.set(u, 0);
        p.nextLoc = 1;
        gl.linkProgram(p.glProg);
        // Pre-allocate consecutive uniform locations for every active uniform (and
        // every element of uniform arrays) so `base + idx` matches GLES semantics (A2).
        if (gl.getProgramParameter(p.glProg, gl.LINK_STATUS)) {
          const nUni = Number(gl.getProgramParameter(p.glProg, gl.ACTIVE_UNIFORMS) || 0);
          for (let i = 0; i < nUni; i++) {
            const info = gl.getActiveUniform(p.glProg, i);
            if (!info) continue;
            const isArr = info.name.endsWith('[0]') || info.size > 1;
            const baseName = info.name.endsWith('[0]') ? info.name.slice(0, -3) : info.name;
            const count = Math.max(1, info.size | 0);
            const loc0 = gl.getUniformLocation(p.glProg, isArr ? `${baseName}[0]` : baseName)
              ?? gl.getUniformLocation(p.glProg, baseName);
            if (!loc0) continue; // e.g. uniform inside a uniform block
            const baseId = p.nextLoc;
            p.nextLoc += count;
            p.uniformMap.set(baseId, loc0);
            p.locByName.set(baseName, baseId);
            p.nameByLoc.set(baseId, baseName);
            if (isArr) {
              p.locByName.set(`${baseName}[0]`, baseId);
              for (let k = 1; k < count; k++) {
                const elemName = `${baseName}[${k}]`;
                const elemLoc = gl.getUniformLocation(p.glProg, elemName);
                const elemId = baseId + k;
                if (elemLoc) p.uniformMap.set(elemId, elemLoc);
                p.locByName.set(elemName, elemId);
                p.nameByLoc.set(elemId, elemName);
              }
            }
          }
        }
      },
      glUseProgram: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const id = u32(dv, b, 0);
        ctx.program = id;
        gl.useProgram(id ? (ctx.group.programs.get(id)?.glProg ?? null) : null);
      },
      glGetProgramiv: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!p || !ptr) return;
        if (pname === gl.INFO_LOG_LENGTH) {
          const log = gl.getProgramInfoLog(p.glProg) ?? '';
          dv.setInt32(ptr, log.length ? log.length + 1 : 0, true);
        } else if (pname === 0x8B87) { // GL_ACTIVE_UNIFORM_MAX_LENGTH (A1)
          const n = Number(gl.getProgramParameter(p.glProg, gl.ACTIVE_UNIFORMS) || 0);
          let max = 0;
          for (let i = 0; i < n; i++) {
            const info = gl.getActiveUniform(p.glProg, i);
            if (info) max = Math.max(max, this.#enc.encode(info.name).length + 1);
          }
          dv.setInt32(ptr, max, true);
        } else if (pname === 0x8B8A) { // GL_ACTIVE_ATTRIBUTE_MAX_LENGTH (A1)
          const n = Number(gl.getProgramParameter(p.glProg, gl.ACTIVE_ATTRIBUTES) || 0);
          let max = 0;
          for (let i = 0; i < n; i++) {
            const info = gl.getActiveAttrib(p.glProg, i);
            if (info) max = Math.max(max, this.#enc.encode(info.name).length + 1);
          }
          dv.setInt32(ptr, max, true);
        } else if (pname === 0x8A35) { // GL_ACTIVE_UNIFORM_BLOCK_MAX_NAME_LENGTH (A1)
          const n = Number(gl.getProgramParameter(p.glProg, gl.ACTIVE_UNIFORM_BLOCKS) || 0);
          let max = 0;
          for (let i = 0; i < n; i++) {
            const nm = gl.getActiveUniformBlockName(p.glProg, i);
            if (nm) max = Math.max(max, this.#enc.encode(nm).length + 1);
          }
          dv.setInt32(ptr, max, true);
        } else if (pname === 0x8C76) { // GL_TRANSFORM_FEEDBACK_VARYING_MAX_LENGTH (A1)
          const n = Number(gl.getProgramParameter(p.glProg, gl.TRANSFORM_FEEDBACK_VARYINGS) || 0);
          let max = 0;
          for (let i = 0; i < n; i++) {
            const info = gl.getTransformFeedbackVarying(p.glProg, i);
            if (info) max = Math.max(max, this.#enc.encode(info.name).length + 1);
          }
          dv.setInt32(ptr, max, true);
        } else {
          dv.setInt32(ptr, Number(gl.getProgramParameter(p.glProg, pname) ?? 0) | 0, true);
        }
      },
      glProgramParameteri: () => {},
      glGetFragDataLocation: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        return p ? (gl.getFragDataLocation(p.glProg, this.#readCString(u32(dv, b, 1))) >>> 0) : (-1 >>> 0);
      },
      glGetAttachedShaders: (dv, b) => {
        const ctx = this.#ctx();
        const p = ctx?.group.programs.get(u32(dv, b, 0));
        const maxCount = i32(dv, b, 1), countPtr = u32(dv, b, 2), outPtr = u32(dv, b, 3);
        if (!p) return;
        let written = 0;
        for (const [sid, s] of ctx.group.shaders) {
          if (p.shaders.has(s) && written < maxCount) {
            if (outPtr) dv.setUint32(outPtr + written * 4, sid, true);
            written++;
          }
        }
        if (countPtr) dv.setInt32(countPtr, written, true);
      },
      glGetProgramInfoLog: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const maxLen = i32(dv, b, 1), lenPtr = u32(dv, b, 2), bufPtr = u32(dv, b, 3);
        const log = p ? (gl.getProgramInfoLog(p.glProg) ?? '') : '';
        const bytes = this.#enc.encode(log);
        const n = Math.min(bytes.length, Math.max(0, maxLen - 1));
        if (bufPtr && maxLen > 0) {
          const { u8 } = this.#views();
          u8.set(bytes.subarray(0, n), bufPtr);
          u8[bufPtr + n] = 0;
        }
        if (lenPtr) dv.setInt32(lenPtr, n, true);
      },
      glGetAttribLocation: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        if (!p) return -1 >>> 0;
        return gl.getAttribLocation(p.glProg, this.#readCString(u32(dv, b, 1))) >>> 0;
      },
      glGetUniformLocation: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        if (!p) return -1 >>> 0;
        const name = this.#readCString(u32(dv, b, 1));
        const existing = p.locByName.get(name);
        if (existing !== undefined) return existing >>> 0;
        const loc = gl.getUniformLocation(p.glProg, name);
        if (!loc) return -1 >>> 0;
        const id = p.nextLoc++;
        p.uniformMap.set(id, loc);
        p.locByName.set(name, id);
        p.nameByLoc.set(id, name);
        return id >>> 0;
      },
      glGetActiveAttrib: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const idx = u32(dv, b, 1), bufSz = i32(dv, b, 2), lenPtr = u32(dv, b, 3), sizePtr = u32(dv, b, 4), typePtr = u32(dv, b, 5), namePtr = u32(dv, b, 6);
        const info = p ? gl.getActiveAttrib(p.glProg, idx) : null;
        if (!info) return;
        const bytes = this.#enc.encode(info.name);
        const n = Math.min(bytes.length, Math.max(0, bufSz - 1));
        if (namePtr && bufSz > 0) { const { u8 } = this.#views(); u8.set(bytes.subarray(0, n), namePtr); u8[namePtr + n] = 0; }
        if (lenPtr) dv.setInt32(lenPtr, n, true);
        if (sizePtr) dv.setInt32(sizePtr, info.size, true);
        if (typePtr) dv.setUint32(typePtr, info.type, true);
      },
      glGetActiveUniform: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const idx = u32(dv, b, 1), bufSz = i32(dv, b, 2), lenPtr = u32(dv, b, 3), sizePtr = u32(dv, b, 4), typePtr = u32(dv, b, 5), namePtr = u32(dv, b, 6);
        const info = p ? gl.getActiveUniform(p.glProg, idx) : null;
        if (!info) return;
        const bytes = this.#enc.encode(info.name);
        const n = Math.min(bytes.length, Math.max(0, bufSz - 1));
        if (namePtr && bufSz > 0) { const { u8 } = this.#views(); u8.set(bytes.subarray(0, n), namePtr); u8[namePtr + n] = 0; }
        if (lenPtr) dv.setInt32(lenPtr, n, true);
        if (sizePtr) dv.setInt32(sizePtr, info.size, true);
        if (typePtr) dv.setUint32(typePtr, info.type, true);
      },
      glGetUniformBlockIndex: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        return p ? gl.getUniformBlockIndex(p.glProg, this.#readCString(u32(dv, b, 1))) >>> 0 : 0xffffffff;
      },
      glUniformBlockBinding: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        if (p) gl.uniformBlockBinding(p.glProg, u32(dv, b, 1), u32(dv, b, 2));
      },

      // --- Uniforms ---
      glUniform1i: (dv, b) => {
        const ctx = this.#ctx();
        const locId = i32(dv, b, 0), v0 = i32(dv, b, 1);
        const prog = ctx?.program ? ctx.group.programs.get(ctx.program) : null;
        const loc = prog?.uniformMap.get(locId);
        if (loc) {
          const uname = prog.nameByLoc.get(locId);
          if (uname && prog.externalUniforms.has(uname)) prog.uniformUnits.set(uname, v0);
          gl.uniform1i(loc, v0);
        }
      },
      glUniform2i: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform2i(l, i32(dv, b, 1), i32(dv, b, 2)); },
      glUniform3i: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform3i(l, i32(dv, b, 1), i32(dv, b, 2), i32(dv, b, 3)); },
      glUniform4i: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform4i(l, i32(dv, b, 1), i32(dv, b, 2), i32(dv, b, 3), i32(dv, b, 4)); },
      glUniform1f: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform1f(l, f32(dv, b, 1)); },
      glUniform2f: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform2f(l, f32(dv, b, 1), f32(dv, b, 2)); },
      glUniform3f: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform3f(l, f32(dv, b, 1), f32(dv, b, 2), f32(dv, b, 3)); },
      glUniform4f: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform4f(l, f32(dv, b, 1), f32(dv, b, 2), f32(dv, b, 3), f32(dv, b, 4)); },
      glUniform1iv: (dv, b) => {
        const ctx = this.#ctx();
        const locId = i32(dv, b, 0), cnt = i32(dv, b, 1), ptr = u32(dv, b, 2);
        const prog = ctx?.program ? ctx.group.programs.get(ctx.program) : null;
        const loc = prog?.uniformMap.get(locId);
        if (loc && cnt > 0) {
          const arr = viewTyped(Int32Array, this.#views().u8, ptr, cnt);
          const uname = prog.nameByLoc.get(locId);
          if (uname && prog.externalUniforms.has(uname)) prog.uniformUnits.set(uname, arr[0]);
          gl.uniform1iv(loc, arr);
        }
      },
      glUniform2iv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform2iv(l, viewTyped(Int32Array, this.#views().u8, u32(dv, b, 2), c * 2)); },
      glUniform3iv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform3iv(l, viewTyped(Int32Array, this.#views().u8, u32(dv, b, 2), c * 3)); },
      glUniform4iv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform4iv(l, viewTyped(Int32Array, this.#views().u8, u32(dv, b, 2), c * 4)); },
      glUniform1ui: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform1ui(l, u32(dv, b, 1)); },
      glUniform2ui: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform2ui(l, u32(dv, b, 1), u32(dv, b, 2)); },
      glUniform3ui: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform3ui(l, u32(dv, b, 1), u32(dv, b, 2), u32(dv, b, 3)); },
      glUniform4ui: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); if (l) gl.uniform4ui(l, u32(dv, b, 1), u32(dv, b, 2), u32(dv, b, 3), u32(dv, b, 4)); },
      glUniform1uiv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform1uiv(l, viewTyped(Uint32Array, this.#views().u8, u32(dv, b, 2), c)); },
      glUniform2uiv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform2uiv(l, viewTyped(Uint32Array, this.#views().u8, u32(dv, b, 2), c * 2)); },
      glUniform3uiv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform3uiv(l, viewTyped(Uint32Array, this.#views().u8, u32(dv, b, 2), c * 3)); },
      glUniform4uiv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform4uiv(l, viewTyped(Uint32Array, this.#views().u8, u32(dv, b, 2), c * 4)); },
      glUniform1fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform1fv(l, viewTyped(Float32Array, this.#views().u8, u32(dv, b, 2), c)); },
      glUniform2fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform2fv(l, viewTyped(Float32Array, this.#views().u8, u32(dv, b, 2), c * 2)); },
      glUniform3fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform3fv(l, viewTyped(Float32Array, this.#views().u8, u32(dv, b, 2), c * 3)); },
      glUniform4fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniform4fv(l, viewTyped(Float32Array, this.#views().u8, u32(dv, b, 2), c * 4)); },
      glUniformMatrix2fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix2fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 4)); },
      glUniformMatrix3fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix3fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 9)); },
      glUniformMatrix4fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix4fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 16)); },
      glUniformMatrix2x3fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix2x3fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 6)); },
      glUniformMatrix3x2fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix3x2fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 6)); },
      glUniformMatrix2x4fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix2x4fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 8)); },
      glUniformMatrix4x2fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix4x2fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 8)); },
      glUniformMatrix3x4fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix3x4fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 12)); },
      glUniformMatrix4x3fv: (dv, b) => { const l = getLoc(this.#ctx(), i32(dv, b, 0)); const c = i32(dv, b, 1); if (l && c > 0) gl.uniformMatrix4x3fv(l, !!u32(dv, b, 2), viewTyped(Float32Array, this.#views().u8, u32(dv, b, 3), c * 12)); },

      // --- Vertex Arrays & Attributes ---
      glGenVertexArrays: (dv, b) => {
        const ctx = this.#ctx();
        if (ctx) allocLocalIds(ctx, ctx.vaos, i32(dv, b, 0), u32(dv, b, 1), () => ({ glVao: gl.createVertexArray(), ebo: 0 }));
      },
      glGenVertexArraysOES: (dv, b) => {
        const ctx = this.#ctx();
        if (ctx) allocLocalIds(ctx, ctx.vaos, i32(dv, b, 0), u32(dv, b, 1), () => ({ glVao: gl.createVertexArray(), ebo: 0 }));
      },
      glDeleteVertexArrays: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const v = ctx.vaos.get(id);
          if (!v) continue;
          ctx.vaos.delete(id);
          gl.deleteVertexArray(v.glVao);
          if (ctx.vao === id) { ctx.vao = 0; gl.bindVertexArray(ctx.defaultVao); }
        }
      },
      glDeleteVertexArraysOES: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const v = ctx.vaos.get(id);
          if (!v) continue;
          ctx.vaos.delete(id);
          gl.deleteVertexArray(v.glVao);
          if (ctx.vao === id) { ctx.vao = 0; gl.bindVertexArray(ctx.defaultVao); }
        }
      },
      glBindVertexArray: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const id = u32(dv, b, 0);
        if (id && !ctx.vaos.has(id)) ctx.vaos.set(id, { glVao: gl.createVertexArray(), ebo: 0 });
        ctx.vao = id;
        gl.bindVertexArray(id ? (ctx.vaos.get(id)?.glVao ?? ctx.defaultVao) : ctx.defaultVao);
      },
      glBindVertexArrayOES: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const id = u32(dv, b, 0);
        if (id && !ctx.vaos.has(id)) ctx.vaos.set(id, { glVao: gl.createVertexArray(), ebo: 0 });
        ctx.vao = id;
        gl.bindVertexArray(id ? (ctx.vaos.get(id)?.glVao ?? ctx.defaultVao) : ctx.defaultVao);
      },
      glEnableVertexAttribArray: (dv, b) => { gl.enableVertexAttribArray(u32(dv, b, 0)); },
      glDisableVertexAttribArray: (dv, b) => { gl.disableVertexAttribArray(u32(dv, b, 0)); },
      glVertexAttribPointer: (dv, b) => {
        gl.vertexAttribPointer(u32(dv, b, 0), i32(dv, b, 1), u32(dv, b, 2), !!u32(dv, b, 3), i32(dv, b, 4), u32(dv, b, 5));
      },
      glVertexAttribIPointer: (dv, b) => {
        gl.vertexAttribIPointer(u32(dv, b, 0), i32(dv, b, 1), u32(dv, b, 2), i32(dv, b, 3), u32(dv, b, 4));
      },
      glVertexAttribDivisor: (dv, b) => { gl.vertexAttribDivisor(u32(dv, b, 0), u32(dv, b, 1)); },
      glVertexAttrib1f: (dv, b) => {
        const idx = u32(dv, b, 0), x = f32(dv, b, 1);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [x, 0, 0, 1] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib1f(idx, x);
      },
      glVertexAttrib2f: (dv, b) => {
        const idx = u32(dv, b, 0), x = f32(dv, b, 1), y = f32(dv, b, 2);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [x, y, 0, 1] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib2f(idx, x, y);
      },
      glVertexAttrib3f: (dv, b) => {
        const idx = u32(dv, b, 0), x = f32(dv, b, 1), y = f32(dv, b, 2), z = f32(dv, b, 3);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [x, y, z, 1] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib3f(idx, x, y, z);
      },
      glVertexAttrib4f: (dv, b) => {
        const idx = u32(dv, b, 0), x = f32(dv, b, 1), y = f32(dv, b, 2), z = f32(dv, b, 3), w = f32(dv, b, 4);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [x, y, z, w] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib4f(idx, x, y, z, w);
      },
      glVertexAttrib1fv: (dv, b) => {
        const idx = u32(dv, b, 0), arr = viewTyped(Float32Array, this.#views().u8, u32(dv, b, 1), 1);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [arr[0], 0, 0, 1] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib1fv(idx, arr);
      },
      glVertexAttrib2fv: (dv, b) => {
        const idx = u32(dv, b, 0), arr = viewTyped(Float32Array, this.#views().u8, u32(dv, b, 1), 2);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [arr[0], arr[1], 0, 1] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib2fv(idx, arr);
      },
      glVertexAttrib3fv: (dv, b) => {
        const idx = u32(dv, b, 0), arr = viewTyped(Float32Array, this.#views().u8, u32(dv, b, 1), 3);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [arr[0], arr[1], arr[2], 1] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib3fv(idx, arr);
      },
      glVertexAttrib4fv: (dv, b) => {
        const idx = u32(dv, b, 0), arr = viewTyped(Float32Array, this.#views().u8, u32(dv, b, 1), 4);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'f', v: [arr[0], arr[1], arr[2], arr[3]] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttrib4fv(idx, arr);
      },
      glVertexAttribI4i: (dv, b) => {
        const idx = u32(dv, b, 0), x = i32(dv, b, 1), y = i32(dv, b, 2), z = i32(dv, b, 3), w = i32(dv, b, 4);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'i', v: [x, y, z, w] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttribI4i(idx, x, y, z, w);
      },
      glVertexAttribI4ui: (dv, b) => {
        const idx = u32(dv, b, 0), x = u32(dv, b, 1), y = u32(dv, b, 2), z = u32(dv, b, 3), w = u32(dv, b, 4);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'u', v: [x, y, z, w] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttribI4ui(idx, x, y, z, w);
      },
      glVertexAttribI4iv: (dv, b) => {
        const idx = u32(dv, b, 0), arr = viewTyped(Int32Array, this.#views().u8, u32(dv, b, 1), 4);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'i', v: [arr[0], arr[1], arr[2], arr[3]] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttribI4iv(idx, arr);
      },
      glVertexAttribI4uiv: (dv, b) => {
        const idx = u32(dv, b, 0), arr = viewTyped(Uint32Array, this.#views().u8, u32(dv, b, 1), 4);
        const ctx = this.#ctx();
        if (ctx) { ctx.genericAttribs.set(idx, { kind: 'u', v: [arr[0], arr[1], arr[2], arr[3]] }); this.#dirtyGenericAttribs.add(idx); }
        gl.vertexAttribI4uiv(idx, arr);
      },
      glGetVertexAttribiv: (dv, b) => {
        const idx = u32(dv, b, 0), pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ptr) return;
        const ctx = this.#ctx();
        const v = gl.getVertexAttrib(idx, pname);
        if (pname === gl.VERTEX_ATTRIB_ARRAY_BUFFER_BINDING && ctx) {
          let bid = 0;
          if (v) {
            for (const [id, entry] of ctx.group.buffers) {
              if (entry.glBuf === v || entry.altBuf === v) { bid = id; break; }
            }
          }
          dv.setInt32(ptr, bid, true);
          return;
        }
        dv.setInt32(ptr, typeof v === 'number' ? (v | 0) : (v ? 1 : 0), true);
      },
      glGetVertexAttribfv: (dv, b) => {
        const idx = u32(dv, b, 0), pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ptr) return;
        const v = gl.getVertexAttrib(idx, pname);
        if (v && typeof v.length === 'number') {
          for (let i = 0; i < v.length; i++) dv.setFloat32(ptr + i * 4, Number(v[i]), true);
        } else {
          dv.setFloat32(ptr, Number(v ?? 0), true);
        }
      },
      glGetInternalformativ: (dv, b) => {
        const target = u32(dv, b, 0), internal = translateInternalFormat(u32(dv, b, 1), 0, 0);
        const pname = u32(dv, b, 2), bufSize = i32(dv, b, 3), ptr = u32(dv, b, 4);
        if (!ptr || bufSize <= 0) return;
        const samples = gl.getInternalformatParameter(target, internal, gl.SAMPLES);
        if (pname === gl.NUM_SAMPLE_COUNTS) {
          dv.setInt32(ptr, samples ? samples.length : 0, true);
        } else if (pname === gl.SAMPLES && samples) {
          for (let i = 0; i < Math.min(bufSize, samples.length); i++) dv.setInt32(ptr + i * 4, samples[i] | 0, true);
        }
      },
      glGetInteger64i_v: (dv, b) => {
        const ptr = u32(dv, b, 2);
        if (!ptr) return;
        const v = gl.getIndexedParameter(u32(dv, b, 0), u32(dv, b, 1));
        dv.setBigInt64(ptr, BigInt(typeof v === 'number' ? Math.trunc(v) : (v ? 1 : 0)), true);
      },
      glGetBufferParameteri64v: (dv, b) => {
        const ptr = u32(dv, b, 2);
        if (!ptr) return;
        dv.setBigInt64(ptr, BigInt(Math.trunc(Number(gl.getBufferParameter(u32(dv, b, 0), u32(dv, b, 1)) ?? 0))), true);
      },
      glGetQueryiv: (dv, b) => {
        const ptr = u32(dv, b, 2);
        if (!ptr) return;
        const v = gl.getQuery(u32(dv, b, 0), u32(dv, b, 1));
        dv.setInt32(ptr, v ? 1 : 0, true);
      },
      glGetUniformIndices: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const cnt = i32(dv, b, 1), namesPtr = u32(dv, b, 2), outPtr = u32(dv, b, 3);
        if (!p || cnt <= 0 || !namesPtr || !outPtr) return;
        const names = [];
        for (let i = 0; i < cnt; i++) names.push(this.#readCString(dv.getUint32(namesPtr + i * 4, true)));
        const idxs = gl.getUniformIndices(p.glProg, names);
        if (idxs) {
          for (let i = 0; i < Math.min(cnt, idxs.length); i++) dv.setUint32(outPtr + i * 4, idxs[i] >>> 0, true);
        }
      },

      // --- Extra GLES 3.0 queries, storage, introspection & predicates ---
      glTexStorage3D: (dv, b) => {
        const target = u32(dv, b, 0), levels = i32(dv, b, 1);
        const internal = translateInternalFormat(i32(dv, b, 2), gl.RGBA, gl.UNSIGNED_BYTE);
        gl.texStorage3D(target, levels, internal, i32(dv, b, 3), i32(dv, b, 4), i32(dv, b, 5));
      },
      glInvalidateSubFramebuffer: (dv, b) => {
        const ctx = this.#ctx();
        const target = u32(dv, b, 0), n = i32(dv, b, 1), ptr = u32(dv, b, 2);
        const x = i32(dv, b, 3), y = i32(dv, b, 4), w = i32(dv, b, 5), h = i32(dv, b, 6);
        const fboId = target === gl.READ_FRAMEBUFFER ? ctx?.readFbo : ctx?.drawFbo;
        const atts = [];
        for (let i = 0; i < n; i++) {
          let att = dv.getUint32(ptr + i * 4, true);
          if (!fboId) {
            if (att === gl.COLOR) att = gl.COLOR_ATTACHMENT0;
            else if (att === gl.DEPTH) att = gl.DEPTH_ATTACHMENT;
            else if (att === gl.STENCIL) att = gl.STENCIL_ATTACHMENT;
          }
          atts.push(att);
        }
        gl.invalidateSubFramebuffer(target, atts, x, y, w, h);
      },
      glGetIntegeri_v: (dv, b) => {
        const target = u32(dv, b, 0), idx = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ptr) return;
        const v = gl.getIndexedParameter(target, idx);
        dv.setInt32(ptr, typeof v === 'number' ? (v | 0) : (v ? 1 : 0), true);
      },
      glGetBufferParameteriv: (dv, b) => {
        const ptr = u32(dv, b, 2);
        if (!ptr) return;
        dv.setInt32(ptr, Number(gl.getBufferParameter(u32(dv, b, 0), u32(dv, b, 1)) ?? 0) | 0, true);
      },
      glGetTexParameteriv: (dv, b) => {
        const ctx = this.#ctx();
        const target = u32(dv, b, 0), pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ctx || !ptr) return;
        const { real, id, ext } = resolveBoundTexTarget(ctx, target);
        let v;
        if (ext) {
          const t = this.#getGlTex(ctx, id);
          gl.bindTexture(gl.TEXTURE_2D, t);
          v = gl.getTexParameter(gl.TEXTURE_2D, pname);
          gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[ctx.activeTexture]));
        } else {
          v = gl.getTexParameter(real, pname);
        }
        dv.setInt32(ptr, Number(v ?? 0) | 0, true);
      },
      glGetTexParameterfv: (dv, b) => {
        const ctx = this.#ctx();
        const target = u32(dv, b, 0), pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!ctx || !ptr) return;
        const { real, id, ext } = resolveBoundTexTarget(ctx, target);
        let v;
        if (ext) {
          const t = this.#getGlTex(ctx, id);
          gl.bindTexture(gl.TEXTURE_2D, t);
          v = gl.getTexParameter(gl.TEXTURE_2D, pname);
          gl.bindTexture(gl.TEXTURE_2D, this.#getGlTex(ctx, ctx.tex2d[ctx.activeTexture]));
        } else {
          v = gl.getTexParameter(real, pname);
        }
        dv.setFloat32(ptr, Number(v ?? 0), true);
      },
      glGetFramebufferAttachmentParameteriv: (dv, b) => {
        const ptr = u32(dv, b, 3);
        if (!ptr) return;
        const v = gl.getFramebufferAttachmentParameter(u32(dv, b, 0), u32(dv, b, 1), u32(dv, b, 2));
        dv.setInt32(ptr, typeof v === 'number' ? (v | 0) : (v ? 1 : 0), true);
      },
      glGetRenderbufferParameteriv: (dv, b) => {
        const ptr = u32(dv, b, 2);
        if (!ptr) return;
        dv.setInt32(ptr, Number(gl.getRenderbufferParameter(u32(dv, b, 0), u32(dv, b, 1)) ?? 0) | 0, true);
      },
      glGetActiveUniformsiv: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const cnt = i32(dv, b, 1), idxPtr = u32(dv, b, 2), pname = u32(dv, b, 3), outPtr = u32(dv, b, 4);
        if (!p || cnt <= 0 || !idxPtr || !outPtr) return;
        const indices = [];
        for (let i = 0; i < cnt; i++) indices.push(dv.getUint32(idxPtr + i * 4, true));
        const res = gl.getActiveUniforms(p.glProg, indices, pname);
        if (res) {
          for (let i = 0; i < Math.min(cnt, res.length); i++) {
            dv.setInt32(outPtr + i * 4, typeof res[i] === 'boolean' ? (res[i] ? 1 : 0) : (Number(res[i]) | 0), true);
          }
        }
      },
      glGetActiveUniformBlockiv: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const idx = u32(dv, b, 1), pname = u32(dv, b, 2), outPtr = u32(dv, b, 3);
        if (!p || !outPtr) return;
        const v = gl.getActiveUniformBlockParameter(p.glProg, idx, pname);
        if (v && typeof v.length === 'number') {
          for (let i = 0; i < v.length; i++) dv.setInt32(outPtr + i * 4, Number(v[i]) | 0, true);
        } else {
          dv.setInt32(outPtr, typeof v === 'boolean' ? (v ? 1 : 0) : (Number(v ?? 0) | 0), true);
        }
      },
      glGetActiveUniformBlockName: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        const idx = u32(dv, b, 1), bufSz = i32(dv, b, 2), lenPtr = u32(dv, b, 3), namePtr = u32(dv, b, 4);
        const name = p ? (gl.getActiveUniformBlockName(p.glProg, idx) ?? '') : '';
        const bytes = this.#enc.encode(name);
        const n = Math.min(bytes.length, Math.max(0, bufSz - 1));
        if (namePtr && bufSz > 0) { const { u8 } = this.#views(); u8.set(bytes.subarray(0, n), namePtr); u8[namePtr + n] = 0; }
        if (lenPtr) dv.setInt32(lenPtr, n, true);
      },
      glGenQueries: (dv, b) => {
        const ctx = this.#ctx();
        if (ctx) allocLocalIds(ctx, ctx.queries, i32(dv, b, 0), u32(dv, b, 1), () => gl.createQuery());
      },
      glDeleteQueries: (dv, b) => {
        const ctx = this.#ctx();
        if (!ctx) return;
        const n = i32(dv, b, 0), ptr = u32(dv, b, 1);
        for (let i = 0; i < n; i++) {
          const id = dv.getUint32(ptr + i * 4, true);
          const q = ctx.queries.get(id);
          if (q) { ctx.queries.delete(id); gl.deleteQuery(q); }
        }
      },
      glBeginQuery: (dv, b) => {
        const q = this.#ctx()?.queries.get(u32(dv, b, 1));
        if (q) gl.beginQuery(u32(dv, b, 0), q);
      },
      glEndQuery: (dv, b) => { gl.endQuery(u32(dv, b, 0)); },
      glGetQueryObjectuiv: (dv, b) => {
        const q = this.#ctx()?.queries.get(u32(dv, b, 0));
        const pname = u32(dv, b, 1), ptr = u32(dv, b, 2);
        if (!q || !ptr) return;
        const v = gl.getQueryParameter(q, pname);
        dv.setUint32(ptr, typeof v === 'boolean' ? (v ? 1 : 0) : (Number(v ?? 0) >>> 0), true);
      },
      glIsQuery: (dv, b) => (this.#ctx()?.queries.has(u32(dv, b, 0)) ? 1 : 0),
      glIsProgram: (dv, b) => (this.#ctx()?.group.programs.has(u32(dv, b, 0)) ? 1 : 0),
      glIsShader: (dv, b) => (this.#ctx()?.group.shaders.has(u32(dv, b, 0)) ? 1 : 0),
      glIsSampler: (dv, b) => (this.#ctx()?.group.samplers.has(u32(dv, b, 0)) ? 1 : 0),
      glIsVertexArray: (dv, b) => (this.#ctx()?.vaos.has(u32(dv, b, 0)) ? 1 : 0),
      glIsVertexArrayOES: (dv, b) => (this.#ctx()?.vaos.has(u32(dv, b, 0)) ? 1 : 0),
      glValidateProgram: (dv, b) => {
        const p = this.#ctx()?.group.programs.get(u32(dv, b, 0));
        if (p) gl.validateProgram(p.glProg);
      },
      glGetShaderPrecisionFormat: (dv, b) => {
        const rangePtr = u32(dv, b, 2), precPtr = u32(dv, b, 3);
        const fmt = gl.getShaderPrecisionFormat(u32(dv, b, 0), u32(dv, b, 1));
        if (fmt) {
          if (rangePtr) { dv.setInt32(rangePtr, fmt.rangeMin, true); dv.setInt32(rangePtr + 4, fmt.rangeMax, true); }
          if (precPtr) dv.setInt32(precPtr, fmt.precision, true);
        }
      },

      // --- Draw Calls ---
      glDrawArrays: (dv, b) => {
        const ctx = this.#ctx();
        const swapped = ctx ? this.#bindExternalSamplersForDraw(ctx) : null;
        gl.drawArrays(u32(dv, b, 0), i32(dv, b, 1), i32(dv, b, 2));
        if (ctx) this.#restoreExternalSamplersAfterDraw(ctx, swapped);
      },
      glDrawArraysInstanced: (dv, b) => {
        const ctx = this.#ctx();
        const swapped = ctx ? this.#bindExternalSamplersForDraw(ctx) : null;
        gl.drawArraysInstanced(u32(dv, b, 0), i32(dv, b, 1), i32(dv, b, 2), i32(dv, b, 3));
        if (ctx) this.#restoreExternalSamplersAfterDraw(ctx, swapped);
      },
      glDrawElements: (dv, b) => {
        const ctx = this.#ctx();
        const swapped = ctx ? this.#bindExternalSamplersForDraw(ctx) : null;
        gl.drawElements(u32(dv, b, 0), i32(dv, b, 1), u32(dv, b, 2), u32(dv, b, 3));
        if (ctx) this.#restoreExternalSamplersAfterDraw(ctx, swapped);
      },
      glDrawElementsInstanced: (dv, b) => {
        const ctx = this.#ctx();
        const swapped = ctx ? this.#bindExternalSamplersForDraw(ctx) : null;
        gl.drawElementsInstanced(u32(dv, b, 0), i32(dv, b, 1), u32(dv, b, 2), u32(dv, b, 3), i32(dv, b, 4));
        if (ctx) this.#restoreExternalSamplersAfterDraw(ctx, swapped);
      },
      glDrawRangeElements: (dv, b) => {
        const ctx = this.#ctx();
        const swapped = ctx ? this.#bindExternalSamplersForDraw(ctx) : null;
        gl.drawRangeElements(u32(dv, b, 0), u32(dv, b, 1), u32(dv, b, 2), i32(dv, b, 3), u32(dv, b, 4), u32(dv, b, 5));
        if (ctx) this.#restoreExternalSamplersAfterDraw(ctx, swapped);
      },
    };
  }
}
