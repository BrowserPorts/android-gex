/* gles_shim: a thin OpenGL ES 3.0 face over metalgldrv's desktop GL 4.6.
 *
 * Built as libEGL.1.dylib and libGLESv2.2.dylib (the install names gex's
 * native host binds through Homebrew Mesa), each re-exporting libmetalgldrv,
 * so every entry point not overridden here goes straight to the driver.
 *
 * metalgldrv already accepts EGL_OPENGL_ES_API (it hands out a 4.6
 * compatibility context, a superset of ES 3.0) and compiles ESSL 100 / 300
 * es itself. What an ES client still needs, done here for contexts created
 * with the ES API:
 *   - ES strings: GL_VERSION "OpenGL ES 3.0 ...", GL_SHADING_LANGUAGE_VERSION
 *     "OpenGL ES GLSL ES 3.00", GL_MAJOR/MINOR_VERSION 3.0, and an ES
 *     extension list (GL_OES_* / GL_EXT_* names the desktop features cover);
 *   - ES-only names in eglGetProcAddress: *OES / *EXT aliases of core calls;
 *   - ES enums the desktop API spells differently (GL_HALF_FLOAT_OES,
 *     GL_BGRA_EXT / GL_BGRA8_EXT internal formats, GL_TEXTURE_EXTERNAL_OES),
 *     and ES2's unsized float textures (OES_texture_float / half_float);
 *   - ES state that desktop GL leaves off: program point size and point
 *     sprites, seamless cube maps, sRGB framebuffer encoding;
 *   - GLSL ES source rewrites the driver's compiler does not take as is:
 *     samplerExternalOES -> sampler2D and the GL_OES_EGL_image_external
 *     #extension lines.
 * EGLImage and EGL_KHR_wait_sync live in the driver (the gex-eglimage
 * patch), since sharing texture storage needs its internals.
 *
 * GLES_SHIM_LOG=1 logs each rewritten shader and every alias handed out. */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GL/glcorearb.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
#define GL_HALF_FLOAT_OES 0x8D61
#define GL_BGRA_EXT 0x80E1
#define GL_BGRA8_EXT 0x93A1
#define GL_TEXTURE_EXTERNAL_OES 0x8D65
#define GL_TEXTURE_BINDING_EXTERNAL_OES 0x8D67
#define GL_SAMPLER_EXTERNAL_OES 0x8D66
#define GL_LUMINANCE 0x1909
#define GL_LUMINANCE_ALPHA 0x190A
#define GL_ALPHA_ 0x1906
#define GL_POINT_SPRITE 0x8861

static void* drv;
static int log_on;
static void* real(const char* name) {
    if (!drv) {
        drv = dlopen("@rpath/libmetalgldrv.dylib", RTLD_NOW | RTLD_GLOBAL);
        if (!drv) drv = dlopen("libmetalgldrv.dylib", RTLD_NOW | RTLD_GLOBAL);
        log_on = getenv("GLES_SHIM_LOG") && atoi(getenv("GLES_SHIM_LOG"));
        if (!drv) { fprintf(stderr, "gles_shim: cannot load libmetalgldrv: %s\n", dlerror()); abort(); }
    }
    return dlsym(drv, name);
}
#define REAL(ret, name, args) static ret(*r_##name) args; if (!r_##name) r_##name = (ret(*) args)real(#name)

/* ---- which contexts are ES ---------------------------------------------- */
static pthread_mutex_t ctx_mu = PTHREAD_MUTEX_INITIALIZER;
static EGLContext es_ctx[1024];
static int es_ctx_n;
static __thread int cur_es;     /* the thread's current context was created with the ES API */
static __thread int cur_es_ver; /* its requested major version */
static int es_major_of(EGLContext c) {
    pthread_mutex_lock(&ctx_mu);
    int v = 0;
    for (int i = 0; i < es_ctx_n; i += 1)
        if (es_ctx[i] == c) { v = 1; break; }
    pthread_mutex_unlock(&ctx_mu);
    return v;
}

EXPORT EGLContext eglCreateContext(EGLDisplay dpy, EGLConfig cfg, EGLContext share, const EGLint* attrs) {
    REAL(EGLContext, eglCreateContext, (EGLDisplay, EGLConfig, EGLContext, const EGLint*));
    REAL(EGLenum, eglQueryAPI, (void));
    EGLContext c = r_eglCreateContext(dpy, cfg, share, attrs);
    if (c != EGL_NO_CONTEXT && r_eglQueryAPI() == EGL_OPENGL_ES_API) {
        pthread_mutex_lock(&ctx_mu);
        if (es_ctx_n < 1024) es_ctx[es_ctx_n++] = c;
        pthread_mutex_unlock(&ctx_mu);
    }
    return c;
}

EXPORT EGLBoolean eglDestroyContext(EGLDisplay dpy, EGLContext c) {
    REAL(EGLBoolean, eglDestroyContext, (EGLDisplay, EGLContext));
    pthread_mutex_lock(&ctx_mu);
    for (int i = 0; i < es_ctx_n; i++)
        if (es_ctx[i] == c) { es_ctx[i] = es_ctx[--es_ctx_n]; break; }
    pthread_mutex_unlock(&ctx_mu);
    return r_eglDestroyContext(dpy, c);
}

/* Contexts already given ES state (one-time glEnables). */
static EGLContext es_inited[1024];
static int es_inited_n;

EXPORT EGLBoolean eglMakeCurrent(EGLDisplay dpy, EGLSurface d, EGLSurface r, EGLContext c) {
    REAL(EGLBoolean, eglMakeCurrent, (EGLDisplay, EGLSurface, EGLSurface, EGLContext));
    EGLBoolean ok = r_eglMakeCurrent(dpy, d, r, c);
    if (!ok) return ok;
    cur_es = c != EGL_NO_CONTEXT && es_major_of(c);
    if (cur_es) {
        int seen = 0;
        pthread_mutex_lock(&ctx_mu);
        for (int i = 0; i < es_inited_n; i++) seen |= es_inited[i] == c;
        if (!seen && es_inited_n < 1024) es_inited[es_inited_n++] = c;
        pthread_mutex_unlock(&ctx_mu);
        if (!seen) {
            REAL(void, glEnable, (GLenum));
            r_glEnable(GL_PROGRAM_POINT_SIZE);       /* ES: gl_PointSize always applies */
            r_glEnable(GL_POINT_SPRITE);             /* compat profile: gl_PointCoord needs it */
            r_glEnable(GL_TEXTURE_CUBE_MAP_SEAMLESS); /* ES 3.0: always seamless */
            r_glEnable(GL_FRAMEBUFFER_SRGB);         /* ES: sRGB attachments always encode */
            REAL(GLenum, glGetError, (void));
            r_glGetError();
        }
    }
    return ok;
}

/* ---- strings and versions ------------------------------------------------ */
static const char* const kEsExts[] = {
    /* What GL 4.6 core covers, under its ES names. */
    "GL_OES_EGL_image", "GL_OES_EGL_image_external", "GL_OES_EGL_image_external_essl3", "GL_OES_rgb8_rgba8",
    "GL_OES_depth24", "GL_OES_depth32", "GL_OES_packed_depth_stencil", "GL_OES_element_index_uint",
    "GL_OES_texture_float", "GL_OES_texture_half_float", "GL_OES_texture_float_linear",
    "GL_OES_texture_half_float_linear", "GL_OES_vertex_array_object", "GL_OES_standard_derivatives",
    "GL_OES_mapbuffer", "GL_OES_texture_npot", "GL_OES_depth_texture", "GL_OES_surfaceless_context",
    "GL_OES_vertex_half_float", "GL_OES_fbo_render_mipmap", "GL_OES_texture_3D",
    "GL_EXT_map_buffer_range", "GL_EXT_color_buffer_float", "GL_EXT_color_buffer_half_float",
    "GL_EXT_texture_format_BGRA8888", "GL_EXT_read_format_bgra", "GL_EXT_discard_framebuffer",
    "GL_EXT_texture_storage", "GL_EXT_draw_buffers", "GL_EXT_instanced_arrays", "GL_EXT_blend_minmax",
    "GL_EXT_unpack_subimage", "GL_EXT_texture_rg", "GL_EXT_sRGB", "GL_EXT_occlusion_query_boolean",
    "GL_EXT_robustness", "GL_KHR_debug", "GL_EXT_debug_marker",
    NULL,
};
/* Desktop extensions passed through when the driver has them (same name in ES). */
static const char* const kPassThrough[] = {
    "GL_EXT_texture_filter_anisotropic", "GL_EXT_texture_compression_s3tc", "GL_EXT_texture_compression_rgtc",
    "GL_EXT_texture_compression_bptc", "GL_EXT_texture_sRGB_decode", "GL_KHR_texture_compression_astc_ldr",
    "GL_EXT_clip_control", "GL_EXT_polygon_offset_clamp", "GL_KHR_blend_equation_advanced",
    "GL_EXT_texture_norm16", "GL_EXT_shader_framebuffer_fetch", NULL,
};
static const char* ext_list[128];
static int ext_n = -1;
static char ext_string[8192];
static void build_exts(void) {
    if (ext_n >= 0) return;
    REAL(void, glGetIntegerv, (GLenum, GLint*));
    REAL(const GLubyte*, glGetStringi, (GLenum, GLuint));
    ext_n = 0;
    for (int i = 0; kEsExts[i]; i++) ext_list[ext_n++] = kEsExts[i];
    GLint n = 0;
    r_glGetIntegerv(GL_NUM_EXTENSIONS, &n);
    for (int i = 0; i < n; i++) {
        const char* e = (const char*)r_glGetStringi(GL_EXTENSIONS, i);
        for (int k = 0; e && kPassThrough[k]; k++)
            if (!strcmp(e, kPassThrough[k]) && ext_n < 127) ext_list[ext_n++] = kPassThrough[k];
    }
    ext_string[0] = 0;
    for (int i = 0; i < ext_n; i++) {
        strlcat(ext_string, ext_list[i], sizeof ext_string);
        strlcat(ext_string, " ", sizeof ext_string);
    }
}

static char version_string[256];
EXPORT const GLubyte* glGetString(GLenum name) {
    REAL(const GLubyte*, glGetString, (GLenum));
    if (!cur_es) return r_glGetString(name);
    switch (name) {
    case GL_VERSION:
        if (!version_string[0])
            snprintf(version_string, sizeof version_string, "OpenGL ES 3.0 (metalgldrv %s)", (const char*)r_glGetString(GL_VERSION));
        return (const GLubyte*)version_string;
    case GL_SHADING_LANGUAGE_VERSION: return (const GLubyte*)"OpenGL ES GLSL ES 3.00";
    case GL_EXTENSIONS: build_exts(); return (const GLubyte*)ext_string;
    default: return r_glGetString(name);
    }
}

EXPORT const GLubyte* glGetStringi(GLenum name, GLuint i) {
    REAL(const GLubyte*, glGetStringi, (GLenum, GLuint));
    if (!cur_es || name != GL_EXTENSIONS) return r_glGetStringi(name, i);
    build_exts();
    if ((int)i >= ext_n) {
        REAL(void, glGetIntegerv, (GLenum, GLint*));
        return r_glGetStringi(name, 0xFFFFFFFFu); /* let the driver raise GL_INVALID_VALUE */
    }
    return (const GLubyte*)ext_list[i];
}

EXPORT void glGetIntegerv(GLenum pname, GLint* v) {
    REAL(void, glGetIntegerv, (GLenum, GLint*));
    if (cur_es) {
        switch (pname) {
        case GL_MAJOR_VERSION: *v = 3; return;
        case GL_MINOR_VERSION: *v = 0; return;
        case GL_NUM_EXTENSIONS: build_exts(); *v = ext_n; return;
        case GL_TEXTURE_BINDING_EXTERNAL_OES: r_glGetIntegerv(GL_TEXTURE_BINDING_2D, v); return;
        case GL_CONTEXT_PROFILE_MASK: *v = 0; return;
        default: break;
        }
    }
    r_glGetIntegerv(pname, v);
}

/* ---- ES enums ------------------------------------------------------------ */
static GLenum tex_target(GLenum t) { return t == GL_TEXTURE_EXTERNAL_OES ? GL_TEXTURE_2D : t; }
static GLenum es_type(GLenum t) { return t == GL_HALF_FLOAT_OES ? GL_HALF_FLOAT : t; }
/* ES internal formats the desktop API names differently, including ES2's
 * unsized float formats (OES_texture_float / OES_texture_half_float). */
static GLint es_internal(GLint ifmt, GLenum fmt, GLenum type) {
    if (ifmt == GL_BGRA_EXT || ifmt == GL_BGRA8_EXT) return GL_RGBA8;
    if (type == GL_FLOAT || type == GL_HALF_FLOAT || type == GL_HALF_FLOAT_OES) {
        int h = type != GL_FLOAT;
        switch (ifmt) {
        case GL_RGBA: return h ? GL_RGBA16F : GL_RGBA32F;
        case GL_RGB: return h ? GL_RGB16F : GL_RGB32F;
        case GL_RG: return h ? GL_RG16F : GL_RG32F;
        case GL_RED: return h ? GL_R16F : GL_R32F;
        default: break;
        }
    }
    (void)fmt;
    return ifmt;
}

EXPORT void glBindTexture(GLenum target, GLuint tex) {
    REAL(void, glBindTexture, (GLenum, GLuint));
    r_glBindTexture(tex_target(target), tex);
}
EXPORT void glTexParameteri(GLenum target, GLenum p, GLint v) {
    REAL(void, glTexParameteri, (GLenum, GLenum, GLint));
    r_glTexParameteri(tex_target(target), p, v);
}
EXPORT void glTexParameterf(GLenum target, GLenum p, GLfloat v) {
    REAL(void, glTexParameterf, (GLenum, GLenum, GLfloat));
    r_glTexParameterf(tex_target(target), p, v);
}
EXPORT void glTexParameteriv(GLenum target, GLenum p, const GLint* v) {
    REAL(void, glTexParameteriv, (GLenum, GLenum, const GLint*));
    r_glTexParameteriv(tex_target(target), p, v);
}
EXPORT void glTexParameterfv(GLenum target, GLenum p, const GLfloat* v) {
    REAL(void, glTexParameterfv, (GLenum, GLenum, const GLfloat*));
    r_glTexParameterfv(tex_target(target), p, v);
}
EXPORT void glEGLImageTargetTexture2DOES(GLenum target, void* image) {
    REAL(void, glEGLImageTargetTexture2DOES, (GLenum, void*));
    if (!r_glEGLImageTargetTexture2DOES) return;
    r_glEGLImageTargetTexture2DOES(tex_target(target), image);
}
EXPORT void glTexImage2D(GLenum target, GLint level, GLint ifmt, GLsizei w, GLsizei h, GLint border, GLenum fmt, GLenum type,
                         const void* data) {
    REAL(void, glTexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*));
    if (cur_es) ifmt = es_internal(ifmt, fmt, type), type = es_type(type);
    r_glTexImage2D(tex_target(target), level, ifmt, w, h, border, fmt, type, data);
}
EXPORT void glTexSubImage2D(GLenum target, GLint level, GLint x, GLint y, GLsizei w, GLsizei h, GLenum fmt, GLenum type,
                            const void* data) {
    REAL(void, glTexSubImage2D, (GLenum, GLint, GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, const void*));
    r_glTexSubImage2D(tex_target(target), level, x, y, w, h, fmt, es_type(type), data);
}
EXPORT void glTexImage3D(GLenum target, GLint level, GLint ifmt, GLsizei w, GLsizei h, GLsizei d, GLint border, GLenum fmt,
                         GLenum type, const void* data) {
    REAL(void, glTexImage3D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*));
    if (cur_es) ifmt = es_internal(ifmt, fmt, type), type = es_type(type);
    r_glTexImage3D(target, level, ifmt, w, h, d, border, fmt, type, data);
}
EXPORT void glTexStorage2D(GLenum target, GLsizei levels, GLenum ifmt, GLsizei w, GLsizei h) {
    REAL(void, glTexStorage2D, (GLenum, GLsizei, GLenum, GLsizei, GLsizei));
    if (ifmt == GL_BGRA8_EXT || ifmt == GL_BGRA_EXT) ifmt = GL_RGBA8;
    r_glTexStorage2D(tex_target(target), levels, ifmt, w, h);
}
EXPORT void glRenderbufferStorage(GLenum target, GLenum ifmt, GLsizei w, GLsizei h) {
    REAL(void, glRenderbufferStorage, (GLenum, GLenum, GLsizei, GLsizei));
    if (ifmt == GL_BGRA8_EXT || ifmt == GL_BGRA_EXT) ifmt = GL_RGBA8;
    r_glRenderbufferStorage(target, ifmt, w, h);
}
EXPORT void glReadPixels(GLint x, GLint y, GLsizei w, GLsizei h, GLenum fmt, GLenum type, void* data) {
    REAL(void, glReadPixels, (GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*));
    r_glReadPixels(x, y, w, h, fmt, es_type(type), data);
}
EXPORT void glVertexAttribPointer(GLuint i, GLint size, GLenum type, GLboolean norm, GLsizei stride, const void* p) {
    REAL(void, glVertexAttribPointer, (GLuint, GLint, GLenum, GLboolean, GLsizei, const void*));
    r_glVertexAttribPointer(i, size, es_type(type), norm, stride, p);
}
EXPORT void glFramebufferTexture2D(GLenum target, GLenum att, GLenum textarget, GLuint tex, GLint level) {
    REAL(void, glFramebufferTexture2D, (GLenum, GLenum, GLenum, GLuint, GLint));
    r_glFramebufferTexture2D(target, att, tex_target(textarget), tex, level);
}

/* ---- GLSL ES source rewrites -------------------------------------------- */
/* Replace every whole-word `from` with `to` in a malloc'd string. */
static char* replace_word(char* s, const char* from, const char* to) {
    size_t fl = strlen(from), tl = strlen(to);
    for (char* p = strstr(s, from); p; p = strstr(p, from)) {
        int pre = p > s && (p[-1] == '_' || (p[-1] >= '0' && p[-1] <= '9') || ((p[-1] | 32) >= 'a' && (p[-1] | 32) <= 'z'));
        char c = p[fl];
        int post = c == '_' || (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z');
        if (pre || post) { p += fl; continue; }
        size_t off = p - s, n = strlen(s);
        char* t = malloc(n - fl + tl + 1);
        memcpy(t, s, off);
        memcpy(t + off, to, tl);
        memcpy(t + off + tl, p + fl, n - off - fl + 1);
        free(s);
        s = t;
        p = s + off + tl;
    }
    return s;
}
/* Blank out `#extension NAME ...` lines (keeps line numbers). */
static void drop_extension_line(char* s, const char* name) {
    for (char* p = strstr(s, "#extension"); p; p = strstr(p + 1, "#extension")) {
        char* eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char* hit = strstr(p, name);
        if (hit && hit < p + len) memset(p, ' ', len);
    }
}

EXPORT void glShaderSource(GLuint shader, GLsizei count, const GLchar* const* strings, const GLint* lengths) {
    REAL(void, glShaderSource, (GLuint, GLsizei, const GLchar* const*, const GLint*));
    if (!cur_es || count <= 0) return r_glShaderSource(shader, count, strings, lengths);
    size_t total = 0;
    for (int i = 0; i < count; i++) total += lengths && lengths[i] >= 0 ? (size_t)lengths[i] : strlen(strings[i]);
    char* s = malloc(total + 1);
    size_t o = 0;
    for (int i = 0; i < count; i++) {
        size_t l = lengths && lengths[i] >= 0 ? (size_t)lengths[i] : strlen(strings[i]);
        memcpy(s + o, strings[i], l);
        o += l;
    }
    s[o] = 0;
    int changed = 0;
    if (strstr(s, "samplerExternalOES") || strstr(s, "GL_OES_EGL_image_external")) {
        drop_extension_line(s, "GL_OES_EGL_image_external_essl3");
        drop_extension_line(s, "GL_OES_EGL_image_external");
        s = replace_word(s, "samplerExternalOES", "sampler2D");
        changed = 1;
    }
    if (changed && log_on) fprintf(stderr, "gles_shim: rewrote shader %u:\n%s\n", shader, s);
    const GLchar* one = s;
    r_glShaderSource(shader, 1, &one, NULL);
    free(s);
}

/* ---- ES-only names ------------------------------------------------------- */
struct alias { const char* es; const char* core; void* shim; };
static const struct alias kAliases[] = {
    {"glGenVertexArraysOES", "glGenVertexArrays", 0}, {"glBindVertexArrayOES", "glBindVertexArray", 0},
    {"glDeleteVertexArraysOES", "glDeleteVertexArrays", 0}, {"glIsVertexArrayOES", "glIsVertexArray", 0},
    {"glMapBufferOES", "glMapBuffer", 0}, {"glUnmapBufferOES", "glUnmapBuffer", 0},
    {"glGetBufferPointervOES", "glGetBufferPointerv", 0}, {"glMapBufferRangeEXT", "glMapBufferRange", 0},
    {"glFlushMappedBufferRangeEXT", "glFlushMappedBufferRange", 0},
    {"glDiscardFramebufferEXT", "glInvalidateFramebuffer", 0}, {"glDrawBuffersEXT", "glDrawBuffers", 0},
    {"glTexStorage2DEXT", 0, (void*)glTexStorage2D}, {"glTexStorage3DEXT", "glTexStorage3D", 0},
    {"glRenderbufferStorageMultisampleEXT", "glRenderbufferStorageMultisample", 0},
    {"glDrawArraysInstancedEXT", "glDrawArraysInstanced", 0}, {"glDrawElementsInstancedEXT", "glDrawElementsInstanced", 0},
    {"glVertexAttribDivisorEXT", "glVertexAttribDivisor", 0}, {"glBlitFramebufferANGLE", "glBlitFramebuffer", 0},
    {"glGenQueriesEXT", "glGenQueries", 0}, {"glDeleteQueriesEXT", "glDeleteQueries", 0},
    {"glBeginQueryEXT", "glBeginQuery", 0}, {"glEndQueryEXT", "glEndQuery", 0},
    {"glGetQueryObjectuivEXT", "glGetQueryObjectuiv", 0}, {"glIsQueryEXT", "glIsQuery", 0},
    {"glGetQueryivEXT", "glGetQueryiv", 0},
    {"glGetProgramBinaryOES", "glGetProgramBinary", 0}, {"glProgramBinaryOES", "glProgramBinary", 0},
    {"glTexImage3DOES", 0, (void*)glTexImage3D}, {"glTexSubImage3DOES", "glTexSubImage3D", 0},
    {"glDebugMessageCallbackKHR", "glDebugMessageCallback", 0}, {"glDebugMessageControlKHR", "glDebugMessageControl", 0},
    {"glDebugMessageInsertKHR", "glDebugMessageInsert", 0}, {"glPushDebugGroupKHR", "glPushDebugGroup", 0},
    {"glPopDebugGroupKHR", "glPopDebugGroup", 0}, {"glObjectLabelKHR", "glObjectLabel", 0},
    {"glGetGraphicsResetStatusEXT", "glGetGraphicsResetStatus", 0}, {"glReadnPixelsEXT", "glReadnPixels", 0},
    /* overridden core names: hand out the shim's, not the driver's */
    {"glGetString", 0, (void*)glGetString}, {"glGetStringi", 0, (void*)glGetStringi},
    {"glGetIntegerv", 0, (void*)glGetIntegerv}, {"glBindTexture", 0, (void*)glBindTexture},
    {"glTexParameteri", 0, (void*)glTexParameteri}, {"glTexParameterf", 0, (void*)glTexParameterf},
    {"glTexParameteriv", 0, (void*)glTexParameteriv}, {"glTexParameterfv", 0, (void*)glTexParameterfv},
    {"glTexImage2D", 0, (void*)glTexImage2D}, {"glTexSubImage2D", 0, (void*)glTexSubImage2D},
    {"glTexImage3D", 0, (void*)glTexImage3D}, {"glTexStorage2D", 0, (void*)glTexStorage2D},
    {"glRenderbufferStorage", 0, (void*)glRenderbufferStorage}, {"glReadPixels", 0, (void*)glReadPixels},
    {"glVertexAttribPointer", 0, (void*)glVertexAttribPointer}, {"glFramebufferTexture2D", 0, (void*)glFramebufferTexture2D},
    {"glShaderSource", 0, (void*)glShaderSource}, {"glEGLImageTargetTexture2DOES", 0, (void*)glEGLImageTargetTexture2DOES},
    {"eglCreateContext", 0, (void*)eglCreateContext}, {"eglDestroyContext", 0, (void*)eglDestroyContext},
    {"eglMakeCurrent", 0, (void*)eglMakeCurrent},
    {0, 0, 0},
};

EXPORT __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char* name) {
    REAL(__eglMustCastToProperFunctionPointerType, eglGetProcAddress, (const char*));
    if (!name) return NULL;
    for (const struct alias* a = kAliases; a->es; a++) {
        if (strcmp(a->es, name)) continue;
        void* f = a->shim ? a->shim : (void*)r_eglGetProcAddress(a->core);
        if (log_on) fprintf(stderr, "gles_shim: %s -> %s (%p)\n", name, a->shim ? "shim" : a->core, f);
        return (__eglMustCastToProperFunctionPointerType)f;
    }
    return r_eglGetProcAddress(name);
}
