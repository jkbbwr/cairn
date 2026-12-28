#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "cairn_qjs.h"
#include "quickjs.h"

/*
 * Native L0 Cairn OS module for QuickJS-ng:
 *   - ES module: `import * as cairn from "cairn"` / `import { store, fs, sys } from "cairn"`
 *                / `import cairn from "cairn"`
 *   - Global:    `globalThis.cairn` (`cairn.store`, `cairn.fs`, `cairn.sys`)
 *   - Console:   `console.log/info/warn/error(...)` and `print(...)`
 *   - Loader:    resolves `"cairn"`, `/...` filesystem paths, and `cairn-store` objects
 */

#define CAIRN_QJS_IO_INIT_CAP  (64U * 1024U)
#define CAIRN_QJS_IO_MAX_CAP   (4U * 1024U * 1024U)

/* Stored CLI arguments exposed via `cairn.sys.args()`. */
static int s_qjs_argc = 0;
static const char **s_qjs_argv = NULL;

void cairn_qjs_set_args(int argc, const char **argv) {
    s_qjs_argc = (argc > 0 && argv != NULL) ? argc : 0;
    s_qjs_argv = argv;
}

/* =========================================================================
 * Low-level Cairn store & filesystem dynamic read helpers
 * ========================================================================= */

static const char *cairn_err_str(int64_t rc) {
    switch (rc) {
        case CAIRN_ERR_INVAL:    return "invalid argument or not found";
        case CAIRN_ERR_PERM:     return "permission denied";
        case CAIRN_ERR_BADCAP:   return "bad capability";
        case CAIRN_ERR_REVOKED:  return "capability revoked";
        case CAIRN_ERR_NOMEM:    return "out of memory";
        case CAIRN_ERR_QUOTA:    return "quota exceeded";
        case CAIRN_ERR_AGAIN:    return "resource temporarily unavailable";
        case CAIRN_ERR_BUSY:     return "resource busy";
        case CAIRN_ERR_TIMEOUT:  return "timed out";
        case CAIRN_ERR_OVERFLOW: return "buffer overflow";
        case CAIRN_ERR_NOSYS:    return "not supported";
        default:                 return "cairn error";
    }
}

static int64_t read_store_alloc(const char *name, uint8_t **out_buf, size_t *out_len) {
    size_t cap = CAIRN_QJS_IO_INIT_CAP;
    while (cap <= CAIRN_QJS_IO_MAX_CAP) {
        uint8_t *buf = (uint8_t *)malloc(cap + 1U);
        if (buf == NULL) {
            return CAIRN_ERR_NOMEM;
        }
        int64_t n = cairn_store_get(name, buf, cap);
        if (n >= 0) {
            if ((size_t)n < cap) {
                buf[(size_t)n] = '\0';
                *out_buf = buf;
                *out_len = (size_t)n;
                return 0;
            }
            if (cap >= CAIRN_QJS_IO_MAX_CAP) {
                uint8_t probe = 0;
                if (cairn_store_get_at(name, (uint64_t)cap, &probe, 1U) > 0) {
                    free(buf);
                    return CAIRN_ERR_OVERFLOW;
                }
                buf[(size_t)n] = '\0';
                *out_buf = buf;
                *out_len = (size_t)n;
                return 0;
            }
            free(buf);
            cap = (cap <= CAIRN_QJS_IO_MAX_CAP / 2U) ? (cap * 2U) : CAIRN_QJS_IO_MAX_CAP;
            continue;
        }
        free(buf);
        if (n != CAIRN_ERR_OVERFLOW || cap >= CAIRN_QJS_IO_MAX_CAP) {
            return n;
        }
        cap = (cap <= CAIRN_QJS_IO_MAX_CAP / 2U) ? (cap * 2U) : CAIRN_QJS_IO_MAX_CAP;
    }
    return CAIRN_ERR_OVERFLOW;
}

static int64_t read_fs_alloc(const char *path, uint8_t **out_buf, size_t *out_len) {
    uint8_t is_dir = 0;
    uint64_t st_size = 0;
    if (cairn_fs_stat_str(path, &is_dir, &st_size) == 0) {
        if (is_dir) {
            return CAIRN_ERR_INVAL;
        }
        if (st_size > CAIRN_QJS_IO_MAX_CAP) {
            return CAIRN_ERR_OVERFLOW;
        }
        size_t cap = (st_size > 0) ? (size_t)st_size : 1U;
        uint8_t *buf = (uint8_t *)malloc(cap + 1U);
        if (buf == NULL) {
            return CAIRN_ERR_NOMEM;
        }
        if (st_size == 0) {
            buf[0] = '\0';
            *out_buf = buf;
            *out_len = 0;
            return 0;
        }
        int64_t n = cairn_fs_read(path, buf, cap);
        if (n >= 0) {
            buf[(size_t)n] = '\0';
            *out_buf = buf;
            *out_len = (size_t)n;
            return 0;
        }
        free(buf);
        if (n != CAIRN_ERR_OVERFLOW) {
            return n;
        }
    }

    size_t cap = CAIRN_QJS_IO_INIT_CAP;
    while (cap <= CAIRN_QJS_IO_MAX_CAP) {
        uint8_t *buf = (uint8_t *)malloc(cap + 1U);
        if (buf == NULL) {
            return CAIRN_ERR_NOMEM;
        }
        int64_t n = cairn_fs_read(path, buf, cap);
        if (n >= 0) {
            if ((size_t)n < cap) {
                buf[(size_t)n] = '\0';
                *out_buf = buf;
                *out_len = (size_t)n;
                return 0;
            }
            if (cap >= CAIRN_QJS_IO_MAX_CAP) {
                uint8_t probe = 0;
                if (cairn_fs_read_at(path, (uint64_t)cap, &probe, 1U) > 0) {
                    free(buf);
                    return CAIRN_ERR_OVERFLOW;
                }
                buf[(size_t)n] = '\0';
                *out_buf = buf;
                *out_len = (size_t)n;
                return 0;
            }
            free(buf);
            cap = (cap <= CAIRN_QJS_IO_MAX_CAP / 2U) ? (cap * 2U) : CAIRN_QJS_IO_MAX_CAP;
            continue;
        }
        free(buf);
        if (n != CAIRN_ERR_OVERFLOW || cap >= CAIRN_QJS_IO_MAX_CAP) {
            return n;
        }
        cap = (cap <= CAIRN_QJS_IO_MAX_CAP / 2U) ? (cap * 2U) : CAIRN_QJS_IO_MAX_CAP;
    }
    return CAIRN_ERR_OVERFLOW;
}

int64_t cairn_qjs_read_source(const char *path, uint8_t **out_buf, size_t *out_len) {
    if (path == NULL || path[0] == '\0') {
        return CAIRN_ERR_INVAL;
    }
    if (path[0] == '/') {
        return read_fs_alloc(path, out_buf, out_len);
    }
    return read_store_alloc(path, out_buf, out_len);
}

/* Extract raw bytes from a JS string, ArrayBuffer, or TypedArray (e.g. Uint8Array). */
typedef struct {
    const uint8_t *ptr;
    size_t len;
    const char *owned_cstr;
    JSValue owned_ab;
} js_bytes_view_t;

static int js_extract_bytes(JSContext *ctx, JSValueConst val, js_bytes_view_t *out) {
    out->ptr = NULL;
    out->len = 0;
    out->owned_cstr = NULL;
    out->owned_ab = JS_UNDEFINED;

    if (JS_IsString(val)) {
        const char *s = JS_ToCStringLen(ctx, &out->len, val);
        if (s == NULL) {
            return -1;
        }
        out->ptr = (const uint8_t *)s;
        out->owned_cstr = s;
        return 0;
    }

    if (JS_IsArrayBuffer(val)) {
        size_t sz = 0;
        uint8_t *p = JS_GetArrayBuffer(ctx, &sz, val);
        if (p == NULL && sz > 0) {
            return -1;
        }
        out->ptr = p;
        out->len = sz;
        return 0;
    }

    if (JS_GetTypedArrayType(val) >= 0) {
        size_t byte_off = 0, byte_len = 0, bpe = 0;
        JSValue ab = JS_GetTypedArrayBuffer(ctx, val, &byte_off, &byte_len, &bpe);
        if (JS_IsException(ab)) {
            return -1;
        }
        size_t ab_sz = 0;
        uint8_t *ab_ptr = JS_GetArrayBuffer(ctx, &ab_sz, ab);
        if (ab_ptr == NULL && byte_len > 0) {
            JS_FreeValue(ctx, ab);
            return -1;
        }
        out->ptr = (ab_ptr != NULL) ? (ab_ptr + byte_off) : NULL;
        out->len = byte_len;
        out->owned_ab = ab;
        return 0;
    }

    /* Fallback: stringify other primitives/objects */
    const char *s = JS_ToCStringLen(ctx, &out->len, val);
    if (s == NULL) {
        return -1;
    }
    out->ptr = (const uint8_t *)s;
    out->owned_cstr = s;
    return 0;
}

static void js_release_bytes(JSContext *ctx, js_bytes_view_t *v) {
    if (v->owned_cstr != NULL) {
        JS_FreeCString(ctx, v->owned_cstr);
        v->owned_cstr = NULL;
    }
    if (!JS_IsUndefined(v->owned_ab)) {
        JS_FreeValue(ctx, v->owned_ab);
        v->owned_ab = JS_UNDEFINED;
    }
}

/* =========================================================================
 * console.log / console.error / print
 * ========================================================================= */

static void write_js_arg(JSContext *ctx, JSValueConst val) {
    size_t len = 0;
    const char *s = JS_ToCStringLen(ctx, &len, val);
    if (s != NULL) {
        cairn_qjs_write_stdout(s, len);
        JS_FreeCString(ctx, s);
    } else {
        /* Clear any conversion exception (e.g. Symbol) and print placeholder */
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
        if (JS_IsSymbol(val)) {
            cairn_qjs_write_str("Symbol()");
        } else {
            cairn_qjs_write_str("[unprintable]");
        }
    }
}

static JSValue js_console_write(JSContext *ctx, JSValueConst this_val,
                                int argc, JSValueConst *argv) {
    (void)this_val;
    for (int i = 0; i < argc; ++i) {
        if (i > 0) {
            cairn_qjs_write_stdout(" ", 1);
        }
        write_js_arg(ctx, argv[i]);
    }
    cairn_qjs_write_stdout("\n", 1);
    return JS_UNDEFINED;
}

/* =========================================================================
 * cairn.store.*
 * ========================================================================= */

static JSValue js_cairn_store_put(JSContext *ctx, JSValueConst this_val,
                                  int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "cairn.store.put(name, data) requires 2 arguments");
    }
    const char *name = JS_ToCString(ctx, argv[0]);
    if (name == NULL) {
        return JS_EXCEPTION;
    }
    js_bytes_view_t data;
    if (js_extract_bytes(ctx, argv[1], &data) < 0) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }

    static const uint8_t empty_byte = 0;
    const uint8_t *ptr = (data.ptr != NULL) ? data.ptr : &empty_byte;
    int64_t rc = cairn_store_put(name, ptr, data.len);
    size_t written = data.len;
    js_release_bytes(ctx, &data);
    JS_FreeCString(ctx, name);

    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.put failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_NewInt64(ctx, (int64_t)written);
}

static JSValue js_cairn_store_get(JSContext *ctx, JSValueConst this_val,
                                  int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.store.get(name) requires 1 argument");
    }
    const char *name = JS_ToCString(ctx, argv[0]);
    if (name == NULL) {
        return JS_EXCEPTION;
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    int64_t rc = read_store_alloc(name, &buf, &len);
    JS_FreeCString(ctx, name);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.get failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    JSValue arr = JS_NewUint8ArrayCopy(ctx, buf, len);
    free(buf);
    return arr;
}

static JSValue js_cairn_store_get_text(JSContext *ctx, JSValueConst this_val,
                                       int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.store.getText(name) requires 1 argument");
    }
    const char *name = JS_ToCString(ctx, argv[0]);
    if (name == NULL) {
        return JS_EXCEPTION;
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    int64_t rc = read_store_alloc(name, &buf, &len);
    JS_FreeCString(ctx, name);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.getText failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    JSValue str = JS_NewStringLen(ctx, (const char *)buf, len);
    free(buf);
    return str;
}

static JSValue js_cairn_store_delete(JSContext *ctx, JSValueConst this_val,
                                     int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.store.delete(name) requires 1 argument");
    }
    const char *name = JS_ToCString(ctx, argv[0]);
    if (name == NULL) {
        return JS_EXCEPTION;
    }
    int64_t rc = cairn_store_delete_str(name);
    JS_FreeCString(ctx, name);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.delete failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_store_seal(JSContext *ctx, JSValueConst this_val,
                                   int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.store.seal(name) requires 1 argument");
    }
    const char *name = JS_ToCString(ctx, argv[0]);
    if (name == NULL) {
        return JS_EXCEPTION;
    }
    int64_t rc = cairn_store_seal_str(name);
    JS_FreeCString(ctx, name);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.seal failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_store_tag(JSContext *ctx, JSValueConst this_val,
                                  int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "cairn.store.tag(name, key[, value]) requires at least 2 arguments");
    }
    const char *name = JS_ToCString(ctx, argv[0]);
    if (name == NULL) return JS_EXCEPTION;
    const char *key = JS_ToCString(ctx, argv[1]);
    if (key == NULL) {
        JS_FreeCString(ctx, name);
        return JS_EXCEPTION;
    }
    const char *val = NULL;
    if (argc >= 3 && !JS_IsNull(argv[2]) && !JS_IsUndefined(argv[2])) {
        val = JS_ToCString(ctx, argv[2]);
        if (val == NULL) {
            JS_FreeCString(ctx, key);
            JS_FreeCString(ctx, name);
            return JS_EXCEPTION;
        }
    }
    int64_t rc = cairn_store_tag_str(name, key, val);
    if (val != NULL) JS_FreeCString(ctx, val);
    JS_FreeCString(ctx, key);
    JS_FreeCString(ctx, name);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.tag failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_store_query(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv) {
    (void)this_val;
    const char *filter = "";
    const char *owned_filter = NULL;
    if (argc >= 1 && !JS_IsUndefined(argv[0]) && !JS_IsNull(argv[0])) {
        owned_filter = JS_ToCString(ctx, argv[0]);
        if (owned_filter == NULL) return JS_EXCEPTION;
        filter = owned_filter;
    }
    int64_t need = cairn_store_query_str(filter, NULL, 0);
    if (need < 0) {
        if (owned_filter) JS_FreeCString(ctx, owned_filter);
        return JS_ThrowInternalError(ctx, "cairn.store.query failed (%ld: %s)",
                                     (long)need, cairn_err_str(need));
    }
    if (need == 0) {
        if (owned_filter) JS_FreeCString(ctx, owned_filter);
        return JS_NewStringLen(ctx, "", 0);
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)need + 1U);
    if (buf == NULL) {
        if (owned_filter) JS_FreeCString(ctx, owned_filter);
        return JS_ThrowOutOfMemory(ctx);
    }
    int64_t got = cairn_store_query_str(filter, buf, (size_t)need);
    if (owned_filter) JS_FreeCString(ctx, owned_filter);
    if (got < 0) {
        free(buf);
        return JS_ThrowInternalError(ctx, "cairn.store.query failed (%ld: %s)",
                                     (long)got, cairn_err_str(got));
    }
    JSValue ret = JS_NewStringLen(ctx, (const char *)buf, (size_t)got);
    free(buf);
    return ret;
}

static JSValue js_cairn_store_snap_create(JSContext *ctx, JSValueConst this_val,
                                          int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.store.snapCreate(label) requires 1 argument");
    }
    const char *label = JS_ToCString(ctx, argv[0]);
    if (label == NULL) return JS_EXCEPTION;
    int64_t rc = cairn_store_snap_create_str(label);
    JS_FreeCString(ctx, label);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.snapCreate failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_NewInt64(ctx, rc);
}

static JSValue js_cairn_store_rollback(JSContext *ctx, JSValueConst this_val,
                                       int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.store.rollback(label) requires 1 argument");
    }
    const char *label = JS_ToCString(ctx, argv[0]);
    if (label == NULL) return JS_EXCEPTION;
    int64_t rc = cairn_store_rollback_str(label);
    JS_FreeCString(ctx, label);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.store.rollback failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_UNDEFINED;
}

static const JSCFunctionListEntry js_cairn_store_funcs[] = {
    JS_CFUNC_DEF("put",        2, js_cairn_store_put),
    JS_CFUNC_DEF("get",        1, js_cairn_store_get),
    JS_CFUNC_DEF("getText",    1, js_cairn_store_get_text),
    JS_CFUNC_DEF("delete",     1, js_cairn_store_delete),
    JS_CFUNC_DEF("seal",       1, js_cairn_store_seal),
    JS_CFUNC_DEF("tag",        3, js_cairn_store_tag),
    JS_CFUNC_DEF("query",      1, js_cairn_store_query),
    JS_CFUNC_DEF("snapCreate", 1, js_cairn_store_snap_create),
    JS_CFUNC_DEF("rollback",   1, js_cairn_store_rollback),
};

/* =========================================================================
 * cairn.fs.*
 * ========================================================================= */

static JSValue js_cairn_fs_read(JSContext *ctx, JSValueConst this_val,
                                int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.fs.read(path) requires 1 argument");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) {
        return JS_EXCEPTION;
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    int64_t rc = read_fs_alloc(path, &buf, &len);
    JS_FreeCString(ctx, path);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.fs.read failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    JSValue arr = JS_NewUint8ArrayCopy(ctx, buf, len);
    free(buf);
    return arr;
}

static JSValue js_cairn_fs_read_text(JSContext *ctx, JSValueConst this_val,
                                     int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.fs.readText(path) requires 1 argument");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) {
        return JS_EXCEPTION;
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    int64_t rc = read_fs_alloc(path, &buf, &len);
    JS_FreeCString(ctx, path);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.fs.readText failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    JSValue str = JS_NewStringLen(ctx, (const char *)buf, len);
    free(buf);
    return str;
}

static JSValue js_cairn_fs_write(JSContext *ctx, JSValueConst this_val,
                                 int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "cairn.fs.write(path, data) requires 2 arguments");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) {
        return JS_EXCEPTION;
    }
    js_bytes_view_t data;
    if (js_extract_bytes(ctx, argv[1], &data) < 0) {
        JS_FreeCString(ctx, path);
        return JS_EXCEPTION;
    }

    static const uint8_t empty_byte = 0;
    const uint8_t *ptr = (data.ptr != NULL) ? data.ptr : &empty_byte;
    int64_t rc = cairn_fs_write(path, ptr, data.len);
    size_t written = data.len;
    js_release_bytes(ctx, &data);
    JS_FreeCString(ctx, path);

    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.fs.write failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_NewInt64(ctx, (int64_t)written);
}

static JSValue js_cairn_fs_stat(JSContext *ctx, JSValueConst this_val,
                                int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.fs.stat(path) requires 1 argument");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) return JS_EXCEPTION;
    uint8_t is_dir = 0;
    uint64_t size = 0;
    int64_t rc = cairn_fs_stat_str(path, &is_dir, &size);
    JS_FreeCString(ctx, path);
    if (rc < 0) {
        return JS_NULL;
    }
    JSValue obj = JS_NewObject(ctx);
    if (JS_IsException(obj)) return obj;
    JS_SetPropertyStr(ctx, obj, "isDir", JS_NewBool(ctx, is_dir != 0));
    JS_SetPropertyStr(ctx, obj, "size", JS_NewInt64(ctx, (int64_t)size));
    return obj;
}

static JSValue js_cairn_fs_mkdir(JSContext *ctx, JSValueConst this_val,
                                 int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.fs.mkdir(path) requires 1 argument");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) return JS_EXCEPTION;
    int64_t rc = cairn_fs_mkdir_str(path);
    JS_FreeCString(ctx, path);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.fs.mkdir failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_fs_remove(JSContext *ctx, JSValueConst this_val,
                                  int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.fs.remove(path) requires 1 argument");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) return JS_EXCEPTION;
    int64_t rc = cairn_fs_remove_str(path);
    JS_FreeCString(ctx, path);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.fs.remove failed (%ld: %s)",
                                     (long)rc, cairn_err_str(rc));
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_fs_list_dir(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.fs.listDir(path) requires 1 argument");
    }
    const char *path = JS_ToCString(ctx, argv[0]);
    if (path == NULL) return JS_EXCEPTION;
    int64_t need = cairn_fs_list_dir_str(path, NULL, 0);
    if (need < 0) {
        JS_FreeCString(ctx, path);
        return JS_ThrowInternalError(ctx, "cairn.fs.listDir failed (%ld: %s)",
                                     (long)need, cairn_err_str(need));
    }
    if (need == 0) {
        JS_FreeCString(ctx, path);
        return JS_NewStringLen(ctx, "", 0);
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)need + 1U);
    if (buf == NULL) {
        JS_FreeCString(ctx, path);
        return JS_ThrowOutOfMemory(ctx);
    }
    int64_t got = cairn_fs_list_dir_str(path, buf, (size_t)need);
    JS_FreeCString(ctx, path);
    if (got < 0) {
        free(buf);
        return JS_ThrowInternalError(ctx, "cairn.fs.listDir failed (%ld: %s)",
                                     (long)got, cairn_err_str(got));
    }
    JSValue ret = JS_NewStringLen(ctx, (const char *)buf, (size_t)got);
    free(buf);
    return ret;
}

static const JSCFunctionListEntry js_cairn_fs_funcs[] = {
    JS_CFUNC_DEF("read",     1, js_cairn_fs_read),
    JS_CFUNC_DEF("readText", 1, js_cairn_fs_read_text),
    JS_CFUNC_DEF("write",    2, js_cairn_fs_write),
    JS_CFUNC_DEF("stat",     1, js_cairn_fs_stat),
    JS_CFUNC_DEF("mkdir",    1, js_cairn_fs_mkdir),
    JS_CFUNC_DEF("remove",   1, js_cairn_fs_remove),
    JS_CFUNC_DEF("listDir",  1, js_cairn_fs_list_dir),
};

/* =========================================================================
 * cairn.sys.*
 * ========================================================================= */

static JSValue js_cairn_sys_mono_ns(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    return JS_NewBigUint64(ctx, cairn_clock_ns());
}

static JSValue js_cairn_sys_wall_secs(JSContext *ctx, JSValueConst this_val,
                                      int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    return JS_NewBigUint64(ctx, cairn_wall_clock_unix_secs());
}

static JSValue js_cairn_sys_args(JSContext *ctx, JSValueConst this_val,
                                 int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    JSValue arr = JS_NewArray(ctx);
    if (JS_IsException(arr)) {
        return arr;
    }
    for (int i = 0; i < s_qjs_argc; ++i) {
        const char *s = (s_qjs_argv[i] != NULL) ? s_qjs_argv[i] : "";
        JSValue elem = JS_NewString(ctx, s);
        if (JS_IsException(elem)) {
            JS_FreeValue(ctx, arr);
            return JS_EXCEPTION;
        }
        JS_SetPropertyUint32(ctx, arr, (uint32_t)i, elem);
    }
    return arr;
}

static JSValue js_cairn_sys_sleep_ms(JSContext *ctx, JSValueConst this_val,
                                     int argc, JSValueConst *argv) {
    (void)this_val;
    int64_t ms = 0;
    if (argc >= 1 && JS_ToInt64(ctx, &ms, argv[0]) < 0) {
        return JS_EXCEPTION;
    }
    if (ms > 0) {
        cairn_sleep_ms((uint64_t)ms);
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_sys_domain_id(JSContext *ctx, JSValueConst this_val,
                                      int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    return JS_NewUint32(ctx, cairn_domain_id());
}

static JSValue js_cairn_sys_env(JSContext *ctx, JSValueConst this_val,
                                int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "cairn.sys.env(key) requires 1 argument");
    }
    const char *key = JS_ToCString(ctx, argv[0]);
    if (key == NULL) return JS_EXCEPTION;
    char buf[1024];
    int64_t n = cairn_env_get_str(key, buf, sizeof(buf));
    JS_FreeCString(ctx, key);
    if (n < 0) {
        return JS_UNDEFINED;
    }
    return JS_NewStringLen(ctx, buf, (size_t)n);
}

static JSValue js_cairn_sys_set_env(JSContext *ctx, JSValueConst this_val,
                                    int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 2) {
        return JS_ThrowTypeError(ctx, "cairn.sys.setEnv(key, value) requires 2 arguments");
    }
    const char *key = JS_ToCString(ctx, argv[0]);
    if (key == NULL) return JS_EXCEPTION;
    if (JS_IsNull(argv[1]) || JS_IsUndefined(argv[1])) {
        (void)cairn_env_remove_str(key);
        JS_FreeCString(ctx, key);
        return JS_UNDEFINED;
    }
    const char *val = JS_ToCString(ctx, argv[1]);
    if (val == NULL) {
        JS_FreeCString(ctx, key);
        return JS_EXCEPTION;
    }
    int64_t rc = cairn_env_set_str(key, val);
    JS_FreeCString(ctx, val);
    JS_FreeCString(ctx, key);
    if (rc < 0) {
        return JS_ThrowInternalError(ctx, "cairn.sys.setEnv failed (%ld)", (long)rc);
    }
    return JS_UNDEFINED;
}

static JSValue js_cairn_sys_exit(JSContext *ctx, JSValueConst this_val,
                                 int argc, JSValueConst *argv) {
    (void)this_val;
    int32_t code = 0;
    if (argc >= 1 && JS_ToInt32(ctx, &code, argv[0]) < 0) {
        return JS_EXCEPTION;
    }
    (void)cairn_flush();
    cairn_app_exit((int)code);
}

static const JSCFunctionListEntry js_cairn_sys_funcs[] = {
    JS_CFUNC_DEF("monoNs",   0, js_cairn_sys_mono_ns),
    JS_CFUNC_DEF("wallSecs", 0, js_cairn_sys_wall_secs),
    JS_CFUNC_DEF("args",     0, js_cairn_sys_args),
    JS_CFUNC_DEF("sleepMs",  1, js_cairn_sys_sleep_ms),
    JS_CFUNC_DEF("domainId", 0, js_cairn_sys_domain_id),
    JS_CFUNC_DEF("env",      1, js_cairn_sys_env),
    JS_CFUNC_DEF("setEnv",   2, js_cairn_sys_set_env),
    JS_CFUNC_DEF("exit",     1, js_cairn_sys_exit),
};

/* =========================================================================
 * Object construction & ES module + global registration
 * ========================================================================= */

static JSValue create_cairn_namespace(JSContext *ctx,
                                      JSValue *out_store,
                                      JSValue *out_fs,
                                      JSValue *out_sys) {
    JSValue cairn_obj = JS_NewObject(ctx);
    JSValue store_obj = JS_NewObject(ctx);
    JSValue fs_obj    = JS_NewObject(ctx);
    JSValue sys_obj   = JS_NewObject(ctx);

    if (JS_IsException(cairn_obj) || JS_IsException(store_obj) ||
        JS_IsException(fs_obj) || JS_IsException(sys_obj)) {
        JS_FreeValue(ctx, cairn_obj);
        JS_FreeValue(ctx, store_obj);
        JS_FreeValue(ctx, fs_obj);
        JS_FreeValue(ctx, sys_obj);
        return JS_EXCEPTION;
    }

    JS_SetPropertyFunctionList(ctx, store_obj, js_cairn_store_funcs,
                               (int)(sizeof(js_cairn_store_funcs) / sizeof(js_cairn_store_funcs[0])));
    JS_SetPropertyFunctionList(ctx, fs_obj, js_cairn_fs_funcs,
                               (int)(sizeof(js_cairn_fs_funcs) / sizeof(js_cairn_fs_funcs[0])));
    JS_SetPropertyFunctionList(ctx, sys_obj, js_cairn_sys_funcs,
                               (int)(sizeof(js_cairn_sys_funcs) / sizeof(js_cairn_sys_funcs[0])));

    if (out_store != NULL) *out_store = JS_DupValue(ctx, store_obj);
    if (out_fs != NULL)    *out_fs    = JS_DupValue(ctx, fs_obj);
    if (out_sys != NULL)   *out_sys   = JS_DupValue(ctx, sys_obj);

    JS_SetPropertyStr(ctx, cairn_obj, "store", store_obj);
    JS_SetPropertyStr(ctx, cairn_obj, "fs", fs_obj);
    JS_SetPropertyStr(ctx, cairn_obj, "sys", sys_obj);
    return cairn_obj;
}

static int js_cairn_mod_init(JSContext *ctx, JSModuleDef *m) {
    JSValue store_obj = JS_UNDEFINED;
    JSValue fs_obj    = JS_UNDEFINED;
    JSValue sys_obj   = JS_UNDEFINED;
    JSValue cairn_obj = create_cairn_namespace(ctx, &store_obj, &fs_obj, &sys_obj);
    if (JS_IsException(cairn_obj)) {
        return -1;
    }
    JS_SetModuleExport(ctx, m, "store", store_obj);
    JS_SetModuleExport(ctx, m, "fs", fs_obj);
    JS_SetModuleExport(ctx, m, "sys", sys_obj);
    JS_SetModuleExport(ctx, m, "default", cairn_obj);
    return 0;
}

int cairn_qjs_register_cairn(JSContext *ctx) {
    /* 1. Register built-in ES module `import * as cairn from "cairn"` */
    JSModuleDef *m = JS_NewCModule(ctx, "cairn", js_cairn_mod_init);
    if (m == NULL) {
        return -1;
    }
    JS_AddModuleExport(ctx, m, "store");
    JS_AddModuleExport(ctx, m, "fs");
    JS_AddModuleExport(ctx, m, "sys");
    JS_AddModuleExport(ctx, m, "default");

    /* 2. Attach global `cairn`, `console`, and `print` */
    JSValue global = JS_GetGlobalObject(ctx);

    JSValue cairn_global = create_cairn_namespace(ctx, NULL, NULL, NULL);
    if (JS_IsException(cairn_global)) {
        JS_FreeValue(ctx, global);
        return -1;
    }
    JS_SetPropertyStr(ctx, global, "cairn", cairn_global);

    JSValue console_obj = JS_NewObject(ctx);
    if (JS_IsException(console_obj)) {
        JS_FreeValue(ctx, global);
        return -1;
    }
    JS_SetPropertyStr(ctx, console_obj, "log",   JS_NewCFunction(ctx, js_console_write, "log", 1));
    JS_SetPropertyStr(ctx, console_obj, "info",  JS_NewCFunction(ctx, js_console_write, "info", 1));
    JS_SetPropertyStr(ctx, console_obj, "warn",  JS_NewCFunction(ctx, js_console_write, "warn", 1));
    JS_SetPropertyStr(ctx, console_obj, "error", JS_NewCFunction(ctx, js_console_write, "error", 1));
    JS_SetPropertyStr(ctx, console_obj, "debug", JS_NewCFunction(ctx, js_console_write, "debug", 1));
    JS_SetPropertyStr(ctx, global, "console", console_obj);

    JS_SetPropertyStr(ctx, global, "print", JS_NewCFunction(ctx, js_console_write, "print", 1));

    JS_FreeValue(ctx, global);
    return 0;
}

/* =========================================================================
 * Custom ES Module Normalizer, Loader & Dynamic Import
 * ========================================================================= */

char *cairn_qjs_module_normalize(JSContext *ctx, const char *base_name,
                                 const char *name, void *opaque) {
    (void)opaque;
    if (strcmp(name, "cairn") == 0) {
        return js_strdup(ctx, "cairn");
    }
    /* Resolve relative specifiers against `/...` base paths */
    if (base_name != NULL && base_name[0] == '/' &&
        name[0] == '.' && (name[1] == '/' || (name[1] == '.' && name[2] == '/'))) {
        const char *slash = strrchr(base_name, '/');
        size_t dir_len = (slash != NULL) ? (size_t)(slash - base_name + 1) : 1U;
        const char *rel = (name[1] == '/') ? (name + 2) : name;
        size_t rel_len = strlen(rel);
        char *out = (char *)js_malloc(ctx, dir_len + rel_len + 1U);
        if (out == NULL) {
            return NULL;
        }
        memcpy(out, base_name, dir_len);
        memcpy(out + dir_len, rel, rel_len + 1U);
        return out;
    }
    return js_strdup(ctx, name);
}

JSModuleDef *cairn_qjs_module_loader(JSContext *ctx, const char *module_name,
                                     void *opaque) {
    (void)opaque;
    uint8_t *buf = NULL;
    size_t len = 0;
    int64_t rc = cairn_qjs_read_source(module_name, &buf, &len);
    if (rc < 0) {
        JS_ThrowReferenceError(ctx, "could not load module '%s' (%ld: %s)",
                               module_name, (long)rc, cairn_err_str(rc));
        return NULL;
    }

    JSValue func_val = JS_Eval(ctx, (const char *)buf, len, module_name,
                               JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    free(buf);
    if (JS_IsException(func_val)) {
        return NULL;
    }

    JSModuleDef *m = (JSModuleDef *)JS_VALUE_GET_PTR(func_val);
    JSValue meta = JS_GetImportMeta(ctx, m);
    if (!JS_IsException(meta)) {
        JS_DefinePropertyValueStr(ctx, meta, "url", JS_NewString(ctx, module_name),
                                  JS_PROP_C_W_E);
        JS_DefinePropertyValueStr(ctx, meta, "main", JS_NewBool(ctx, false),
                                  JS_PROP_C_W_E);
        JS_FreeValue(ctx, meta);
    }
    JS_FreeValue(ctx, func_val);
    return m;
}

void cairn_qjs_dynamic_import(JSContext *ctx, const char *basename,
                              const char *filename, JSValue token,
                              JSValueConst attributes, void *opaque) {
    (void)opaque;
    JSValue exception = JS_UNDEFINED;
    JSValue promise = JS_LoadModule(ctx, basename, filename, attributes);
    if (JS_IsException(promise)) {
        exception = JS_GetException(ctx);
    }
    if (JS_FinishDynamicImport(ctx, token, promise, exception) != 0) {
        cairn_qjs_dump_error(ctx);
    }
}

/* =========================================================================
 * Error Reporting & ES2023 Promise Microtask Job Draining
 * ========================================================================= */

void cairn_qjs_dump_val_error(JSContext *ctx, JSValueConst exc) {
    const char *msg = JS_ToCString(ctx, exc);
    if (msg != NULL) {
        cairn_qjs_write_str(msg);
        cairn_qjs_write_stdout("\n", 1);
        JS_FreeCString(ctx, msg);
    } else {
        cairn_qjs_write_str("[exception]\n");
    }

    if (JS_IsError(exc)) {
        JSValue stack = JS_GetPropertyStr(ctx, exc, "stack");
        if (!JS_IsUndefined(stack) && !JS_IsException(stack)) {
            const char *stack_str = JS_ToCString(ctx, stack);
            if (stack_str != NULL) {
                cairn_qjs_write_str(stack_str);
                size_t slen = strlen(stack_str);
                if (slen == 0 || stack_str[slen - 1] != '\n') {
                    cairn_qjs_write_stdout("\n", 1);
                }
                JS_FreeCString(ctx, stack_str);
            }
        }
        JS_FreeValue(ctx, stack);
    }
}

void cairn_qjs_dump_error(JSContext *ctx) {
    JSValue exc = JS_GetException(ctx);
    cairn_qjs_dump_val_error(ctx, exc);
    JS_FreeValue(ctx, exc);
}

int cairn_qjs_drain_jobs(JSRuntime *rt, JSContext *ctx) {
    (void)ctx;
    int rc = 0;
    for (;;) {
        JSContext *job_ctx = NULL;
        int err = JS_ExecutePendingJob(rt, &job_ctx);
        if (err == 0) {
            break;
        }
        if (err < 0) {
            cairn_qjs_dump_error(job_ctx);
            rc = -1;
        }
    }
    return rc;
}
