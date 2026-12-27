#ifndef CAIRN_QJS_H
#define CAIRN_QJS_H

#include <stddef.h>
#include <stdint.h>

#include "quickjs.h"

/* Cairn-backed stdout output (normalizes bare '\n' to "\r\n" and flushes). */
void cairn_qjs_write_stdout(const char *buf, size_t len);
void cairn_qjs_write_str(const char *s);

/* Usable size of a pointer returned by Cairn's malloc/calloc/realloc. */
size_t cairn_malloc_usable_size(const void *ptr);

/* Fill buffer with PRNG bytes seeded from Cairn monotonic clock & domain ID. */
int cairn_qjs_random_bytes(void *opaque, uint8_t *buf, size_t len);

/* Read script/module bytes from `/...` (cairn_fs_read) or cairn-store (cairn_store_get).
 * Allocates a NUL-terminated buffer via malloc(); caller must free(*out_buf).
 * Returns 0 on success or negative Cairn error code on failure. */
int64_t cairn_qjs_read_source(const char *path, uint8_t **out_buf, size_t *out_len);

/* Register CLI arguments exposed via `cairn.sys.args()`. */
void cairn_qjs_set_args(int argc, const char **argv);

/* Install `import * as cairn from "cairn"`, global `cairn`, `console`, and `print`. */
int cairn_qjs_register_cairn(JSContext *ctx);

/* Custom ES module normalizer & loader supporting "cairn", `/...` paths, and cairn-store. */
char *cairn_qjs_module_normalize(JSContext *ctx, const char *base_name,
                                 const char *name, void *opaque);
JSModuleDef *cairn_qjs_module_loader(JSContext *ctx, const char *module_name,
                                     void *opaque);
void cairn_qjs_dynamic_import(JSContext *ctx, const char *basename,
                              const char *filename, JSValue token,
                              JSValueConst attributes, void *opaque);

/* Print exception value (with stack trace if Error) to stdout. */
void cairn_qjs_dump_val_error(JSContext *ctx, JSValueConst exc);
void cairn_qjs_dump_error(JSContext *ctx);

/* Drain all pending ES2023 Promise/microtask jobs. Returns 0 on success, -1 on error. */
int cairn_qjs_drain_jobs(JSRuntime *rt, JSContext *ctx);

#endif /* CAIRN_QJS_H */
