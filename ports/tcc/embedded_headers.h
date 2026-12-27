#ifndef CAIRN_TCC_EMBEDDED_HEADERS_H
#define CAIRN_TCC_EMBEDDED_HEADERS_H

#include <stddef.h>

/*
 * Looks up an embedded virtual C header by relative name (e.g. "stdint.h",
 * "cairn_app.h"). Returns a pointer to NUL-terminated header source and writes
 * its byte length into *out_len (if non-NULL), or returns NULL if not found.
 */
const char *cairn_tcc_find_embedded_header(const char *rel_name, size_t *out_len);

#endif /* CAIRN_TCC_EMBEDDED_HEADERS_H */
