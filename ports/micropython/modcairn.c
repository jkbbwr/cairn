/*
 * Built-in Layer-0 Cairn-Native MicroPython module (`import cairn`).
 *
 * Exposes Cairn OS's capability-native object store (`cairn.store`),
 * filesystem (`cairn.fs`), networking (`cairn.net`), hardware system services
 * (`cairn.sys`), and child process spawning (`cairn.proc`) directly over
 * `include/cairn_app.h` (`sdk/cairn-c-rt`) with zero POSIX translation overhead.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "py/binary.h"
#include "py/mperrno.h"
#include "py/obj.h"
#include "py/objlist.h"
#include "py/objstr.h"
#include "py/objtuple.h"
#include "py/runtime.h"

#define CAIRN_PY_IO_INIT_CAP   (64U * 1024U)
#define CAIRN_PY_IO_MAX_CAP    (1024U * 1024U)
#define CAIRN_PY_HTTP_MAX_CAP  (256U * 1024U)
#define CAIRN_PY_PROC_OUT_CAP  (64U * 1024U)
#define CAIRN_PY_RANDOM_MAX    (65536U)
#define CAIRN_PY_TAGS_BUF_CAP  (1024U)
#define CAIRN_PY_ARGS_BUF_CAP  (4096U)

/* -------------------------------------------------------------------------
 * Shared helpers
 * ------------------------------------------------------------------------- */

static int cairn_err_to_mperrno(int64_t rc, int inval_as_enoent) {
    switch (rc) {
        case CAIRN_ERR_PERM:
            return MP_EACCES;
        case CAIRN_ERR_NOMEM:
            return MP_ENOMEM;
        case CAIRN_ERR_INVAL:
            return inval_as_enoent ? MP_ENOENT : MP_EINVAL;
        case CAIRN_ERR_AGAIN:
            return MP_EAGAIN;
        case CAIRN_ERR_BADCAP:
            return MP_EBADF;
        case CAIRN_ERR_NOSYS:
            return MP_EOPNOTSUPP;
        case CAIRN_ERR_BUSY:
            return MP_EBUSY;
        case CAIRN_ERR_TIMEOUT:
            return MP_ETIMEDOUT;
        case CAIRN_ERR_OVERFLOW:
            return MP_ENOBUFS;
        default:
            return MP_EIO;
    }
}

static NORETURN void cairn_raise_err(int64_t rc, int inval_as_enoent) {
    mp_raise_OSError(cairn_err_to_mperrno(rc, inval_as_enoent));
}

static void csv_append_raw(char *buf, size_t cap, size_t *pos, const char *s, size_t len) {
    if (*pos + len + 1U > cap) {
        mp_raise_ValueError(MP_ERROR_TEXT("tags string too long"));
    }
    if (len > 0) {
        memcpy(buf + *pos, s, len);
        *pos += len;
    }
    buf[*pos] = '\0';
}

static void csv_append_token(char *buf, size_t cap, size_t *pos, const char *tok, size_t len) {
    if (len == 0) {
        return;
    }
    if (*pos > 0) {
        csv_append_raw(buf, cap, pos, ",", 1U);
    }
    csv_append_raw(buf, cap, pos, tok, len);
}

static void csv_append_kv(
    char *buf,
    size_t cap,
    size_t *pos,
    const char *k,
    size_t klen,
    const char *v,
    size_t vlen) {
    if (klen == 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("empty tag key"));
    }
    if (*pos > 0) {
        csv_append_raw(buf, cap, pos, ",", 1U);
    }
    csv_append_raw(buf, cap, pos, k, klen);
    csv_append_raw(buf, cap, pos, ":", 1U);
    csv_append_raw(buf, cap, pos, v, vlen);
}

static void csv_append_tags_obj(char *buf, size_t cap, size_t *pos, mp_obj_t obj) {
    if (obj == mp_const_none) {
        return;
    }
    if (mp_obj_is_str(obj)) {
        size_t len = 0;
        const char *s = mp_obj_str_get_data(obj, &len);
        csv_append_token(buf, cap, pos, s, len);
        return;
    }
    if (mp_obj_is_type(obj, &mp_type_dict)) {
        mp_map_t *map = mp_obj_dict_get_map(obj);
        for (size_t i = 0; i < map->alloc; ++i) {
            if (mp_map_slot_is_filled(map, i)) {
                size_t klen = 0, vlen = 0;
                const char *k = mp_obj_str_get_data(map->table[i].key, &klen);
                const char *v = mp_obj_str_get_data(map->table[i].value, &vlen);
                csv_append_kv(buf, cap, pos, k, klen, v, vlen);
            }
        }
        return;
    }
    mp_obj_iter_buf_t iter_buf;
    mp_obj_t iter = mp_getiter(obj, &iter_buf);
    mp_obj_t item;
    while ((item = mp_iternext(iter)) != MP_OBJ_STOP_ITERATION) {
        size_t len = 0;
        const char *s = mp_obj_str_get_data(item, &len);
        csv_append_token(buf, cap, pos, s, len);
    }
}

static uint64_t parse_u64_slice(const char *s, size_t len) {
    uint64_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] >= '0' && s[i] <= '9') {
            acc = acc * 10ULL + (uint64_t)(s[i] - '0');
        }
    }
    return acc;
}

static void format_ip4_str(const uint8_t ip4[4], char out[20]) {
    (void)snprintf(out, 20U, "%u.%u.%u.%u",
        (unsigned)ip4[0], (unsigned)ip4[1], (unsigned)ip4[2], (unsigned)ip4[3]);
}

/* =========================================================================
 * 1. cairn.store
 * ========================================================================= */

static mp_obj_t cairn_store_py_put(size_t n_args, const mp_obj_t *pos_args, mp_map_t *kw_args) {
    enum { ARG_name, ARG_data, ARG_kind, ARG_space, ARG_tags };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_name,  MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_data,  MP_ARG_REQUIRED | MP_ARG_OBJ, { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_kind,  MP_ARG_KW_ONLY  | MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_space, MP_ARG_KW_ONLY  | MP_ARG_OBJ, { .u_obj = mp_const_none } },
        { MP_QSTR_tags,  MP_ARG_KW_ONLY  | MP_ARG_OBJ, { .u_obj = mp_const_none } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args);

    const char *name = mp_obj_str_get_str(args[ARG_name].u_obj);
    mp_buffer_info_t data_buf;
    mp_get_buffer_raise(args[ARG_data].u_obj, &data_buf, MP_BUFFER_READ);

    char tags_buf[CAIRN_PY_TAGS_BUF_CAP];
    size_t tags_pos = 0;
    tags_buf[0] = '\0';

    if (args[ARG_kind].u_obj != mp_const_none) {
        size_t len = 0;
        const char *s = mp_obj_str_get_data(args[ARG_kind].u_obj, &len);
        csv_append_kv(tags_buf, sizeof(tags_buf), &tags_pos, "kind", 4U, s, len);
    }
    if (args[ARG_space].u_obj != mp_const_none) {
        size_t len = 0;
        const char *s = mp_obj_str_get_data(args[ARG_space].u_obj, &len);
        csv_append_kv(tags_buf, sizeof(tags_buf), &tags_pos, "space", 5U, s, len);
    }
    if (args[ARG_tags].u_obj != mp_const_none) {
        csv_append_tags_obj(tags_buf, sizeof(tags_buf), &tags_pos, args[ARG_tags].u_obj);
    }

    int64_t rc;
    if (tags_pos > 0) {
        rc = cairn_store_put_tagged(name, (const uint8_t *)data_buf.buf, data_buf.len, tags_buf);
    } else {
        rc = cairn_store_put(name, (const uint8_t *)data_buf.buf, data_buf.len);
    }
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_KW(cairn_store_py_put_obj, 2, cairn_store_py_put);

static mp_obj_t cairn_bytes_and_free(uint8_t *buf, size_t cap, size_t len) {
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        mp_obj_t res = mp_obj_new_bytes(buf, len);
        nlr_pop();
        cairn_free(buf, cap, 16U);
        return res;
    } else {
        cairn_free(buf, cap, 16U);
        nlr_jump(nlr.ret_val);
    }
}

static mp_obj_t cairn_store_py_get(mp_obj_t name_obj) {
    const char *name = mp_obj_str_get_str(name_obj);
    size_t cap = CAIRN_PY_IO_INIT_CAP;

    for (;;) {
        uint8_t *buf = cairn_alloc(cap, 16U);
        if (buf == NULL) {
            mp_raise_OSError(MP_ENOMEM);
        }
        int64_t n = cairn_store_get(name, buf, cap);
        if (n < 0) {
            cairn_free(buf, cap, 16U);
            cairn_raise_err(n, 1);
        }
        if ((size_t)n < cap || cap >= CAIRN_PY_IO_MAX_CAP) {
            return cairn_bytes_and_free(buf, cap, (size_t)n);
        }
        cairn_free(buf, cap, 16U);
        cap *= 2U;
        if (cap > CAIRN_PY_IO_MAX_CAP) {
            cap = CAIRN_PY_IO_MAX_CAP;
        }
    }
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_store_py_get_obj, cairn_store_py_get);

static mp_obj_t parse_tags_dict(const char *s, size_t len) {
    mp_obj_t d = mp_obj_new_dict(0);
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && s[i] != ',') {
            ++i;
        }
        size_t tok_len = i - start;
        if (tok_len > 0) {
            const char *tok = s + start;
            const char *eq = (const char *)memchr(tok, '=', tok_len);
            if (eq != NULL) {
                size_t klen = (size_t)(eq - tok);
                size_t vlen = tok_len - klen - 1U;
                mp_obj_dict_store(d,
                    mp_obj_new_str(tok, klen),
                    mp_obj_new_str(eq + 1, vlen));
            }
        }
        if (i < len && s[i] == ',') {
            ++i;
        }
    }
    return d;
}

static mp_obj_t cairn_store_py_find(size_t n_args, const mp_obj_t *pos_args, mp_map_t *kw_args) {
    char tags_buf[CAIRN_PY_TAGS_BUF_CAP];
    size_t tags_pos = 0;
    tags_buf[0] = '\0';

    for (size_t i = 0; i < n_args; ++i) {
        csv_append_tags_obj(tags_buf, sizeof(tags_buf), &tags_pos, pos_args[i]);
    }
    if (kw_args != NULL) {
        for (size_t i = 0; i < kw_args->alloc; ++i) {
            if (mp_map_slot_is_filled(kw_args, i)) {
                size_t klen = 0, vlen = 0;
                const char *k = mp_obj_str_get_data(kw_args->table[i].key, &klen);
                const char *v = mp_obj_str_get_data(kw_args->table[i].value, &vlen);
                csv_append_kv(tags_buf, sizeof(tags_buf), &tags_pos, k, klen, v, vlen);
            }
        }
    }

    const char *filter = (tags_pos > 0) ? tags_buf : NULL;
    int64_t needed = cairn_store_find(filter, NULL, 0U);
    if (needed < 0) {
        cairn_raise_err(needed, 0);
    }

    mp_obj_t list = mp_obj_new_list(0, NULL);
    if (needed == 0) {
        return list;
    }

    size_t cap = (size_t)needed + 64U;
    uint8_t *raw = cairn_alloc(cap, 16U);
    if (raw == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }
    int64_t got = cairn_store_find(filter, raw, cap);
    if (got < 0) {
        cairn_free(raw, cap, 16U);
        cairn_raise_err(got, 0);
    }

    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        const char *p = (const char *)raw;
        size_t total = (size_t)got;
        size_t pos = 0;
        while (pos < total) {
            size_t line_start = pos;
            while (pos < total && p[pos] != '\n') {
                ++pos;
            }
            size_t line_len = pos - line_start;
            if (pos < total && p[pos] == '\n') {
                ++pos;
            }
            if (line_len == 0) {
                continue;
            }

            /* Format: "<id>\t<name>\t<size>\t<0|1>\t<k1=v1,k2=v2>" */
            const char *line = p + line_start;
            const char *fields[5];
            size_t flens[5];
            size_t fi = 0;
            size_t fstart = 0;
            for (size_t j = 0; j <= line_len && fi < 5; ++j) {
                if (j == line_len || line[j] == '\t') {
                    fields[fi] = line + fstart;
                    flens[fi] = j - fstart;
                    ++fi;
                    fstart = j + 1U;
                }
            }
            if (fi < 4) {
                continue;
            }

            mp_obj_t rec = mp_obj_new_dict(5);
            mp_obj_dict_store(rec, MP_OBJ_NEW_QSTR(MP_QSTR_id),
                mp_obj_new_int_from_ull(parse_u64_slice(fields[0], flens[0])));
            mp_obj_dict_store(rec, MP_OBJ_NEW_QSTR(MP_QSTR_name),
                mp_obj_new_str(fields[1], flens[1]));
            mp_obj_dict_store(rec, MP_OBJ_NEW_QSTR(MP_QSTR_size),
                mp_obj_new_int_from_ull(parse_u64_slice(fields[2], flens[2])));
            bool sealed = (flens[3] > 0 && fields[3][0] == '1');
            mp_obj_dict_store(rec, MP_OBJ_NEW_QSTR(MP_QSTR_sealed), mp_obj_new_bool(sealed));
            mp_obj_t tags_dict = (fi >= 5) ? parse_tags_dict(fields[4], flens[4]) : mp_obj_new_dict(0);
            mp_obj_dict_store(rec, MP_OBJ_NEW_QSTR(MP_QSTR_tags), tags_dict);
            mp_obj_list_append(list, rec);
        }
        nlr_pop();
        cairn_free(raw, cap, 16U);
    } else {
        cairn_free(raw, cap, 16U);
        nlr_jump(nlr.ret_val);
    }
    return list;
}
static MP_DEFINE_CONST_FUN_OBJ_KW(cairn_store_py_find_obj, 0, cairn_store_py_find);

static mp_obj_t cairn_store_py_seal(mp_obj_t name_obj) {
    size_t len = 0;
    const char *name = mp_obj_str_get_data(name_obj, &len);
    int64_t rc = cairn_store_seal(name, len);
    if (rc < 0) {
        cairn_raise_err(rc, 1);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_store_py_seal_obj, cairn_store_py_seal);

static mp_obj_t cairn_store_py_delete(mp_obj_t name_obj) {
    size_t len = 0;
    const char *name = mp_obj_str_get_data(name_obj, &len);
    int64_t rc = cairn_store_delete(name, len);
    if (rc < 0) {
        cairn_raise_err(rc, 1);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_store_py_delete_obj, cairn_store_py_delete);

static mp_obj_t cairn_store_py_snapshot(mp_obj_t name_obj) {
    const char *name = mp_obj_str_get_str(name_obj);
    int64_t rc = cairn_store_snapshot(name);
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    return mp_obj_new_int_from_ull((uint64_t)rc);
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_store_py_snapshot_obj, cairn_store_py_snapshot);

static mp_obj_t cairn_store_py_rollback(mp_obj_t label_obj) {
    size_t len = 0;
    const char *label = mp_obj_str_get_data(label_obj, &len);
    int64_t rc = cairn_store_rollback(label, len);
    if (rc < 0) {
        cairn_raise_err(rc, 1);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_store_py_rollback_obj, cairn_store_py_rollback);

static mp_obj_t cairn_store_py_tag(size_t n_args, const mp_obj_t *args) {
    size_t nlen = 0, klen = 0, vlen = 0;
    const char *name = mp_obj_str_get_data(args[0], &nlen);
    const char *key = mp_obj_str_get_data(args[1], &klen);
    const char *val = NULL;
    if (n_args >= 3 && args[2] != mp_const_none) {
        val = mp_obj_str_get_data(args[2], &vlen);
    }
    int64_t rc = cairn_store_tag(name, nlen, key, klen, val, vlen);
    if (rc < 0) {
        cairn_raise_err(rc, 1);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(cairn_store_py_tag_obj, 2, 3, cairn_store_py_tag);

static const mp_rom_map_elem_t cairn_store_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_store) },
    { MP_ROM_QSTR(MP_QSTR_put),      MP_ROM_PTR(&cairn_store_py_put_obj) },
    { MP_ROM_QSTR(MP_QSTR_get),      MP_ROM_PTR(&cairn_store_py_get_obj) },
    { MP_ROM_QSTR(MP_QSTR_find),     MP_ROM_PTR(&cairn_store_py_find_obj) },
    { MP_ROM_QSTR(MP_QSTR_seal),     MP_ROM_PTR(&cairn_store_py_seal_obj) },
    { MP_ROM_QSTR(MP_QSTR_delete),   MP_ROM_PTR(&cairn_store_py_delete_obj) },
    { MP_ROM_QSTR(MP_QSTR_snapshot), MP_ROM_PTR(&cairn_store_py_snapshot_obj) },
    { MP_ROM_QSTR(MP_QSTR_rollback), MP_ROM_PTR(&cairn_store_py_rollback_obj) },
    { MP_ROM_QSTR(MP_QSTR_tag),      MP_ROM_PTR(&cairn_store_py_tag_obj) },
};
static MP_DEFINE_CONST_DICT(cairn_store_globals, cairn_store_globals_table);

static const mp_obj_module_t cairn_store_module = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&cairn_store_globals,
};

/* =========================================================================
 * 2. cairn.fs
 * ========================================================================= */

static mp_obj_t cairn_fs_py_read(mp_obj_t path_obj) {
    const char *path = mp_obj_str_get_str(path_obj);
    size_t cap = CAIRN_PY_IO_INIT_CAP;

    for (;;) {
        uint8_t *buf = cairn_alloc(cap, 16U);
        if (buf == NULL) {
            mp_raise_OSError(MP_ENOMEM);
        }
        int64_t n = cairn_fs_read(path, buf, cap);
        if (n < 0) {
            cairn_free(buf, cap, 16U);
            cairn_raise_err(n, 1);
        }
        if ((size_t)n < cap || cap >= CAIRN_PY_IO_MAX_CAP) {
            return cairn_bytes_and_free(buf, cap, (size_t)n);
        }
        cairn_free(buf, cap, 16U);
        cap *= 2U;
        if (cap > CAIRN_PY_IO_MAX_CAP) {
            cap = CAIRN_PY_IO_MAX_CAP;
        }
    }
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_fs_py_read_obj, cairn_fs_py_read);

static mp_obj_t cairn_fs_py_write(mp_obj_t path_obj, mp_obj_t data_obj) {
    const char *path = mp_obj_str_get_str(path_obj);
    mp_buffer_info_t data_buf;
    mp_get_buffer_raise(data_obj, &data_buf, MP_BUFFER_READ);
    int64_t rc = cairn_fs_write(path, (const uint8_t *)data_buf.buf, data_buf.len);
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(cairn_fs_py_write_obj, cairn_fs_py_write);

static mp_obj_t cairn_fs_py_ls(size_t n_args, const mp_obj_t *args) {
    const char *path = (n_args >= 1) ? mp_obj_str_get_str(args[0]) : "/";
    int64_t needed = cairn_fs_list(path, NULL, 0U);
    if (needed < 0) {
        cairn_raise_err(needed, 1);
    }

    mp_obj_t list = mp_obj_new_list(0, NULL);
    if (needed == 0) {
        return list;
    }

    size_t cap = (size_t)needed + 64U;
    uint8_t *raw = cairn_alloc(cap, 16U);
    if (raw == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }
    int64_t got = cairn_fs_list(path, raw, cap);
    if (got < 0) {
        cairn_free(raw, cap, 16U);
        cairn_raise_err(got, 1);
    }

    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        const char *p = (const char *)raw;
        size_t total = (size_t)got;
        size_t pos = 0;
        while (pos < total) {
            size_t line_start = pos;
            while (pos < total && p[pos] != '\n') {
                ++pos;
            }
            size_t line_len = pos - line_start;
            if (pos < total && p[pos] == '\n') {
                ++pos;
            }
            if (line_len == 0) {
                continue;
            }
            const char *line = p + line_start;
            const char *tab = (const char *)memchr(line, '\t', line_len);
            size_t name_len = (tab != NULL) ? (size_t)(tab - line) : line_len;
            if (name_len > 0) {
                mp_obj_list_append(list, mp_obj_new_str(line, name_len));
            }
        }
        nlr_pop();
        cairn_free(raw, cap, 16U);
    } else {
        cairn_free(raw, cap, 16U);
        nlr_jump(nlr.ret_val);
    }
    return list;
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(cairn_fs_py_ls_obj, 0, 1, cairn_fs_py_ls);

static mp_obj_t cairn_fs_py_mkdir(mp_obj_t path_obj) {
    size_t len = 0;
    const char *path = mp_obj_str_get_data(path_obj, &len);
    int64_t rc = cairn_fs_mkdir(path, len);
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_fs_py_mkdir_obj, cairn_fs_py_mkdir);

static mp_obj_t cairn_fs_py_rm(mp_obj_t path_obj) {
    size_t len = 0;
    const char *path = mp_obj_str_get_data(path_obj, &len);
    int64_t rc = cairn_fs_remove(path, len);
    if (rc < 0) {
        cairn_raise_err(rc, 1);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_fs_py_rm_obj, cairn_fs_py_rm);

static mp_obj_t cairn_fs_py_stat(mp_obj_t path_obj) {
    size_t len = 0;
    const char *path = mp_obj_str_get_data(path_obj, &len);
    uint8_t is_dir = 0;
    uint64_t size = 0;
    int64_t rc = cairn_fs_stat(path, len, &is_dir, &size);
    if (rc < 0) {
        cairn_raise_err(rc, 1);
    }
    mp_obj_t d = mp_obj_new_dict(2);
    mp_obj_dict_store(d, MP_OBJ_NEW_QSTR(MP_QSTR_is_dir), mp_obj_new_bool(is_dir != 0));
    mp_obj_dict_store(d, MP_OBJ_NEW_QSTR(MP_QSTR_size), mp_obj_new_int_from_ull(size));
    return d;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_fs_py_stat_obj, cairn_fs_py_stat);

static const mp_rom_map_elem_t cairn_fs_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_fs) },
    { MP_ROM_QSTR(MP_QSTR_read),     MP_ROM_PTR(&cairn_fs_py_read_obj) },
    { MP_ROM_QSTR(MP_QSTR_write),    MP_ROM_PTR(&cairn_fs_py_write_obj) },
    { MP_ROM_QSTR(MP_QSTR_ls),       MP_ROM_PTR(&cairn_fs_py_ls_obj) },
    { MP_ROM_QSTR(MP_QSTR_mkdir),    MP_ROM_PTR(&cairn_fs_py_mkdir_obj) },
    { MP_ROM_QSTR(MP_QSTR_rm),       MP_ROM_PTR(&cairn_fs_py_rm_obj) },
    { MP_ROM_QSTR(MP_QSTR_stat),     MP_ROM_PTR(&cairn_fs_py_stat_obj) },
};
static MP_DEFINE_CONST_DICT(cairn_fs_globals, cairn_fs_globals_table);

static const mp_obj_module_t cairn_fs_module = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&cairn_fs_globals,
};

/* =========================================================================
 * 3. cairn.net (http_get, resolve, TcpStream, TcpListener)
 * ========================================================================= */

static mp_obj_t cairn_net_py_http_get(size_t n_args, const mp_obj_t *pos_args, mp_map_t *kw_args) {
    enum { ARG_url, ARG_insecure };
    static const mp_arg_t allowed_args[] = {
        { MP_QSTR_url,      MP_ARG_REQUIRED | MP_ARG_OBJ,  { .u_obj = MP_OBJ_NULL } },
        { MP_QSTR_insecure,                   MP_ARG_BOOL, { .u_bool = false } },
    };
    mp_arg_val_t args[MP_ARRAY_SIZE(allowed_args)];
    mp_arg_parse_all(n_args, pos_args, kw_args, MP_ARRAY_SIZE(allowed_args), allowed_args, args);

    const char *url = mp_obj_str_get_str(args[ARG_url].u_obj);
    uint32_t insecure = args[ARG_insecure].u_bool ? 1U : 0U;

    uint8_t *buf = cairn_alloc(CAIRN_PY_HTTP_MAX_CAP, 16U);
    if (buf == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }
    int64_t n = cairn_net_http_get(url, insecure, buf, CAIRN_PY_HTTP_MAX_CAP);
    if (n < 0) {
        cairn_free(buf, CAIRN_PY_HTTP_MAX_CAP, 16U);
        cairn_raise_err(n, 0);
    }
    return cairn_bytes_and_free(buf, CAIRN_PY_HTTP_MAX_CAP, (size_t)n);
}
static MP_DEFINE_CONST_FUN_OBJ_KW(cairn_net_py_http_get_obj, 1, cairn_net_py_http_get);

static mp_obj_t cairn_net_py_resolve(mp_obj_t host_obj) {
    size_t len = 0;
    const char *host = mp_obj_str_get_data(host_obj, &len);
    uint8_t ip4[4] = { 0, 0, 0, 0 };
    int64_t rc = cairn_net_resolve(host, len, ip4);
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    char out[20];
    format_ip4_str(ip4, out);
    return mp_obj_new_str(out, strlen(out));
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_net_py_resolve_obj, cairn_net_py_resolve);

/* --- TcpStream --- */

typedef struct _cairn_tcp_stream_obj_t {
    mp_obj_base_t base;
    uint32_t conn_id;
    bool closed;
} cairn_tcp_stream_obj_t;

static const mp_obj_type_t cairn_tcp_stream_type;

static mp_obj_t cairn_tcp_stream_new_from_id(uint32_t conn_id) {
    cairn_tcp_stream_obj_t *self = mp_obj_malloc_with_finaliser(
        cairn_tcp_stream_obj_t, &cairn_tcp_stream_type);
    self->conn_id = conn_id;
    self->closed = false;
    return MP_OBJ_FROM_PTR(self);
}

static mp_obj_t cairn_tcp_stream_connect_impl(mp_obj_t host_obj, mp_obj_t port_obj) {
    size_t hlen = 0;
    const char *host = mp_obj_str_get_data(host_obj, &hlen);
    mp_int_t port = mp_obj_get_int(port_obj);
    if (port < 0 || port > 65535) {
        mp_raise_ValueError(MP_ERROR_TEXT("port out of range"));
    }
    uint8_t ip4[4] = { 0, 0, 0, 0 };
    int64_t rrc = cairn_net_resolve(host, hlen, ip4);
    if (rrc < 0) {
        cairn_raise_err(rrc, 0);
    }
    int64_t cid = cairn_tcp_connect(ip4, (uint16_t)port);
    if (cid < 0) {
        cairn_raise_err(cid, 0);
    }
    return cairn_tcp_stream_new_from_id((uint32_t)cid);
}

static mp_obj_t cairn_tcp_stream_make_new(
    const mp_obj_type_t *type,
    size_t n_args,
    size_t n_kw,
    const mp_obj_t *args) {
    (void)type;
    mp_arg_check_num(n_args, n_kw, 2, 2, false);
    return cairn_tcp_stream_connect_impl(args[0], args[1]);
}

static mp_obj_t cairn_tcp_stream_connect(mp_obj_t host_obj, mp_obj_t port_obj) {
    return cairn_tcp_stream_connect_impl(host_obj, port_obj);
}
static MP_DEFINE_CONST_FUN_OBJ_2(cairn_tcp_stream_connect_fun_obj, cairn_tcp_stream_connect);
static MP_DEFINE_CONST_STATICMETHOD_OBJ(
    cairn_tcp_stream_connect_obj, MP_ROM_PTR(&cairn_tcp_stream_connect_fun_obj));

static mp_obj_t cairn_tcp_stream_send(mp_obj_t self_in, mp_obj_t data_obj) {
    cairn_tcp_stream_obj_t *self = MP_OBJ_TO_PTR(self_in);
    if (self->closed) {
        mp_raise_OSError(MP_EBADF);
    }
    mp_buffer_info_t buf;
    mp_get_buffer_raise(data_obj, &buf, MP_BUFFER_READ);
    int64_t n = cairn_tcp_write(self->conn_id, (const uint8_t *)buf.buf, buf.len);
    if (n < 0) {
        cairn_raise_err(n, 0);
    }
    return mp_obj_new_int_from_ull((uint64_t)n);
}
static MP_DEFINE_CONST_FUN_OBJ_2(cairn_tcp_stream_send_obj, cairn_tcp_stream_send);

static mp_obj_t cairn_tcp_stream_recv(size_t n_args, const mp_obj_t *args) {
    cairn_tcp_stream_obj_t *self = MP_OBJ_TO_PTR(args[0]);
    if (self->closed) {
        return mp_const_empty_bytes;
    }
    mp_int_t want = (n_args >= 2) ? mp_obj_get_int(args[1]) : 4096;
    if (want <= 0) {
        return mp_const_empty_bytes;
    }
    if (want > (mp_int_t)CAIRN_PY_IO_INIT_CAP) {
        want = (mp_int_t)CAIRN_PY_IO_INIT_CAP;
    }
    uint8_t *buf = cairn_alloc((size_t)want, 16U);
    if (buf == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }
    int64_t n = cairn_tcp_read(self->conn_id, buf, (size_t)want);
    if (n < 0) {
        cairn_free(buf, (size_t)want, 16U);
        cairn_raise_err(n, 0);
    }
    return cairn_bytes_and_free(buf, (size_t)want, (size_t)n);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(cairn_tcp_stream_recv_obj, 1, 2, cairn_tcp_stream_recv);

static mp_obj_t cairn_tcp_stream_close(mp_obj_t self_in) {
    cairn_tcp_stream_obj_t *self = MP_OBJ_TO_PTR(self_in);
    if (!self->closed) {
        self->closed = true;
        (void)cairn_tcp_close(self->conn_id);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_tcp_stream_close_obj, cairn_tcp_stream_close);

static mp_obj_t cairn_tcp_stream_enter(mp_obj_t self_in) {
    return self_in;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_tcp_stream_enter_obj, cairn_tcp_stream_enter);

static mp_obj_t cairn_tcp_stream_exit(size_t n_args, const mp_obj_t *args) {
    (void)n_args;
    return cairn_tcp_stream_close(args[0]);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(cairn_tcp_stream_exit_obj, 4, 4, cairn_tcp_stream_exit);

static void cairn_tcp_stream_print(
    const mp_print_t *print,
    mp_obj_t self_in,
    mp_print_kind_t kind) {
    (void)kind;
    cairn_tcp_stream_obj_t *self = MP_OBJ_TO_PTR(self_in);
    mp_printf(print, "<TcpStream conn_id=%u closed=%d>",
        (unsigned)self->conn_id, self->closed ? 1 : 0);
}

static const mp_rom_map_elem_t cairn_tcp_stream_locals_table[] = {
    { MP_ROM_QSTR(MP_QSTR_connect),   MP_ROM_PTR(&cairn_tcp_stream_connect_obj) },
    { MP_ROM_QSTR(MP_QSTR_send),      MP_ROM_PTR(&cairn_tcp_stream_send_obj) },
    { MP_ROM_QSTR(MP_QSTR_recv),      MP_ROM_PTR(&cairn_tcp_stream_recv_obj) },
    { MP_ROM_QSTR(MP_QSTR_close),     MP_ROM_PTR(&cairn_tcp_stream_close_obj) },
    { MP_ROM_QSTR(MP_QSTR___del__),   MP_ROM_PTR(&cairn_tcp_stream_close_obj) },
    { MP_ROM_QSTR(MP_QSTR___enter__), MP_ROM_PTR(&cairn_tcp_stream_enter_obj) },
    { MP_ROM_QSTR(MP_QSTR___exit__),  MP_ROM_PTR(&cairn_tcp_stream_exit_obj) },
};
static MP_DEFINE_CONST_DICT(cairn_tcp_stream_locals_dict, cairn_tcp_stream_locals_table);

static MP_DEFINE_CONST_OBJ_TYPE(
    cairn_tcp_stream_type,
    MP_QSTR_TcpStream,
    MP_TYPE_FLAG_NONE,
    make_new, cairn_tcp_stream_make_new,
    print, cairn_tcp_stream_print,
    locals_dict, &cairn_tcp_stream_locals_dict
);

/* --- TcpListener --- */

typedef struct _cairn_tcp_listener_obj_t {
    mp_obj_base_t base;
    uint16_t port;
    bool closed;
} cairn_tcp_listener_obj_t;

static const mp_obj_type_t cairn_tcp_listener_type;

static mp_obj_t cairn_tcp_listener_bind_impl(mp_obj_t port_obj) {
    mp_int_t port = mp_obj_get_int(port_obj);
    if (port < 1 || port > 65535) {
        mp_raise_ValueError(MP_ERROR_TEXT("port out of range"));
    }
    int64_t rc = cairn_tcp_listen((uint16_t)port);
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    cairn_tcp_listener_obj_t *self = mp_obj_malloc(
        cairn_tcp_listener_obj_t, &cairn_tcp_listener_type);
    self->port = (uint16_t)port;
    self->closed = false;
    return MP_OBJ_FROM_PTR(self);
}

static mp_obj_t cairn_tcp_listener_make_new(
    const mp_obj_type_t *type,
    size_t n_args,
    size_t n_kw,
    const mp_obj_t *args) {
    (void)type;
    mp_arg_check_num(n_args, n_kw, 1, 1, false);
    return cairn_tcp_listener_bind_impl(args[0]);
}

static mp_obj_t cairn_tcp_listener_bind(mp_obj_t port_obj) {
    return cairn_tcp_listener_bind_impl(port_obj);
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_tcp_listener_bind_fun_obj, cairn_tcp_listener_bind);
static MP_DEFINE_CONST_STATICMETHOD_OBJ(
    cairn_tcp_listener_bind_obj, MP_ROM_PTR(&cairn_tcp_listener_bind_fun_obj));

static mp_obj_t cairn_tcp_listener_accept(size_t n_args, const mp_obj_t *args) {
    cairn_tcp_listener_obj_t *self = MP_OBJ_TO_PTR(args[0]);
    if (self->closed) {
        mp_raise_OSError(MP_EBADF);
    }
    uint32_t max_polls = 50000U;
    if (n_args >= 2) {
        mp_int_t p = mp_obj_get_int(args[1]);
        max_polls = (p > 0) ? (uint32_t)p : 1U;
    }
    uint8_t peer_ip[4] = { 0, 0, 0, 0 };
    uint16_t peer_port = 0;
    int64_t cid = cairn_tcp_accept(self->port, max_polls, peer_ip, &peer_port);
    if (cid < 0) {
        cairn_raise_err(cid, 0);
    }
    char ip_str[20];
    format_ip4_str(peer_ip, ip_str);
    mp_obj_t addr_items[2] = {
        mp_obj_new_str(ip_str, strlen(ip_str)),
        mp_obj_new_int(peer_port),
    };
    mp_obj_t pair[2] = {
        cairn_tcp_stream_new_from_id((uint32_t)cid),
        mp_obj_new_tuple(2, addr_items),
    };
    return mp_obj_new_tuple(2, pair);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(
    cairn_tcp_listener_accept_obj, 1, 2, cairn_tcp_listener_accept);

static mp_obj_t cairn_tcp_listener_close(mp_obj_t self_in) {
    cairn_tcp_listener_obj_t *self = MP_OBJ_TO_PTR(self_in);
    self->closed = true;
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_tcp_listener_close_obj, cairn_tcp_listener_close);

static mp_obj_t cairn_tcp_listener_enter(mp_obj_t self_in) {
    return self_in;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_tcp_listener_enter_obj, cairn_tcp_listener_enter);

static mp_obj_t cairn_tcp_listener_exit(size_t n_args, const mp_obj_t *args) {
    (void)n_args;
    return cairn_tcp_listener_close(args[0]);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(
    cairn_tcp_listener_exit_obj, 4, 4, cairn_tcp_listener_exit);

static void cairn_tcp_listener_print(
    const mp_print_t *print,
    mp_obj_t self_in,
    mp_print_kind_t kind) {
    (void)kind;
    cairn_tcp_listener_obj_t *self = MP_OBJ_TO_PTR(self_in);
    mp_printf(print, "<TcpListener port=%u closed=%d>",
        (unsigned)self->port, self->closed ? 1 : 0);
}

static const mp_rom_map_elem_t cairn_tcp_listener_locals_table[] = {
    { MP_ROM_QSTR(MP_QSTR_bind),      MP_ROM_PTR(&cairn_tcp_listener_bind_obj) },
    { MP_ROM_QSTR(MP_QSTR_accept),    MP_ROM_PTR(&cairn_tcp_listener_accept_obj) },
    { MP_ROM_QSTR(MP_QSTR_close),     MP_ROM_PTR(&cairn_tcp_listener_close_obj) },
    { MP_ROM_QSTR(MP_QSTR___enter__), MP_ROM_PTR(&cairn_tcp_listener_enter_obj) },
    { MP_ROM_QSTR(MP_QSTR___exit__),  MP_ROM_PTR(&cairn_tcp_listener_exit_obj) },
};
static MP_DEFINE_CONST_DICT(cairn_tcp_listener_locals_dict, cairn_tcp_listener_locals_table);

static MP_DEFINE_CONST_OBJ_TYPE(
    cairn_tcp_listener_type,
    MP_QSTR_TcpListener,
    MP_TYPE_FLAG_NONE,
    make_new, cairn_tcp_listener_make_new,
    print, cairn_tcp_listener_print,
    locals_dict, &cairn_tcp_listener_locals_dict
);

static const mp_rom_map_elem_t cairn_net_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__),    MP_ROM_QSTR(MP_QSTR_net) },
    { MP_ROM_QSTR(MP_QSTR_http_get),    MP_ROM_PTR(&cairn_net_py_http_get_obj) },
    { MP_ROM_QSTR(MP_QSTR_resolve),     MP_ROM_PTR(&cairn_net_py_resolve_obj) },
    { MP_ROM_QSTR(MP_QSTR_TcpStream),   MP_ROM_PTR(&cairn_tcp_stream_type) },
    { MP_ROM_QSTR(MP_QSTR_TcpListener), MP_ROM_PTR(&cairn_tcp_listener_type) },
};
static MP_DEFINE_CONST_DICT(cairn_net_globals, cairn_net_globals_table);

static const mp_obj_module_t cairn_net_module = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&cairn_net_globals,
};

/* =========================================================================
 * 4. cairn.sys
 * ========================================================================= */

static mp_obj_t cairn_sys_py_mono_ns(void) {
    return mp_obj_new_int_from_ull(cairn_sys_mono_ns());
}
static MP_DEFINE_CONST_FUN_OBJ_0(cairn_sys_py_mono_ns_obj, cairn_sys_py_mono_ns);

static mp_obj_t cairn_sys_py_wall_secs(void) {
    return mp_obj_new_int_from_ull(cairn_sys_wall_secs());
}
static MP_DEFINE_CONST_FUN_OBJ_0(cairn_sys_py_wall_secs_obj, cairn_sys_py_wall_secs);

static mp_obj_t cairn_sys_py_hwcap(void) {
    return mp_obj_new_int_from_ull(cairn_sys_hwcap());
}
static MP_DEFINE_CONST_FUN_OBJ_0(cairn_sys_py_hwcap_obj, cairn_sys_py_hwcap);

static mp_obj_t cairn_sys_py_random(mp_obj_t n_obj) {
    mp_int_t n = mp_obj_get_int(n_obj);
    if (n < 0 || (size_t)n > CAIRN_PY_RANDOM_MAX) {
        mp_raise_ValueError(MP_ERROR_TEXT("random length out of range"));
    }
    if (n == 0) {
        return mp_const_empty_bytes;
    }
    vstr_t vstr;
    vstr_init_len(&vstr, (size_t)n);
    int64_t rc = cairn_random_fill((uint8_t *)vstr.buf, (size_t)n);
    if (rc < 0) {
        vstr_clear(&vstr);
        cairn_raise_err(rc, 0);
    }
    return mp_obj_new_bytes_from_vstr(&vstr);
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_sys_py_random_obj, cairn_sys_py_random);

static mp_obj_t cairn_sys_py_lifecycle(void) {
    int32_t ev = cairn_lifecycle_poll();
    switch (ev) {
        case CAIRN_LIFECYCLE_INTERRUPT:
            return MP_OBJ_NEW_QSTR(MP_QSTR_interrupt);
        case CAIRN_LIFECYCLE_STOP:
            return MP_OBJ_NEW_QSTR(MP_QSTR_stop);
        case CAIRN_LIFECYCLE_RELOAD:
            return MP_OBJ_NEW_QSTR(MP_QSTR_reload);
        case CAIRN_LIFECYCLE_UPGRADE:
            return MP_OBJ_NEW_QSTR(MP_QSTR_upgrade);
        case CAIRN_LIFECYCLE_MEMORY_PRESSURE:
            return MP_OBJ_NEW_QSTR(MP_QSTR_memory_pressure);
        case CAIRN_LIFECYCLE_SHUTDOWN:
            return MP_OBJ_NEW_QSTR(MP_QSTR_shutdown);
        default:
            return mp_const_none;
    }
}
static MP_DEFINE_CONST_FUN_OBJ_0(cairn_sys_py_lifecycle_obj, cairn_sys_py_lifecycle);

static mp_obj_t cairn_sys_py_sleep_ms(mp_obj_t ms_obj) {
    mp_int_t ms = mp_obj_get_int(ms_obj);
    if (ms > 0) {
        cairn_sleep_ms((uint64_t)ms);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_1(cairn_sys_py_sleep_ms_obj, cairn_sys_py_sleep_ms);

static mp_obj_t cairn_sys_py_domain_id(void) {
    return mp_obj_new_int_from_uint(cairn_domain_id());
}
static MP_DEFINE_CONST_FUN_OBJ_0(cairn_sys_py_domain_id_obj, cairn_sys_py_domain_id);

static mp_obj_t cairn_sys_py_env_get(size_t n_args, const mp_obj_t *args) {
    size_t klen = 0;
    const char *key = mp_obj_str_get_data(args[0], &klen);
    char val_buf[256];
    int64_t n = cairn_env_get(key, klen, val_buf, sizeof(val_buf));
    if (n < 0) {
        return (n_args >= 2) ? args[1] : mp_const_none;
    }
    return mp_obj_new_str(val_buf, (size_t)n);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(cairn_sys_py_env_get_obj, 1, 2, cairn_sys_py_env_get);

static mp_obj_t cairn_sys_py_env_set(mp_obj_t key_obj, mp_obj_t val_obj) {
    size_t klen = 0, vlen = 0;
    const char *key = mp_obj_str_get_data(key_obj, &klen);
    const char *val = mp_obj_str_get_data(val_obj, &vlen);
    int64_t rc = cairn_env_set(key, klen, val, vlen);
    if (rc < 0) {
        cairn_raise_err(rc, 0);
    }
    return mp_const_none;
}
static MP_DEFINE_CONST_FUN_OBJ_2(cairn_sys_py_env_set_obj, cairn_sys_py_env_set);

static const mp_rom_map_elem_t cairn_sys_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__),  MP_ROM_QSTR(MP_QSTR_sys) },
    { MP_ROM_QSTR(MP_QSTR_mono_ns),   MP_ROM_PTR(&cairn_sys_py_mono_ns_obj) },
    { MP_ROM_QSTR(MP_QSTR_wall_secs), MP_ROM_PTR(&cairn_sys_py_wall_secs_obj) },
    { MP_ROM_QSTR(MP_QSTR_hwcap),     MP_ROM_PTR(&cairn_sys_py_hwcap_obj) },
    { MP_ROM_QSTR(MP_QSTR_random),    MP_ROM_PTR(&cairn_sys_py_random_obj) },
    { MP_ROM_QSTR(MP_QSTR_lifecycle), MP_ROM_PTR(&cairn_sys_py_lifecycle_obj) },
    { MP_ROM_QSTR(MP_QSTR_sleep_ms),  MP_ROM_PTR(&cairn_sys_py_sleep_ms_obj) },
    { MP_ROM_QSTR(MP_QSTR_domain_id), MP_ROM_PTR(&cairn_sys_py_domain_id_obj) },
    { MP_ROM_QSTR(MP_QSTR_env_get),   MP_ROM_PTR(&cairn_sys_py_env_get_obj) },
    { MP_ROM_QSTR(MP_QSTR_env_set),   MP_ROM_PTR(&cairn_sys_py_env_set_obj) },
};
static MP_DEFINE_CONST_DICT(cairn_sys_globals, cairn_sys_globals_table);

static const mp_obj_module_t cairn_sys_module = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&cairn_sys_globals,
};

/* =========================================================================
 * 5. cairn.proc
 * ========================================================================= */

static mp_obj_t cairn_proc_py_run(size_t n_args, const mp_obj_t *args) {
    const char *prog = mp_obj_str_get_str(args[0]);

    char args_buf[CAIRN_PY_ARGS_BUF_CAP];
    size_t args_len = 0;
    if (n_args >= 2 && args[1] != mp_const_none) {
        mp_obj_iter_buf_t iter_buf;
        mp_obj_t iter = mp_getiter(args[1], &iter_buf);
        mp_obj_t item;
        while ((item = mp_iternext(iter)) != MP_OBJ_STOP_ITERATION) {
            size_t alen = 0;
            const char *astr = mp_obj_str_get_data(item, &alen);
            if (args_len + alen + 1U > sizeof(args_buf)) {
                mp_raise_ValueError(MP_ERROR_TEXT("process args too long"));
            }
            if (alen > 0) {
                memcpy(args_buf + args_len, astr, alen);
                args_len += alen;
            }
            args_buf[args_len++] = '\0';
        }
    }

    uint8_t *out_buf = cairn_alloc(CAIRN_PY_PROC_OUT_CAP, 16U);
    if (out_buf == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }
    int32_t exit_code = 0;
    int64_t n = cairn_proc_run(
        prog,
        args_len > 0 ? args_buf : NULL,
        args_len,
        out_buf,
        CAIRN_PY_PROC_OUT_CAP,
        &exit_code);
    if (n < 0) {
        cairn_free(out_buf, CAIRN_PY_PROC_OUT_CAP, 16U);
        cairn_raise_err(n, 0);
    }

    mp_obj_t stdout_bytes = cairn_bytes_and_free(out_buf, CAIRN_PY_PROC_OUT_CAP, (size_t)n);

    mp_obj_t pair[2] = {
        mp_obj_new_int(exit_code),
        stdout_bytes,
    };
    return mp_obj_new_tuple(2, pair);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(cairn_proc_py_run_obj, 1, 2, cairn_proc_py_run);

static const mp_rom_map_elem_t cairn_proc_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_proc) },
    { MP_ROM_QSTR(MP_QSTR_run),      MP_ROM_PTR(&cairn_proc_py_run_obj) },
};
static MP_DEFINE_CONST_DICT(cairn_proc_globals, cairn_proc_globals_table);

static const mp_obj_module_t cairn_proc_module = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&cairn_proc_globals,
};

/* =========================================================================
 * Top-level `cairn` module registration
 * ========================================================================= */

static const mp_rom_map_elem_t cairn_module_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_cairn) },
    { MP_ROM_QSTR(MP_QSTR_store),    MP_ROM_PTR(&cairn_store_module) },
    { MP_ROM_QSTR(MP_QSTR_fs),       MP_ROM_PTR(&cairn_fs_module) },
    { MP_ROM_QSTR(MP_QSTR_net),      MP_ROM_PTR(&cairn_net_module) },
    { MP_ROM_QSTR(MP_QSTR_sys),      MP_ROM_PTR(&cairn_sys_module) },
    { MP_ROM_QSTR(MP_QSTR_proc),     MP_ROM_PTR(&cairn_proc_module) },
};
static MP_DEFINE_CONST_DICT(cairn_module_globals, cairn_module_globals_table);

const mp_obj_module_t cairn_module = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&cairn_module_globals,
};

MP_REGISTER_MODULE(MP_QSTR_cairn, cairn_module);
