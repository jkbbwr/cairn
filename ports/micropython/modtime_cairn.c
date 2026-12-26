/*
 * Included by `extmod/modtime.c` via `MICROPY_PY_TIME_INCLUDEFILE`.
 * Provides `mp_time_time_get()` backed by Cairn's monotonic nanosecond clock.
 */

static mp_obj_t mp_time_time_get(void) {
    uint64_t ns = mp_hal_time_ns();
    #if MICROPY_PY_BUILTINS_FLOAT
    return mp_obj_new_float((mp_float_t)ns * MICROPY_FLOAT_CONST(1e-9));
    #else
    return mp_obj_new_int_from_ull(ns / 1000000000ULL);
    #endif
}
