/*
 * Cairn OS System Interface for id Software DOOM (`i_system.c`).
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"

#include "d_net.h"
#include "doomdef.h"
#include "g_game.h"
#include "i_sound.h"
#include "i_system.h"
#include "i_video.h"
#include "m_misc.h"

/* Defined in i_video.c */
void I_GetEvent(void);

static ticcmd_t g_empty_cmd;
static uint64_t g_base_ns = 0ULL;

void I_Init(void) {
    g_base_ns = cairn_time_ns();
    I_InitSound();
    I_InitMusic();
}

byte *I_ZoneBase(int *size) {
    static const int try_mb[] = { 16, 12, 8, 6 };
    for (size_t i = 0; i < sizeof(try_mb) / sizeof(try_mb[0]); ++i) {
        int bytes = try_mb[i] * 1024 * 1024;
        byte *mem = (byte *)malloc((size_t)bytes);
        if (mem != NULL) {
            *size = bytes;
            return mem;
        }
    }
    I_Error("I_ZoneBase: failed to allocate zone heap");
    *size = 0;
    return NULL;
}

int I_GetTime(void) {
    uint64_t now = cairn_time_ns();
    if (g_base_ns == 0ULL) {
        g_base_ns = now;
    }
    uint64_t elapsed_ns = now >= g_base_ns ? (now - g_base_ns) : 0ULL;
    return (int)((elapsed_ns * (uint64_t)TICRATE) / 1000000000ULL);
}

void I_StartFrame(void) {
    /* Audio pumping happens synchronously in D_DoomLoop. */
}

void I_StartTic(void) {
    I_GetEvent();
}

ticcmd_t *I_BaseTiccmd(void) {
    return &g_empty_cmd;
}

void I_SleepIdle(void) {
    I_UpdateSound();
    I_SubmitSound();
    cairn_sleep_ms(2ULL);
}

void I_WaitVBL(int count) {
    if (count <= 0) {
        return;
    }
    uint64_t ms = ((uint64_t)count * 1000ULL) / 70ULL;
    if (ms == 0ULL) {
        ms = 1ULL;
    }
    cairn_sleep_ms(ms);
    I_UpdateSound();
    I_SubmitSound();
}

void I_Quit(void) {
    D_QuitNetGame();
    I_ShutdownSound();
    I_ShutdownMusic();
    M_SaveDefaults();
    I_ShutdownGraphics();
    fflush(stdout);
    fflush(stderr);
    cairn_app_exit(0);
}

byte *I_AllocLow(int length) {
    byte *mem = (byte *)calloc(1U, (size_t)length);
    if (mem == NULL) {
        I_Error("I_AllocLow: out of memory (%d bytes)", length);
    }
    return mem;
}

void I_Tactile(int on, int off, int total) {
    (void)on;
    (void)off;
    (void)total;
}

void I_Error(char *error, ...) {
    va_list argptr;
    va_start(argptr, error);
    fprintf(stderr, "DOOM Error: ");
    vfprintf(stderr, error, argptr);
    fprintf(stderr, "\n");
    va_end(argptr);
    fflush(stderr);

    if (demorecording) {
        G_CheckDemoStatus();
    }
    D_QuitNetGame();
    I_ShutdownSound();
    I_ShutdownMusic();
    I_ShutdownGraphics();
    cairn_app_exit(1);
}
