/*
 * Cairn OS Audio & Music Backend for id Software DOOM (`i_sound.c`).
 *
 * Software-mixes up to 8 DMX SFX channels (11025/22050 Hz U8 mono resampled
 * to 48 kHz stereo with volume + stereo pan + pitch) together with real
 * OPL2/FM `.MUS` music (`opl_mus.c` reading `GENMIDI` directly from the WAD),
 * streaming interleaved 48 kHz S16LE frames to `cairn_audio_write`.
 *
 * Degrades cleanly to silent mode when `audio-svc` is unavailable.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "opl_mus.h"

#include "doomdef.h"
#include "doomstat.h"
#include "i_sound.h"
#include "i_system.h"
#include "m_argv.h"
#include "sounds.h"
#include "w_wad.h"
#include "z_zone.h"

#define MIX_RATE        48000U
#define MIX_MAX_CHANS   8
#define MIX_CHUNK_MAX   4096U /* ~85.3 ms max catch-up per pump */

typedef struct {
    int            active;
    int            handle;
    int            sfx_id;
    const uint8_t *samples;
    uint32_t       length;
    uint64_t       pos_fp;    /* 32.32 fixed-point sample index */
    uint64_t       step_fp;   /* 32.32 fixed-point step per 48 kHz output frame */
    int            vol_left;  /* 0..256 */
    int            vol_right; /* 0..256 */
} sfx_chan_t;

static cairn_audio_t    g_audio;
static int              g_audio_ready = 0;
static opl_mus_synth_t *g_mus = NULL;
static sfx_chan_t       g_chans[MIX_MAX_CHANS];
static int              g_next_handle = 1;
static int16_t          g_mix_buf[MIX_CHUNK_MAX * 2U];
static uint32_t         g_mix_pending = 0U;
static uint64_t         g_last_pump_ns = 0ULL;
static const void      *g_song_data = NULL;
static size_t           g_song_len = 0U;
static int              g_music_vol = 85; /* Default corresponding to Doom 10/15 */

static void compute_channel_gains(int vol, int sep, int *out_l, int *out_r) {
    if (vol < 0) vol = 0;
    /* linuxdoom-1.10's `S_StartSound` / `S_AdjustSoundParams` pass `vol` in 0..15
     * (the `* 8` in d_main.c / m_menu.c is commented out upstream). Scale to 0..127. */
    if (vol <= 15) {
        vol = (vol * 127 + 7) / 15;
    } else if (vol > 127) {
        vol = 127;
    }
    /* Doom `sep` is 1..256 (128 = center, 1 = full left, 256 = full right). */
    int s = sep - 1;
    if (s < 0) s = 0;
    if (s > 255) s = 255;
    int left_pan = 255 - s;
    int right_pan = s;
    /* Quadratic Doom pan law approximated linearly with center boost */
    *out_l = (vol * (left_pan + 64)) >> 7;
    *out_r = (vol * (right_pan + 64)) >> 7;
}

static uint64_t compute_step_fp(uint32_t sfx_rate, int pitch) {
    /* Doom pitch: 128 = normal (1.0x), +/-128 ~ 0.5x..2.0x */
    double ratio = 1.0;
    if (pitch != 128 && pitch > 0) {
        ratio = 1.0 + ((double)(pitch - 128) / 256.0) * 0.5;
        if (ratio < 0.5) ratio = 0.5;
        if (ratio > 2.0) ratio = 2.0;
    }
    double step = ((double)sfx_rate * ratio) / (double)MIX_RATE;
    return (uint64_t)(step * 4294967296.0);
}

void I_InitSound(void) {
    memset(&g_audio, 0, sizeof(g_audio));
    memset(g_chans, 0, sizeof(g_chans));
    g_audio_ready = 0;
    g_mix_pending = 0U;
    g_last_pump_ns = cairn_time_ns();

    if (M_CheckParm("-nosound")) {
        return;
    }

    if (cairn_audio_open(MIX_RATE, 2U, CAIRN_AUDIO_FMT_S16LE, &g_audio) == 0) {
        g_audio_ready = 1;
        /* Pre-fill a 16 ms silent cushion so HDA starts cleanly without initial click/underrun. */
        memset(g_mix_buf, 0, 768U * 2U * sizeof(int16_t));
        (void)cairn_audio_write(&g_audio, g_mix_buf, 768U);
        g_last_pump_ns = cairn_time_ns();
        fprintf(stderr, "I_InitSound: connected to cairn.audio.v1 (48000 Hz stereo S16LE)\n");
    } else {
        fprintf(stderr, "I_InitSound: audio-svc unavailable, running in silent mode\n");
    }

    /* Pre-cache all SFX lumps into zone memory (matching upstream linuxdoom-1.10) so
     * `S_StartSoundAtVolume` never warns "16bit and not pre-cached - wtf?" and first-play
     * SFX never stalls on a WAD read mid-frame. */
    for (int i = 1; i < NUMSFX; ++i) {
        if (!S_sfx[i].link) {
            int lump = I_GetSfxLumpNum(&S_sfx[i]);
            S_sfx[i].lumpnum = lump;
            if (lump >= 0) {
                S_sfx[i].data = W_CacheLumpNum(lump, PU_STATIC);
            }
        }
    }
    for (int i = 1; i < NUMSFX; ++i) {
        if (S_sfx[i].link) {
            S_sfx[i].data = S_sfx[i].link->data;
            S_sfx[i].lumpnum = S_sfx[i].link->lumpnum;
        }
    }
}

void I_SetChannels(void) {
    /* Mixing channels are fixed-size and initialized in I_InitSound. */
}

int I_GetSfxLumpNum(sfxinfo_t *sfxinfo) {
    char namebuf[16];
    snprintf(namebuf, sizeof(namebuf), "ds%s", sfxinfo->name);
    return W_CheckNumForName(namebuf);
}

int I_StartSound(int id, int vol, int sep, int pitch, int priority) {
    (void)priority;
    if (id <= 0 || id >= NUMSFX) {
        return -1;
    }
    int lump = S_sfx[id].lumpnum;
    if (lump < 0) {
        lump = I_GetSfxLumpNum(&S_sfx[id]);
        S_sfx[id].lumpnum = lump;
    }
    if (lump < 0) {
        return -1;
    }
    int lump_len = W_LumpLength(lump);
    if (lump_len <= 8) {
        return -1;
    }

    if (S_sfx[id].data == NULL) {
        S_sfx[id].data = W_CacheLumpNum(lump, PU_STATIC);
    }
    const uint8_t *raw = (const uint8_t *)S_sfx[id].data;
    if (raw == NULL) {
        return -1;
    }

    /* DMX sound header: u16 format (3), u16 sample_rate, u32 sample_count */
    uint16_t fmt = (uint16_t)raw[0] | ((uint16_t)raw[1] << 8);
    uint16_t rate = (uint16_t)raw[2] | ((uint16_t)raw[3] << 8);
    uint32_t count = (uint32_t)raw[4] | ((uint32_t)raw[5] << 8) |
                     ((uint32_t)raw[6] << 16) | ((uint32_t)raw[7] << 24);
    if (fmt != 3U || rate < 4000U || rate > 48000U) {
        rate = 11025U;
    }
    uint32_t avail = (uint32_t)(lump_len - 8);
    if (count == 0U || count > avail) {
        count = avail;
    }
    const uint8_t *pcm = raw + 8;
    /* Strip DMX's 16-byte leading/trailing pad bytes when present */
    if (count > 32U) {
        pcm += 16;
        count -= 32U;
    }

    /* Find a free channel or reuse slot 0 */
    int slot = -1;
    for (int i = 0; i < MIX_MAX_CHANS; ++i) {
        if (!g_chans[i].active) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = 0;
    }

    sfx_chan_t *c = &g_chans[slot];
    c->active = 1;
    c->handle = g_next_handle++;
    if (g_next_handle <= 0) {
        g_next_handle = 1;
    }
    c->sfx_id = id;
    c->samples = pcm;
    c->length = count;
    c->pos_fp = 0ULL;
    c->step_fp = compute_step_fp(rate, pitch);
    compute_channel_gains(vol, sep, &c->vol_left, &c->vol_right);
    return c->handle;
}

void I_StopSound(int handle) {
    for (int i = 0; i < MIX_MAX_CHANS; ++i) {
        if (g_chans[i].active && g_chans[i].handle == handle) {
            g_chans[i].active = 0;
            break;
        }
    }
}

int I_SoundIsPlaying(int handle) {
    for (int i = 0; i < MIX_MAX_CHANS; ++i) {
        if (g_chans[i].active && g_chans[i].handle == handle) {
            return 1;
        }
    }
    return 0;
}

void I_UpdateSoundParams(int handle, int vol, int sep, int pitch) {
    for (int i = 0; i < MIX_MAX_CHANS; ++i) {
        if (g_chans[i].active && g_chans[i].handle == handle) {
            compute_channel_gains(vol, sep, &g_chans[i].vol_left, &g_chans[i].vol_right);
            (void)pitch;
            break;
        }
    }
}

void I_UpdateSound(void) {
    uint64_t now = cairn_time_ns();
    if (g_last_pump_ns == 0ULL) {
        g_last_pump_ns = now;
        return;
    }
    if (now <= g_last_pump_ns) {
        return;
    }

    uint64_t dt_ns = now - g_last_pump_ns;
    /* Only mix once at least ~8 ms of audio has elapsed (~384 frames = 1.5 KiB) to keep
       IPC overhead low while staying well inside audio-svc's 32 ms HDA cushion. */
    if (dt_ns < 8000000ULL) {
        return;
    }
    /* If a long stall occurred (e.g. level load), resync cleanly instead of bursting huge audio. */
    if (dt_ns > 85000000ULL) {
        g_last_pump_ns = now - 32000000ULL;
        dt_ns = 32000000ULL;
    }
    uint64_t frames_u64 = (dt_ns * (uint64_t)MIX_RATE) / 1000000000ULL;
    if (frames_u64 == 0ULL) {
        return;
    }
    if (frames_u64 > MIX_CHUNK_MAX) {
        frames_u64 = MIX_CHUNK_MAX;
    }
    uint32_t frames = (uint32_t)frames_u64;
    /* Advance by exact rendered sample duration (no cumulative nanosecond drift). */
    g_last_pump_ns += ((uint64_t)frames * 1000000000ULL) / (uint64_t)MIX_RATE;

    /* 1. Render OPL2/FM .MUS music first */
    if (g_mus != NULL && opl_mus_is_playing(g_mus)) {
        opl_mus_render(g_mus, g_mix_buf, frames, 0);
    } else {
        memset(g_mix_buf, 0, frames * 2U * sizeof(int16_t));
    }

    /* 2. Mix active SFX channels on top with linear interpolation */
    for (int ch = 0; ch < MIX_MAX_CHANS; ++ch) {
        sfx_chan_t *c = &g_chans[ch];
        if (!c->active) {
            continue;
        }
        for (uint32_t f = 0; f < frames; ++f) {
            uint32_t idx = (uint32_t)(c->pos_fp >> 32);
            if (idx >= c->length) {
                c->active = 0;
                break;
            }
            int32_t s0 = ((int32_t)c->samples[idx] - 128) << 8;
            int32_t s1 = (idx + 1U < c->length) ? (((int32_t)c->samples[idx + 1U] - 128) << 8) : s0;
            int32_t frac = (int32_t)((c->pos_fp >> 16) & 0xFFFFU);
            int32_t sample = s0 + (((s1 - s0) * frac) >> 16);

            int32_t l = (int32_t)g_mix_buf[f * 2U] + ((sample * c->vol_left) >> 8);
            int32_t r = (int32_t)g_mix_buf[f * 2U + 1U] + ((sample * c->vol_right) >> 8);
            if (l > 32767) l = 32767;
            if (l < -32768) l = -32768;
            if (r > 32767) r = 32767;
            if (r < -32768) r = -32768;

            g_mix_buf[f * 2U] = (int16_t)l;
            g_mix_buf[f * 2U + 1U] = (int16_t)r;
            c->pos_fp += c->step_fp;
        }
    }

    g_mix_pending = frames;
}

void I_SubmitSound(void) {
    if (g_mix_pending == 0U) {
        return;
    }
    if (g_audio_ready) {
        (void)cairn_audio_write(&g_audio, g_mix_buf, g_mix_pending);
    }
    g_mix_pending = 0U;
}

void I_ShutdownSound(void) {
    if (g_audio_ready) {
        (void)cairn_audio_close(&g_audio);
        g_audio_ready = 0;
    }
    memset(g_chans, 0, sizeof(g_chans));
}

/* -------------------------------------------------------------------------
 * Music API backed by OPL2/FM `.MUS` synthesizer (`opl_mus.c`)
 * ------------------------------------------------------------------------- */

void I_InitMusic(void) {
    if (M_CheckParm("-nomusic") || M_CheckParm("-nosound")) {
        return;
    }
    if (g_mus == NULL) {
        g_mus = opl_mus_create(MIX_RATE);
    }
    if (g_mus != NULL) {
        opl_mus_set_volume(g_mus, g_music_vol);
        int genmidi_lump = W_CheckNumForName("GENMIDI");
        if (genmidi_lump >= 0) {
            int len = W_LumpLength(genmidi_lump);
            const uint8_t *data = (const uint8_t *)W_CacheLumpNum(genmidi_lump, PU_STATIC);
            if (data != NULL && len > 0) {
                if (opl_mus_load_genmidi(g_mus, data, (size_t)len) == 0) {
                    fprintf(stderr, "I_InitMusic: loaded GENMIDI (%d bytes) for OPL2/FM synth\n", len);
                } else {
                    fprintf(stderr, "I_InitMusic: GENMIDI parse failed (%d bytes), using fallback FM patch\n", len);
                }
            }
        } else {
            fprintf(stderr, "I_InitMusic: GENMIDI lump not found, using fallback FM patch\n");
        }
    }
}

void I_ShutdownMusic(void) {
    if (g_mus != NULL) {
        opl_mus_destroy(g_mus);
        g_mus = NULL;
    }
    g_song_data = NULL;
    g_song_len = 0U;
}

void I_SetMusicVolume(int volume) {
    /* linuxdoom-1.10 passes 0..15 (the `* 8` in d_main.c / m_menu.c is commented out
     * upstream), plus an initial 127 probe in `S_SetMusicVolume()`. Scale 0..15 -> 0..127. */
    if (volume < 0) volume = 0;
    if (volume <= 15) {
        volume = (volume * 127 + 7) / 15;
    } else if (volume > 127) {
        volume = 127;
    }
    g_music_vol = volume;
    if (g_mus != NULL) {
        opl_mus_set_volume(g_mus, g_music_vol);
    }
}

void I_PauseSong(int handle) {
    (void)handle;
    if (g_mus != NULL) {
        opl_mus_pause(g_mus, 1);
    }
}

void I_ResumeSong(int handle) {
    (void)handle;
    if (g_mus != NULL) {
        opl_mus_pause(g_mus, 0);
    }
}

int I_RegisterSong(void *data) {
    if (data == NULL) {
        return 0;
    }
    g_song_data = data;
    /* Determine .MUS byte length from its 16-byte header (`scoreStart + scoreLen`). */
    const uint8_t *b = (const uint8_t *)data;
    if (b[0] == 'M' && b[1] == 'U' && b[2] == 'S' && b[3] == 0x1AU) {
        uint16_t score_len = (uint16_t)b[4] | ((uint16_t)b[5] << 8);
        uint16_t score_start = (uint16_t)b[6] | ((uint16_t)b[7] << 8);
        g_song_len = (size_t)score_start + (size_t)score_len;
        return 1;
    }
    g_song_len = 0U;
    return 0;
}

void I_PlaySong(int handle, int looping) {
    if (handle <= 0 || g_song_data == NULL || g_song_len < 16U) {
        return;
    }
    if (g_mus == NULL && !M_CheckParm("-nomusic") && !M_CheckParm("-nosound")) {
        I_InitMusic();
    }
    if (g_mus == NULL) {
        return;
    }
    opl_mus_set_volume(g_mus, g_music_vol);
    (void)opl_mus_load_song(g_mus, (const uint8_t *)g_song_data, g_song_len, looping);
}

int I_QrySongPlaying(int handle) {
    (void)handle;
    return (g_mus != NULL && opl_mus_is_playing(g_mus)) ? 1 : 0;
}

void I_StopSong(int handle) {
    (void)handle;
    if (g_mus != NULL) {
        opl_mus_stop(g_mus);
    }
}

void I_UnRegisterSong(int handle) {
    (void)handle;
    if (g_mus != NULL) {
        opl_mus_stop(g_mus);
    }
    g_song_data = NULL;
    g_song_len = 0U;
}
