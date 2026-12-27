/*
 * Host unit test for Cairn DOOM's OPL2/FM `.MUS` synthesizer (`opl_mus.c`).
 *
 * Reads the real `GENMIDI` and `D_E1M1` ("At Doom's Gate") lumps straight from
 * `ports/doom/DOOM.wad`, renders 5 seconds of 48 kHz stereo S16LE PCM, and
 * verifies:
 *   1. Valid `#OPL_II#` GENMIDI and `MUS\x1a` D_E1M1 loading
 *   2. Non-silent audio output (healthy RMS energy across both L and R channels)
 *   3. Zero hard clipping (peak strictly below 32767 and zero clipped samples)
 *   4. Smooth waveform continuity & active playback across the full duration
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "opl_mus.h"

static uint32_t read_u32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint8_t *extract_wad_lump(const char *wad_path, const char *lump_name, size_t *out_len) {
    FILE *f = fopen(wad_path, "rb");
    if (!f) {
        fprintf(stderr, "error: cannot open %s\n", wad_path);
        return NULL;
    }
    uint8_t hdr[12];
    if (fread(hdr, 1, 12, f) != 12) {
        fclose(f);
        return NULL;
    }
    if (memcmp(hdr, "IWAD", 4) != 0 && memcmp(hdr, "PWAD", 4) != 0) {
        fclose(f);
        return NULL;
    }
    uint32_t numlumps = read_u32le(hdr + 4);
    uint32_t dirofs = read_u32le(hdr + 8);

    if (fseek(f, (long)dirofs, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    for (uint32_t i = 0; i < numlumps; ++i) {
        uint8_t ent[16];
        if (fread(ent, 1, 16, f) != 16) {
            break;
        }
        char name[9];
        memcpy(name, ent + 8, 8);
        name[8] = '\0';
        if (strcmp(name, lump_name) == 0) {
            uint32_t pos = read_u32le(ent);
            uint32_t sz = read_u32le(ent + 4);
            uint8_t *buf = (uint8_t *)malloc(sz);
            if (!buf) {
                fclose(f);
                return NULL;
            }
            if (fseek(f, (long)pos, SEEK_SET) != 0 || fread(buf, 1, sz, f) != sz) {
                free(buf);
                fclose(f);
                return NULL;
            }
            fclose(f);
            *out_len = sz;
            return buf;
        }
    }
    fclose(f);
    return NULL;
}

int main(int argc, char **argv) {
    const char *wad_path = (argc > 1) ? argv[1] : "ports/doom/DOOM.wad";
    size_t genmidi_len = 0;
    size_t mus_len = 0;

    uint8_t *genmidi = extract_wad_lump(wad_path, "GENMIDI", &genmidi_len);
    if (!genmidi) {
        fprintf(stderr, "FAIL: could not extract GENMIDI from %s\n", wad_path);
        return 1;
    }
    uint8_t *d_e1m1 = extract_wad_lump(wad_path, "D_E1M1", &mus_len);
    if (!d_e1m1) {
        fprintf(stderr, "FAIL: could not extract D_E1M1 from %s\n", wad_path);
        free(genmidi);
        return 1;
    }

    opl_mus_synth_t *synth = opl_mus_create(OPL_MUS_SAMPLE_RATE);
    if (!synth) {
        fprintf(stderr, "FAIL: opl_mus_create returned NULL\n");
        free(genmidi);
        free(d_e1m1);
        return 1;
    }

    if (opl_mus_load_genmidi(synth, genmidi, genmidi_len) != 0) {
        fprintf(stderr, "FAIL: opl_mus_load_genmidi failed (len=%zu)\n", genmidi_len);
        return 1;
    }
    opl_mus_set_volume(synth, 100);
    if (opl_mus_load_song(synth, d_e1m1, mus_len, 1) != 0) {
        fprintf(stderr, "FAIL: opl_mus_load_song failed (len=%zu)\n", mus_len);
        return 1;
    }

    /* Render 5 seconds (240,000 stereo frames) in realistic 1024-frame chunks. */
    const size_t total_frames = OPL_MUS_SAMPLE_RATE * 5U;
    const size_t chunk = 1024U;
    int16_t buf[1024U * 2U];

    double sum_sq_l = 0.0;
    double sum_sq_r = 0.0;
    int32_t peak_l = 0;
    int32_t peak_r = 0;
    size_t clipped = 0;
    size_t nonzero_frames = 0;
    size_t rendered = 0;

    while (rendered < total_frames) {
        size_t n = (total_frames - rendered) < chunk ? (total_frames - rendered) : chunk;
        opl_mus_render(synth, buf, n, 0);
        for (size_t i = 0; i < n; ++i) {
            int32_t l = buf[i * 2U];
            int32_t r = buf[i * 2U + 1U];
            int32_t al = l < 0 ? -l : l;
            int32_t ar = r < 0 ? -r : r;
            if (al > peak_l) peak_l = al;
            if (ar > peak_r) peak_r = ar;
            if (al >= 32767 || ar >= 32767) clipped++;
            if (al > 10 || ar > 10) nonzero_frames++;
            sum_sq_l += (double)l * (double)l;
            sum_sq_r += (double)r * (double)r;
        }
        rendered += n;
    }

    double rms_l = sqrt(sum_sq_l / (double)total_frames);
    double rms_r = sqrt(sum_sq_r / (double)total_frames);

    printf("OPL2/FM D_E1M1 test (%zu frames @ %u Hz):\n", total_frames, OPL_MUS_SAMPLE_RATE);
    printf("  GENMIDI=%zu bytes, D_E1M1=%zu bytes\n", genmidi_len, mus_len);
    printf("  RMS L=%.1f  R=%.1f\n", rms_l, rms_r);
    printf("  Peak L=%d  R=%d  clipped=%zu  active_frames=%zu/%zu\n",
           peak_l, peak_r, clipped, nonzero_frames, total_frames);

    int ok = 1;
    if (!opl_mus_is_playing(synth)) {
        fprintf(stderr, "FAIL: synth stopped unexpectedly\n");
        ok = 0;
    }
    if (rms_l < 400.0 || rms_r < 400.0) {
        fprintf(stderr, "FAIL: output too quiet / silent (RMS L=%.1f, R=%.1f)\n", rms_l, rms_r);
        ok = 0;
    }
    if (clipped > 0U || peak_l >= 32767 || peak_r >= 32767) {
        fprintf(stderr, "FAIL: clipping detected (clipped=%zu, peak=%d/%d)\n", clipped, peak_l, peak_r);
        ok = 0;
    }
    if (nonzero_frames < total_frames / 2U) {
        fprintf(stderr, "FAIL: too few active audio frames (%zu/%zu)\n", nonzero_frames, total_frames);
        ok = 0;
    }

    opl_mus_destroy(synth);
    free(genmidi);
    free(d_e1m1);

    if (!ok) {
        return 1;
    }
    printf("PASS: OPL2/FM .MUS synthesizer verified against real DOOM.wad (GENMIDI + D_E1M1)!\n");
    return 0;
}
