#ifndef CAIRN_DOOM_OPL_MUS_H
#define CAIRN_DOOM_OPL_MUS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OPL_MUS_SAMPLE_RATE 48000U
#define OPL_MUS_NUM_VOICES  18
#define OPL_MUS_NUM_CHANS   16
#define OPL_GENMIDI_INSTRS  175

typedef struct opl_mus_synth opl_mus_synth_t;

/* Allocates and initializes a new OPL2/FM + .MUS synthesizer instance. */
opl_mus_synth_t *opl_mus_create(uint32_t sample_rate);

/* Releases all resources associated with the synthesizer. */
void opl_mus_destroy(opl_mus_synth_t *s);

/* Loads Doom's `GENMIDI` lump (`#OPL_II#`, 11908 bytes). Returns 0 on success. */
int opl_mus_load_genmidi(opl_mus_synth_t *s, const uint8_t *data, size_t len);

/* Registers and starts playing a `.MUS` lump (`MUS\x1a`). Returns 0 on success. */
int opl_mus_load_song(opl_mus_synth_t *s, const uint8_t *mus_data, size_t mus_len, int looping);

/* Playback controls. */
void opl_mus_stop(opl_mus_synth_t *s);
void opl_mus_pause(opl_mus_synth_t *s, int paused);
void opl_mus_set_volume(opl_mus_synth_t *s, int volume_0_to_127);

/*
 * Renders `frames` stereo interleaved S16LE samples into `out_stereo`
 * (`frames * 2` int16_t elements). Mixes additively when `additive != 0`,
 * or overwrites when `additive == 0`.
 */
void opl_mus_render(opl_mus_synth_t *s, int16_t *out_stereo, size_t frames, int additive);

/* Returns 1 if a song is currently playing (not stopped or paused), else 0. */
int opl_mus_is_playing(const opl_mus_synth_t *s);

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_DOOM_OPL_MUS_H */
