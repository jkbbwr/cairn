/*
 * Pure-C OPL2 (YM3812) 2-Operator FM Synthesizer & DMX `.MUS` Sequencer
 * for id Software DOOM (`GENMIDI` lump + 140 Hz `.MUS` music tracks).
 *
 * Self-contained with zero platform-specific dependencies (compiles on host
 * for unit testing as well as freestanding Cairn OS under clang and TCC).
 */

#include "opl_mus.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define MUS_TICK_HZ         140U
#define SIN_TABLE_BITS      10
#define SIN_TABLE_LEN       (1U << SIN_TABLE_BITS)
#define SIN_TABLE_MASK      (SIN_TABLE_LEN - 1U)

#define GENMIDI_FLAG_FIXED  0x0001U
#define GENMIDI_FLAG_2VOICE 0x0004U

#define ENV_OFF     0
#define ENV_ATTACK  1
#define ENV_DECAY   2
#define ENV_SUSTAIN 3
#define ENV_RELEASE 4

typedef struct {
    uint8_t trem_vibr_eg_ksr_mult;
    uint8_t attack_decay;
    uint8_t sustain_release;
    uint8_t waveform;
    uint8_t ksl;
    uint8_t level;
} opl_op_patch_t;

typedef struct {
    opl_op_patch_t mod;
    uint8_t        feedback_conn;
    opl_op_patch_t car;
    int16_t        base_note_offset;
} opl_voice_patch_t;

typedef struct {
    uint16_t          flags;
    uint8_t           fine_tuning;
    uint8_t           fixed_note;
    opl_voice_patch_t voice[2];
} genmidi_instr_t;

typedef struct {
    double  phase;
    double  phase_inc;
    double  env;          /* 0.0 .. 1.0 linear amplitude envelope */
    double  attack_step;
    double  decay_mul;
    double  sustain_lvl;
    double  release_mul;
    double  level_gain;   /* operator output scale from total level + KSL */
    uint8_t env_state;
    uint8_t waveform;
    uint8_t eg_sustain;   /* bit 5 of reg 0x20: 1 = hold sustain until key-off */
    uint8_t tremolo;
    uint8_t vibrato;
    uint8_t mult_idx;
} opl_op_t;

typedef struct {
    int       active;
    int       key_on;
    uint8_t   channel;
    uint8_t   note;
    uint8_t   velocity;
    uint8_t   voice_idx;      /* 0 or 1 for double-voice GENMIDI instruments */
    uint8_t   feedback_shift; /* 0 = off, else feedback depth */
    uint8_t   additive;       /* 0 = FM (mod -> car), 1 = additive (mod + car) */
    int16_t   base_offset;
    double    detune_ratio;
    double    prev_mod[2];    /* 2-sample feedback history */
    uint32_t  age;
    opl_op_t  mod;
    opl_op_t  car;
} opl_voice_t;

typedef struct {
    uint8_t program;
    uint8_t volume;
    uint8_t expression;
    uint8_t pan;           /* 0 = left, 64 = center, 127 = right */
    uint8_t last_velocity;
    int8_t  bend;          /* -128 .. +127 (0 = center) */
} mus_chan_t;

struct opl_mus_synth {
    uint32_t        sample_rate;
    int             genmidi_loaded;
    genmidi_instr_t instrs[OPL_GENMIDI_INSTRS];

    const uint8_t  *mus_data;
    size_t          mus_len;
    size_t          score_start;
    size_t          score_end;
    size_t          score_pos;
    int             looping;
    int             playing;
    int             paused;
    int             master_vol; /* 0..127 */

    double          samples_per_tick;
    double          tick_accum;
    uint32_t        delay_ticks;
    uint32_t        voice_clock;

    double          lfo_vib_phase;
    double          lfo_trem_phase;
    double          dc_r;
    double          dc_prev_in[2];
    double          dc_prev_out[2];

    mus_chan_t      chans[OPL_MUS_NUM_CHANS];
    opl_voice_t     voices[OPL_MUS_NUM_VOICES];

    double          sin_tbl[SIN_TABLE_LEN];
    double          tl_tbl[64];
    double          note_freq[128];
};

static const double s_mult_table[16] = {
    0.5, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0,
    8.0, 9.0, 10.0, 10.0, 12.0, 12.0, 15.0, 15.0
};

static const double s_fb_table[8] = {
    0.0, 0.0625, 0.125, 0.25, 0.5, 1.0, 2.0, 4.0
};

/* Approximate OPL2 attack times (seconds) for rates 0..15. */
static const double s_attack_sec[16] = {
    10.0, 2.8, 1.4, 0.70, 0.35, 0.18, 0.09, 0.045,
    0.022, 0.011, 0.0055, 0.0028, 0.0014, 0.0007, 0.00035, 0.0001
};

/* Approximate OPL2 decay/release time constants (seconds to -48 dB) for rates 0..15. */
static const double s_decay_sec[16] = {
    100.0, 22.0, 11.0, 5.5, 2.8, 1.4, 0.70, 0.35,
    0.18, 0.09, 0.045, 0.022, 0.011, 0.0055, 0.0028, 0.0012
};

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static int16_t read_le16s(const uint8_t *p) {
    return (int16_t)read_le16(p);
}

static void init_tables(opl_mus_synth_t *s) {
    for (uint32_t i = 0; i < SIN_TABLE_LEN; ++i) {
        double angle = (2.0 * M_PI * (double)i) / (double)SIN_TABLE_LEN;
        s->sin_tbl[i] = sin(angle);
    }
    for (int i = 0; i < 64; ++i) {
        /* Each OPL2 total-level step is 0.75 dB of attenuation. */
        s->tl_tbl[i] = pow(10.0, (-0.75 * (double)i) / 20.0);
    }
    for (int n = 0; n < 128; ++n) {
        s->note_freq[n] = 440.0 * pow(2.0, ((double)n - 69.0) / 12.0);
    }
}

static void reset_channels(opl_mus_synth_t *s) {
    for (int c = 0; c < OPL_MUS_NUM_CHANS; ++c) {
        s->chans[c].program = 0;
        s->chans[c].volume = 127;
        s->chans[c].expression = 127;
        s->chans[c].pan = 64;
        s->chans[c].last_velocity = 100;
        s->chans[c].bend = 0;
    }
}

static void reset_voices(opl_mus_synth_t *s) {
    memset(s->voices, 0, sizeof(s->voices));
    s->voice_clock = 0;
}

static void init_default_genmidi(opl_mus_synth_t *s) {
    /* Fallback basic 2-op FM patch so songs still play even if a WAD omits GENMIDI. */
    for (int i = 0; i < OPL_GENMIDI_INSTRS; ++i) {
        genmidi_instr_t *ins = &s->instrs[i];
        ins->flags = 0U;
        ins->fine_tuning = 128U;
        ins->fixed_note = 60U;
        opl_voice_patch_t *vp = &ins->voice[0];
        vp->mod.trem_vibr_eg_ksr_mult = 0x21U;
        vp->mod.attack_decay          = 0xF4U;
        vp->mod.sustain_release       = 0x46U;
        vp->mod.waveform              = 0U;
        vp->mod.ksl                   = 0U;
        vp->mod.level                 = 20U;
        vp->feedback_conn             = 0x06U;
        vp->car.trem_vibr_eg_ksr_mult = 0x21U;
        vp->car.attack_decay          = 0xF2U;
        vp->car.sustain_release       = 0x27U;
        vp->car.waveform              = 0U;
        vp->car.ksl                   = 0U;
        vp->car.level                 = 4U;
        vp->base_note_offset          = 0;
    }
}

opl_mus_synth_t *opl_mus_create(uint32_t sample_rate) {
    opl_mus_synth_t *s = (opl_mus_synth_t *)calloc(1, sizeof(opl_mus_synth_t));
    if (s == NULL) {
        return NULL;
    }
    s->sample_rate = sample_rate > 0U ? sample_rate : OPL_MUS_SAMPLE_RATE;
    s->samples_per_tick = (double)s->sample_rate / (double)MUS_TICK_HZ;
    s->master_vol = 100;
    /* ~25 Hz 1st-order AC-coupling DC blocker (matching Sound Blaster analog output stage). */
    s->dc_r = exp((-2.0 * M_PI * 25.0) / (double)s->sample_rate);
    init_tables(s);
    init_default_genmidi(s);
    reset_channels(s);
    return s;
}

void opl_mus_destroy(opl_mus_synth_t *s) {
    if (s != NULL) {
        free(s);
    }
}

int opl_mus_load_genmidi(opl_mus_synth_t *s, const uint8_t *data, size_t len) {
    if (s == NULL || data == NULL || len < 8U + (size_t)OPL_GENMIDI_INSTRS * 36U) {
        return -1;
    }
    if (memcmp(data, "#OPL_II#", 8) != 0) {
        return -1;
    }

    const uint8_t *p = data + 8U;
    for (int i = 0; i < OPL_GENMIDI_INSTRS; ++i) {
        genmidi_instr_t *ins = &s->instrs[i];
        ins->flags = read_le16(p);
        ins->fine_tuning = p[2];
        ins->fixed_note = p[3];
        p += 4;

        for (int v = 0; v < 2; ++v) {
            opl_voice_patch_t *vp = &ins->voice[v];
            vp->mod.trem_vibr_eg_ksr_mult = p[0];
            vp->mod.attack_decay          = p[1];
            vp->mod.sustain_release       = p[2];
            vp->mod.waveform              = p[3] & 0x03U;
            vp->mod.ksl                   = p[4];
            vp->mod.level                 = p[5] & 0x3FU;
            vp->feedback_conn             = p[6];
            vp->car.trem_vibr_eg_ksr_mult = p[7];
            vp->car.attack_decay          = p[8];
            vp->car.sustain_release       = p[9];
            vp->car.waveform              = p[10] & 0x03U;
            vp->car.ksl                   = p[11];
            vp->car.level                 = p[12] & 0x3FU;
            /* p[13] unused */
            vp->base_note_offset          = read_le16s(p + 14);
            p += 16;
        }
    }

    s->genmidi_loaded = 1;
    return 0;
}

static double rate_to_decay_mul(uint8_t rate, uint32_t sample_rate) {
    if (rate == 0U) {
        return 1.0;
    }
    double sec = s_decay_sec[rate & 0x0FU];
    /* Decay to 1/256 (~ -48 dB) over `sec` seconds */
    double steps = sec * (double)sample_rate;
    if (steps < 1.0) {
        return 0.0;
    }
    return exp(-5.545177444479562 / steps);
}

static double rate_to_attack_step(uint8_t rate, uint32_t sample_rate) {
    if (rate == 0U) {
        return 0.0;
    }
    double sec = s_attack_sec[rate & 0x0FU];
    double steps = sec * (double)sample_rate;
    if (steps < 1.0) {
        return 1.0;
    }
    return 1.0 / steps;
}

static void setup_operator(
    opl_mus_synth_t *s,
    opl_op_t *op,
    const opl_op_patch_t *patch,
    double base_hz,
    int eff_note,
    uint8_t velocity_tl_add
) {
    uint8_t ar = (patch->attack_decay >> 4) & 0x0FU;
    uint8_t dr = patch->attack_decay & 0x0FU;
    uint8_t sl = (patch->sustain_release >> 4) & 0x0FU;
    uint8_t rr = patch->sustain_release & 0x0FU;
    uint8_t mult_idx = patch->trem_vibr_eg_ksr_mult & 0x0FU;

    op->phase = 0.0;
    op->mult_idx = mult_idx;
    op->phase_inc = (base_hz * s_mult_table[mult_idx] * (double)SIN_TABLE_LEN) / (double)s->sample_rate;
    op->waveform = patch->waveform & 0x03U;
    op->eg_sustain = (patch->trem_vibr_eg_ksr_mult & 0x20U) ? 1U : 0U;
    op->vibrato = (patch->trem_vibr_eg_ksr_mult & 0x40U) ? 1U : 0U;
    op->tremolo = (patch->trem_vibr_eg_ksr_mult & 0x80U) ? 1U : 0U;

    op->attack_step = rate_to_attack_step(ar, s->sample_rate);
    op->decay_mul = rate_to_decay_mul(dr, s->sample_rate);
    op->release_mul = rate_to_decay_mul(rr > 0U ? rr : 4U, s->sample_rate);
    /* OPL2 sustain level: each step is -3 dB; 15 means -93 dB (silence). */
    op->sustain_lvl = (sl == 15U) ? 0.0 : pow(10.0, (-3.0 * (double)sl) / 20.0);

    /* Apply YM3812 Key Scale Level (00=0, 01=3.0, 10=1.5, 11=6.0 dB/oct above C3). */
    uint32_t ksl_tl = 0U;
    uint8_t ksl_bits = (patch->ksl >> 6) & 0x03U;
    if (ksl_bits != 0U && eff_note > 48) {
        static const double ksl_db_per_oct[4] = { 0.0, 3.0, 1.5, 6.0 };
        double db = ksl_db_per_oct[ksl_bits] * ((double)(eff_note - 48) / 12.0);
        int steps = (int)(db / 0.75);
        if (steps > 0) {
            ksl_tl = (uint32_t)steps;
        }
    }

    uint32_t tl = (uint32_t)(patch->level & 0x3FU) + (uint32_t)velocity_tl_add + ksl_tl;
    if (tl > 63U) {
        tl = 63U;
    }
    op->level_gain = s->tl_tbl[tl];

    if (ar >= 15U) {
        op->env = 1.0;
        op->env_state = ENV_DECAY;
    } else if (ar == 0U) {
        op->env = 0.0;
        op->env_state = ENV_OFF;
    } else {
        op->env = 0.001;
        op->env_state = ENV_ATTACK;
    }
}

static double calc_note_hz(const opl_mus_synth_t *s, int midi_note, int8_t bend, double detune_ratio) {
    if (midi_note < 0) midi_note = 0;
    if (midi_note > 127) midi_note = 127;
    double hz = s->note_freq[midi_note];
    if (bend != 0) {
        /* Standard DMX/MUS pitch bend range: +/- 2 semitones */
        double semis = ((double)bend / 128.0) * 2.0;
        hz *= pow(2.0, semis / 12.0);
    }
    return hz * detune_ratio;
}

static void update_channel_pitch(opl_mus_synth_t *s, uint8_t ch) {
    int8_t bend = s->chans[ch].bend;
    for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
        opl_voice_t *v = &s->voices[i];
        if (!v->active || v->channel != ch) {
            continue;
        }
        int eff_note = (int)v->note + (int)v->base_offset;
        double hz = calc_note_hz(s, eff_note, bend, v->detune_ratio);
        v->mod.phase_inc = (hz * s_mult_table[v->mod.mult_idx] * (double)SIN_TABLE_LEN) / (double)s->sample_rate;
        v->car.phase_inc = (hz * s_mult_table[v->car.mult_idx] * (double)SIN_TABLE_LEN) / (double)s->sample_rate;
    }
}

static int alloc_voice(opl_mus_synth_t *s) {
    /* 1. Completely inactive voice */
    for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
        if (!s->voices[i].active) {
            return i;
        }
    }
    /* 2. Quietest releasing voice */
    int best = -1;
    double min_env = 2.0;
    for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
        if (!s->voices[i].key_on && s->voices[i].car.env < min_env) {
            min_env = s->voices[i].car.env;
            best = i;
        }
    }
    if (best >= 0) {
        return best;
    }
    /* 3. Oldest active voice */
    uint32_t oldest = 0xFFFFFFFFU;
    best = 0;
    for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
        if (s->voices[i].age < oldest) {
            oldest = s->voices[i].age;
            best = i;
        }
    }
    return best;
}

static void start_voice(
    opl_mus_synth_t *s,
    uint8_t ch,
    uint8_t note,
    uint8_t velocity,
    const genmidi_instr_t *ins,
    uint8_t voice_idx
) {
    const opl_voice_patch_t *vp = &ins->voice[voice_idx];
    uint8_t is_additive = vp->feedback_conn & 0x01U;
    /* Skip completely silent GENMIDI voice slots (AR=0) so they never steal active voices. */
    if (((vp->car.attack_decay >> 4) == 0U) && (!is_additive || (vp->mod.attack_decay >> 4) == 0U)) {
        return;
    }

    int slot = alloc_voice(s);
    opl_voice_t *v = &s->voices[slot];

    memset(v, 0, sizeof(*v));
    v->active = 1;
    v->key_on = 1;
    v->channel = ch;
    v->note = note;
    v->velocity = velocity;
    v->voice_idx = voice_idx;
    v->feedback_shift = (vp->feedback_conn >> 1) & 0x07U;
    v->additive = is_additive;
    v->age = ++s->voice_clock;

    int eff_note;
    if ((ins->flags & GENMIDI_FLAG_FIXED) != 0U) {
        eff_note = (int)ins->fixed_note;
        v->base_offset = (int16_t)(eff_note - (int)note);
    } else {
        v->base_offset = vp->base_note_offset;
        eff_note = (int)note + (int)vp->base_note_offset;
    }

    double detune = 1.0;
    if (voice_idx == 1U) {
        double fine = ((double)ins->fine_tuning - 128.0) / 128.0;
        detune = pow(2.0, (fine * 0.25) / 12.0);
    }
    v->detune_ratio = detune;

    int8_t bend = (ch == 15U) ? 0 : s->chans[ch].bend;
    double hz = calc_note_hz(s, eff_note, bend, detune);

    /* Convert MIDI velocity (0..127) into OPL2 carrier attenuation */
    uint8_t vel_tl = 0U;
    if (velocity < 127U) {
        double vnorm = ((double)velocity + 1.0) / 128.0;
        double db_loss = -20.0 * log10(vnorm);
        int steps = (int)(db_loss / 0.75);
        if (steps < 0) steps = 0;
        if (steps > 40) steps = 40;
        vel_tl = (uint8_t)steps;
    }

    setup_operator(s, &v->mod, &vp->mod, hz, eff_note, v->additive ? vel_tl : 0U);
    setup_operator(s, &v->car, &vp->car, hz, eff_note, vel_tl);
}

static void note_on(opl_mus_synth_t *s, uint8_t ch, uint8_t note, uint8_t velocity) {
    int instr_idx;
    if (ch == 15U) {
        if (note < 35U || note > 81U) {
            return;
        }
        instr_idx = 128 + (int)(note - 35U);
    } else {
        instr_idx = (int)(s->chans[ch].program & 0x7FU);
    }
    if (instr_idx < 0 || instr_idx >= OPL_GENMIDI_INSTRS) {
        return;
    }

    const genmidi_instr_t *ins = &s->instrs[instr_idx];
    start_voice(s, ch, note, velocity, ins, 0U);
    if ((ins->flags & GENMIDI_FLAG_2VOICE) != 0U) {
        start_voice(s, ch, note, velocity, ins, 1U);
    }
}

static void note_off(opl_mus_synth_t *s, uint8_t ch, uint8_t note) {
    for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
        opl_voice_t *v = &s->voices[i];
        if (v->active && v->key_on && v->channel == ch && v->note == note) {
            v->key_on = 0;
            if (v->mod.env_state != ENV_OFF) {
                v->mod.env_state = ENV_RELEASE;
            }
            if (v->car.env_state != ENV_OFF) {
                v->car.env_state = ENV_RELEASE;
            }
        }
    }
}

static void channel_all_notes_off(opl_mus_synth_t *s, uint8_t ch, int immediate) {
    for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
        opl_voice_t *v = &s->voices[i];
        if (v->active && v->channel == ch) {
            if (immediate) {
                v->active = 0;
                v->key_on = 0;
            } else {
                v->key_on = 0;
                v->mod.env_state = ENV_RELEASE;
                v->car.env_state = ENV_RELEASE;
            }
        }
    }
}

static void process_mus_events(opl_mus_synth_t *s) {
    if (!s->playing || s->paused || s->mus_data == NULL) {
        return;
    }

    int safety = 0;
    while (s->delay_ticks == 0U && s->playing && safety < 256) {
        ++safety;
        if (s->score_pos >= s->score_end) {
            if (s->looping) {
                s->score_pos = s->score_start;
                reset_channels(s);
                reset_voices(s);
                continue;
            } else {
                s->playing = 0;
                break;
            }
        }

        uint8_t desc = s->mus_data[s->score_pos++];
        uint8_t ch = desc & 0x0FU;
        uint8_t ev_type = (desc >> 4) & 0x07U;
        uint8_t last = (desc >> 7) & 0x01U;

        switch (ev_type) {
            case 0: { /* Release note */
                if (s->score_pos >= s->score_end) break;
                uint8_t note = s->mus_data[s->score_pos++] & 0x7FU;
                note_off(s, ch, note);
                break;
            }
            case 1: { /* Play note */
                if (s->score_pos >= s->score_end) break;
                uint8_t b = s->mus_data[s->score_pos++];
                uint8_t note = b & 0x7FU;
                uint8_t vel = s->chans[ch].last_velocity;
                if ((b & 0x80U) != 0U && s->score_pos < s->score_end) {
                    vel = s->mus_data[s->score_pos++] & 0x7FU;
                    s->chans[ch].last_velocity = vel;
                }
                note_on(s, ch, note, vel);
                break;
            }
            case 2: { /* Pitch wheel */
                if (s->score_pos >= s->score_end) break;
                uint8_t wheel = s->mus_data[s->score_pos++];
                s->chans[ch].bend = (int8_t)((int)wheel - 128);
                update_channel_pitch(s, ch);
                break;
            }
            case 3: { /* System event */
                if (s->score_pos >= s->score_end) break;
                uint8_t sys_ev = s->mus_data[s->score_pos++] & 0x7FU;
                if (sys_ev == 10U) {
                    channel_all_notes_off(s, ch, 1);
                } else if (sys_ev == 11U) {
                    channel_all_notes_off(s, ch, 0);
                } else if (sys_ev == 14U) {
                    s->chans[ch].volume = 127;
                    s->chans[ch].expression = 127;
                    s->chans[ch].pan = 64;
                    s->chans[ch].bend = 0;
                    update_channel_pitch(s, ch);
                }
                break;
            }
            case 4: { /* Controller change */
                if (s->score_pos + 1U >= s->score_end) {
                    s->score_pos = s->score_end;
                    break;
                }
                uint8_t ctrl = s->mus_data[s->score_pos++] & 0x7FU;
                uint8_t val = s->mus_data[s->score_pos++] & 0x7FU;
                if (ctrl == 0U) {
                    s->chans[ch].program = val;
                } else if (ctrl == 3U) {
                    s->chans[ch].volume = val;
                } else if (ctrl == 4U) {
                    s->chans[ch].pan = val;
                } else if (ctrl == 5U) {
                    s->chans[ch].expression = val;
                }
                break;
            }
            case 5: /* End of measure */
                break;
            case 6: /* Score end */
                if (s->looping) {
                    s->score_pos = s->score_start;
                    reset_channels(s);
                    reset_voices(s);
                } else {
                    s->playing = 0;
                }
                last = 0U;
                break;
            default:
                break;
        }

        if (last != 0U) {
            uint32_t delay = 0U;
            uint8_t b = 0U;
            int guard = 0;
            do {
                if (s->score_pos >= s->score_end || guard++ > 5) {
                    break;
                }
                b = s->mus_data[s->score_pos++];
                delay = (delay << 7) | (uint32_t)(b & 0x7FU);
            } while ((b & 0x80U) != 0U);
            s->delay_ticks = delay;
        }
    }
}

int opl_mus_load_song(opl_mus_synth_t *s, const uint8_t *mus_data, size_t mus_len, int looping) {
    if (s == NULL || mus_data == NULL || mus_len < 16U) {
        return -1;
    }
    if (mus_data[0] != 'M' || mus_data[1] != 'U' || mus_data[2] != 'S' || mus_data[3] != 0x1AU) {
        return -1;
    }

    uint16_t score_len = read_le16(mus_data + 4);
    uint16_t score_start = read_le16(mus_data + 6);
    if ((size_t)score_start >= mus_len) {
        return -1;
    }
    size_t score_end = (size_t)score_start + (size_t)score_len;
    if (score_end > mus_len) {
        score_end = mus_len;
    }

    reset_channels(s);
    reset_voices(s);

    s->mus_data = mus_data;
    s->mus_len = mus_len;
    s->score_start = (size_t)score_start;
    s->score_end = score_end;
    s->score_pos = (size_t)score_start;
    s->looping = looping ? 1 : 0;
    s->playing = 1;
    s->paused = 0;
    s->tick_accum = 0.0;
    s->delay_ticks = 0U;
    s->lfo_vib_phase = 0.0;
    s->lfo_trem_phase = 0.0;
    s->dc_prev_in[0] = s->dc_prev_in[1] = 0.0;
    s->dc_prev_out[0] = s->dc_prev_out[1] = 0.0;

    process_mus_events(s);
    return 0;
}

void opl_mus_stop(opl_mus_synth_t *s) {
    if (s == NULL) return;
    s->playing = 0;
    s->paused = 0;
    s->mus_data = NULL;
    s->dc_prev_in[0] = s->dc_prev_in[1] = 0.0;
    s->dc_prev_out[0] = s->dc_prev_out[1] = 0.0;
    reset_voices(s);
}

void opl_mus_pause(opl_mus_synth_t *s, int paused) {
    if (s == NULL) return;
    s->paused = paused ? 1 : 0;
}

void opl_mus_set_volume(opl_mus_synth_t *s, int volume_0_to_127) {
    if (s == NULL) return;
    if (volume_0_to_127 < 0) volume_0_to_127 = 0;
    if (volume_0_to_127 > 127) volume_0_to_127 = 127;
    s->master_vol = volume_0_to_127;
}

int opl_mus_is_playing(const opl_mus_synth_t *s) {
    return (s != NULL && s->playing && !s->paused) ? 1 : 0;
}

static inline double sample_waveform(const opl_mus_synth_t *s, double phase, uint8_t wf) {
    /* Offset by 16 full periods so even negative FM/feedback phase modulation stays positive,
     * avoiding expensive per-sample floor() calls in the 48 kHz inner loop. */
    int32_t idx = (int32_t)(phase + (double)(SIN_TABLE_LEN * 16U)) & (int32_t)SIN_TABLE_MASK;
    switch (wf & 0x03U) {
        case 0: /* Full sine */
            return s->sin_tbl[idx];
        case 1: /* Half-rectified sine */
            return (idx < (int32_t)(SIN_TABLE_LEN / 2U)) ? s->sin_tbl[idx] : 0.0;
        case 2: /* Absolute sine */
            return fabs(s->sin_tbl[idx]);
        case 3: /* Quarter-period pulse sine */
            return ((idx & (int32_t)(SIN_TABLE_LEN / 2U - 1U)) < (int32_t)(SIN_TABLE_LEN / 4U))
                       ? fabs(s->sin_tbl[idx])
                       : 0.0;
        default:
            return s->sin_tbl[idx];
    }
}

static inline double step_envelope(opl_op_t *op) {
    switch (op->env_state) {
        case ENV_ATTACK:
            op->env += op->attack_step;
            if (op->env >= 1.0) {
                op->env = 1.0;
                op->env_state = ENV_DECAY;
            }
            break;
        case ENV_DECAY:
            op->env *= op->decay_mul;
            if (op->env <= op->sustain_lvl) {
                op->env = op->sustain_lvl;
                op->env_state = op->eg_sustain ? ENV_SUSTAIN : ENV_RELEASE;
            }
            break;
        case ENV_SUSTAIN:
            break;
        case ENV_RELEASE:
            op->env *= op->release_mul;
            if (op->env < 0.0005) {
                op->env = 0.0;
                op->env_state = ENV_OFF;
            }
            break;
        default:
            op->env = 0.0;
            break;
    }
    return op->env;
}

void opl_mus_render(opl_mus_synth_t *s, int16_t *out_stereo, size_t frames, int additive) {
    if (out_stereo == NULL || frames == 0U) {
        return;
    }
    if (!additive) {
        memset(out_stereo, 0, frames * 2U * sizeof(int16_t));
    }
    if (s == NULL || !s->playing || s->paused || s->master_vol <= 0) {
        return;
    }

    const double master_gain = ((double)s->master_vol / 127.0) * 0.65;
    const double vib_inc = (6.1 * (double)SIN_TABLE_LEN) / (double)s->sample_rate;
    const double trem_inc = (3.7 * (double)SIN_TABLE_LEN) / (double)s->sample_rate;
    const double dc_r = s->dc_r;

    for (size_t f = 0; f < frames; ++f) {
        /* Advance 140 Hz .MUS tick sequencer */
        s->tick_accum += 1.0;
        while (s->tick_accum >= s->samples_per_tick) {
            s->tick_accum -= s->samples_per_tick;
            if (s->delay_ticks > 0U) {
                s->delay_ticks--;
            }
            if (s->delay_ticks == 0U) {
                process_mus_events(s);
            }
        }

        s->lfo_vib_phase += vib_inc;
        if (s->lfo_vib_phase >= (double)SIN_TABLE_LEN) s->lfo_vib_phase -= (double)SIN_TABLE_LEN;
        s->lfo_trem_phase += trem_inc;
        if (s->lfo_trem_phase >= (double)SIN_TABLE_LEN) s->lfo_trem_phase -= (double)SIN_TABLE_LEN;

        double vib_val = 1.0 + 0.006 * s->sin_tbl[(uint32_t)s->lfo_vib_phase & SIN_TABLE_MASK];
        double trem_val = 1.0 - 0.12 * (0.5 + 0.5 * s->sin_tbl[(uint32_t)s->lfo_trem_phase & SIN_TABLE_MASK]);

        double mix_l = 0.0;
        double mix_r = 0.0;

        for (int i = 0; i < OPL_MUS_NUM_VOICES; ++i) {
            opl_voice_t *v = &s->voices[i];
            if (!v->active) {
                continue;
            }

            double mod_env = step_envelope(&v->mod);
            double car_env = step_envelope(&v->car);

            if (v->car.env_state == ENV_OFF && (!v->additive || v->mod.env_state == ENV_OFF)) {
                v->active = 0;
                continue;
            }

            double mod_amp = mod_env * v->mod.level_gain * (v->mod.tremolo ? trem_val : 1.0);
            double car_amp = car_env * v->car.level_gain * (v->car.tremolo ? trem_val : 1.0);

            double fb = 0.0;
            if (v->feedback_shift > 0U) {
                fb = 0.5 * (v->prev_mod[0] + v->prev_mod[1]) * s_fb_table[v->feedback_shift] *
                     ((double)SIN_TABLE_LEN / (2.0 * M_PI));
            }
            double mod_out = sample_waveform(s, v->mod.phase + fb, v->mod.waveform) * mod_amp;
            v->prev_mod[1] = v->prev_mod[0];
            v->prev_mod[0] = mod_out;

            double voice_out;
            if (v->additive) {
                double car_out = sample_waveform(s, v->car.phase, v->car.waveform) * car_amp;
                voice_out = 0.5 * (mod_out + car_out);
            } else {
                /* Authentic OPL2 FM modulation index (modulator -> carrier phase table units). */
                double phase_mod = mod_out * (double)SIN_TABLE_LEN * 1.25;
                voice_out = sample_waveform(s, v->car.phase + phase_mod, v->car.waveform) * car_amp;
            }

            v->mod.phase += v->mod.phase_inc * (v->mod.vibrato ? vib_val : 1.0);
            if (v->mod.phase >= (double)SIN_TABLE_LEN) {
                v->mod.phase -= (double)SIN_TABLE_LEN;
            }
            v->car.phase += v->car.phase_inc * (v->car.vibrato ? vib_val : 1.0);
            if (v->car.phase >= (double)SIN_TABLE_LEN) {
                v->car.phase -= (double)SIN_TABLE_LEN;
            }

            const mus_chan_t *mc = &s->chans[v->channel];
            double ch_vol = ((double)mc->volume / 127.0) * ((double)mc->expression / 127.0);
            double pan_r = (double)mc->pan / 127.0;
            double pan_l = 1.0 - pan_r;
            /* Constant-ish power pan lift so center is ~0.75 instead of 0.5 */
            double gain_l = (0.5 + 0.5 * pan_l) * ch_vol;
            double gain_r = (0.5 + 0.5 * pan_r) * ch_vol;

            mix_l += voice_out * gain_l;
            mix_r += voice_out * gain_r;
        }

        /* AC-coupling DC blocker removes unipolar bias from OPL2 waveforms 1/2/3. */
        double ac_l = mix_l - s->dc_prev_in[0] + dc_r * s->dc_prev_out[0];
        double ac_r = mix_r - s->dc_prev_in[1] + dc_r * s->dc_prev_out[1];
        s->dc_prev_in[0] = mix_l;
        s->dc_prev_in[1] = mix_r;
        s->dc_prev_out[0] = ac_l;
        s->dc_prev_out[1] = ac_r;

        /* Smooth soft limiter (knee at 0.85, ceiling < 0.97) + convert to S16LE. */
        double sl = ac_l * master_gain;
        double sr = ac_r * master_gain;
        if (sl > 0.85) sl = 0.85 + 0.12 * ((sl - 0.85) / (0.12 + (sl - 0.85)));
        else if (sl < -0.85) sl = -0.85 - 0.12 * ((-sl - 0.85) / (0.12 + (-sl - 0.85)));
        if (sr > 0.85) sr = 0.85 + 0.12 * ((sr - 0.85) / (0.12 + (sr - 0.85)));
        else if (sr < -0.85) sr = -0.85 - 0.12 * ((-sr - 0.85) / (0.12 + (-sr - 0.85)));

        int32_t il = (int32_t)(sl * 32000.0);
        int32_t ir = (int32_t)(sr * 32000.0);
        if (additive) {
            il += (int32_t)out_stereo[f * 2U];
            ir += (int32_t)out_stereo[f * 2U + 1U];
        }
        if (il > 32767) il = 32767;
        if (il < -32768) il = -32768;
        if (ir > 32767) ir = 32767;
        if (ir < -32768) ir = -32768;

        out_stereo[f * 2U] = (int16_t)il;
        out_stereo[f * 2U + 1U] = (int16_t)ir;
    }
}
