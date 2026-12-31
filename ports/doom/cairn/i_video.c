/*
 * Cairn OS Video & Input Backend for id Software DOOM (`i_video.c`).
 *
 * Opens a 320x200 ARGB8888/BGRX8888 compositor surface via `cairn_fb_window_open`,
 * converts Doom's 256-color PLAYPAL framebuffer (`screens[0]`, 320x200) into it
 * (with aspect-preserving scaling handled by `fb-svc`), presents frames via
 * `cairn_fb_present`, and translates `cairn_fb_poll_event` keyboard/mouse/close
 * events into Doom `event_t` messages.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"

#include "d_event.h"
#include "d_main.h"
#include "doomdef.h"
#include "doomstat.h"
#include "i_system.h"
#include "i_video.h"
#include "v_video.h"

static cairn_fb_window_t g_win;
static int               g_fb_open = 0;
static uint32_t          g_palette[256];
static int               g_mouse_buttons = 0;
static int               g_last_mouse_x = -1;
static int               g_last_mouse_y = -1;
static uint64_t          g_fps_window_start_ns = 0ULL;
static uint32_t          g_fps_frames = 0U;
static uint32_t          g_last_fps = 0xFFFFFFFFU;

/* Translate Linux evdev keycode + optional ASCII byte into Doom KEY_* / ASCII. */
static int translate_evdev_key(uint32_t code, uint8_t ascii) {
    switch (code) {
        case 1:   return KEY_ESCAPE;
        case 14:  return KEY_BACKSPACE;
        case 15:  return KEY_TAB;
        case 28:  return KEY_ENTER;
        case 96:  return KEY_ENTER; /* KP_ENTER */
        case 29:  return KEY_RCTRL; /* LEFTCTRL -> fire */
        case 97:  return KEY_RCTRL; /* RIGHTCTRL -> fire */
        case 42:  return KEY_RSHIFT; /* LEFTSHIFT -> run */
        case 54:  return KEY_RSHIFT; /* RIGHTSHIFT -> run */
        case 56:  return KEY_RALT; /* LEFTALT -> strafe */
        case 100: return KEY_RALT; /* RIGHTALT -> strafe */
        case 103: return KEY_UPARROW;
        case 108: return KEY_DOWNARROW;
        case 105: return KEY_LEFTARROW;
        case 106: return KEY_RIGHTARROW;
        case 57:  return ' ';
        case 12:  return KEY_MINUS;
        case 13:  return KEY_EQUALS;
        case 59:  return KEY_F1;
        case 60:  return KEY_F2;
        case 61:  return KEY_F3;
        case 62:  return KEY_F4;
        case 63:  return KEY_F5;
        case 64:  return KEY_F6;
        case 65:  return KEY_F7;
        case 66:  return KEY_F8;
        case 67:  return KEY_F9;
        case 68:  return KEY_F10;
        case 87:  return KEY_F11;
        case 88:  return KEY_F12;
        case 119: return KEY_PAUSE;
        /* Direct QWERTY scancodes (useful on key-up when ascii may be 0) */
        case 2:   return '1';
        case 3:   return '2';
        case 4:   return '3';
        case 5:   return '4';
        case 6:   return '5';
        case 7:   return '6';
        case 8:   return '7';
        case 9:   return '8';
        case 10:  return '9';
        case 11:  return '0';
        case 16:  return 'q';
        case 17:  return 'w';
        case 18:  return 'e';
        case 19:  return 'r';
        case 20:  return 't';
        case 21:  return 'y';
        case 22:  return 'u';
        case 23:  return 'i';
        case 24:  return 'o';
        case 25:  return 'p';
        case 30:  return 'a';
        case 31:  return 's';
        case 32:  return 'd';
        case 33:  return 'f';
        case 34:  return 'g';
        case 35:  return 'h';
        case 36:  return 'j';
        case 37:  return 'k';
        case 38:  return 'l';
        case 44:  return 'z';
        case 45:  return 'x';
        case 46:  return 'c';
        case 47:  return 'v';
        case 48:  return 'b';
        case 49:  return 'n';
        case 50:  return 'm';
        case 51:  return ',';
        case 52:  return '.';
        case 53:  return '/';
        default:
            break;
    }
    if (ascii >= 'A' && ascii <= 'Z') {
        return (int)(ascii + ('a' - 'A'));
    }
    if (ascii >= 0x20U && ascii < 0x7FU) {
        return (int)ascii;
    }
    return 0;
}

void I_InitGraphics(void) {
    memset(&g_win, 0, sizeof(g_win));
    g_fb_open = 0;

    /* Open DOOM's native 320x200 surface (256 KiB, 4x less bandwidth than 640x400);
       fb-svc performs aspect-preserving scaling cleanly to fit any tiled or fullscreen window. */
    int64_t rc = cairn_fb_window_open("DOOM", SCREENWIDTH, SCREENHEIGHT, CAIRN_FB_FLAG_FIXED_SIZE, &g_win);
    if (rc == 0 && g_win.pixels != NULL) {
        g_fb_open = 1;
        memset(g_win.pixels, 0, (size_t)g_win.stride * (size_t)g_win.height * sizeof(uint32_t));
        fprintf(stderr, "I_InitGraphics: opened %ux%u Cairn window (surface %u)\n",
                g_win.width, g_win.height, g_win.surface_id);
    } else {
        fprintf(stderr, "I_InitGraphics: fb-svc unavailable (rc=%lld), running headless\n",
                (long long)rc);
    }

    /* Initialize default grayscale palette until PLAYPAL is uploaded. */
    for (uint32_t i = 0; i < 256U; ++i) {
        g_palette[i] = 0xFF000000U | (i << 16) | (i << 8) | i;
    }
}

void I_ShutdownGraphics(void) {
    if (g_fb_open) {
        (void)cairn_fb_window_close(&g_win);
        g_fb_open = 0;
    }
}

void I_SetPalette(byte *palette) {
    if (palette == NULL) {
        return;
    }
    const byte *gamma = gammatable[usegamma];
    for (int i = 0; i < 256; ++i) {
        uint32_t r = gamma[palette[i * 3 + 0]];
        uint32_t g = gamma[palette[i * 3 + 1]];
        uint32_t b = gamma[palette[i * 3 + 2]];
        g_palette[i] = 0xFF000000U | (r << 16) | (g << 8) | b;
    }
}

void I_UpdateNoBlit(void) {
    /* Nothing required before direct rendering. */
}

void I_FinishUpdate(void) {
    if (!g_fb_open || g_win.pixels == NULL || screens[0] == NULL) {
        return;
    }

    const byte *src = screens[0];
    uint32_t *dst = g_win.pixels;
    uint32_t stride = g_win.stride;

    /* 1x native 320x200 palette conversion (compositor handles aspect-fit scaling to tile size) */
    uint32_t copy_w = g_win.width < SCREENWIDTH ? g_win.width : SCREENWIDTH;
    uint32_t copy_h = g_win.height < SCREENHEIGHT ? g_win.height : SCREENHEIGHT;
    for (uint32_t y = 0; y < copy_h; ++y) {
        const byte *srow = src + y * SCREENWIDTH;
        uint32_t *drow = dst + y * stride;
        for (uint32_t x = 0; x < copy_w; ++x) {
            drow[x] = g_palette[srow[x]];
        }
    }
    (void)cairn_fb_present(&g_win, 0U, 0U, copy_w, copy_h);

    /* Update live FPS counter in the compositor window title bar every ~500 ms. */
    g_fps_frames++;
    uint64_t now_ns = cairn_time_ns();
    if (g_fps_window_start_ns == 0ULL) {
        g_fps_window_start_ns = now_ns;
    } else if (now_ns > g_fps_window_start_ns) {
        uint64_t dt_ns = now_ns - g_fps_window_start_ns;
        if (dt_ns >= 500000000ULL) {
            uint32_t fps = (uint32_t)(((uint64_t)g_fps_frames * 1000000000ULL + (dt_ns / 2ULL)) / dt_ns);
            g_fps_frames = 0U;
            g_fps_window_start_ns = now_ns;
            if (fps != g_last_fps) {
                g_last_fps = fps;
                char title[48];
                snprintf(title, sizeof(title), "DOOM - %u FPS", fps);
                (void)cairn_fb_set_title(&g_win, title);
            }
        }
    }
}

void I_ReadScreen(byte *scr) {
    memcpy(scr, screens[0], SCREENWIDTH * SCREENHEIGHT);
}

void I_BeginRead(void) {}
void I_EndRead(void) {}

/* Called by I_StartTic() to poll compositor input and feed Doom's event queue. */
void I_GetEvent(void) {
    if (!g_fb_open) {
        int32_t lc = cairn_lifecycle_poll();
        if (lc == CAIRN_LIFECYCLE_STOP || lc == CAIRN_LIFECYCLE_SHUTDOWN ||
            lc == CAIRN_LIFECYCLE_INTERRUPT) {
            I_Quit();
        }
        return;
    }

    cairn_fb_event_t ev;
    int budget = 64;
    while (budget-- > 0 && cairn_fb_poll_event(&g_win, &ev) > 0) {
        if (ev.kind == CAIRN_FB_EVENT_CLOSE) {
            I_Quit();
            return;
        }

        if (ev.kind == CAIRN_FB_EVENT_KEY) {
            int key = translate_evdev_key(ev.code, ev.ascii_or_btn);
            if (key != 0) {
                event_t dev;
                dev.type = (ev.flags & CAIRN_FB_MOD_PRESSED) ? ev_keydown : ev_keyup;
                dev.data1 = key;
                dev.data2 = 0;
                dev.data3 = 0;
                D_PostEvent(&dev);
            }
        } else if (ev.kind == CAIRN_FB_EVENT_POINTER_BUTTON) {
            int bit = 0;
            if (ev.ascii_or_btn == 0U) bit = 1;
            else if (ev.ascii_or_btn == 1U) bit = 2;
            else if (ev.ascii_or_btn == 2U) bit = 4;

            if (bit != 0) {
                if (ev.flags & CAIRN_FB_MOD_PRESSED) {
                    g_mouse_buttons |= bit;
                } else {
                    g_mouse_buttons &= ~bit;
                }
                event_t dev;
                dev.type = ev_mouse;
                dev.data1 = g_mouse_buttons;
                dev.data2 = 0;
                dev.data3 = 0;
                D_PostEvent(&dev);
            }
        } else if (ev.kind == CAIRN_FB_EVENT_POINTER_MOVE) {
            static uint64_t g_last_mouse_ns = 0ULL;
            uint64_t now_ns = cairn_time_ns();
            int dx = 0;
            int dy = 0;
            if (ev.flags & CAIRN_FB_MOD_ABS) {
                /* Re-anchor cleanly after focus loss / long idle gaps so returning focus never
                 * causes a large synthetic camera jump. */
                if (g_last_mouse_x >= 0 && g_last_mouse_ns != 0ULL &&
                    now_ns >= g_last_mouse_ns && (now_ns - g_last_mouse_ns) < 250000000ULL) {
                    dx = (ev.x - g_last_mouse_x) * 4;
                    dy = (g_last_mouse_y - ev.y) * 4;
                }
                g_last_mouse_x = ev.x;
                g_last_mouse_y = ev.y;
            } else {
                dx = ev.x * 4;
                dy = -ev.y * 4;
            }
            g_last_mouse_ns = now_ns;
            if (dx != 0 || dy != 0) {
                event_t dev;
                dev.type = ev_mouse;
                dev.data1 = g_mouse_buttons;
                dev.data2 = dx;
                dev.data3 = dy;
                D_PostEvent(&dev);
            }
        }
    }
}
