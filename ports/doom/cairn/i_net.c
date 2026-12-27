/*
 * Cairn OS Single-Player Local Network Stub for id Software DOOM (`i_net.c`).
 */

#include <stdlib.h>
#include <string.h>

#include "d_net.h"
#include "doomstat.h"
#include "i_net.h"
#include "i_system.h"
#include "m_argv.h"

void I_InitNetwork(void) {
    doomcom = (doomcom_t *)calloc(1U, sizeof(doomcom_t));
    if (doomcom == NULL) {
        I_Error("I_InitNetwork: out of memory");
    }

    int i = M_CheckParm("-dup");
    if (i && i < myargc - 1) {
        doomcom->ticdup = (short)(myargv[i + 1][0] - '0');
        if (doomcom->ticdup < 1) doomcom->ticdup = 1;
        if (doomcom->ticdup > 9) doomcom->ticdup = 9;
    } else {
        doomcom->ticdup = 1;
    }

    doomcom->extratics = M_CheckParm("-extratic") ? 1 : 0;
    doomcom->id = DOOMCOM_ID;
    doomcom->numplayers = 1;
    doomcom->numnodes = 1;
    doomcom->deathmatch = 0;
    doomcom->consoleplayer = 0;
    netgame = false;
}

void I_NetCmd(void) {
    if (doomcom->command == CMD_SEND) {
        /* Single-player local mode: nothing to transmit. */
    } else if (doomcom->command == CMD_GET) {
        doomcom->remotenode = -1;
    }
}
