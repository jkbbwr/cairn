/*
 * Cairn OS C11 child IPC responder (`ipc-pong.elf`).
 *
 * Spawned concurrently by `ipc-ping` via `cairn_ipc_spawn("ipc-pong", ...)`.
 * Attaches to the parent-provisioned zero-copy SPSC ring + shared BufferSlab
 * via `cairn_ipc_attach_parent()`, answers each `OP_PING` with a `PONG` reply,
 * and exits cleanly on `OP_STOP`.
 */

#include <cairn_app.h>

#define IPC_OP_PING 1U
#define IPC_OP_STOP 2U

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    uint32_t my_dom = cairn_domain_id();
    cairn_ipc_channel_t ch;
    if (cairn_ipc_attach_parent(&ch) < 0) {
        cairn_printf("[ipc-pong] no parent IPC channel attached (launch via ipc-ping)\n");
        return 1;
    }

    uint32_t count = 0U;
    uint8_t rx[256];

    for (;;) {
        if (cairn_lifecycle_poll() != CAIRN_LIFECYCLE_NONE) {
            break;
        }

        uint16_t op = 0U;
        uint64_t tag = 0U;
        int64_t n = cairn_ipc_recv(&ch, &op, &tag, rx, sizeof(rx), 2000U);
        if (n == CAIRN_ERR_AGAIN) {
            continue;
        }
        if (n < 0) {
            return 1;
        }

        if (op == IPC_OP_STOP) {
            (void)cairn_ipc_reply(&ch, tag, 0, (const uint8_t *)"BYE", 3U);
            break;
        }

        if (op == IPC_OP_PING) {
            ++count;
            char reply[64];
            int64_t reply_len =
                cairn_snprintf(reply, sizeof(reply), "PONG #%u from dom=%u", count, my_dom);

            cairn_printf("[ipc-pong dom=%u] recv \"%.*s\" -> replying \"%s\"\n",
                         my_dom, (int)n, (const char *)rx, reply);

            if (cairn_ipc_reply(&ch, tag, 0, (const uint8_t *)reply, (size_t)reply_len) < 0) {
                return 1;
            }
        } else {
            (void)cairn_ipc_reply(&ch, tag, CAIRN_ERR_NOSYS, (const uint8_t *)0, 0U);
        }
    }

    return 0;
}
