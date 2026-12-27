/*
 * Minimal Cairn OS L0 native C smoke-test program (`hello-src`).
 * Built on-device via `stone install hello-src` using `tcc` + `cairn-sdk`.
 */

#include "cairn_app.h"

#if defined(__ELF__)
__attribute__((used, section(".rodata.cairn.abi")))
#endif
const char __cairn_abi_layer_tag[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'N', '0', '\0', '\0', '\0', '\0'
};

int cairn_main(int argc, const char **argv) {
    (void)argc;
    (void)argv;
    cairn_puts("hello from Cairn OS source package (built on-device with tcc + cairn-sdk)!");
    (void)cairn_flush();
    return 0;
}

CAIRN_MAIN()
