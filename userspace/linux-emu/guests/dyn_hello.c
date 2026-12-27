#define _GNU_SOURCE

#include <stdio.h>
#include <sys/utsname.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct utsname uts;
    if (uname(&uts) != 0) {
        return 1;
    }
    printf("hello from dynamically-linked glibc ELF! (%s %s %s, pid=%ld, argc=%d, argv0=%s)\n",
           uts.sysname,
           uts.release,
           uts.machine,
           (long)getpid(),
           argc,
           (argc > 0 && argv[0]) ? argv[0] : "(null)");
    fflush(stdout);
    return 0;
}
