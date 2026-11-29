// The kernel's configuration, as Android reads it (Debug.isVmapStack,
// VINTF): /proc/config.gz, a gzip stream zlib inflates, of CONFIG_ lines,
// among them CONFIG_IKCONFIG_PROC (the file itself) and CONFIG_VMAP_STACK.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

int main(void) {
    int fd = open("/proc/config.gz", O_RDONLY);
    if (fd < 0) {
        printf("kconfig: no /proc/config.gz\n");
        return 1;
    }
    unsigned char in[65536];
    ssize_t n = read(fd, in, sizeof in);
    close(fd);
    if (n < 18 || in[0] != 0x1f || in[1] != 0x8b) {
        printf("kconfig: not a gzip stream (%zd bytes)\n", n);
        return 1;
    }
    static char out[1 << 20];
    z_stream z = {0};
    if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK) return 1;
    z.next_in = in;
    z.avail_in = (uInt)n;
    z.next_out = (unsigned char *)out;
    z.avail_out = sizeof out - 1;
    int r = inflate(&z, Z_FINISH);
    inflateEnd(&z);
    if (r != Z_STREAM_END) {
        printf("kconfig: inflate %d\n", r);
        return 1;
    }
    out[z.total_out] = 0;
    const char *want[] = {"CONFIG_IKCONFIG_PROC=y\n", "CONFIG_VMAP_STACK=y\n", "CONFIG_ANDROID_BINDERFS=y\n", "CONFIG_SECURITY_SELINUX=y\n"};
    for (unsigned i = 0; i < sizeof want / sizeof *want; i++) {
        if (!strstr(out, want[i])) {
            printf("kconfig: no %s", want[i]);
            return 1;
        }
    }
    printf("kconfig ok\n");
    return 0;
}
