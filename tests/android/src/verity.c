// fs-verity as Android's /data has it (ext4 or f2fs with CONFIG_FS_VERITY;
// AccessPersistence and ResilientAtomicFile protect what they write so):
// a file of 10000 bytes given verity with 4096-byte blocks, with and
// without a salt; its digest (printed: it depends on the contents alone,
// so Linux's run is the answer), its flag, the descriptor and tree read
// back, a second enable EEXIST, an open for writing EPERM, a salt too long
// EMSGSIZE and a block not a power of two EINVAL. Run as root in a
// directory of its own made in the working directory (on Linux an ext4
// made with -O verity).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/fsverity.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad;

static void expect(const char *what, const char *got, const char *want) {
    int ok = strcmp(got, want) == 0;
    if (!ok)
        bad = 1;
    printf("%s: %s%s%s%s\n", what, got, ok ? "" : " (wanted ", ok ? "" : want, ok ? "" : ")");
}

static const char *err(int r) {
    return r == 0 ? "ok" : strerror(errno);
}

static int make(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    for (int i = 0; i < 10000; i++) {
        unsigned char c = (unsigned char)(i * 7 + i / 256);
        write(fd, &c, 1);
    }
    close(fd);
    return open(path, O_RDONLY);
}

static int enable(int fd, const char *salt, unsigned salt_size, unsigned block) {
    struct fsverity_enable_arg a = {0};
    a.version = 1;
    a.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    a.block_size = block;
    a.salt_size = salt_size;
    a.salt_ptr = (uintptr_t)salt;
    return ioctl(fd, FS_IOC_ENABLE_VERITY, &a);
}

static void digest(const char *what, int fd, const char *want_hex) {
    _Alignas(struct fsverity_digest) unsigned char buf[sizeof(struct fsverity_digest) + 64] = {0};
    struct fsverity_digest *d = (struct fsverity_digest *)buf;
    d->digest_size = 64;
    if (ioctl(fd, FS_IOC_MEASURE_VERITY, d) != 0) {
        printf("%s: %s\n", what, strerror(errno));
        bad = 1;
        return;
    }
    char got[160];
    int pos = snprintf(got, sizeof got, "alg %u size %u ", d->digest_algorithm, d->digest_size);
    for (int i = 0; i < d->digest_size && pos + 2 < (int)sizeof got; i++)
        pos += snprintf(got + pos, sizeof got - pos, "%02x", d->digest[i]);
    char want[160];
    snprintf(want, sizeof want, "alg 1 size 32 %s", want_hex);
    expect(what, got, want);
}

static long metadata(int fd, unsigned type, unsigned char *buf, unsigned len) {
    struct fsverity_read_metadata_arg a = {0};
    a.metadata_type = type;
    a.offset = 0;
    a.length = len;
    a.buf_ptr = (uintptr_t)buf;
    return ioctl(fd, FS_IOC_READ_VERITY_METADATA, &a);
}

int main(void) {
    char dir[64], f[96], g[96];
    char got[64];
    snprintf(dir, sizeof dir, "verity-%d", getpid());
    snprintf(f, sizeof f, "%s/f", dir);
    snprintf(g, sizeof g, "%s/g", dir);
    if (mkdir(dir, 0755) != 0) {
        printf("mkdir: %s\n", strerror(errno));
        return 1;
    }
    int fd = make(f);
    expect("not a power of two", err(enable(fd, NULL, 0, 3000)), strerror(EINVAL));
    char long_salt[40] = {0};
    expect("a salt too long", err(enable(fd, long_salt, 33, 4096)), strerror(EMSGSIZE));
    expect("enable", err(enable(fd, NULL, 0, 4096)), "ok");
    expect("enable again", err(enable(fd, NULL, 0, 4096)), strerror(EEXIST));
    digest("digest", fd, "c2ec13393cca7e10e9b9da43c5fd4c231dafb68850418cdcd98ef502e60e9e5a");
    unsigned flags = 0;
    ioctl(fd, FS_IOC_GETFLAGS, &flags);
    expect("verity flag", flags & FS_VERITY_FL ? "set" : "clear", "set");
    unsigned char md[8192];
    snprintf(got, sizeof got, "%ld", metadata(fd, FS_VERITY_METADATA_TYPE_DESCRIPTOR, md, sizeof md));
    expect("descriptor bytes", got, "256");
    snprintf(got, sizeof got, "%ld", metadata(fd, FS_VERITY_METADATA_TYPE_MERKLE_TREE, md, sizeof md));
    expect("tree bytes", got, "4096");
    long sig = metadata(fd, FS_VERITY_METADATA_TYPE_SIGNATURE, md, sizeof md);
    expect("signature", sig < 0 ? strerror(errno) : "some", strerror(ENODATA));
    expect("open for writing", open(f, O_WRONLY) < 0 ? strerror(errno) : "opened", strerror(EPERM));
    close(fd);

    int fg = make(g);
    expect("enable salted", err(enable(fg, "android", 7, 4096)), "ok");
    digest("salted digest", fg, "c0604b2758e9126a4c35229f5049bf9cb9ff00861787639535036ae72d072cc3");
    close(fg);

    unlink(f);
    unlink(g);
    rmdir(dir);
    printf(bad ? "verity wrong\n" : "verity ok\n");
    return bad;
}
