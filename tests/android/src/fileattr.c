// Inode flags and project ids as vold sets them on a device's /data
// (SetQuotaInherit, SetQuotaProjectId: FS_IOC_GETFLAGS/SETFLAGS and
// FS_IOC_FSGETXATTR/FSSETXATTR): a directory given project inheritance and
// an id, a file and a directory made in it taking the id (and the
// directory the flag), the xflags those stand for, a flag past ext4's
// visible ones refused, casefolding refused on a directory with entries.
// Run as root, in a directory of its own made in the working directory,
// on a filesystem with ext4's project quota and casefolding (a host tree
// under gex; on Linux an ext4 made with -O project,quota,casefold).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define PROJINHERIT 0x20000000u
#define CASEFOLD 0x40000000u
#define EXTENTS 0x00080000u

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

// Flags (less extents, which ext4 gives every inode) and project id.
static void show(const char *what, const char *path, const char *want) {
    char got[64];
    int fd = open(path, O_RDONLY);
    unsigned flags = 0;
    struct fsxattr fsx = {0};
    if (fd < 0 || ioctl(fd, FS_IOC_GETFLAGS, &flags) || ioctl(fd, FS_IOC_FSGETXATTR, &fsx)) {
        snprintf(got, sizeof got, "%s", strerror(errno));
    } else {
        snprintf(got, sizeof got, "flags %x xflags %x projid %u", flags & ~EXTENTS, fsx.fsx_xflags, fsx.fsx_projid);
    }
    if (fd >= 0)
        close(fd);
    expect(what, got, want);
}

int main(void) {
    char dir[64], f[96], sub[96];
    snprintf(dir, sizeof dir, "fileattr-%d", getpid());
    snprintf(f, sizeof f, "%s/f", dir);
    snprintf(sub, sizeof sub, "%s/sub", dir);
    if (mkdir(dir, 0771) != 0) {
        printf("mkdir: %s\n", strerror(errno));
        return 1;
    }
    show("fresh directory", dir, "flags 0 xflags 0 projid 0");
    // vold's SetQuotaInherit, then SetQuotaProjectId.
    int fd = open(dir, O_RDONLY);
    unsigned flags = 0;
    ioctl(fd, FS_IOC_GETFLAGS, &flags);
    flags |= PROJINHERIT;
    expect("set projinherit", err(ioctl(fd, FS_IOC_SETFLAGS, &flags)), "ok");
    struct fsxattr fsx;
    ioctl(fd, FS_IOC_FSGETXATTR, &fsx);
    fsx.fsx_projid = 1077;
    expect("set projid", err(ioctl(fd, FS_IOC_FSSETXATTR, &fsx)), "ok");
    show("directory", dir, "flags 20000000 xflags 200 projid 1077");
    // A flag past ext4's visible ones.
    unsigned past = flags | 0x80000000u;
    expect("an unknown flag", err(ioctl(fd, FS_IOC_SETFLAGS, &past)), strerror(EOPNOTSUPP));
    close(fd);

    int ff = open(f, O_CREAT | O_WRONLY, 0644);
    close(ff);
    mkdir(sub, 0771);
    show("file made in it", f, "flags 0 xflags 0 projid 1077");
    show("directory made in it", sub, "flags 20000000 xflags 200 projid 1077");

    // Casefolding a directory with an entry in it.
    fd = open(dir, O_RDONLY);
    unsigned cf = PROJINHERIT | CASEFOLD;
    expect("casefold with entries", err(ioctl(fd, FS_IOC_SETFLAGS, &cf)), strerror(ENOTEMPTY));
    close(fd);

    unlink(f);
    rmdir(sub);
    rmdir(dir);
    printf(bad ? "fileattr wrong\n" : "fileattr ok\n");
    return bad;
}
