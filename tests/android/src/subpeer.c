// Mount propagation into a bind of a subdirectory, as Android's init sets
// up /data_mirror: with /data shared, /data/user is bind-mounted (rec) at
// /data_mirror/data_ce/null; a later bind of /data/data onto /data/user/0
// must show at /data_mirror/data_ce/null/0 too (the copy is a peer of the
// /data mount, showing its "user" directory, and a mount at "user/0"
// there spreads to it at "0"). Run as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad;

static void expect(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "yes" : "NO");
    if (!ok) bad = 1;
}

static void must(int r, const char *what) {
    if (r) {
        printf("subpeer: %s: %s\n", what, strerror(errno));
        exit(1);
    }
}

int main(void) {
    char base[] = "/tmp/subpeer-XXXXXX";
    if (!mkdtemp(base)) return 1;
    char data[128], mirror[128], p[256];
    snprintf(data, sizeof data, "%s/data", base);
    snprintf(mirror, sizeof mirror, "%s/mirror", base);
    mkdir(data, 0755);
    mkdir(mirror, 0755);
    // A private start, so nothing of this spreads outside the test.
    must(mount("tmpfs", base, "tmpfs", 0, NULL), "mount the base");
    must(mount(NULL, base, NULL, MS_PRIVATE, NULL), "make the base private");
    mkdir(data, 0755);
    mkdir(mirror, 0755);
    must(mount("tmpfs", data, "tmpfs", 0, NULL), "mount data");
    must(mount(NULL, data, NULL, MS_SHARED, NULL), "make data shared");
    snprintf(p, sizeof p, "%s/user", data);
    mkdir(p, 0711);
    snprintf(p, sizeof p, "%s/user/0", data);
    mkdir(p, 0711);
    snprintf(p, sizeof p, "%s/data", data);
    mkdir(p, 0771);
    snprintf(p, sizeof p, "%s/data/com.example.app", data);
    mkdir(p, 0700);
    // The mirror of /data/user, before /data/user/0 is anything.
    char user[256], user0[256], dd[256];
    snprintf(user, sizeof user, "%s/user", data);
    snprintf(user0, sizeof user0, "%s/user/0", data);
    snprintf(dd, sizeof dd, "%s/data", data);
    must(mount(user, mirror, NULL, MS_BIND | MS_REC, NULL), "bind user onto the mirror");
    // Then /data/data onto /data/user/0.
    must(mount(dd, user0, NULL, MS_BIND | MS_REC, NULL), "bind data/data onto user/0");
    struct stat st;
    snprintf(p, sizeof p, "%s/com.example.app", user0);
    expect("the app's directory at user/0", stat(p, &st) == 0);
    snprintf(p, sizeof p, "%s/0/com.example.app", mirror);
    expect("and at the mirror's 0 (spread to the peer)", stat(p, &st) == 0);
    umount2(base, MNT_DETACH);
    rmdir(base);
    printf(bad ? "subpeer wrong\n" : "subpeer ok\n");
    return bad;
}
