// The zygote's app data isolation in full (isolateAppData, Android 17): a
// shared /data whose user/0 is a bind of data/ and whose user/ is mirrored
// (rec) at a data_mirror; then, in the app's own mount namespace, a tmpfs
// over data/, user/ and user_de/, user/0 a symlink to data/, the app's
// directory made in the new data/ and the mirror's user/0/<app> bound onto
// it. The app then makes a directory in its data through /data/user/0, and
// it must land in the real one. Run as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>

// APPDATA2_SHOW: list a directory, to see what each step leaves.
static void show(const char *what, const char *path) {
    if (!getenv("APPDATA2_SHOW")) return;
    printf("%s %s:", what, path);
    DIR *d = opendir(path);
    if (!d) { printf(" (%s)\n", strerror(errno)); return; }
    for (struct dirent *e; (e = readdir(d));) if (e->d_name[0] != '.') printf(" %s", e->d_name);
    printf("\n");
    closedir(d);
}

static char base[64];
static char P[16][256];

static void must(int r, const char *what) {
    if (r) {
        printf("appdata2: %s: %s\n", what, strerror(errno));
        exit(1);
    }
}

static const char *at(int i, const char *rel) {
    snprintf(P[i], sizeof P[i], "%s/%s", base, rel);
    return P[i];
}

// With an argument, /data is that directory (bound there, as a device's
// /data is its own filesystem) instead of a tmpfs: under gex a host
// directory, as a boot's kept /data is.
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    snprintf(base, sizeof base, "%s/appdata2-XXXXXX", getenv("APPDATA2_BASE") ? getenv("APPDATA2_BASE") : "/tmp");
    if (!mkdtemp(base)) return 1;
    must(mount("tmpfs", base, "tmpfs", 0, NULL), "mount the base");
    must(mount(NULL, base, NULL, MS_PRIVATE, NULL), "make the base private");
    mkdir(at(0, "data"), 0771);
    mkdir(at(1, "mirror"), 0700);
    if (argc > 1) {
        must(mount(argv[1], at(0, "data"), NULL, MS_BIND, NULL), "bind the given /data");
    } else {
        must(mount("tmpfs", at(0, "data"), "tmpfs", 0, NULL), "mount /data");
    }
    must(mount(NULL, at(0, "data"), NULL, MS_SHARED, NULL), "make /data shared");
    mkdir(at(2, "data/data"), 0771);
    mkdir(at(3, "data/user"), 0711);
    mkdir(at(4, "data/user/0"), 0771);
    mkdir(at(5, "data/user_de"), 0711);
    mkdir(at(6, "data/data/com.example.app"), 0700);
    // init: the mirror, then /data/data onto /data/user/0 (which spreads).
    mkdir(at(7, "mirror/null"), 0700);
    must(mount(at(3, "data/user"), at(7, "mirror/null"), NULL, MS_BIND | MS_REC, NULL), "bind the mirror");
    must(mount(at(2, "data/data"), at(4, "data/user/0"), NULL, MS_BIND | MS_REC, NULL), "bind data onto user/0");
    pid_t c = fork();
    if (c == 0) {
        // The zygote's child.
        show("before", at(12, "mirror/null/0"));
        must(unshare(CLONE_NEWNS), "unshare");
        must(mount(NULL, "/", NULL, MS_SLAVE | MS_REC, NULL), "make / a slave");
        must(mount("tmpfs", at(2, "data/data"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "uid=0,gid=0,mode=0751"), "tmpfs over data/data");
        must(mount("tmpfs", at(3, "data/user"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "uid=0,gid=0,mode=0751"), "tmpfs over data/user");
        must(mount("tmpfs", at(5, "data/user_de"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "uid=0,gid=0,mode=0751"), "tmpfs over data/user_de");
        must(symlink(at(2, "data/data"), at(4, "data/user/0")), "symlink user/0");
        show("after the tmpfs", at(12, "mirror/null/0"));
        show("user/0 now", at(13, "data/user/0"));
        if (getenv("APPDATA2_SHOW")) {
            char buf[16384];
            int fd = open("/proc/self/mountinfo", O_RDONLY);
            ssize_t n = read(fd, buf, sizeof buf - 1);
            close(fd);
            buf[n > 0 ? n : 0] = 0;
            for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n"))
                if (strstr(l, "appdata2")) printf("  %s\n", l);
            char lk[256];
            ssize_t r = readlink(at(13, "data/user/0"), lk, sizeof lk - 1);
            printf("  readlink user/0: %s\n", r < 0 ? strerror(errno) : (lk[r] = 0, lk));
        }
        struct stat st;
        must(stat(at(8, "mirror/null/0/com.example.app"), &st), "the app in the mirror");
        mkdir(at(9, "data/data/com.example.app"), 0700);
        must(mount(at(8, "mirror/null/0/com.example.app"), at(9, "data/data/com.example.app"), NULL, MS_BIND | MS_REC, NULL), "bind the app's data");
        show("the app's data", at(14, "data/data/com.example.app"));
        show("through user/0", at(15, "data/user/0/com.example.app"));
        show("data/data", at(15, "data/data"));
        // The app.
        must(mkdir(at(10, "data/user/0/com.example.app/files"), 0771), "mkdir files through user/0");
        _exit(0);
    }
    int s;
    waitpid(c, &s, 0);
    struct stat st;
    int ok = WIFEXITED(s) && WEXITSTATUS(s) == 0 && stat(at(11, "data/data/com.example.app/files"), &st) == 0;
    printf("the app's files directory is in its real data: %s\n", ok ? "yes" : "NO");
    umount2(base, MNT_DETACH);
    rmdir(base);
    printf(ok ? "appdata2 ok\n" : "appdata2 wrong\n");
    return !ok;
}
