// Another process's /proc/<pid>/oom_score_adj, as lmkd and the activity
// manager write every app's.
//
// - The file is mode 0644 and the process's own (its effective user, while
//   it is dumpable, as an app is made by the zygote).
// - Root writes it and reads it back; so does the process itself.
// - Another user without CAP_DAC_OVERRIDE may read it and not open it to
//   write (EACCES).
// - Its owner without CAP_SYS_RESOURCE may raise it, and not lower it
//   below the least root set it to (EACCES), which is the writer's
//   capability that is asked about, not the process's.
//
// Needs root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *what, long a, long b) {
    printf("oompeer: %s (%ld, %ld; errno %d)\n", what, a, b, errno);
    exit(1);
}

static long get(const char *path) {
    char buf[32] = {0};
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
    if (n < 2 || buf[n - 1] != '\n') die(path, n, errno);
    close(fd);
    return strtol(buf, NULL, 10);
}

// Open `path` to write and write `text`: 0, or the errno of whichever
// failed.
static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    ssize_t n = write(fd, text, strlen(text));
    int e = n < 0 ? errno : 0;
    close(fd);
    return e;
}

static void become(uid_t uid) {
    if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) die("setresuid", uid, errno);
    // What the zygote does for an app: its files are its own again.
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) die("PR_SET_DUMPABLE", errno, 0);
}

// Run `f` as `uid` in a child; its exit status.
static int as(uid_t uid, int (*f)(const char *), const char *path) {
    pid_t p = fork();
    if (p < 0) die("fork", errno, 0);
    if (p == 0) {
        become(uid);
        _exit(f(path));
    }
    int st;
    if (waitpid(p, &st, 0) != p || !WIFEXITED(st)) die("a helper", st, 0);
    return WEXITSTATUS(st);
}

// Another user: reads, and cannot open it to write.
static int stranger(const char *path) {
    if (get(path) != -100) return 10;
    int fd = open(path, O_WRONLY);
    if (fd >= 0) return 11;
    return errno == EACCES ? 0 : 12;
}

// Its owner: raises it, and cannot lower it past root's least.
static int owner(const char *path) {
    if (put(path, "500\n") || get(path) != 500) return 20;
    if (put(path, "-200\n") != EACCES || get(path) != 500) return 21;
    if (put(path, "-100\n") || get(path) != -100) return 22;
    return 0;
}

int main(void) {
    if (geteuid() != 0) {
        printf("oompeer: needs root\n");
        return 77;
    }
    int go[2];
    if (pipe(go)) die("pipe", errno, 0);
    pid_t app = fork();
    if (app < 0) die("fork", errno, 0);
    if (app == 0) {
        close(go[1]);
        become(10050);
        char c;
        read(go[0], &c, 1);
        _exit(0);
    }
    close(go[0]);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/oom_score_adj", app);
    // Wait for the app to have become itself.
    struct stat st;
    for (int i = 0; i < 1000; i++) {
        if (stat(path, &st)) die("stat", errno, 0);
        if (st.st_uid == 10050) break;
        usleep(10000);
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0644 || st.st_uid != 10050 || st.st_gid != 10050) die("the file", st.st_mode, st.st_uid);

    if (get(path) != 0) die("at first", get(path), 0);
    if (put(path, "900\n") || get(path) != 900) die("root writes it", get(path), 0);
    if (put(path, "-100\n") || get(path) != -100) die("root lowers it", get(path), 0);
    int r = as(10051, stranger, path);
    if (r) die("another user", r, 0);
    r = as(10050, owner, path);
    if (r) die("its owner", r, 0);
    if (put(path, "-1000\n") || get(path) != -1000) die("root lowers it past its least", get(path), 0);

    write(go[1], "x", 1);
    int ws;
    if (waitpid(app, &ws, 0) != app) die("waitpid", errno, 0);
    printf("oompeer ok\n");
    return 0;
}
