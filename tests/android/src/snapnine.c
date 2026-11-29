// snapfour's test across two mount namespaces: a snapshot taken partway,
// resumed, must go on as the whole run does. The parent makes a directory
// in /dev/shm and forks a child, which leaves for a mount namespace of its
// own and mounts a tmpfs over that directory, with a file in it. Each step
// the parent sends a number down a pipe; the child adds it to the file
// (its own mount's), reads the file back and answers with the sum so far
// and whether the file is there; the parent checks the sum and that it
// does not see the child's file (its namespace has the directory empty).
// Only the parent prints. Needs root (exits 77 without).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define N 30
#define DIR_ "/dev/shm/gex-snapnine"
#define FILE_ DIR_ "/mine"

static void nap(void) {
    struct timespec ts = {0, 40 * 1000 * 1000};
    nanosleep(&ts, NULL);
}

static int child(int in, int out) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) || mount("tmpfs", DIR_, "tmpfs", 0, "mode=0700")) return 2;
    uint64_t v, sum = 0;
    for (;;) {
        ssize_t n = read(in, &v, sizeof v);
        if (n == 0) break;
        if (n != sizeof v) return 3;
        int fd = open(FILE_, O_RDWR | O_CREAT, 0600);
        if (fd < 0) return 4;
        uint64_t had = 0;
        if (pread(fd, &had, sizeof had, 0) < 0) return 5;
        had += v;
        if (pwrite(fd, &had, sizeof had, 0) != sizeof had) return 6;
        close(fd);
        sum = had;
        nap();
        uint64_t answer[2] = {sum, access(FILE_, F_OK) == 0};
        if (write(out, answer, sizeof answer) != sizeof answer) return 7;
    }
    return sum == (uint64_t)N * (N + 1) / 2 ? 0 : 8;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (geteuid() != 0) {
        printf("snapnine: needs root\n");
        return 77;
    }
    rmdir(DIR_);
    if (mkdir(DIR_, 0755) && errno != EEXIST) {
        printf("mkdir failed\n");
        return 1;
    }
    int down[2], up[2];
    if (pipe(down) || pipe(up)) {
        printf("pipe failed\n");
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        printf("fork failed\n");
        return 1;
    }
    if (pid == 0) {
        close(down[1]);
        close(up[0]);
        _exit(child(down[0], up[1]));
    }
    close(down[0]);
    close(up[1]);
    int bad = 0;
    uint64_t want = 0;
    for (uint64_t i = 1; i <= N; i++) {
        uint64_t answer[2];
        if (write(down[1], &i, sizeof i) != sizeof i || read(up[0], answer, sizeof answer) != sizeof answer) {
            printf("step %d: pipe failed\n", (int)i);
            return 1;
        }
        want += i;
        // The child's file is in its mount alone.
        int ok = answer[0] == want && answer[1] == 1 && access(FILE_, F_OK) != 0;
        if (!ok) bad = 1;
        nap();
        printf("step %d %s\n", (int)i, ok ? "ok" : "wrong");
    }
    close(down[1]);
    int st;
    if (waitpid(pid, &st, 0) != pid) {
        printf("waitpid failed\n");
        return 1;
    }
    rmdir(DIR_);
    int ok = !bad && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (!ok) printf("child status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    printf(ok ? "snapnine ok\n" : "snapnine wrong\n");
    return ok ? 0 : 1;
}
