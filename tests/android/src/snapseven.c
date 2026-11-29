// snapfour's test over a shared mapping of a tmpfs file: a snapshot taken
// partway, resumed, must go on as the whole run does. The parent makes a
// file in /dev/shm (a tmpfs), maps it shared, and forks a child, which maps
// the same file shared through the descriptor it inherited. Each step the
// parent writes a number into the mapping and pokes the child through a
// pipe; the child reads the number from its own mapping, adds it to a sum,
// writes back its double, and answers through another pipe; the parent
// checks the double through its own mapping. At the end the child exits
// with a check of its sum, and the parent checks the file's bytes by
// reading it. Both sleep a little each step. Only the parent prints. Each
// writes back with msync before it pokes the other: gex keeps two
// processes' shared mappings of a file in step through the file, at msync
// and munmap, where Linux shares the pages themselves.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define N 30
#define PATH "/dev/shm/gex-snapseven"

static void nap(void) {
    struct timespec ts = {0, 40 * 1000 * 1000};
    nanosleep(&ts, NULL);
}

static int child(int fd, int in, int out) {
    volatile uint64_t *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) return 2;
    uint64_t sum = 0;
    char c;
    for (;;) {
        ssize_t n = read(in, &c, 1);
        if (n == 0) break;
        if (n != 1) return 3;
        uint64_t v = m[0];
        sum += v;
        nap();
        m[1] = 2 * v;
        msync((void *)m, 4096, MS_SYNC);
        if (write(out, &c, 1) != 1) return 4;
    }
    return sum == (uint64_t)N * (N + 1) / 2 ? 0 : 5;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    unlink(PATH);
    int fd = open(PATH, O_CREAT | O_RDWR | O_EXCL, 0600);
    if (fd < 0 || ftruncate(fd, 4096)) {
        printf("file failed\n");
        return 1;
    }
    volatile uint64_t *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    int down[2], up[2];
    if (m == MAP_FAILED || pipe(down) || pipe(up)) {
        printf("setup failed\n");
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
        _exit(child(fd, down[0], up[1]));
    }
    close(down[0]);
    close(up[1]);
    int bad = 0;
    char c = 'x';
    for (uint64_t i = 1; i <= N; i++) {
        m[0] = i;
        msync((void *)m, 4096, MS_SYNC);
        if (write(down[1], &c, 1) != 1 || read(up[0], &c, 1) != 1) {
            printf("step %d: pipe failed\n", (int)i);
            return 1;
        }
        uint64_t twice = m[1];
        if (twice != 2 * i) bad = 1;
        nap();
        printf("step %d %s\n", (int)i, twice == 2 * i ? "ok" : "wrong");
    }
    close(down[1]);
    int st;
    if (waitpid(pid, &st, 0) != pid) {
        printf("waitpid failed\n");
        return 1;
    }
    // What the mappings left is the file's.
    uint64_t back[2];
    if (pread(fd, back, sizeof back, 0) != sizeof back || back[0] != N || back[1] != 2 * N) bad = 1;
    unlink(PATH);
    int ok = !bad && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (!ok) printf("child status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    printf(ok ? "snapseven ok\n" : "snapseven wrong\n");
    return ok ? 0 : 1;
}
