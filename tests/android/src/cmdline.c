// /proc/<pid>/cmdline as Linux reads it, from the process's memory: the
// argument strings as they are now. The zygote's children write their
// package name over argv[0] and clear the rest, and `ps`, `pidof` and
// Android's own process lookups then name them so. Here: the strings as
// started; a name written over argv[0], seen by the process itself and by
// a child reading its parent's; and setproctitle(3)'s case, a title that
// runs over the last string's NUL into the environment, which reads as
// the first string to its NUL.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;

static size_t slurp(const char *path, char *buf, size_t n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    size_t got = 0;
    ssize_t r;
    while (got < n && (r = read(fd, buf + got, n - got)) > 0) got += r;
    close(fd);
    return got;
}

static void expect(const char *what, const char *path, const char *want, size_t wlen) {
    char buf[4096];
    size_t n = slurp(path, buf, sizeof buf);
    int ok = n == wlen && memcmp(buf, want, n) == 0;
    if (!ok) bad = 1;
    printf("%s: %zu bytes%s\n", what, n, ok ? "" : " (not as wanted)");
    if (!ok) {
        for (size_t i = 0; i < n; i++) putchar(buf[i] ? buf[i] : '|');
        putchar('\n');
    }
}

int main(int argc, char **argv) {
    if (argc < 3 || strcmp(argv[1], "one") || strcmp(argv[2], "two")) {
        // Started without the arguments the test reads back: again, with them.
        // With an environment of its own after the strings, for the title.
        char *env[] = {"PAD=0123456789abcdef", NULL};
        execle("/proc/self/exe", argv[0], "one", "two", (char *)NULL, env);
        perror("exec");
        return 1;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    char *start = argv[0], *end = argv[argc - 1] + strlen(argv[argc - 1]) + 1;
    size_t len = end - start;
    char want[4096];
    memcpy(want, start, len);
    expect("as started", "/proc/self/cmdline", want, len);

    // The zygote's way: a name over argv[0], the rest of the strings cleared.
    memset(start, 0, len);
    strcpy(start, "com.example.app");
    memset(want, 0, len);
    strcpy(want, "com.example.app");
    expect("renamed", "/proc/self/cmdline", want, len);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", getpid());
    expect("renamed, by pid", path, want, len);
    pid_t child = fork();
    if (child == 0) {
        // The child's copy of the strings is its own; it reads its parent's.
        memset(start, 0, len);
        strcpy(start, "child");
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/cmdline", getppid());
        expect("the parent's, from a child", p, want, len);
        _exit(bad);
    }
    int st;
    waitpid(child, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) bad = 1;

    // setproctitle: over the last NUL and into the environment.
    if (environ[0] && environ[0] == end && strlen(environ[0]) >= 8) {
        char title[4096];
        memset(title, 'x', len + 8);
        title[len + 8] = 0;
        memcpy(title, "a title ", 8);
        strcpy(start, title);
        expect("a title past the arguments", "/proc/self/cmdline", title, len + 9);
    } else {
        printf("a title past the arguments: no environment after the arguments\n");
        bad = 1;
    }
    printf(bad ? "cmdline wrong\n" : "cmdline ok\n");
    return bad;
}
