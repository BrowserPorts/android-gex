// Another process's /proc/<pid>/maps and environ, which Linux shows to
// whoever may ptrace it for reading: root (CAP_SYS_PTRACE) reads a child's
// (a mapping it made at a known address, its environment as exec gave it);
// a process with all of the target's ids reads it only while the target is
// dumpable (a change of ids made it not, until PR_SET_DUMPABLE says so);
// one with other ids is refused (EACCES at the open). Run as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define MARK 0x5a5a0000UL
#define MARK_LINE "5a5a0000-5a5b0000 r--p"

static int bad;

static void expect(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "yes" : "NO");
    if (!ok) bad = 1;
}

static ssize_t slurp(const char *path, char *buf, size_t n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;
    size_t got = 0;
    ssize_t r;
    while (got < n - 1 && (r = read(fd, buf + got, n - 1 - got)) > 0) got += r;
    close(fd);
    buf[got] = 0;
    return got;
}

// A child that runs as `uid` with an environment and a named mapping, and
// waits on a pipe until told to go.
static pid_t sleeper(unsigned uid, int dumpable, int *go) {
    int p[2];
    if (pipe(p)) exit(2);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[1]);
        if (uid && (setresgid(uid, uid, uid) || setresuid(uid, uid, uid))) _exit(3);
        // The change of ids made it not dumpable by its user: 0, or 2 where
        // fs.suid_dumpable is 2 (as systemd sets it; Android leaves it 0).
        if (prctl(PR_GET_DUMPABLE) == 1) _exit(5);
        if (dumpable) prctl(PR_SET_DUMPABLE, 1);
        // At an address of its own, which its maps line starts with
        // (naming it needs CONFIG_ANON_VMA_NAME, which not every kernel has).
        if (mmap((void *)MARK, 65536, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != (void *)MARK) _exit(4);
        char c;
        read(p[0], &c, 1);
        _exit(0);
    }
    close(p[0]);
    *go = p[1];
    usleep(300000);
    return pid;
}

// As `uid`, open `pid`'s maps: 0 if it reads, else the errno.
static int read_as(unsigned uid, pid_t pid) {
    pid_t c = fork();
    if (c == 0) {
        if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) _exit(100);
        char path[64], buf[65536];
        snprintf(path, sizeof path, "/proc/%d/maps", pid);
        ssize_t r = slurp(path, buf, sizeof buf);
        _exit(r < 0 ? -r : (strstr(buf, MARK_LINE) ? 0 : 99));
    }
    int st;
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 98;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        char *env[] = {"PROCPEER=here", NULL};
        execle("/proc/self/exe", argv[0], "again", (char *)NULL, env);
        return 1;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    int go;
    pid_t a = sleeper(1000, 0, &go);
    char path[64], buf[65536];
    snprintf(path, sizeof path, "/proc/%d/maps", a);
    expect("root reads a child's maps, its named mapping there", slurp(path, buf, sizeof buf) > 0 && strstr(buf, MARK_LINE) != NULL);
    snprintf(path, sizeof path, "/proc/%d/environ", a);
    ssize_t n = slurp(path, buf, sizeof buf);
    expect("root reads its environ", n == (ssize_t)sizeof "PROCPEER=here" && memcmp(buf, "PROCPEER=here", n) == 0);
    expect("its own uid is refused while it is not dumpable", read_as(1000, a) == EACCES);
    expect("another uid is refused", read_as(2000, a) == EACCES);
    write(go, "x", 1);
    waitpid(a, NULL, 0);
    int go2;
    pid_t b = sleeper(1000, 1, &go2);
    expect("its own uid reads it once it is dumpable", read_as(1000, b) == 0);
    expect("another uid still is refused", read_as(2000, b) == EACCES);
    write(go2, "x", 1);
    int st;
    waitpid(b, &st, 0);
    expect("the change of ids made it not dumpable", WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf(bad ? "procpeer wrong\n" : "procpeer ok\n");
    return bad;
}
