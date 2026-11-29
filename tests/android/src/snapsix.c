// snapfour's test over unix sockets: a snapshot taken partway, resumed,
// must go on as the whole run does. The parent listens on an abstract
// name and forks a child, which connects to it twice. The parent accepts
// the first connection at once and the second only halfway through, so a
// snapshot may find a connection waiting in the listener. Each step the
// parent sends a number over the first connection, every fifth step with
// a pipe passed alongside (SCM_RIGHTS) that holds another number; the
// child adds both to a sum it keeps and sends back the number's square.
// At the end the parent closes the first connection, sends a last number
// over the second, and waits for the child, whose exit status checks its
// sum. Both sleep a little each step, so a snapshot finds bytes and
// descriptors in flight, a read, a write or a sleep. Only the parent
// prints.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define N 30
#define LAST 7777

static void nap(void) {
    struct timespec ts = {0, 40 * 1000 * 1000};
    nanosleep(&ts, NULL);
}

static socklen_t name(struct sockaddr_un *a) {
    static const char n[] = "gex-snapsix";
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    // Abstract: a leading NUL, then the name.
    memcpy(a->sun_path + 1, n, sizeof n - 1);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + sizeof n - 1);
}

// One number, and the descriptor that came with it (-1 if none).
static int take(int s, uint64_t *v, int *fd) {
    char ctl[CMSG_SPACE(sizeof(int))];
    struct iovec io = {v, sizeof *v};
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    ssize_t n = recvmsg(s, &m, MSG_WAITALL);
    if (n <= 0) return (int)n;
    if (n != sizeof *v) return -1;
    *fd = -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) memcpy(fd, CMSG_DATA(c), sizeof(int));
    return 1;
}

static int child(void) {
    struct sockaddr_un a;
    socklen_t len = name(&a);
    int c1 = socket(AF_UNIX, SOCK_STREAM, 0), c2 = socket(AF_UNIX, SOCK_STREAM, 0);
    if (c1 < 0 || c2 < 0 || connect(c1, (struct sockaddr *)&a, len) || connect(c2, (struct sockaddr *)&a, len)) return 2;
    uint64_t sum = 0, v;
    int fd;
    for (;;) {
        int r = take(c1, &v, &fd);
        if (r == 0) break;
        if (r < 0) return 3;
        if (fd >= 0) {
            uint64_t extra;
            if (read(fd, &extra, sizeof extra) != sizeof extra) return 4;
            close(fd);
            sum += extra;
        }
        sum += v;
        nap();
        uint64_t sq = v * v;
        if (write(c1, &sq, sizeof sq) != sizeof sq) return 5;
    }
    if (take(c2, &v, &fd) != 1) return 6;
    sum += v;
    // 1 + ... + N, the passed 100 * i for every fifth i, and the last.
    uint64_t want = (uint64_t)N * (N + 1) / 2 + LAST;
    for (int i = 5; i <= N; i += 5) want += 100 * (uint64_t)i;
    return sum == want ? 0 : 7;
}

// `v` over `s`, with `fd` passed alongside it when it is not -1.
static int give(int s, uint64_t v, int fd) {
    char ctl[CMSG_SPACE(sizeof(int))];
    struct iovec io = {&v, sizeof v};
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    if (fd >= 0) {
        memset(ctl, 0, sizeof ctl);
        m.msg_control = ctl;
        m.msg_controllen = sizeof ctl;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof(int));
    }
    return sendmsg(s, &m, 0) == sizeof v ? 0 : -1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sockaddr_un a;
    socklen_t len = name(&a);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (struct sockaddr *)&a, len) || listen(l, 4)) {
        printf("listen failed\n");
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        printf("fork failed\n");
        return 1;
    }
    if (pid == 0) _exit(child());
    int s1 = accept(l, NULL, NULL), s2 = -1;
    if (s1 < 0) {
        printf("accept failed\n");
        return 1;
    }
    int bad = 0;
    for (uint64_t i = 1; i <= N; i++) {
        int p[2] = {-1, -1};
        if (i % 5 == 0) {
            uint64_t extra = 100 * i;
            if (pipe(p) || write(p[1], &extra, sizeof extra) != sizeof extra) {
                printf("step %d: pipe failed\n", (int)i);
                return 1;
            }
            close(p[1]);
        }
        if (give(s1, i, p[0])) {
            printf("step %d: send failed\n", (int)i);
            return 1;
        }
        // Its last descriptor here goes: the child's is the one in flight.
        if (p[0] >= 0) close(p[0]);
        uint64_t sq;
        if (read(s1, &sq, sizeof sq) != sizeof sq) {
            printf("step %d: read failed\n", (int)i);
            return 1;
        }
        if (sq != i * i) bad = 1;
        if (i == N / 2 && (s2 = accept(l, NULL, NULL)) < 0) {
            printf("step %d: second accept failed\n", (int)i);
            return 1;
        }
        nap();
        printf("step %d %s\n", (int)i, sq == i * i ? "ok" : "wrong");
    }
    close(s1);
    if (give(s2, LAST, -1)) {
        printf("last send failed\n");
        return 1;
    }
    close(s2);
    int st;
    if (waitpid(pid, &st, 0) != pid) {
        printf("waitpid failed\n");
        return 1;
    }
    int ok = !bad && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (!ok) printf("child status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    printf(ok ? "snapsix ok\n" : "snapsix wrong\n");
    return ok ? 0 : 1;
}
