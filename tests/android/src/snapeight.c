// snapfour's test over binder: a snapshot taken partway, resumed, must go
// on as the whole run does. The parent makes itself the context manager
// and serves; its forked child calls it (handle 0) once a step with a
// number, and the parent answers with the number's square, which the
// child checks and adds up. Both sleep a little each step, so a snapshot
// finds a call in the driver, a buffer not yet given back, or a thread
// waiting in a read. Only the parent prints.
//
// Needs the device: /dev/binder, or binderfs mounted at /dev/binderfs.
// Without one the program says so and exits 77.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define N 30
#define MAP_SIZE (128 * 1024)

static int fd;

static void nap(void) {
    struct timespec ts = {0, 40 * 1000 * 1000};
    nanosleep(&ts, NULL);
}

static void die(const char *what) {
    printf("snapeight: %s (errno %d)\n", what, errno);
    exit(1);
}

static void open_binder(void) {
    fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("snapeight: no device\n");
        exit(77);
    }
    if (mmap(0, MAP_SIZE, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0) == MAP_FAILED) die("mmap");
}

// Write `cmds` and read until a return of `want` (BR_TRANSACTION or
// BR_REPLY), whose data comes back in `t`.
static void call(const void *cmds, size_t n, uint32_t want, struct binder_transaction_data *t) {
    char in[512];
    struct binder_write_read bwr = {.write_size = n, .write_buffer = (uintptr_t)cmds};
    for (;;) {
        // With nothing to wait for, a write alone: a read would block.
        bwr.read_size = want ? sizeof in : 0;
        bwr.read_consumed = 0;
        bwr.read_buffer = (uintptr_t)in;
        if (ioctl(fd, BINDER_WRITE_READ, &bwr) && errno != EINTR) die("BINDER_WRITE_READ");
        bwr.write_size = bwr.write_consumed = 0;
        for (size_t at = 0; at + 4 <= bwr.read_consumed;) {
            uint32_t cmd;
            memcpy(&cmd, in + at, 4);
            at += 4;
            at += _IOC_SIZE(cmd);
            if (cmd == want) {
                memcpy(t, in + at - sizeof *t, sizeof *t);
                return;
            }
            if (cmd == BR_DEAD_REPLY || cmd == BR_FAILED_REPLY) die("the call failed");
        }
        if (!want) return;
    }
}

static void free_buffer(binder_uintptr_t buf) {
    struct {
        uint32_t cmd;
        binder_uintptr_t buf;
    } __attribute__((packed)) b = {BC_FREE_BUFFER, buf};
    call(&b, sizeof b, 0, NULL);
}

static void send_txn(uint32_t cmd, uint64_t v, binder_uintptr_t free_first, uint32_t want, struct binder_transaction_data *t) {
    struct {
        uint32_t free_cmd;
        binder_uintptr_t free_buf;
        uint32_t cmd;
        struct binder_transaction_data t;
    } __attribute__((packed)) b;
    memset(&b, 0, sizeof b);
    b.free_cmd = BC_FREE_BUFFER;
    b.free_buf = free_first;
    b.cmd = cmd;
    b.t.target.handle = 0;
    b.t.data_size = sizeof v;
    b.t.data.ptr.buffer = (uintptr_t)&v;
    // The free first, when there is one to give back.
    const char *at = free_first ? (const char *)&b : (const char *)&b.cmd;
    size_t n = free_first ? sizeof b : sizeof b - offsetof(typeof(b), cmd);
    call(at, n, want, t);
}

static int child(void) {
    open_binder();
    uint64_t sum = 0;
    for (uint64_t i = 1; i <= N; i++) {
        struct binder_transaction_data t;
        send_txn(BC_TRANSACTION, i, 0, BR_REPLY, &t);
        uint64_t sq;
        memcpy(&sq, (const void *)(uintptr_t)t.data.ptr.buffer, sizeof sq);
        free_buffer(t.data.ptr.buffer);
        if (sq != i * i) return 2;
        sum += sq;
        nap();
    }
    // 1 + 4 + ... + N^2
    return sum == (uint64_t)N * (N + 1) * (2 * N + 1) / 6 ? 0 : 3;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    open_binder();
    if (ioctl(fd, BINDER_SET_CONTEXT_MGR, 0)) die("BINDER_SET_CONTEXT_MGR");
    uint32_t enter = BC_ENTER_LOOPER;
    call(&enter, sizeof enter, 0, NULL);
    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        close(fd);
        _exit(child());
    }
    binder_uintptr_t held = 0;
    struct binder_transaction_data t;
    // The first call's arrival.
    call(NULL, 0, BR_TRANSACTION, &t);
    for (int i = 1; i <= N; i++) {
        uint64_t v;
        memcpy(&v, (const void *)(uintptr_t)t.data.ptr.buffer, sizeof v);
        int ok = v == (uint64_t)i;
        held = t.data.ptr.buffer;
        nap();
        printf("step %d %s\n", i, ok ? "ok" : "wrong");
        // The answer, the call's buffer given back with it, and (but for the
        // last) the next call's arrival.
        send_txn(BC_REPLY, v * v, held, i < N ? BR_TRANSACTION : 0, &t);
    }
    int st;
    if (waitpid(pid, &st, 0) != pid) die("waitpid");
    int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (!ok) printf("child status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    printf(ok ? "snapeight ok\n" : "snapeight wrong\n");
    return ok ? 0 : 1;
}
