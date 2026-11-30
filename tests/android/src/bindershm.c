// A shared memory region handed over binder as system_server hands every
// app its ApplicationSharedMemory: the sender maps a memfd shared and
// writable, writes into it, keeps it mapped (no msync, no munmap), and
// sends a descriptor of it in a call; the receiver maps that descriptor
// and must read what the sender wrote. Then the sender writes again and
// sends again, and the receiver's second mapping must see the new bytes.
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
#include <unistd.h>

#define MAP_SIZE (128 * 1024)
#define REGION 8192

static int fd;

static void die(const char *what) {
    printf("bindershm: %s (errno %d)\n", what, errno);
    exit(1);
}

static void open_binder(void) {
    fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("bindershm: no device\n");
        exit(77);
    }
    if (mmap(0, MAP_SIZE, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0) == MAP_FAILED) die("mmap");
}

// Write `cmds`, then read until `want` arrives (its transaction into `t`).
static void call(const void *cmds, size_t n, uint32_t want, struct binder_transaction_data *t) {
    char in[512];
    struct binder_write_read bwr = {.write_size = n, .write_buffer = (uintptr_t)cmds};
    for (;;) {
        bwr.read_size = want ? sizeof in : 0;
        bwr.read_consumed = 0;
        bwr.read_buffer = (uintptr_t)in;
        if (ioctl(fd, BINDER_WRITE_READ, &bwr) && errno != EINTR) die("BINDER_WRITE_READ");
        bwr.write_size = bwr.write_consumed = 0;
        for (size_t at = 0; at + 4 <= bwr.read_consumed;) {
            uint32_t cmd;
            memcpy(&cmd, in + at, 4);
            at += 4 + _IOC_SIZE(cmd);
            if (cmd == want) {
                memcpy(t, in + at - sizeof *t, sizeof *t);
                return;
            }
            if (cmd == BR_DEAD_REPLY || cmd == BR_FAILED_REPLY) die("the call failed");
        }
        if (!want) return;
    }
}

// A call to the context manager carrying descriptor `mfd`; waits for the
// reply and gives its buffer back.
static void send_fd(int mfd) {
    struct binder_fd_object fdo = {.hdr.type = BINDER_TYPE_FD, .fd = (uint32_t)mfd};
    binder_size_t off = 0;
    struct {
        uint32_t cmd;
        struct binder_transaction_data t;
    } __attribute__((packed)) b;
    memset(&b, 0, sizeof b);
    b.cmd = BC_TRANSACTION;
    b.t.target.handle = 0;
    b.t.code = 1;
    b.t.data_size = sizeof fdo;
    b.t.offsets_size = sizeof off;
    b.t.data.ptr.buffer = (uintptr_t)&fdo;
    b.t.data.ptr.offsets = (uintptr_t)&off;
    struct binder_transaction_data r;
    call(&b, sizeof b, BR_REPLY, &r);
    struct {
        uint32_t cmd;
        binder_uintptr_t buf;
    } __attribute__((packed)) f = {BC_FREE_BUFFER, r.data.ptr.buffer};
    call(&f, sizeof f, 0, NULL);
}

static void fill(volatile unsigned char *p, unsigned seed) {
    for (unsigned i = 0; i < REGION; i++) p[i] = (unsigned char)(i * 13 + seed);
}

static int child(void) {
    open_binder();
    int mfd = memfd_create("bindershm", MFD_CLOEXEC);
    if (mfd < 0 || ftruncate(mfd, REGION)) return 2;
    volatile unsigned char *p = mmap(NULL, REGION, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (p == MAP_FAILED) return 3;
    fill(p, 1);
    send_fd(mfd);
    fill(p, 2);
    send_fd(mfd);
    return 0;
}

// Take one call, map its descriptor read-only, and say whether it holds
// what the sender wrote with `seed`.
static int receive(unsigned seed) {
    struct binder_transaction_data t;
    call(NULL, 0, BR_TRANSACTION, &t);
    struct binder_fd_object fdo;
    memcpy(&fdo, (const void *)(uintptr_t)t.data.ptr.buffer, sizeof fdo);
    const unsigned char *q = mmap(NULL, REGION, PROT_READ, MAP_SHARED, (int)fdo.fd, 0);
    int ok = q != MAP_FAILED;
    for (unsigned i = 0; ok && i < REGION; i++) ok = q[i] == (unsigned char)(i * 13 + seed);
    if (q != MAP_FAILED) munmap((void *)q, REGION);
    close((int)fdo.fd);
    struct {
        uint32_t free_cmd;
        binder_uintptr_t free_buf;
        uint32_t cmd;
        struct binder_transaction_data r;
    } __attribute__((packed)) b;
    memset(&b, 0, sizeof b);
    b.free_cmd = BC_FREE_BUFFER;
    b.free_buf = t.data.ptr.buffer;
    b.cmd = BC_REPLY;
    call(&b, sizeof b, 0, NULL);
    return ok;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    open_binder();
    struct flat_binder_object mgr = {.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS};
    if (ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &mgr)) die("BINDER_SET_CONTEXT_MGR_EXT");
    uint32_t enter = BC_ENTER_LOOPER;
    call(&enter, sizeof enter, 0, NULL);
    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        close(fd);
        _exit(child());
    }
    int first = receive(1);
    int second = receive(2);
    printf("first hand-over: %s\n", first ? "what was written" : "not what was written");
    printf("second hand-over: %s\n", second ? "what was written" : "not what was written");
    int st;
    if (waitpid(pid, &st, 0) != pid) die("waitpid");
    int ok = first && second && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf(ok ? "bindershm ok\n" : "bindershm wrong\n");
    return ok ? 0 : 1;
}
