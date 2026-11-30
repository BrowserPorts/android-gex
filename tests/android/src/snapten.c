// snapone's test over two views of one memory (as ART's JIT code cache has
// them: a memfd mapped twice, one view written, the other read): a snapshot
// taken partway, resumed, must go on as the whole run does. Each step the
// program writes a number through one view and reads it back through the
// other with no system call between, which only memory that is one (not
// two copies kept in step at system calls) gives; then sleeps a little.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define N 30
#define SIZE (64 * 1024)

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = memfd_create("snapten", 0);
    if (fd < 0 || ftruncate(fd, SIZE)) {
        printf("memfd failed\n");
        return 1;
    }
    volatile uint64_t *w = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    volatile uint64_t *r = mmap(NULL, SIZE, PROT_READ, MAP_SHARED, fd, 0);
    if (w == MAP_FAILED || r == MAP_FAILED) {
        printf("mmap failed\n");
        return 1;
    }
    int bad = 0;
    for (uint64_t i = 1; i <= N; i++) {
        // Spread over the pages, so every host page of both views is used.
        size_t at = (i * 977) % (SIZE / 8);
        w[at] = i * 1000003;
        uint64_t seen = r[at];
        int ok = seen == i * 1000003;
        if (!ok) bad = 1;
        struct timespec ts = {0, 40 * 1000 * 1000};
        nanosleep(&ts, NULL);
        printf("step %d %s\n", (int)i, ok ? "ok" : "wrong");
    }
    printf(bad ? "snapten wrong\n" : "snapten ok\n");
    return bad;
}
