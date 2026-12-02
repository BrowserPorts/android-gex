// Code at one address in two processes of one fork family, each its own:
// a parent forks a child that maps a file of code at a fixed address and
// calls it, then another child that maps a different file there and calls
// it. Each must run its own code (an Android app runs the libraries it
// loaded, in its own order, at addresses a sibling's other libraries had).
// Then the parent maps the first file again at the same place and calls it.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define AT ((void *)0x30000000)

// mov w0, #n; ret, then filler, to a page.
static const char *code_file(int n) {
    static char name[2][64];
    char *path = name[n - 1];
    snprintf(path, 64, "/tmp/siblingcode-%d-%d", getpid(), n);
    uint32_t page[1024];
    for (int i = 0; i < 1024; i++) page[i] = 0xd503201f;  // nop
    page[0] = 0x52800000 | (uint32_t)n << 5;             // mov w0, #n
    page[1] = 0xd65f03c0;                                // ret
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    write(fd, page, sizeof page);
    close(fd);
    return path;
}

static int run(const char *path) {
    int fd = open(path, O_RDONLY);
    void *p = mmap(AT, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    if (p != AT) return -1;
    int (*f)(void) = (int (*)(void))p;
    int r = 0;
    for (int i = 0; i < 100000; i++) r = f();  // enough to be translated
    uint32_t word = *(volatile uint32_t *)p;
    if (getenv("SIBLING_WORD")) fprintf(stderr, "pid %d sees %08x, ran %d\n", getpid(), word, r);
    munmap(p, 4096);
    return r;
}

static int child(const char *path) {
    pid_t c = fork();
    if (c == 0) _exit(run(path));
    int st;
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// A child that maps `path`, runs it, and keeps it mapped until told, then
// says what it got.
static pid_t holder(const char *path, int *go, int *said) {
    int g[2], s[2];
    pipe(g);
    pipe(s);
    pid_t c = fork();
    if (c == 0) {
        int fd = open(path, O_RDONLY);
        void *p = mmap(AT, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, 0);
        int (*f)(void) = (int (*)(void))p;
        int r = 0;
        for (int i = 0; i < 100000; i++) r = f();
        char b = (char)r;
        write(s[1], &b, 1);
        read(g[0], &b, 1);
        for (int i = 0; i < 100000; i++) r = f();
        b = (char)r;
        write(s[1], &b, 1);
        _exit(0);
    }
    *go = g[1];
    *said = s[0];
    return c;
}

int main(int argc, char **argv) {
    const char *one = code_file(1), *two = code_file(2);
    int a = 1, b = 2, c = 1, d = 2;
    if (argc < 2) {
        a = child(one), b = child(two), c = run(one), d = child(two);
    }
    printf("first child: %d\nsecond child: %d\nparent: %d\nthird child: %d\n", a, b, c, d);
    // Two alive at once, each with its own code at the address.
    int go, said;
    pid_t h = holder(one, &go, &said);
    char x1 = 0, y1 = 0;
    read(said, &x1, 1);
    int e = child(two);
    write(go, "g", 1);
    read(said, &y1, 1);
    waitpid(h, NULL, 0);
    printf("holder: %d, beside it: %d, holder again: %d\n", x1, e, y1);
    if (x1 != 1 || e != 2 || y1 != 1) a = -1;
    // The same code in both, each translating it.
    char x = 0, y = 0;
    h = holder(one, &go, &said);
    read(said, &x, 1);
    int f2 = child(one);
    write(go, "g", 1);
    read(said, &y, 1);
    waitpid(h, NULL, 0);
    printf("same code: holder %d, beside it %d, holder again %d\n", x, f2, y);
    if (x != 1 || f2 != 1 || y != 1) a = -1;
    unlink(one);
    unlink(two);
    int ok = a == 1 && b == 2 && c == 1 && d == 2;
    printf(ok ? "siblingcode ok\n" : "siblingcode wrong\n");
    return !ok;
}
