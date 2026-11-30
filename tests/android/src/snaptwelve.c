// snapone's test over a pseudoterminal: a pair opened before a snapshot
// taken partway and used after it. Each step reads from the slave the line
// the step before wrote to the master (in canonical mode, so the line
// discipline's state is carried as well as the bytes), then writes the
// next; and writes a byte back through the slave for the master to read.
// The resumed run must go on as the whole run does.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define N 30

static int put_line(int m, int i) {
    char b[16];
    int n = snprintf(b, sizeof b, "%d\n", i);
    return write(m, b, n) == n;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) || unlockpt(m)) {
        printf("openpt failed\n");
        return 1;
    }
    int s = open(ptsname(m), O_RDWR | O_NOCTTY);
    struct termios t;
    if (s < 0 || tcgetattr(s, &t)) {
        printf("slave failed\n");
        return 1;
    }
    // No echo, so the master reads only what the slave writes.
    t.c_lflag &= ~(ECHO | ECHONL);
    t.c_oflag &= ~OPOST;
    if (tcsetattr(s, TCSANOW, &t) || !put_line(m, 0)) {
        printf("setup failed\n");
        return 1;
    }
    int bad = 0;
    for (int i = 1; i <= N; i++) {
        char b[16] = {0};
        ssize_t n = read(s, b, sizeof b - 1);
        int ok = n > 0 && atoi(b) == i - 1 && b[n - 1] == '\n';
        char c = (char)('a' + i % 26), back = 0;
        ok = ok && write(s, &c, 1) == 1 && read(m, &back, 1) == 1 && back == c;
        ok = ok && put_line(m, i);
        if (!ok) bad = 1;
        struct timespec ts = {0, 40 * 1000 * 1000};
        nanosleep(&ts, NULL);
        printf("step %d %s\n", i, ok ? "ok" : "wrong");
    }
    printf(bad ? "snaptwelve wrong\n" : "snaptwelve ok\n");
    return bad;
}
