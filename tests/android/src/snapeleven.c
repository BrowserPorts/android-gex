// snapone's test over inet sockets: a TCP listener on the loopback address
// and a bound UDP socket, both made before a snapshot taken partway and
// used after it. Each step connects to the listener, accepts, passes a byte
// both ways and closes; and reads the datagram the step before sent to the
// UDP socket, then sends the next, so one is always queued across the
// snapshot. The resumed run must go on as the whole run does.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define N 30

static int udp_send(int u, struct sockaddr_in *to, int i) {
    return sendto(u, &i, sizeof i, 0, (struct sockaddr *)to, sizeof *to) == sizeof i;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 4) || getsockname(l, (struct sockaddr *)&a, &al)) {
        printf("listener failed\n");
        return 1;
    }
    struct sockaddr_in ua = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t ul = sizeof ua;
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0 || bind(u, (struct sockaddr *)&ua, sizeof ua) || getsockname(u, (struct sockaddr *)&ua, &ul) || !udp_send(u, &ua, 0)) {
        printf("udp failed\n");
        return 1;
    }
    int bad = 0;
    for (int i = 1; i <= N; i++) {
        int ok = 1;
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0 || connect(c, (struct sockaddr *)&a, sizeof a)) {
            ok = 0;
        } else {
            int s = accept(l, NULL, NULL);
            char b = (char)i, got = 0, back = 0;
            ok = s >= 0 && write(c, &b, 1) == 1 && read(s, &got, 1) == 1 && got == b && write(s, &got, 1) == 1 && read(c, &back, 1) == 1 && back == b;
            if (s >= 0) close(s);
        }
        if (c >= 0) close(c);
        int n = -1;
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ok = ok && recvfrom(u, &n, sizeof n, 0, (struct sockaddr *)&from, &fl) == sizeof n && n == i - 1 && from.sin_port == ua.sin_port;
        ok = ok && udp_send(u, &ua, i);
        if (!ok) bad = 1;
        struct timespec ts = {0, 40 * 1000 * 1000};
        nanosleep(&ts, NULL);
        printf("step %d %s\n", i, ok ? "ok" : "wrong");
    }
    printf(bad ? "snapeleven wrong\n" : "snapeleven ok\n");
    return bad;
}
