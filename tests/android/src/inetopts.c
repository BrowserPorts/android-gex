// Socket options Android's daemons set on inet sockets, each taken as
// Linux takes it: what ConnectivityService, netd, mdnsd and the network
// stack set during a boot. A setsockopt that fails where Linux's succeeds
// is a daemon that stops (system_server crashed on IP_MULTICAST_ALL once).
// An option Linux does not have is ENOPROTOOPT on both.
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failed;

static void one(int fd, const char *what, int level, int name, int value) {
    if (setsockopt(fd, level, name, &value, sizeof value)) {
        printf("inetopts: %s: errno %d\n", what, errno);
        failed = 1;
    }
}

int main(void) {
    int u4 = socket(AF_INET, SOCK_DGRAM, 0);
    int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    int t4 = socket(AF_INET, SOCK_STREAM, 0);
    if (u4 < 0 || u6 < 0 || t4 < 0) {
        printf("inetopts: socket (errno %d)\n", errno);
        return 1;
    }
    one(u4, "IP_TTL", IPPROTO_IP, IP_TTL, 64);
    one(u4, "IP_PKTINFO", IPPROTO_IP, IP_PKTINFO, 1);
    one(u4, "IP_MTU_DISCOVER", IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT);
    one(u4, "IP_RECVERR", IPPROTO_IP, IP_RECVERR, 1);
    one(u4, "IP_RECVTTL", IPPROTO_IP, IP_RECVTTL, 1);
    one(u4, "IP_MULTICAST_ALL", IPPROTO_IP, 49, 0);
    one(u6, "IPV6_V6ONLY", IPPROTO_IPV6, IPV6_V6ONLY, 1);
    one(u6, "IPV6_RECVPKTINFO", IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
    one(u6, "IPV6_2292PKTINFO", IPPROTO_IPV6, 2, 1);
    one(u6, "IPV6_RECVERR", IPPROTO_IPV6, IPV6_RECVERR, 1);
    one(u6, "IPV6_TCLASS", IPPROTO_IPV6, IPV6_TCLASS, 0);
    one(u6, "IPV6_MULTICAST_IF", IPPROTO_IPV6, IPV6_MULTICAST_IF, 0);
    one(t4, "TCP_NODELAY", IPPROTO_TCP, TCP_NODELAY, 1);
    one(t4, "TCP_QUICKACK", IPPROTO_TCP, TCP_QUICKACK, 1);
    one(t4, "TCP_USER_TIMEOUT", IPPROTO_TCP, TCP_USER_TIMEOUT, 30000);
    // Not an option of IP's (it has none at 250): refused on both.
    int v = 1;
    if (setsockopt(u4, IPPROTO_IP, 250, &v, sizeof v) == 0 || errno != ENOPROTOOPT) {
        printf("inetopts: an option IP has not: errno %d\n", errno);
        failed = 1;
    }
    if (failed) return 1;
    printf("inetopts ok\n");
    return 0;
}
