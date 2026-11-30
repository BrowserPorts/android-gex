// The emulator's virtio-serial ports (virtio_console's multiport side) as
// the goldfish radio HAL finds and uses its modem: each port a device in
// /sys/class/virtio-ports with its host's name in `name`, a node of its
// number (vport0pN); the one named "modem" opens once at a time (EBUSY),
// takes AT commands and answers them as the emulator's modem simulator does
// ("OK", "+CPIN: ..."), and a non-blocking read with nothing there is
// EAGAIN. Without a port named "modem" the program says so and exits 77.
// Run as root (it mounts a sysfs of its own, and makes the node in a tmpfs
// of its own).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <dirent.h>
#include <unistd.h>

static void die(const char *what, const char *path) {
    printf("vport: %s (%s; errno %d)\n", what, path, errno);
    exit(1);
}

static void slurp(const char *path, char *buf, size_t n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) die("cannot open", path);
    ssize_t r = read(fd, buf, n - 1);
    if (r < 0) die("cannot read", path);
    buf[r] = 0;
    close(fd);
}

// Send `cmd` and read until the answer ends in "OK\r" or an error.
static void ask(int fd, const char *cmd, char *ans, size_t n) {
    if (write(fd, cmd, strlen(cmd)) != (ssize_t)strlen(cmd)) die("a command is not taken", cmd);
    size_t got = 0;
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 20000) != 1) die("no answer", cmd);
        ssize_t r = read(fd, ans + got, n - 1 - got);
        if (r <= 0) die("the answer ended", cmd);
        got += r;
        ans[got] = 0;
        if (strstr(ans, "OK\r") || strstr(ans, "ERROR")) return;
    }
}

int main(void) {
    char sys[] = "/tmp/vport-sys-XXXXXX";
    if (!mkdtemp(sys)) die("mkdtemp", sys);
    if (mount("sysfs", sys, "sysfs", 0, NULL)) die("mount sysfs", sys);
    char path[PATH_MAX], buf[512], modem[64] = "";
    unsigned maj = 0, min = 0;
    snprintf(path, sizeof path, "%s/class/virtio-ports", sys);
    DIR *d = opendir(path);
    for (struct dirent *e; d && (e = readdir(d));) {
        if (e->d_name[0] == '.') continue;
        snprintf(path, sizeof path, "%s/class/virtio-ports/%s/name", sys, e->d_name);
        slurp(path, buf, sizeof buf);
        if (strcmp(buf, "modem\n")) continue;
        snprintf(modem, sizeof modem, "%s", e->d_name);
        snprintf(path, sizeof path, "%s/class/virtio-ports/%s/dev", sys, e->d_name);
        slurp(path, buf, sizeof buf);
        if (sscanf(buf, "%u:%u", &maj, &min) != 2) die("no device number", path);
        snprintf(path, sizeof path, "%s/class/virtio-ports/%s/uevent", sys, e->d_name);
        slurp(path, buf, sizeof buf);
        char want[128];
        snprintf(want, sizeof want, "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\n", maj, min, e->d_name);
        if (strcmp(buf, want)) die("wrong uevent", path);
    }
    if (d) closedir(d);
    umount(sys);
    rmdir(sys);
    if (!modem[0]) {
        printf("vport: no port named modem\n");
        return 77;
    }
    if (strncmp(modem, "vport", 5)) die("not a vport name", modem);
    char dir[] = "/tmp/vport-test-XXXXXX";
    if (!mkdtemp(dir)) die("mkdtemp", dir);
    if (mount("tmpfs", dir, "tmpfs", 0, NULL)) die("mount tmpfs", dir);
    snprintf(path, sizeof path, "%s/%s", dir, modem);
    if (mknod(path, S_IFCHR | 0666, makedev(maj, min))) die("mknod", path);
    int fd = open(path, O_RDWR | O_NONBLOCK);
    if (fd < 0) die("open", path);
    if (open(path, O_RDWR) != -1 || errno != EBUSY) die("a second open is not EBUSY", path);
    char ans[4096];
    ask(fd, "ATE0Q0V1\r", ans, sizeof ans);
    if (!strstr(ans, "OK\r")) die("the first command is not OK", ans);
    ask(fd, "AT+CMEE=1\r", ans, sizeof ans);
    if (strcmp(ans, "OK\r")) die("AT+CMEE=1 is not OK", ans);
    ask(fd, "AT+CPIN?\r", ans, sizeof ans);
    if (strncmp(ans, "+CPIN: ", 7)) die("AT+CPIN? says no SIM state", ans);
    char c;
    if (read(fd, &c, 1) != -1 || errno != EAGAIN) die("a read with nothing there is not EAGAIN", path);
    close(fd);
    fd = open(path, O_RDWR);
    if (fd < 0) die("no second open after a close", path);
    close(fd);
    umount(dir);
    rmdir(dir);
    printf("vport ok\n");
    return 0;
}
