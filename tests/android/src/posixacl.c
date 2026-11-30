// POSIX ACLs as Linux's VFS keeps them on a filesystem that has them (a
// device's /data, ext4 or f2fs; here the host tree the test runs in), in
// the order vold's SetDefaultAcl uses them on /data/media/0: a directory's
// default list; a file and a directory made under it taking it, held to
// their modes, the umask not applied; an access list the mode can say
// kept as the mode alone; chmod rewriting a list; the errors for a list
// out of order, a default list on a file and another version; and access(2)
// for a uid that is neither owner nor in the owning group, granted or not
// by a named group. Run as root, in a directory of its own made in the
// working directory. (Removing a list that is not there is printed,
// for Linux's answer to be recorded.)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define ACCESS "system.posix_acl_access"
#define DEFAULT "system.posix_acl_default"

enum { USER_OBJ = 1, USER = 2, GROUP_OBJ = 4, GROUP = 8, MASK = 0x10, OTHER = 0x20 };

struct entry {
    uint16_t tag, perm;
    uint32_t id;
};

static size_t build(uint8_t *b, const struct entry *e, int n) {
    uint32_t v = 2;
    memcpy(b, &v, 4);
    for (int i = 0; i < n; i++) {
        uint32_t id = (e[i].tag == USER || e[i].tag == GROUP) ? e[i].id : 0xffffffffu;
        memcpy(b + 4 + 8 * i, &e[i].tag, 2);
        memcpy(b + 6 + 8 * i, &e[i].perm, 2);
        memcpy(b + 8 + 8 * i, &id, 4);
    }
    return 4 + 8 * (size_t)n;
}

static int bad;

// What was seen against what Linux's rules give, printed either way.
static void expect(const char *what, const char *got, const char *want) {
    int ok = strcmp(got, want) == 0;
    if (!ok)
        bad = 1;
    printf("%s: %s%s%s\n", what, got, ok ? "" : " (wanted ", ok ? "" : want);
    if (!ok)
        printf(")\n");
}

// The list at `path` as "tag:perm[:id] ...", or the error.
static void show(const char *what, const char *path, const char *name, const char *want) {
    uint8_t b[256];
    char out[256] = "";
    ssize_t n = getxattr(path, name, b, sizeof b);
    if (n < 0) {
        snprintf(out, sizeof out, "%s", strerror(errno));
    } else {
        for (ssize_t i = 4; i + 8 <= n; i += 8) {
            uint16_t tag, perm;
            uint32_t id;
            memcpy(&tag, b + i, 2);
            memcpy(&perm, b + i + 2, 2);
            memcpy(&id, b + i + 4, 4);
            size_t l = strlen(out);
            if (tag == USER || tag == GROUP)
                snprintf(out + l, sizeof out - l, "%s%x:%o:%u", l ? " " : "", tag, perm, id);
            else
                snprintf(out + l, sizeof out - l, "%s%x:%o", l ? " " : "", tag, perm);
        }
    }
    expect(what, out, want);
}

static void expect_mode(const char *what, unsigned got, unsigned want) {
    char g[16], w[16];
    snprintf(g, sizeof g, "%o", got);
    snprintf(w, sizeof w, "%o", want);
    expect(what, g, w);
}

static unsigned mode_of(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 ? st.st_mode & 07777 : 0xffff;
}

static const char *err(int r) {
    return r == 0 ? "ok" : strerror(errno);
}

int main(void) {
    char dir[64], f[96], sub[96], g[96];
    snprintf(dir, sizeof dir, "posixacl-%d", getpid());
    snprintf(f, sizeof f, "%s/f", dir);
    snprintf(sub, sizeof sub, "%s/sub", dir);
    snprintf(g, sizeof g, "%s/g", dir);
    umask(022);
    if (mkdir(dir, 0770) != 0) {
        printf("mkdir: %s\n", strerror(errno));
        return 1;
    }
    // vold's list on /data/media/0: 02770 for media_rw (1023), and
    // media_rw again as a named group.
    struct entry def[] = {{USER_OBJ, 7, 0}, {GROUP_OBJ, 7, 0}, {GROUP, 7, 1023}, {MASK, 7, 0}, {OTHER, 0, 0}};
    uint8_t b[256];
    size_t n = build(b, def, 5);
    int r = setxattr(dir, DEFAULT, b, n, 0);
    expect("set default", err(r), "ok");
    if (r != 0) {
        rmdir(dir);
        return 1;
    }
    const char *vold = "1:7 4:7 8:7:1023 10:7 20:0";
    show("default", dir, DEFAULT, vold);
    char names[512];
    ssize_t ln = listxattr(dir, names, sizeof names);
    int listed = 0;
    for (ssize_t i = 0; i < ln; i += strlen(names + i) + 1)
        listed |= strcmp(names + i, DEFAULT) == 0;
    expect("listed", listed ? "yes" : "no", "yes");

    // A file made 0666 under umask 022: the umask is not applied; the
    // mask holds the group class to the mode's rw.
    int fd = open(f, O_CREAT | O_WRONLY, 0666);
    close(fd);
    expect_mode("file mode", mode_of(f), 0660);
    show("file access", f, ACCESS, "1:6 4:7 8:7:1023 10:6 20:0");
    show("file default", f, DEFAULT, strerror(ENODATA));
    // A directory takes the default list as its own default too.
    mkdir(sub, 0777);
    expect_mode("dir mode", mode_of(sub), 0770);
    show("dir access", sub, ACCESS, vold);
    show("dir default", sub, DEFAULT, vold);

    // An access list the mode says: no list kept, the mode its.
    struct entry plain[] = {{USER_OBJ, 6, 0}, {GROUP_OBJ, 4, 0}, {OTHER, 0, 0}};
    n = build(b, plain, 3);
    expect("set plain", err(setxattr(f, ACCESS, b, n, 0)), "ok");
    expect_mode("file mode", mode_of(f), 0640);
    show("file access", f, ACCESS, strerror(ENODATA));

    // A named group again; then chmod rewrites the list.
    struct entry named[] = {{USER_OBJ, 6, 0}, {GROUP_OBJ, 4, 0}, {GROUP, 6, 1023}, {MASK, 6, 0}, {OTHER, 0, 0}};
    n = build(b, named, 5);
    expect("set named", err(setxattr(f, ACCESS, b, n, 0)), "ok");
    expect_mode("file mode", mode_of(f), 0660);
    chmod(f, 0640);
    expect_mode("after chmod 640", mode_of(f), 0640);
    show("file access", f, ACCESS, "1:6 4:4 8:6:1023 10:4 20:0");
    chmod(f, 0660);

    // Errors: a named group with no mask; a default list on a file;
    // another version.
    struct entry nomask[] = {{USER_OBJ, 7, 0}, {GROUP_OBJ, 7, 0}, {GROUP, 7, 5}, {OTHER, 0, 0}};
    n = build(b, nomask, 4);
    expect("no mask", err(setxattr(dir, DEFAULT, b, n, 0)), strerror(EINVAL));
    n = build(b, def, 5);
    expect("default on a file", err(setxattr(f, DEFAULT, b, n, 0)), strerror(EACCES));
    uint32_t v1 = 1;
    memcpy(b, &v1, 4);
    expect("version 1", err(setxattr(dir, DEFAULT, b, n, 0)), strerror(EOPNOTSUPP));

    // access(2) as uid 2000, gid 2000: in media_rw, the named group's rw
    // masked to rw; not in it, others' nothing.
    // (The directory searchable by others, so that the file's own list
    // is what decides.)
    chown(f, 1000, 1000);
    chmod(dir, 0771);
    for (int member = 1; member >= 0; member--) {
        pid_t c = fork();
        if (c == 0) {
            gid_t groups[] = {1023};
            if (setgroups(member, groups) || setgid(2000) || setuid(2000))
                _exit(9);
            int rd = access(f, R_OK) == 0, wr = access(f, W_OK) == 0, ex = access(f, X_OK) == 0;
            _exit(rd | wr << 1 | ex << 2);
        }
        int st = 0;
        waitpid(c, &st, 0);
        int got = WEXITSTATUS(st);
        char what[32], seen[64];
        snprintf(what, sizeof what, "access %s media_rw", member ? "in" : "out of");
        snprintf(seen, sizeof seen, "read %s write %s exec %s", got & 1 ? "yes" : "no", got & 2 ? "yes" : "no", got & 4 ? "yes" : "no");
        expect(what, seen, member ? "read yes write yes exec no" : "read no write no exec no");
    }

    // Removing a list, and one that is not there.
    expect("remove", err(removexattr(f, ACCESS)), "ok");
    show("file access", f, ACCESS, strerror(ENODATA));
    // (Removing a list that is not there: printed, not held to an answer.)
    printf("remove again: %s\n", err(removexattr(f, ACCESS)));

    unlink(f);
    rmdir(sub);
    unlink(g);
    rmdir(dir);
    printf(bad ? "posixacl wrong\n" : "posixacl ok\n");
    return bad;
}
