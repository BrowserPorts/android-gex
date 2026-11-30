// A thread cloned without CLONE_FILES has a copy of the descriptor table,
// as bionic's debuggerd handler makes its pseudothread: that thread closes
// every descriptor of its copy and opens /dev/null, and the process's own
// descriptors must be untouched. Then a thread cloned with CLONE_FILES,
// whose close is the process's, and a fork made by the copying thread,
// whose child has the thread's table (crash_dump's), not the process's.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int pipefd[2], efd, keep;
static volatile int null_fd = -2, closed = -2, child_ok = -2;
static pid_t ctid;
static char stack[2][64 * 1024] __attribute__((aligned(16)));

// Waits for the thread whose id the kernel clears at its exit.
static void join(void) {
  while (__atomic_load_n(&ctid, __ATOMIC_ACQUIRE) != 0) {
    pid_t v = ctid;
    if (v) syscall(SYS_futex, &ctid, FUTEX_WAIT, v, NULL, NULL, 0);
  }
}

// What the debuggerd pseudothread does first: close every descriptor of
// its own table, without libc's ownership checks, then open /dev/null.
// Then it forks a child that looks at the child's table.
static int pseudo(void *arg) {
  (void)arg;
  for (int i = 0; i < 1024; ++i) syscall(SYS_close, i);
  null_fd = (int)syscall(SYS_openat, AT_FDCWD, "/dev/null", O_RDWR, 0);
  // The fork's child: descriptor 0 is /dev/null and the process's pipe is
  // not there. The answer comes back as the child's exit status.
  pid_t c = (pid_t)syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
  if (c == 0) {
    int ok = syscall(SYS_fcntl, 0, F_GETFD) == 0 && syscall(SYS_fcntl, pipefd[0], F_GETFD) < 0;
    syscall(SYS_exit_group, ok ? 7 : 1);
  }
  int st = 0;
  syscall(SYS_wait4, c, &st, 0, 0);
  child_ok = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
  syscall(SYS_exit, 0);
  return 0;
}

// A thread that shares the table: its close is everyone's.
static int sharer(void *arg) {
  (void)arg;
  closed = (int)syscall(SYS_close, keep);
  syscall(SYS_exit, 0);
  return 0;
}

int main(void) {
  if (pipe(pipefd) != 0) return perror("pipe"), 1;
  efd = eventfd(0, 0);
  keep = dup(efd);
  int flags = CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;

  ctid = 1;
  if (clone(pseudo, stack[0] + sizeof stack[0], flags, NULL, NULL, NULL, &ctid) < 0) return perror("clone"), 1;
  join();
  printf("pseudothread opened /dev/null at %d\n", null_fd);
  printf("crash_dump's child saw its table: %s\n", child_ok == 7 ? "yes" : "no");
  // Everything of the process's is still open and works.
  int alive = fcntl(pipefd[0], F_GETFD) >= 0 && fcntl(pipefd[1], F_GETFD) >= 0 && fcntl(efd, F_GETFD) >= 0 && fcntl(keep, F_GETFD) >= 0;
  printf("the process's descriptors are open: %s\n", alive ? "yes" : "no");
  char b = 0;
  int piped = write(pipefd[1], "x", 1) == 1 && read(pipefd[0], &b, 1) == 1 && b == 'x';
  printf("its pipe carries a byte: %s\n", piped ? "yes" : "no");
  uint64_t one = 1, got = 0;
  int counted = write(efd, &one, 8) == 8 && read(keep, &got, 8) == 8 && got == 1;
  printf("its eventfd counts: %s\n", counted ? "yes" : "no");

  ctid = 1;
  if (clone(sharer, stack[1] + sizeof stack[1], flags | CLONE_FILES, NULL, NULL, NULL, &ctid) < 0) return perror("clone"), 1;
  join();
  errno = 0;
  int gone = fcntl(keep, F_GETFD) < 0 && errno == EBADF;
  printf("a sharing thread's close is the process's: %s\n", closed == 0 && gone ? "yes" : "no");
  if (null_fd == 0 && child_ok == 7 && alive && piped && counted && closed == 0 && gone) {
    printf("ownfiles ok\n");
    return 0;
  }
  return 1;
}
