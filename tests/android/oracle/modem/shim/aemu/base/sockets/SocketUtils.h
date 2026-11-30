// POSIX sockets for the emulator's SharedFD. Copyright (C) 2026 Ryan Wilson,
// AGPL-3.0-only.
#pragma once
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
namespace android { namespace base {
inline void socketClose(int fd) { ::close(fd); }
inline ssize_t socketRecv(int fd, void* b, size_t n) { ssize_t r; do r = ::recv(fd, b, n, 0); while (r < 0 && errno == EINTR); return r; }
inline ssize_t socketSend(int fd, const void* b, size_t n) { ssize_t r; do r = ::send(fd, b, n, 0); while (r < 0 && errno == EINTR); return r; }
inline bool socketSendAll(int fd, const void* b, size_t n) {
  const char* p = static_cast<const char*>(b);
  while (n) { ssize_t r = socketSend(fd, p, n); if (r <= 0) return false; p += r; n -= r; }
  return true;
}
inline int socketAcceptAny(int fd) { int r; do r = ::accept(fd, nullptr, nullptr); while (r < 0 && errno == EINTR); return r; }
inline int socketSetNoDelay(int) { return 0; }
inline int socketCreatePair(int* a, int* b) { int fds[2]; if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) return -1; *a = fds[0]; *b = fds[1]; return 0; }
inline int loopback(int family, int port, bool server) {
  int fd = ::socket(family, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int one = 1; ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  int r;
  if (family == AF_INET) {
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    r = server ? ::bind(fd, (sockaddr*)&a, sizeof a) : ::connect(fd, (sockaddr*)&a, sizeof a);
  } else {
    sockaddr_in6 a{}; a.sin6_family = AF_INET6; a.sin6_port = htons(port); a.sin6_addr = in6addr_loopback;
    r = server ? ::bind(fd, (sockaddr*)&a, sizeof a) : ::connect(fd, (sockaddr*)&a, sizeof a);
  }
  if (r == 0 && server) r = ::listen(fd, 8);
  if (r) { ::close(fd); return -1; }
  return fd;
}
inline int socketTcp4LoopbackClient(int port) { return loopback(AF_INET, port, false); }
inline int socketTcp6LoopbackClient(int port) { return loopback(AF_INET6, port, false); }
inline int socketTcp4LoopbackServer(int port) { return loopback(AF_INET, port, true); }
inline int socketTcp6LoopbackServer(int port) { return loopback(AF_INET6, port, true); }
inline int socketGetPort(int fd) { sockaddr_storage s{}; socklen_t l = sizeof s; if (::getsockname(fd, (sockaddr*)&s, &l)) return -1; return ntohs(s.ss_family == AF_INET ? ((sockaddr_in*)&s)->sin_port : ((sockaddr_in6*)&s)->sin6_port); }
}}  // namespace android::base
