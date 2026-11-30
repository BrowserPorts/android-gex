// gex-modem SOCKET: Cuttlefish's modem simulator (the one the Android
// Emulator runs for its goldfish radio HAL) as a program of its own. It
// listens on the unix socket SOCKET; gex connects the guest's virtio
// "modem" port there, and each connection is the radio HAL's AT channel.
// Copyright (C) 2026 Ryan Wilson, AGPL-3.0-only.
#include <csignal>
#include <cstdio>
#include <cstring>
#include <memory>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#include "host/commands/modem_simulator/channel_monitor.h"
#include "host/commands/modem_simulator/modem_simulator.h"
#include "host/commands/modem_simulator/nvram_config.h"

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: gex-modem SOCKET\n");
    return 2;
  }
  // A client that goes (the guest closing the port) must not end the
  // modem when it next writes there: the emulator, which runs it in its
  // own process, ignores SIGPIPE, as Cuttlefish's main means to.
  std::signal(SIGPIPE, SIG_IGN);
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  if (std::strlen(argv[1]) >= sizeof a.sun_path) {
    std::fprintf(stderr, "gex-modem: socket path too long\n");
    return 2;
  }
  std::strcpy(a.sun_path, argv[1]);
  ::unlink(argv[1]);
  if (fd < 0 || ::bind(fd, (sockaddr*)&a, sizeof a) || ::listen(fd, 4)) {
    std::perror("gex-modem: listen");
    return 1;
  }
  cuttlefish::SharedFD server(std::make_shared<cuttlefish::FileInstance>(fd, 0));
  // One modem, an ordinary SIM (sim_type 1), as main.cpp starts it.
  cuttlefish::NvramConfig::InitNvramConfigService(1, 1);
  auto modem = std::make_shared<cuttlefish::ModemSimulator>(0);
  modem->Initialize(std::make_unique<cuttlefish::ChannelMonitor>(*modem, server));
  std::fprintf(stderr, "gex-modem: listening on %s\n", argv[1]);
  for (;;) pause();
}
