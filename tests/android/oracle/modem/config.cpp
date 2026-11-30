// Where the modem simulator keeps its files outside the emulator:
// GEX_MODEM_ARTIFACTS holds etc/modem_simulator/files (the ICC profile and
// operator list), GEX_MODEM_STATE the per-device files it writes (its
// NVRAM, the SIM's files as changed). The data connection's addresses are
// the emulator's user network's. Copyright (C) 2026 Ryan Wilson,
// AGPL-3.0-only.
#include <cstdlib>
#include <fstream>
#include <string>

#include "device_config.h"

namespace gexmodem {
bool debug_on() {
  static const bool on = std::getenv("GEX_MODEM_DEBUG") != nullptr;
  return on;
}
static std::string dir(const char* var) {
  const char* v = std::getenv(var);
  return v ? std::string(v) : std::string(".");
}
}  // namespace gexmodem

namespace cuttlefish {
namespace modem {
int DeviceConfig::host_id() { return 1000; }
std::string DeviceConfig::PerInstancePath(const char* file_name) {
  return gexmodem::dir("GEX_MODEM_STATE") + "/" + file_name;
}
std::string DeviceConfig::DefaultHostArtifactsPath(const std::string& file) {
  return gexmodem::dir("GEX_MODEM_ARTIFACTS") + "/" + file;
}
std::string DeviceConfig::ril_address_and_prefix() { return "10.0.2.15/24"; }
std::string DeviceConfig::ril_gateway() { return "10.0.2.2"; }
std::string DeviceConfig::ril_dns() { return "10.0.2.3"; }
std::ifstream DeviceConfig::open_ifstream_crossplat(const char* filename) { return std::ifstream(filename); }
std::ofstream DeviceConfig::open_ofstream_crossplat(const char* filename, std::ios_base::openmode mode) {
  return std::ofstream(filename, mode);
}
}  // namespace modem
}  // namespace cuttlefish
