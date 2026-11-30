// cuttlefish's file helpers, on POSIX. Copyright (C) 2026 Ryan Wilson,
// AGPL-3.0-only.
#include <climits>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>

#include "common/libs/utils/files.h"

namespace cuttlefish {
bool FileExists(const std::string& path) {
  struct stat st;
  return ::stat(path.c_str(), &st) == 0;
}
bool FileHasContent(const std::string& path) {
  struct stat st;
  return ::stat(path.c_str(), &st) == 0 && st.st_size > 0;
}
std::string AbsolutePath(const std::string& path) {
  char buf[PATH_MAX];
  return ::realpath(path.c_str(), buf) ? std::string(buf) : std::string();
}
std::string ReadFile(const std::string& file) {
  std::ifstream in(file, std::ios::in | std::ios::binary);
  std::ostringstream s;
  s << in.rdbuf();
  return s.str();
}
}  // namespace cuttlefish
