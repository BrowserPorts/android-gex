// Logging for the modem simulator outside the emulator: LOG(severity)
// streams a line to standard error (VERBOSE and DEBUG only with
// GEX_MODEM_DEBUG), CHECK aborts. Copyright (C) 2026 Ryan Wilson, AGPL-3.0-only.
#pragma once
#include <cstdlib>
#include <iostream>
#include <sstream>
namespace gexmodem {
enum Severity { VERBOSE, DEBUG, INFO, WARNING, ERROR, FATAL };
bool debug_on();
class Line {
 public:
  explicit Line(Severity s) : s_(s) {}
  ~Line() {
    if (s_ >= INFO || debug_on()) std::cerr << "gex-modem: " << os_.str() << std::endl;
    if (s_ == FATAL) std::abort();
  }
  std::ostream& stream() { return os_; }
 private:
  Severity s_;
  std::ostringstream os_;
};
}  // namespace gexmodem
#define LOG(s) ::gexmodem::Line(::gexmodem::s).stream()
#define PLOG(s) LOG(s)
#define CHECK(c) if (!(c)) LOG(FATAL) << "check failed: " #c " "
#define CHECK_EQ(a, b) CHECK((a) == (b))
#define CHECK_NE(a, b) CHECK((a) != (b))
#define CHECK_GE(a, b) CHECK((a) >= (b))
#define DCHECK(c) CHECK(c)
