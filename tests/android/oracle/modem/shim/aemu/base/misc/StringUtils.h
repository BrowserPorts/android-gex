// The string helpers the modem simulator takes from android-base.
// Copyright (C) 2026 Ryan Wilson, AGPL-3.0-only.
#pragma once
#include <string>
#include <string_view>
#include <vector>
namespace android { namespace base {
inline std::vector<std::string> Split(const std::string& s, const std::string& delimiters) {
  std::vector<std::string> out;
  size_t base = 0, found;
  while (true) {
    found = s.find_first_of(delimiters, base);
    out.push_back(s.substr(base, found - base));
    if (found == std::string::npos) break;
    base = found + 1;
  }
  return out;
}
inline bool StartsWith(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }
inline bool EndsWith(std::string_view s, std::string_view p) { return s.size() >= p.size() && s.substr(s.size() - p.size()) == p; }
inline std::string Trim(const std::string& s) {
  size_t b = s.find_first_not_of(" \t\r\n\v\f");
  if (b == std::string::npos) return "";
  size_t e = s.find_last_not_of(" \t\r\n\v\f");
  return s.substr(b, e - b + 1);
}
template <typename C> std::string Join(const C& things, const std::string& sep) {
  std::string out; bool first = true;
  for (const auto& t : things) { if (!first) out += sep; first = false; out += t; }
  return out;
}
inline bool ConsumePrefix(std::string_view* s, std::string_view p) {
  if (!StartsWith(*s, p)) return false;
  s->remove_prefix(p.size());
  return true;
}
inline std::string StringReplace(std::string_view s, std::string_view from, std::string_view to, bool all) {
  std::string out;
  size_t start = 0, pos;
  while ((pos = s.find(from, start)) != std::string_view::npos && !from.empty()) {
    out.append(s.substr(start, pos - start));
    out.append(to);
    start = pos + from.size();
    if (!all) break;
  }
  out.append(s.substr(start));
  return out;
}
}}  // namespace android::base
