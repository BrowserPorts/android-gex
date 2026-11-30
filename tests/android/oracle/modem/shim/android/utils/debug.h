// The emulator's debug switches and warnings, for its SharedFD.
// Copyright (C) 2026 Ryan Wilson, AGPL-3.0-only.
#pragma once
#define VERBOSE_CHECK(x) 0
#define VERBOSE_INFO(x, ...) ((void)0)
#include <cstdio>
#define dwarning(...) (std::fprintf(stderr, "gex-modem: " __VA_ARGS__), std::fputc('\n', stderr))
