// Names of addresses and source places, for messages.
#pragma once
#include <cstdint>
#include <string>

namespace adbg {

// Reads the names of globals from the executable.
void loadSymbols();
// Names the stack variable or struct field [a, a+n).
void nameObject(uintptr_t a, uint64_t n, const char *name);
// "symbol", "symbol+offset", or the address in hex.
std::string symbolize(uintptr_t a);
// "dir/file.cpp:12:5" -> "file.cpp:12"
std::string shortSrc(const char *src);

} // namespace adbg
