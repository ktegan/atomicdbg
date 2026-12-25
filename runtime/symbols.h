// Names of addresses and source places, for messages.
#pragma once
#include <cstdint>
#include <string>
#include <utility>

namespace adbg {

// Reads the names of globals from the executable.
void loadSymbols();
// Names the stack variable or struct field [a, a+n).
void nameObject(uintptr_t a, uint64_t n, const char *name);
// The bounds of the largest named object that contains a: a global, a stack
// variable or a field. {a, a + 1} if there is none.
std::pair<uintptr_t, uintptr_t> namedObject(uintptr_t a);
// "symbol", "symbol+offset", or the address in hex.
std::string symbolize(uintptr_t a);

// A source place as the compiler pass writes it: "dir/file.cpp:12:5". A string
// without two colons is all file.
struct Src { std::string file; int line = 0, col = 0; };
Src parseSrc(const char *s);
// The path without its directories.
std::string base(const std::string &path);
// "dir/file.cpp:12:5" -> "file.cpp:12"
std::string shortSrc(const char *src);

} // namespace adbg
