// Compiled without instrumentation by tests/tools.py.
#include <stdint.h>
static int words[2][64];
struct Two { void *a, *b; };
struct Two outside_struct(int i) { struct Two t = {&words[0][i], &words[1][i]}; return t; }
uint64_t outside_integer(int i, int j) { return (uint64_t)&words[i][j]; }
