// The program replaces operator new and delete by calls of malloc and free.
#include <cstdlib>
#include <new>
void *operator new(size_t n) { return malloc(n); }
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, size_t) noexcept { free(p); }
