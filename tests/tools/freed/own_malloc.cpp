// The program has its own malloc, in a file that adbg does not compile. It never reuses memory.
#include <atomic>
#include <cstdlib>
#include <cstring>

alignas(64) static char pool[1 << 26];
static std::atomic<size_t> used{0};
extern "C" {
void *malloc(size_t n) {
  size_t size = (n + 31) & -16, at = used.fetch_add(size);
  if (at + size > sizeof pool) return nullptr;
  *(size_t *)(pool + at) = n;
  return pool + at + 16;
}
static bool mine(void *p) { return (char *)p > pool && (char *)p < pool + sizeof pool; }
void free(void *p) { if (p && !mine(p)) abort(); }
size_t malloc_usable_size(void *p) { return p ? *(size_t *)((char *)p - 16) : 0; }
void *calloc(size_t k, size_t n) { return malloc(k * n); }
void *realloc(void *p, size_t n) {
  void *q = malloc(n);
  if (p && q) memcpy(q, p, n < malloc_usable_size(p) ? n : malloc_usable_size(p));
  return q;
}
}
