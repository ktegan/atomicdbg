// Replaces operator new and delete. The freed blocks form a list in the blocks themselves.
#include <cstdlib>
#include <new>

struct Block { Block *next; };
static Block *pool;

void *operator new(size_t n) {
  if (n <= 1024 && pool) {
    Block *b = pool;
    pool = b->next;
    return b;
  }
  return malloc(n < 1024 ? 1024 : n);
}
void operator delete(void *p) noexcept {
  if (!p) return;
  auto *b = (Block *)p;
  b->next = pool;
  pool = b;
}
void operator delete(void *p, size_t) noexcept { operator delete(p); }

int *newInLibrary() { return new int(3); }
