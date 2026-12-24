// Library functions that return new memory. What earlier threads did to the
// block, such as free it, does not race with its new owner. The pass handles
// malloc and operator new.
#include "abi.h"
#include "execution.h"
#include "interpose.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <sys/mman.h>

using namespace adbg;

static void *fresh(void *p, size_t n) {
  if (interposed()) __adbg_alloc(p, n);
  return p;
}
static char *fresh(char *s) { return s ? (char *)fresh(s, strlen(s) + 1) : s; }

extern "C" {

char *strdup(const char *s) noexcept { return fresh(REAL(strdup)(s)); }
char *strndup(const char *s, size_t n) noexcept { return fresh(REAL(strndup)(s, n)); }
void *memalign(size_t a, size_t n) noexcept { return fresh(REAL(memalign)(a, n), n); }
void *valloc(size_t n) noexcept { return fresh(REAL(valloc)(n), n); }
void *reallocarray(void *p, size_t k, size_t n) noexcept {
  void *q = REAL(reallocarray)(p, k, n);
  return q && !p ? fresh(q, k * n) : q; // else it may still be the old block
}
int posix_memalign(void **p, size_t a, size_t n) noexcept {
  int r = REAL(posix_memalign)(p, a, n);
  if (!r) fresh(*p, n);
  return r;
}
int vasprintf(char **s, const char *f, va_list ap) noexcept {
  int n = REAL(vasprintf)(s, f, ap);
  if (n >= 0) fresh(*s, n + 1);
  return n;
}
int asprintf(char **s, const char *f, ...) noexcept {
  va_list ap;
  va_start(ap, f);
  int n = vasprintf(s, f, ap);
  va_end(ap);
  return n;
}
void *mmap(void *at, size_t n, int prot, int flags, int fd, off_t off) noexcept {
  void *p = REAL(mmap)(at, n, prot, flags, fd, off);
  return p == MAP_FAILED ? p : fresh(p, n);
}

} // extern "C"
