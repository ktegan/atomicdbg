// Library functions that return new memory. What earlier threads did to the
// block, such as free it, does not race with its new owner. The pass handles
// calls of malloc and operator new in the program.
#include "abi.h"
#include "access.h"
#include "execution.h"
#include "interpose.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <new>
#include <sys/mman.h>
#include <unistd.h>

using namespace adbg;

static void *fresh(void *p, size_t n) {
  if (active()) __adbg_alloc(p, n);
  return p;
}
static char *fresh(char *s) { return s ? (char *)fresh(s, strlen(s) + 1) : s; }

extern "C" {

char *strdup(const char *s) noexcept { return fresh(REAL(strdup)(s)); }
char *strndup(const char *s, size_t n) noexcept { return fresh(REAL(strndup)(s, n)); }
void *memalign(size_t a, size_t n) noexcept { return fresh(REAL(memalign)(a, n), n); }
void *valloc(size_t n) noexcept { return fresh(REAL(valloc)(n), n); }
void *reallocarray(void *p, size_t k, size_t n) noexcept {
  size_t size;
  if (__builtin_mul_overflow(k, n, &size)) return REAL(reallocarray)(p, k, n);
  if (active()) __adbg_free(p, self->lastSrc);
  return fresh(REAL(reallocarray)(p, k, n), size);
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

// With a null buffer these allocate it.
char *getcwd(char *b, size_t n) noexcept { return b ? REAL(getcwd)(b, n) : fresh(REAL(getcwd)(b, n)); }
char *realpath(const char *path, char *b) noexcept { return b ? REAL(realpath)(path, b) : fresh(REAL(realpath)(path, b)); }
ssize_t getdelim(char **line, size_t *n, int delim, FILE *f) {
  char *old = *line;
  ssize_t r = REAL(getdelim)(line, n, delim, f);
  if (*line != old) fresh(*line, *n);
  return r;
}
// <stdio.h> may define getline inline, as a call of __getdelim.
ssize_t __getdelim(char **line, size_t *n, int delim, FILE *f) { return getdelim(line, n, delim, f); }
ssize_t getlineReplaced(char **line, size_t *n, FILE *f) asm("getline");
ssize_t getlineReplaced(char **line, size_t *n, FILE *f) { return getdelim(line, n, '\n', f); }

void *mmap(void *at, size_t n, int prot, int flags, int fd, off_t off) noexcept {
  void *p = REAL(mmap)(at, n, prot, flags, fd, off);
  return p == MAP_FAILED ? p : fresh(p, n);
}

} // extern "C"

// operator new, for its calls in shared libraries such as libstdc++ (the
// buffer of a string stream). The pass handles the program's own.
[[gnu::weak]] void *operator new(size_t n) { // weak: the program may replace it
  extern char __executable_start, etext;
  void *p = realFn<(void *(*)(size_t))&operator new>("_Znwm")(n);
  auto caller = (char *)__builtin_return_address(0);
  static bool nested = false; // newMemory may allocate
  if (active() && !nested && (caller < &__executable_start || caller >= &etext)) {
    nested = true;
    newMemory((uintptr_t)p, n);
    nested = false;
  }
  return p;
}
