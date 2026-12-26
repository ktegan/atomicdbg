// The heap of the test and that of the runtime. What earlier threads did to a
// block, such as free it, does not race with its new owner. The pass also
// reports the calls of malloc and operator new in the program.
#include "abi.h"
#include "access.h"
#include "execution.h"
#include "heap.h"
#include "interpose.h"
#include "options.h"
#include "pages.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <new>
#include <sys/mman.h>
#include <unistd.h>

using namespace adbg;

// ---------------------------------------------------------------- the heap
// A block that malloc returns is new for the test, even if a shared library
// asked for it: the block may be one that the test freed.
static void *newBlock(void *p, size_t n) {
  static bool nested = false; // newMemory may allocate
  if (!p || !active() || nested) return p;
  nested = true;
  newMemory((uintptr_t)p, n);
  nested = false;
  return p;
}

static bool paging() { return O.noReuse && active(); }

uint64_t adbg::blockSize(void *p) {
  const PagedBlock *b = pagedBlock((uintptr_t)p);
  return b ? b->size : p ? REAL(malloc_usable_size)(p) : 0;
}

// hide.sh gives those named adbg_x_ the names of the C library's functions.
// They are weak: the program may replace them.
#define EXPORTED(f) asm("adbg_x_" #f) __attribute__((weak))
extern "C" {
void *xMalloc(size_t n) noexcept EXPORTED(malloc);
void *xCalloc(size_t k, size_t n) noexcept EXPORTED(calloc);
void *xRealloc(void *p, size_t n) noexcept EXPORTED(realloc);
void xFree(void *p) noexcept EXPORTED(free);
size_t xUsable(void *p) noexcept EXPORTED(malloc_usable_size);

void *xMalloc(size_t n) noexcept { return newBlock(paging() ? pagedAlloc(0, n) : REAL(malloc)(n), n); }
void *xCalloc(size_t k, size_t n) noexcept {
  size_t size;
  if (!paging() || __builtin_mul_overflow(k, n, &size)) return newBlock(REAL(calloc)(k, n), k * n);
  return newBlock(pagedAlloc(0, size), size); // zero, as no page is used twice
}
void *xRealloc(void *p, size_t n) noexcept {
  size_t old = blockSize(p);
  void *r;
  if (paging() || pagedBlock((uintptr_t)p)) {
    r = n || !p ? xMalloc(n) : nullptr;
    if (r && p) memcpy(r, p, std::min<size_t>(old, n));
    if (r || !n) xFree(p);
  } else r = newBlock(REAL(realloc)(p, n), n);
  if (!r && n && old && active()) newMemory((uintptr_t)p, old); // it failed: __adbg_free was too early
  return r;
}
void xFree(void *p) noexcept { pagedBlock((uintptr_t)p) ? pagedFree(p) : REAL(free)(p); }
size_t xUsable(void *p) noexcept { return blockSize(p); }
}

void adbg::freeFromLibrary(void *p) { ((void (*)(void *))dlsym(RTLD_DEFAULT, "free"))(p); }

bool adbg::ownMalloc() {
  static int own = -1; // as in __adbg_delete
  if (own < 0) own = dlsym(RTLD_DEFAULT, "malloc") == (void *)xMalloc;
  return own;
}

// ---------------------------------------------------------------- library functions that return new memory
static void *fresh(void *p, size_t n) {
  if (active()) __adbg_alloc(p, n);
  return p;
}
static char *fresh(char *s) { return s ? (char *)fresh(s, strlen(s) + 1) : s; }

extern "C" {

char *strdup(const char *s) noexcept { return fresh(REAL(strdup)(s)); }
char *strndup(const char *s, size_t n) noexcept { return fresh(REAL(strndup)(s, n)); }
static void *aligned(size_t a, size_t n) { return fresh(paging() ? pagedAlloc(a, n) : REAL(memalign)(a, n), n); }
void *aligned_alloc(size_t a, size_t n) noexcept { return aligned(a, n); }
void *memalign(size_t a, size_t n) noexcept { return aligned(a, n); }
void *valloc(size_t n) noexcept { return aligned(sysconf(_SC_PAGESIZE), n); }
void *reallocarray(void *p, size_t k, size_t n) noexcept {
  size_t size;
  if (__builtin_mul_overflow(k, n, &size)) return REAL(reallocarray)(p, k, n);
  if (active()) __adbg_free(p, self->lastSrc);
  return fresh(xRealloc(p, size), size);
}
int posix_memalign(void **p, size_t a, size_t n) noexcept {
  if (!paging()) {
    int r = REAL(posix_memalign)(p, a, n);
    if (!r) fresh(*p, n);
    return r;
  }
  if (a % sizeof(void *) || a & (a - 1) || !a) return EINVAL;
  void *q = aligned(a, n);
  return q ? (*p = q, 0) : ENOMEM;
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

// ---------------------------------------------------------------- the runtime's own memory
// hide.sh makes the runtime call these, so that its blocks are never those of
// the test, and it does not run a malloc or operator new of the program.
#define OWN(f) asm("adbg_rt_" #f)
extern "C" {
void *rtMalloc(size_t n) noexcept OWN(malloc);
void *rtCalloc(size_t k, size_t n) noexcept OWN(calloc);
void *rtRealloc(void *p, size_t n) noexcept OWN(realloc);
void rtFree(void *p) noexcept OWN(free);
void *rtNew(size_t n) OWN(_Znwm);
void *rtNewNothrow(size_t n, const std::nothrow_t &) noexcept OWN(_ZnwmRKSt9nothrow_t);
void *rtNewAligned(size_t n, std::align_val_t a) OWN(_ZnwmSt11align_val_t);
void rtDelete(void *p) noexcept OWN(_ZdlPv);
void rtDeleteSized(void *p, size_t) noexcept OWN(_ZdlPvm);
void rtDeleteAligned(void *p, std::align_val_t) noexcept OWN(_ZdlPvSt11align_val_t);
void rtDeleteSizedAligned(void *p, size_t, std::align_val_t) noexcept OWN(_ZdlPvmSt11align_val_t);

void *rtMalloc(size_t n) noexcept { return REAL(malloc)(n); }
void *rtCalloc(size_t k, size_t n) noexcept { return REAL(calloc)(k, n); }
void *rtRealloc(void *p, size_t n) noexcept { return REAL(realloc)(p, n); }
void rtFree(void *p) noexcept { REAL(free)(p); }
static void *orThrow(void *p) { return p ? p : throw std::bad_alloc(); }
void *rtNew(size_t n) { return orThrow(REAL(malloc)(n + !n)); }
void *rtNewNothrow(size_t n, const std::nothrow_t &) noexcept { return REAL(malloc)(n + !n); }
void *rtNewAligned(size_t n, std::align_val_t a) { return orThrow(REAL(memalign)((size_t)a, n + !n)); }
void rtDelete(void *p) noexcept { rtFree(p); }
void rtDeleteSized(void *p, size_t) noexcept { rtFree(p); }
void rtDeleteAligned(void *p, std::align_val_t) noexcept { rtFree(p); }
void rtDeleteSizedAligned(void *p, size_t, std::align_val_t) noexcept { rtFree(p); }
}
