// The entry points of the instrumentation (abi.h, include/atomicdbg.h).
// Outside a test they do the plain operation.
#include "access.h"
#include "analysis.h"
#include "atomics.h"
#include "execution.h"
#include "hb.h"
#include "heap.h"
#include "sched.h"
#include "symbols.h"
#include "tables.h"

#include <algorithm>
#include <cstring>
#include <dlfcn.h>

using namespace adbg;

extern "C" {

// ---------------------------------------------------------------- include/atomicdbg.h
void __adbg_register_test(const char *name, void (*fn)()) { tests().push_back({name, fn}); }

void __adbg_assert_fail(const char *msg, const char *src) {
  if (!instrumented()) { fprintf(stderr, "assertion failed: %s at %s\n", msg, src); abort(); }
  S->failEvent = logEv({.kind = EvAssert, .src = src});
  fail(StAssert, src, "assertion failed: %s", msg);
}

void __adbg_reachable(const char *name, int hit, const char *src) {
  if (S && S->mode != Mode::Certify) reached(name, src, hit);
}

void __adbg_observe(const char *name, long long value) {
  if (!instrumented() || S->mode == Mode::Certify) return;
  Outcome &o = S->obs;
  uint32_t k = std::find_if(o.names, o.names + o.n, [&](const char *s) { return !strcmp(s, name); }) - o.names;
  if (k == kMaxObs) fail(StError, self->lastSrc, "more than %d ADBG_OBSERVE names", kMaxObs);
  if (k == o.n) o.names[o.n++] = name;
  // The search does not vary the order of these calls.
  static struct { int tid = -1; uint32_t clk = 0; } last[kMaxObs];
  if (last[k].tid >= 0 && self->vc.c[last[k].tid] < last[k].clk)
    fail(StError, self->lastSrc, "T%d and T%d record ADBG_OBSERVE \"%s\" at the same time", last[k].tid, self->id, name);
  last[k] = {self->id, self->clock()};
  o.vals[k] = value;
}

void __adbg_racy(int enter) {
  if (self) self->racyDepth += enter ? 1 : -1;
}

// ---------------------------------------------------------------- atomic operations
void __adbg_load(void *p, uint64_t n, int order, int verdict, void *out, const char *src) {
  if (!instrumented()) { memcpy(out, p, n); return; }
  atomicLoad(p, n, order, verdict, out, src);
}

void __adbg_store(void *p, uint64_t n, int order, void *in, const char *src) {
  if (!instrumented()) { memcpy(p, in, n); return; }
  atomicStore(p, n, order, in, src);
}

void __adbg_rmw(void *p, uint64_t n, int op, int order, int verdict, void *in, void *out, const char *src) {
  if (n > 8 && op != RmwXchg) fail(StError, src, "unsupported %lu-byte atomic read-modify-write", (unsigned long)n);
  if (instrumented()) return atomicRmw(p, n, op, order, verdict, in, out, src);
  if (n > 8) { memcpy(out, p, n); memcpy(p, in, n); return; }
  uint64_t v = 0, old = 0;
  memcpy(&v, in, n);
  memcpy(&old, p, n);
  uint64_t nv = rmwApply(op, old, v, n);
  memcpy(p, &nv, n);
  memcpy(out, &old, n);
}

int __adbg_cas(void *p, uint64_t n, int succOrder, int failOrder, int verdict, int weak, void *expp, void *desp, void *out, const char *src) {
  if (instrumented()) return atomicCas(p, n, succOrder, failOrder, weak, verdict, expp, desp, out, src);
  bool ok = !memcmp(p, expp, n);
  memmove(out, p, n);
  if (ok) memcpy(p, desp, n);
  return ok;
}

void __adbg_fence(int order, const char *src) {
  if (!instrumented()) { __atomic_thread_fence(__ATOMIC_SEQ_CST); return; }
  atomicFence(order, src);
}

// ---------------------------------------------------------------- plain accesses
void __adbg_read(void *p, uint64_t n, void *out, const char *src) {
  if (!instrumented()) { memcpy(out, p, n); return; }
  ntBefore((uintptr_t)p, n);
  if (self->racyDepth) racyRead((uintptr_t)p, n, (uint8_t *)out, src);
  else plainRead((uintptr_t)p, n, out, src);
}

void __adbg_write(void *p, uint64_t n, void *in, const char *src) {
  if (!instrumented()) { memcpy(p, in, n); return; }
  ntBefore((uintptr_t)p, n);
  if (self->racyDepth) racyWrite((uintptr_t)p, n, (const uint8_t *)in, src);
  else plainWrite((uintptr_t)p, n, in, src);
}

// A non-temporal store (MOVNT*): see ntPerform.
void __adbg_write_nt(void *p, uint64_t n, void *in, const char *src) {
  if (!instrumented() || O.ntPlain) return __adbg_write(p, n, in, src);
  self->nt.push_back({(uintptr_t)p, std::vector<uint8_t>((uint8_t *)in, (uint8_t *)in + n), src, self->racyDepth > 0});
}

// SFENCE: the thread's non-temporal stores land.
void __adbg_sfence(const char *) {
  if (!instrumented()) { __builtin_ia32_sfence(); return; }
  ntDrain();
}

void __adbg_memcpy(void *dst, void *srcp, uint64_t n, int shared, const char *src) {
  if (!instrumented() || n == 0) { memmove(dst, srcp, n); return; }
  ntBefore((uintptr_t)srcp, n, (uintptr_t)dst, n);
  std::vector<uint8_t> buf(n);
  if (!(shared & SharedSrc)) memcpy(buf.data(), srcp, n);
  else if (self->racyDepth) racyRead((uintptr_t)srcp, n, buf.data(), src);
  else plainRead((uintptr_t)srcp, n, buf.data(), src);
  if (!(shared & SharedDst)) memcpy(dst, buf.data(), n);
  else if (self->racyDepth) racyWrite((uintptr_t)dst, n, buf.data(), src, true);
  else plainWrite((uintptr_t)dst, n, buf.data(), src);
}

void __adbg_memset(void *dst, int v, uint64_t n, const char *src) {
  if (!instrumented() || n == 0) { memset(dst, v, n); return; }
  ntBefore((uintptr_t)dst, n);
  std::vector<uint8_t> buf(n, (uint8_t)v);
  if (self->racyDepth) racyWrite((uintptr_t)dst, n, buf.data(), src, true);
  else plainWrite((uintptr_t)dst, n, buf.data(), src);
}

// A plain read or write of a range, without the data (e.g. by strlen).
void __adbg_access(void *p, uint64_t n, int write, const char *racy, const char *src) {
  if (!instrumented() || !n) return;
  ntBefore((uintptr_t)p, n);
  if (self->racyDepth) return unseenRacy((uintptr_t)p, n, write, racy, src);
  hbPre(src);
  if (write) unseenWrite((uintptr_t)p, n, src);
  else access((uintptr_t)p, n, PlainRead, src);
  hbPost(src);
}

void __adbg_unseen(void *callee, void *p, int writes, const char *what, const char *src) {
  if (instrumented() && !isInstrumented(callee)) unseenCall((uintptr_t)p, writes, what, src);
}

// ---------------------------------------------------------------- objects
void __adbg_alloc(void *p, uint64_t n) {
  if (!instrumented() || !p) return;
  heapAllocated((uintptr_t)p, n);
  // New memory, though it may have been freed where nothing is instrumented
  // (libstdc++ frees exception objects).
  newMemory((uintptr_t)p, n);
}

void __adbg_at(const char *src) {
  if (active()) self->lastSrc = src;
}

static void freeRange(uintptr_t a, uint64_t n, Freed how, const char *src) {
  self->lastSrc = src;
  ntBefore(a, n);
  // --graphs: the storage ends here, and a later allocation of it is a new
  // object ([new.delete.dataraces]).
  if (!O.graphs.empty()) logEv({.kind = EvFree, .addr = a, .size = n, .src = src});
  freeMemory(a, n, how, src);
}

static void freeBlock(void *p, bool gone, const char *src) {
  if (!instrumented() || !p) return;
  uintptr_t a = (uintptr_t)p;
  size_t n = heapBlockSize(a);
  if (!n) n = blockSize(p); // allocated elsewhere
  freeRange(a, n, gone ? Freed::Gone : Freed::Usable, src);
  heapFreed(a);
}

// The marks of a pool are scheduling points: a use by another thread is found
// only before ADBG_POOL_ALLOC. The state must show that they ran.
static void poolMark(const void *p, const char *src) {
  self->lastSrc = src;
  sched(NtStores::Stay);
  self->tell((uintptr_t)p);
}

void __adbg_pool_free(const void *p, uint64_t n, const char *src) {
  if (!instrumented()) return;
  poolMark(p, src);
  freeRange((uintptr_t)p, n, Freed::ToPool, src);
}

void __adbg_pool_alloc(const void *p, uint64_t n, const char *src) {
  if (!instrumented()) return;
  poolMark(p, src);
  ntBefore((uintptr_t)p, n);
  poolAllocate((uintptr_t)p, n, src);
}

// The memory is gone, unless the program has its own malloc.
void __adbg_free(void *p, const char *src) { freeBlock(p, ownMalloc(), src); }

// A replaced operator delete may still use the block, or call free.
void __adbg_delete(void *p, const char *src) {
  auto replaced = [](const char *f) { return dlsym(RTLD_DEFAULT, f) != dlsym(RTLD_NEXT, f); };
  static int gone = -1; // not initialized here by a call, which would run __cxa_guard_acquire
  if (gone < 0) gone = !replaced("_ZdlPv") && !replaced("_ZdaPv");
  freeBlock(p, gone && ownMalloc(), src);
}

void __adbg_name(void *p, uint64_t n, const char *name) { nameObject((uintptr_t)p, n, name); }

void __adbg_analysis(const char *const *tab, int n) { addUnanalysed(tab, n); }
void __adbg_functions(void *const *tab, int n) { addFunctions(tab, n); }

// Runs before each test, thread and call that a test makes: fills the stack the callee will use.
// Leftovers of earlier calls would make equal passes of a spin loop look
// different (see Thread::observe). Not zero, which would hide uninitialized variables.
void __adbg_clear() {
  char b[4096];
  memset(b, 0xAA, sizeof b);
  asm volatile("" : : "r"(b) : "memory");
}

} // extern "C"
