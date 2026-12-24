// The atomic operations, and the entry points of the instrumentation (abi.h,
// include/atomicdbg.h).
#include "atomics.h"

#include "access.h"
#include "analysis.h"
#include "choice.h"
#include "execution.h"
#include "hb.h"
#include "promise.h"
#include "sched.h"
#include "symbols.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <malloc.h>
#include <utility>

namespace adbg {

// What an access reads: write w, or if that is -1 a promised value.
struct ReadChoice {
  int w;
  PromisedValue from;
  bool writes; // an RMW, or a CAS that succeeds
  uint64_t val() const { return from.val; }
};

// Chooses what the current access reads. A write that an RMW has read is not
// read by another.
static ReadChoice chooseRead(const Loc &L, const EarlierPromises &earlier, const ReadUse &use, const char *src) {
  std::vector<ReadChoice> r;
  bool maySpurious = use.weak && use.weak->n < O.spurious;
  auto add = [&](int w, const PromisedValue &v, bool taken) {
    bool writes = use.writes(v.val);
    if (writes && !taken) r.push_back({w, v, true});
    if (!writes || maySpurious) r.push_back({w, v, false});
  };
  auto c = candidates(L, use, src);
  std::erase_if(c, [&](int w) { return !earlier.mayRead(w); });
  // candidates has updated spin.now. A retry with nothing changed loses nothing.
  bool repeat = use.weak && use.weak->n && use.weak->at == self->spin.now;
  for (int w : c) {
    if (use.weak && !maySpurious && !repeat && W[w].val == use.expected) S->capped |= CapSpurious;
    add(w, {W[w].val, -1}, W[w].rmwTaken);
  }
  for (const PromisedValue &v : earlier.values(c, use)) add(-1, v, false);
  if (r.empty()) discard("no write fits the promises");
  return r[choose(r.size(), ChRead)];
}

// Performs the chosen read as event ev. Returns the place of a write that
// follows it atomically.
static Place performRead(const EarlierPromises &earlier, const ReadChoice &c, int ev) {
  if (c.w < 0) return {Place::AfterPromise, earlier.read(c.from, ev)};
  earlier.precede(c.w);
  applyRead(ev, c.w);
  return {Place::AfterWrite, c.w};
}

uint64_t readLoc(Loc &L, int order, const ReadUse &use, const char *src) {
  EarlierPromises earlier(L);
  auto c = chooseRead(L, earlier, use, src);
  performRead(earlier, c, logAtomic(EvLoad, order, L, c.val(), src));
  opDone();
  return c.val();
}

void atomicLoad(void *p, uint64_t n, int order, int verdict, void *out, const char *src, int atLeast) {
  uintptr_t a = (uintptr_t)p;
  ntBefore(a, n);
  sched(NtStores::Stay);
  ReadUse use{ReadUse::Load, mayTakePromise(verdict, src)};
  use.atLeast = atLeast;
  hbPre(src);
  if (!mixedLoad(a, n, order, out, src)) {
    Loc &L = atomicLoc(a, n, src);
    access(a, n, false, true, src);
    fromVal(out, readLoc(L, order, use, src), n);
  }
  hbPost(src);
}

void atomicStore(void *p, uint64_t n, int order, const void *in, const char *src) {
  uintptr_t a = (uintptr_t)p;
  if (order != SeqCst) ntBefore(a, n); // x86: seq_cst stores are XCHG
  sched(order == SeqCst ? NtStores::Land : NtStores::Stay);
  hbPre(src);
  Loc &L = atomicLoc(a, n, src);
  access(a, n, true, true, src);
  insertWrite(logAtomic(EvStore, order, L, toVal(in, n), src));
  opDone();
  hbPost(src);
}

// The value that op makes of `old` and the operand v, both of n bytes.
static uint64_t rmwApply(int op, uint64_t old, uint64_t v, int n) {
  auto sx = [n](uint64_t x) { int s = 64 - 8 * n; return (int64_t)(x << s) >> s; };
  auto fp = [&](auto f) -> uint64_t {
    if (n == 4) { float a, b; uint32_t o = old, w = v; memcpy(&a, &o, 4); memcpy(&b, &w, 4); float r = f(a, b); uint32_t x; memcpy(&x, &r, 4); return x; }
    if (n != 8) fail(StError, nullptr, "unsupported atomic arithmetic on a %d-byte floating-point type", n);
    double a, b, r; memcpy(&a, &old, 8); memcpy(&b, &v, 8); r = f(a, b); uint64_t x; memcpy(&x, &r, 8); return x;
  };
  switch (op) {
  case RmwXchg: return v;
  case RmwAdd: return old + v;
  case RmwSub: return old - v;
  case RmwAnd: return old & v;
  case RmwNand: return ~(old & v);
  case RmwOr: return old | v;
  case RmwXor: return old ^ v;
  case RmwMax: return sx(old) > sx(v) ? old : v;
  case RmwMin: return sx(old) < sx(v) ? old : v;
  case RmwUMax: return mask(old, n) > mask(v, n) ? old : v;
  case RmwUMin: return mask(old, n) < mask(v, n) ? old : v;
  case RmwFAdd: return fp([](auto a, auto b) { return a + b; });
  case RmwFSub: return fp([](auto a, auto b) { return a - b; });
  case RmwFMax: return fp([](auto a, auto b) { return std::fmax(a, b); });
  case RmwFMin: return fp([](auto a, auto b) { return std::fmin(a, b); });
  }
  fail(StError, nullptr, "unsupported atomic read-modify-write operation %d", op);
}

void atomicRmw(void *p, uint64_t n, int op, int order, int verdict, const void *in, void *out, const char *src) {
  uintptr_t a = (uintptr_t)p;
  uint64_t v = toVal(in, n);
  sched();
  ReadUse use{ReadUse::Rmw, mayTakePromise(verdict, src)};
  hbPre(src);
  Loc &L = atomicLoc(a, n, src);
  access(a, n, true, true, src);
  EarlierPromises earlier(L);
  auto c = chooseRead(L, earlier, use, src);
  int ev = logAtomic(EvRmw, order, L, mask(rmwApply(op, c.val(), v, n), n), src);
  S->events[ev].old = c.val();
  insertWrite(ev, performRead(earlier, c, ev));
  opDone();
  fromVal(out, c.val(), n);
  hbPost(src);
}

static bool atomicCas(void *p, uint64_t n, int succ, int fail, bool weak, int verdict, const void *expected, const void *desired,
                      void *out, const char *src) {
  uintptr_t a = (uintptr_t)p;
  uint64_t e = toVal(expected, n), d = toVal(desired, n);
  sched();
  Spin::Retry &retry = self->spin.spurious[src];
  ReadUse use{ReadUse::Cas, mayTakePromise(verdict, src), e, weak ? &retry : nullptr};
  hbPre(src);
  Loc &L = atomicLoc(a, n, src);
  EarlierPromises earlier(L);
  auto c = chooseRead(L, earlier, use, src);
  bool ok = c.writes;
  retry.note(!ok && c.val() == e, self->spin.now);
  if (retry.n) retryMaySucceed();
  access(a, n, ok, true, src);
  int ev = ok ? logAtomic(EvRmw, succ, L, d, src) : logAtomic(EvCasFail, fail, L, c.val(), src);
  S->events[ev].pair |= ok && O.mca && O.rmwPairs == RmwPairsCas;
  S->events[ev].old = c.val();
  Place place = performRead(earlier, c, ev);
  if (ok) insertWrite(ev, place);
  opDone();
  fromVal(out, c.val(), n);
  hbPost(src);
  return ok;
}

void atomicFence(int order, const char *src) {
  if (order != SeqCst) ntBefore(0, 0);
  sched(order == SeqCst ? NtStores::Land : NtStores::Stay);
  hbPre(src);
  Thread &t = *self;
  int ev = logEv({.kind = EvFence, .order = (uint8_t)order, .src = src});
  if (isAcq(order)) {
    t.vc.join(t.pendAcq);
    S->events[ev].sync = std::exchange(t.pendRelEv, -1);
  }
  if (isRel(order)) {
    t.fenceRel = t.vc;
    t.fenceRelEv = ev;
    t.tick();
  }
  opDone();
  hbPost(src);
}

} // namespace adbg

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

int __adbg_cas(void *p, uint64_t n, int succ, int fail, int verdict, int weak, void *expp, void *desp, void *out, const char *src) {
  if (instrumented()) return atomicCas(p, n, succ, fail, weak, verdict, expp, desp, out, src);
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
  else access((uintptr_t)p, n, false, false, src);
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

void __adbg_free(void *p, const char *src) {
  if (!instrumented() || !p) return;
  uintptr_t a = (uintptr_t)p;
  size_t n = heapBlockSize(a);
  if (!n) n = malloc_usable_size(p); // allocated elsewhere
  ntBefore(a, n);
  // --graphs: the storage ends here, and a later allocation of it is a new
  // object ([new.delete.dataraces]).
  if (!O.graphs.empty()) logEv({.kind = EvFree, .addr = a, .size = n, .src = src});
  freeMemory(a, n, src);
  heapFreed(a);
}

void __adbg_name(void *p, uint64_t n, const char *name) { nameObject((uintptr_t)p, n, name); }

void __adbg_analysis(const char *const *tab, int n) { addUnanalysed(tab, n); }
void __adbg_functions(void *const *tab, int n) { addFunctions(tab, n); }

// Runs before each call that a test makes: fills the stack the callee will use.
// Leftovers of earlier calls would make equal passes of a spin loop look
// different (see Thread::observe). Not zero, which would hide uninitialized variables.
void __adbg_clear() {
  char b[4096];
  memset(b, 0xAA, sizeof b);
  asm volatile("" : : "r"(b) : "memory");
}

} // extern "C"
