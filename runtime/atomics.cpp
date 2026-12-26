// The atomic operations. Each takes these steps, in this order:
//  1. ntBefore, sched: other threads may run. What follows is one step.
//  2. atomicLoc: finds the location. Racy or mixed sizes may end the test.
//  3. stepIs: tells commute.h what the step uses, so that steps of other
//     threads which do not interfere need only one order.
//  4. access: looks for data races and uses of freed memory.
//  5. chooseRead: a choice of the search.
//  6. logAtomic: makes the event. performRead and insertWrite come after it,
//     because they add to the last event.
//  7. opDone: checks the execution against the memory model.
// hbPre and hbPost serve check --hb.
#include "atomics.h"

#include "access.h"
#include "analysis.h"
#include "choice.h"
#include "commute.h"
#include "execution.h"
#include "hb.h"
#include "promise.h"
#include "sched.h"
#include "symbols.h"
#include "tables.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <utility>

namespace adbg {

// The order that an operation gets.
static int effective(int order) { return O.allSeqCst ? SeqCst : order; }

// What an access reads: write w, or if that is -1 a promised value.
struct ReadChoice {
  int w;
  PromisedValue value; // and the open promise that gives it if w is -1
  bool writes; // an RMW, or a CAS that succeeds
  uint64_t val() const { return value.val; }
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
    if (readExplored(w)) continue;
    if (use.weak && !maySpurious && !repeat && W[w].val == use.expected) S->capped |= CapSpurious;
    add(w, {W[w].val, -1}, W[w].rmwTaken);
  }
  if (use.mayTakePromise && offersFor(L.addr, L.size)) stepMayReadPromise();
  for (const PromisedValue &v : earlier.values(c, use)) add(-1, v, false);
  if (r.empty()) discard("no write fits the promises");
  return r[choose(r.size(), ChRead)];
}

// Performs the chosen read as event ev. Returns the place of a write that
// follows it atomically.
static Place performRead(EarlierPromises &earlier, const ReadChoice &c, int ev) {
  if (c.w < 0) return {Place::AfterPromise, earlier.read(c.value, ev)};
  earlier.precede(c.w);
  applyRead(ev, c.w);
  return {Place::AfterWrite, c.w};
}

uint64_t readLoc(Loc &L, int order, const ReadUse &use, const char *src) {
  EarlierPromises earlier(L, use.span);
  auto c = chooseRead(L, earlier, use, src);
  performRead(earlier, c, use.racy ? logRacy(EvLoad, L, use.span, c.val(), src) : logAtomic(EvLoad, order, L, c.val(), src));
  opDone();
  return c.val();
}

void atomicLoad(void *p, uint64_t n, int order, int verdict, void *out, const char *src, int atLeast) {
  order = effective(order);
  uintptr_t a = (uintptr_t)p;
  ntBefore(a, n);
  sched(NtStores::Stay);
  ReadUse use{ReadUse::Load, mayTakePromise(verdict, src)};
  use.atLeast = atLeast;
  hbPre(src);
  if (!mixedLoad(a, n, order, out, src)) {
    Loc &L = atomicLoc(a, n, src);
    stepIs(StepRead, a, n);
    access(a, n, AtomicRead, src);
    fromVal(out, readLoc(L, order, use, src), n);
  }
  hbPost(src);
}

void atomicStore(void *p, uint64_t n, int order, const void *in, const char *src) {
  order = effective(order);
  uintptr_t a = (uintptr_t)p;
  if (order != SeqCst) ntBefore(a, n); // x86: seq_cst stores are XCHG
  sched(order == SeqCst ? NtStores::Land : NtStores::Stay);
  hbPre(src);
  Loc &L = atomicLoc(a, n, src);
  stepIs(StepWrite, a, n);
  access(a, n, AtomicWrite, src);
  insertWrite(logAtomic(EvStore, order, L, toVal(in, n), src));
  opDone();
  hbPost(src);
}

uint64_t rmwApply(int op, uint64_t old, uint64_t v, int n) {
  auto sx = [n](uint64_t x) { int s = 64 - 8 * n; return (int64_t)(x << s) >> s; };
  auto fp = [&](auto f) -> uint64_t {
    if (n == 4) return std::bit_cast<uint32_t>(f(std::bit_cast<float>((uint32_t)old), std::bit_cast<float>((uint32_t)v)));
    if (n != 8) fail(StError, nullptr, "unsupported atomic arithmetic on a %d-byte floating-point type", n);
    return std::bit_cast<uint64_t>(f(std::bit_cast<double>(old), std::bit_cast<double>(v)));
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
  order = effective(order);
  uintptr_t a = (uintptr_t)p;
  uint64_t v = toVal(in, n);
  sched();
  ReadUse use{ReadUse::Rmw, mayTakePromise(verdict, src)};
  hbPre(src);
  Loc &L = atomicLoc(a, n, src);
  stepIs(StepRmw, a, n);
  access(a, n, AtomicWrite, src);
  EarlierPromises earlier(L);
  auto c = chooseRead(L, earlier, use, src);
  int ev = logAtomic(EvRmw, order, L, mask(rmwApply(op, c.val(), v, n), n), src);
  S->events[ev].old = c.val();
  insertWrite(ev, performRead(earlier, c, ev));
  opDone();
  fromVal(out, c.val(), n);
  hbPost(src);
}

bool atomicCas(void *p, uint64_t n, int succOrder, int failOrder, int verdict, bool weak, const void *expected, const void *desired,
               void *out, const char *src) {
  succOrder = effective(succOrder), failOrder = effective(failOrder);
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
  stepIs(ok ? StepRmw : StepRead, a, n);
  retry.note(!ok && c.val() == e, self->spin.now);
  if (retry.n) retryMaySucceed();
  access(a, n, ok ? AtomicWrite : AtomicRead, src);
  int ev = ok ? logAtomic(EvRmw, succOrder, L, d, src) : logAtomic(EvCasFail, failOrder, L, c.val(), src);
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
  order = effective(order);
  if (order != SeqCst) ntBefore(0, 0);
  sched(order == SeqCst ? NtStores::Land : NtStores::Stay);
  hbPre(src);
  Thread &t = *self;
  stepIs(StepAlone);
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
