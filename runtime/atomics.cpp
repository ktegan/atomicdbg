// Entry points of the instrumentation (abi.h, include/atomicdbg.h).
#include "explore.h"

#include <malloc.h>

namespace adbg {

// The promises in H an access may read too: ones whose write can still
// follow what the access must see and every other promise in H. An RMW
// (rmw(k) for promise k) also needs it unread by RMWs.
template <class F>
static std::vector<int> joinable(const Loc &L, const std::vector<int> &H, F rmw) {
  std::vector<int> J;
  if (readNoPromises) return J;
  for (int k : H) {
    const Promise &p = Promises[k];
    if ((rmw(k) && p.adj) || (p.high >= 0 && lowBound(L, *self) >= pos(L, p.high))) continue;
    if (std::any_of(H.begin(), H.end(), [&](int j) { return j != k && precedes(p.id, Promises[j]); })) continue;
    J.push_back(k);
  }
  if (!J.empty() && !promiseBudget(L)) { S->capped |= CapStale; J.clear(); }
  return J;
}

// What an atomic access does with the value it reads.
struct ReadUse {
  enum { Load, Rmw, Cas } kind;
  uint64_t expected = 0;             // of a CAS
  const Spin::Retry *weak = nullptr; // of a weak CAS: its spurious failures so far
  bool writes(uint64_t v) const { return kind == Rmw || (kind == Cas && v == expected); }
};

struct ReadChoice {
  int w;       // the write read, -1: a promised value
  uint64_t val;
  int promise; // the open promise that gives val, -1: a new one
  bool writes; // an RMW, or a CAS that succeeds
};

// Chooses what the current access reads, after the promises H on L. A write
// that an RMW has read is not read by another.
static ReadChoice chooseRead(Loc &L, const std::vector<int> &H, const ReadUse &use, const char *src) {
  std::vector<ReadChoice> r;
  bool maySpurious = use.weak && use.weak->n < O.spurious;
  auto add = [&](int w, uint64_t v, int promise, bool taken) {
    bool writes = use.writes(v);
    if (writes && !taken) r.push_back({w, v, promise, true});
    if (!writes || maySpurious) r.push_back({w, v, promise, false});
  };
  auto c = candidates(L, src, [&](int w) { return use.kind != ReadUse::Rmw || !W[w].rmwTaken; });
  std::erase_if(c, [&](int w) { return !readFits(L, H, w); });
  // candidates has updated spin.now. A retry with nothing changed loses nothing.
  bool repeat = use.weak && use.weak->n && use.weak->at == self->spin.now;
  for (int w : c) {
    if (use.weak && !maySpurious && !repeat && W[w].val == use.expected) S->capped |= CapSpurious;
    add(w, W[w].val, -1, W[w].rmwTaken);
  }
  auto J = joinable(L, H, [&](int k) { return use.writes(Promises[k].val); });
  // A taken write can only be read without writing: a promise may still give its value.
  std::erase_if(c, [&](int w) { return use.writes(W[w].val) && W[w].rmwTaken; });
  for (uint64_t v : offeredVals(L, H, c, J)) add(-1, v, -1, false);
  for (int j : J) add(-1, Promises[j].val, j, false);
  if (r.empty()) finish(StDiscarded, nullptr, "no write fits the promises");
  return r[choose(r.size(), ChRead)];
}

// Performs the chosen read as event ev. Returns the promise read, or -1.
static int performRead(Loc &L, const std::vector<int> &H, const ReadChoice &c, int order, int ev, const char *src) {
  if (c.w < 0) return readPromise(L, H, c.promise, c.val, order, ev);
  boundBy(L, H, c.w);
  applyRead(L, c.w, order, ev, src);
  return -1;
}

} // namespace adbg

using namespace adbg;

extern "C" {

void __adbg_register_test(const char *name, void (*fn)()) { tests().push_back({name, fn}); }

void __adbg_analysis(const char *const *tab, int n) {
  ++analysedModules;
  for (int i = 0; i < n; ++i) unanalysedWhy()[tab[2 * i]] = tab[2 * i + 1];
}

void __adbg_assert_fail(const char *msg, const char *src) {
  if (!checked()) { fprintf(stderr, "assertion failed: %s at %s\n", msg, src); abort(); }
  S->failEvent = logEv(EvAssert, Relaxed, nullptr, 0, 0, 0, src);
  finish(StAssert, src, "assertion failed: %s", msg);
}

void __adbg_reachable(const char *name, int hit, const char *src) {
  if (!S || S->certifying) return;
  // An execution with open promises counts only once they are kept.
  if (hit && !Promises.empty()) heldReach.push_back({name, src});
  markReach(name, src, hit && Promises.empty());
}

void __adbg_observe(const char *name, long long value) {
  if (!checked() || S->certifying) return;
  Outcome &o = S->obs;
  uint32_t k = std::find_if(o.names, o.names + o.n, [&](const char *s) { return !strcmp(s, name); }) - o.names;
  if (k == kMaxObs) return;
  if (k == o.n) o.names[o.n++] = name;
  o.vals[k] = value;
}

void __adbg_racy(int enter) {
  if (self) self->racy += enter ? 1 : -1;
}

void __adbg_load(void *p, uint64_t n, int order, void *out, const char *src) {
  int bits = order >> kReadBitsShift;
  order &= 0xff;
  if (!checked()) { memcpy(out, p, n); return; }
  ntBefore((uintptr_t)p, n);
  sched(false);
  analysedRead(bits, src);
  hbPre(src);
  if (mixedLoad((uintptr_t)p, n, order, out, src)) return hbPost(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  access((uintptr_t)p, n, false, true, src);
  auto H = promisesBefore(L);
  auto c = chooseRead(L, H, {ReadUse::Load}, src);
  int ev = logEv(EvLoad, order, &L, (uintptr_t)p, n, c.val, src);
  performRead(L, H, c, order, ev, src);
  opDone();
  fromVal(out, c.val, n);
  hbPost(src);
}

void __adbg_store(void *p, uint64_t n, int order, void *in, const char *src) {
  if (!checked()) { memcpy(p, in, n); return; }
  if (order != SeqCst) ntBefore((uintptr_t)p, n); // x86: seq_cst stores are XCHG
  sched(order == SeqCst);
  hbPre(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  access((uintptr_t)p, n, true, true, src);
  uint64_t v = toVal(in, n);
  int ev = logEv(EvStore, order, &L, (uintptr_t)p, n, v, src);
  insertWrite(L, v, order, ev, -1);
  opDone();
  hbPost(src);
}

static uint64_t rmwApply(int op, uint64_t old, uint64_t v, int n) {
  auto sx = [n](uint64_t x) { int s = 64 - 8 * n; return (int64_t)(x << s) >> s; };
  auto fp = [&](auto f) -> uint64_t {
    if (n == 4) { float a, b; uint32_t o = old, w = v; memcpy(&a, &o, 4); memcpy(&b, &w, 4); float r = f(a, b); uint32_t x; memcpy(&x, &r, 4); return x; }
    if (n != 8) finish(StError, nullptr, "unsupported atomic arithmetic on a %d-byte floating-point type", n);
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
  case RmwFMax: return fp([](auto a, auto b) { return a > b ? a : b; });
  case RmwFMin: return fp([](auto a, auto b) { return a < b ? a : b; });
  }
  finish(StError, nullptr, "unsupported atomic read-modify-write operation %d", op);
}

void __adbg_rmw(void *p, uint64_t n, int op, int order, void *in, void *out, const char *src) {
  int bits = order >> kReadBitsShift;
  order &= 0xff;
  if (n > 8 && op != RmwXchg) finish(StError, src, "unsupported %lu-byte atomic read-modify-write", (unsigned long)n);
  if (!checked()) {
    if (n > 8) { memcpy(out, p, n); memcpy(p, in, n); return; }
    uint64_t v = 0, old = 0;
    memcpy(&v, in, n);
    memcpy(&old, p, n);
    uint64_t nv = rmwApply(op, old, v, n);
    memcpy(p, &nv, n);
    memcpy(out, &old, n);
    return;
  }
  uint64_t v = toVal(in, n);
  sched();
  analysedRead(bits, src);
  hbPre(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  access((uintptr_t)p, n, true, true, src);
  auto H = promisesBefore(L);
  auto c = chooseRead(L, H, {ReadUse::Rmw}, src);
  uint64_t nv = mask(rmwApply(op, c.val, v, n), n);
  int ev = logEv(EvRmw, order, &L, (uintptr_t)p, n, nv, src);
  S->events[ev].old = c.val;
  int promise = performRead(L, H, c, order, ev, src);
  insertWrite(L, nv, order, ev, c.w, false, promise);
  opDone();
  fromVal(out, c.val, n);
  hbPost(src);
}

int __adbg_cas(void *p, uint64_t n, int succ, int fail, int weak, void *expp, void *desp, void *out, const char *src) {
  int bits = succ >> kReadBitsShift;
  succ &= 0xff;
  if (!checked()) {
    bool ok = !memcmp(p, expp, n);
    memmove(out, p, n);
    if (ok) memcpy(p, desp, n);
    return ok;
  }
  uint64_t e = toVal(expp, n), d = toVal(desp, n);
  sched();
  analysedRead(bits, src);
  hbPre(src);
  Loc &L = atomicLoc((uintptr_t)p, n, src);
  auto &sp = self->spin.spurious[src];
  auto H = promisesBefore(L);
  auto c = chooseRead(L, H, {ReadUse::Cas, e, weak ? &sp : nullptr}, src);
  bool ok = c.writes;
  sp = {!ok && c.val == e ? sp.n + 1 : 0, self->spin.now};
  if (sp.n) idleRounds = 0, self->spin.idle.clear(); // the retry may succeed: progress
  access((uintptr_t)p, n, ok, true, src);
  int order = ok ? succ : fail, ev = logEv(ok ? EvRmw : EvCasFail, order, &L, (uintptr_t)p, n, ok ? d : c.val, src);
  S->events[ev].pair |= ok && O.mca && O.rmwPairs == RmwPairsCas;
  S->events[ev].old = c.val;
  int promise = performRead(L, H, c, order, ev, src);
  if (ok) insertWrite(L, d, succ, ev, c.w, false, promise);
  opDone();
  fromVal(out, c.val, n);
  hbPost(src);
  return ok;
}

// Runs before each call that a test makes: fills the stack the callee will use.
// Leftovers of earlier calls would make equal passes of a spin loop look
// different (see localsHash). Not zero, which would hide uninitialized variables.
void __adbg_clear() {
  char b[4096];
  memset(b, 0xAA, sizeof b);
  asm volatile("" : : "r"(b) : "memory");
}

void __adbg_name(void *p, uint64_t n, const char *name) { nameObject((uintptr_t)p, n, name); }

void __adbg_fence(int order, const char *src) {
  if (!checked()) { __atomic_thread_fence(__ATOMIC_SEQ_CST); return; }
  if (order != SeqCst) ntBefore(0, 0);
  sched(order == SeqCst);
  hbPre(src);
  Thread &t = *self;
  int ev = logEv(EvFence, order, nullptr, 0, 0, 0, src);
  if (isAcq(order)) {
    t.vc.join(t.pendAcq);
    S->events[ev].sync = t.pendRelEv;
    t.pendRelEv = -1;
  }
  if (isRel(order)) {
    t.fenceRel = t.vc;
    t.fenceRelEv = ev;
    t.vc.c[t.id]++;
  }
  opDone();
  hbPost(src);
}

void __adbg_read(void *p, uint64_t n, void *out, const char *src) {
  if (!checked()) { memcpy(out, p, n); return; }
  ntBefore((uintptr_t)p, n);
  if (self->racy) racyRead((uintptr_t)p, n, (uint8_t *)out, src);
  else plainRead((uintptr_t)p, n, out, src);
}

void __adbg_write(void *p, uint64_t n, void *in, const char *src) {
  if (!checked()) { memcpy(p, in, n); return; }
  ntBefore((uintptr_t)p, n);
  if (self->racy) racyWrite((uintptr_t)p, n, (const uint8_t *)in, src);
  else plainWrite((uintptr_t)p, n, in, src);
}

// A non-temporal store (MOVNT*): see ntPerform.
void __adbg_write_nt(void *p, uint64_t n, void *in, const char *src) {
  if (!checked() || O.ntPlain) return __adbg_write(p, n, in, src);
  self->nt.push_back({(uintptr_t)p, std::vector<uint8_t>((uint8_t *)in, (uint8_t *)in + n), src, self->racy > 0});
}

// SFENCE: the thread's non-temporal stores land.
void __adbg_sfence(const char *) {
  if (!checked()) { __builtin_ia32_sfence(); return; }
  ntDrain();
}

void __adbg_memcpy(void *dst, void *srcp, uint64_t n, int shared, const char *src) {
  if (!checked() || n == 0) { memmove(dst, srcp, n); return; }
  ntBefore((uintptr_t)srcp, n, (uintptr_t)dst, n);
  std::vector<uint8_t> buf(n);
  if (!(shared & SharedSrc)) memcpy(buf.data(), srcp, n);
  else if (self->racy) racyRead((uintptr_t)srcp, n, buf.data(), src);
  else plainRead((uintptr_t)srcp, n, buf.data(), src);
  if (!(shared & SharedDst)) memcpy(dst, buf.data(), n);
  else if (self->racy) racyWrite((uintptr_t)dst, n, buf.data(), src, true);
  else plainWrite((uintptr_t)dst, n, buf.data(), src);
}

void __adbg_memset(void *dst, int v, uint64_t n, const char *src) {
  if (!checked() || n == 0) { memset(dst, v, n); return; }
  ntBefore((uintptr_t)dst, n);
  std::vector<uint8_t> buf(n, (uint8_t)v);
  if (self->racy) racyWrite((uintptr_t)dst, n, buf.data(), src, true);
  else plainWrite((uintptr_t)dst, n, buf.data(), src);
}

// A plain read or write of a range, without the data (e.g. by strlen).
void __adbg_access(void *p, uint64_t n, int write, const char *src) {
  if (!checked() || !n || self->racy) return;
  ntBefore((uintptr_t)p, n);
  hbPre(src);
  access((uintptr_t)p, n, write, false, src);
  hbPost(src);
}

void __adbg_alloc(void *p, uint64_t n) {
  if (!checked() || !p) return;
  Blocks.erase(Blocks.lower_bound((uintptr_t)p), Blocks.lower_bound((uintptr_t)p + n));
  Blocks[(uintptr_t)p] = {(uintptr_t)p + n, self->id, self->nallocs++};
  // New memory, though it may have been freed where nothing is instrumented
  // (libstdc++ frees exception objects).
  eraseRange((uintptr_t)p, n);
}

void __adbg_free(void *p) {
  if (!checked() || !p) return;
  // The bytes allocated; malloc's usable size for blocks from elsewhere.
  auto it = Blocks.find((uintptr_t)p);
  size_t n = it != Blocks.end() ? it->second.end - it->first : malloc_usable_size(p);
  ntBefore((uintptr_t)p, n);
  access((uintptr_t)p, n, true, false, self->lastSrc);
  // --graphs: the storage ends here, and a later allocation of it is a new
  // object ([new.delete.dataraces]).
  if (!O.graphs.empty()) logEv(EvFree, Relaxed, nullptr, (uintptr_t)p, n, 0, self->lastSrc);
  eraseRange((uintptr_t)p, n);
}

} // extern "C"
