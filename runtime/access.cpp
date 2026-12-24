#include "access.h"

#include "analysis.h"
#include "atomics.h"

#include "certify.h"
#include "choice.h"
#include "execution.h"
#include "hb.h"
#include "offers.h"
#include "sched.h"
#include "symbols.h"

#include <algorithm>
#include <cstring>
#include <tuple>
#include <unordered_map>

namespace adbg {

// ---------------------------------------------------------------- race detection
enum AccessKind : uint8_t { PlainRead, AtomicWrite, AtomicRead, PlainWrite, Free };

static bool conflict(AccessKind a, AccessKind b) {
  auto atomic = [](AccessKind k) { return k == AtomicWrite || k == AtomicRead; };
  auto write = [](AccessKind k) { return k == AtomicWrite || k == PlainWrite || k == Free; };
  return (write(a) || write(b)) && !(atomic(a) && atomic(b));
}

// The accesses to one byte: the last plain write, and since the program's
// start the last access of each other kind by each thread.
struct Shadow {
  struct Access {
    int8_t tid = -1;
    AccessKind kind = PlainWrite;
    uint32_t clk = 0;
    int32_t ev = 0; // S->nevents then
    const char *src = nullptr;
  };
  uint32_t threads = 0; // mask of those that accessed it
  // Its part of T[writer]->written, which is that of the last plain write.
  int8_t writer = -1;
  uint64_t part = 0;
  Access write;
  std::vector<Access> others;

  void add(const Access &a) {
    if (a.kind == PlainWrite || a.kind == Free) { write = a; return; }
    auto it = std::find_if(others.begin(), others.end(), [&](auto &x) { return x.tid == a.tid && x.kind == a.kind; });
    if (it == others.end()) others.push_back(a);
    else *it = a;
  }
  void setWriter(int tid, uint64_t p) {
    if (writer >= 0) T[writer]->written -= part;
    writer = tid, part = p;
    if (writer >= 0) T[writer]->written += part;
  }
};
static std::unordered_map<uintptr_t, Shadow> shadows; // by address of the byte

// Calls of unseenCall and unseenRacy in this execution: the latest of each
// thread per object.
struct Unseen {
  uintptr_t begin, end; // the object, or the bytes accessed
  uintptr_t at;         // the address passed
  bool racy;
  int tid;
  uint32_t clk;
  bool writes;
  const char *what, *src;

  // Whether the call may conflict with access x to byte b, given whether the
  // two are ordered.
  bool meets(uintptr_t b, const Shadow::Access &x, bool ordered) const {
    if (b < begin || b >= end || x.tid < 0 || x.tid == tid) return false;
    if (racy) return !ordered && (writes || x.kind == AtomicWrite || x.kind == PlainWrite);
    if (x.kind == AtomicWrite || x.kind == AtomicRead) return !at || (b >= at && b < at + 8);
    return !ordered && conflict(writes ? PlainWrite : PlainRead, x.kind);
  }
  void note() const {
    S->capped |= CapUnseen;
    if (!S->unseen[0]) snprintf(S->unseen, sizeof S->unseen, "%s at %s", what, shortSrc(src).c_str());
  }
};
static std::vector<Unseen> unseenCalls;

static void addUnseen(const Unseen &u) {
  const uintptr_t begin = u.begin, end = u.end;
  auto check = [&](uintptr_t b, const Shadow &s) {
    auto meets = [&](const Shadow::Access &x) { return u.meets(b, x, x.tid >= 0 && x.clk <= self->vc.c[x.tid]); };
    if (meets(s.write) || std::any_of(s.others.begin(), s.others.end(), meets)) u.note();
  };
  if (end - begin > shadows.size())
    for (auto &[b, s] : shadows) check(b, s);
  else
    for (uintptr_t b = begin; b < end; ++b)
      if (auto it = shadows.find(b); it != shadows.end()) check(b, it->second);
  auto it = std::find_if(unseenCalls.begin(), unseenCalls.end(), [&](const Unseen &x) {
    return x.tid == u.tid && x.at == u.at && x.end == u.end && x.what == u.what && x.writes == u.writes;
  });
  if (it == unseenCalls.end()) unseenCalls.push_back(u);
  else *it = u;
}

void unseenCall(uintptr_t a, bool writes, const char *what, const char *src) {
  auto [begin, end] = a ? heapBlock(a) : std::pair<uintptr_t, uintptr_t>{0, UINTPTR_MAX};
  if (begin == end) std::tie(begin, end) = namedObject(a);
  addUnseen({begin, end, a, false, self->id, self->clock(), writes, what, src});
}

void unseenRacy(uintptr_t a, uint64_t n, bool writes, const char *what, const char *src) {
  addUnseen({a, a + n, a, true, self->id, self->clock(), writes, what, src});
}

// See access in access.h.
static bool addAccess(uintptr_t a, uint64_t n, AccessKind kind, const char *src) {
  Thread &t = *self;
  bool write = kind != PlainRead && kind != AtomicRead;
  const Shadow::Access now{(int8_t)t.id, kind, t.clock(), (int32_t)S->nevents, src};
  int ev = -1; // of the first race
  auto check = [&](const Shadow::Access &x) {
    if (x.tid < 0 || x.tid == t.id || !conflict(x.kind, kind) || x.clk <= t.vc.c[x.tid]) return;
    if (raceIgnored(src, x.src)) return t.tell(mix(x.tid, x.clk)); // the order may decide what the memory holds
    static const char *const verbs[] = {"plain read", "atomic write", "atomic read", "plain write", "free"};
    static const char *const names[] = {"a plain read", "an atomic write", "an atomic read", "a plain write", "a free"};
    if (ev < 0) ev = logEv({.kind = write ? EvWrite : EvRead, .addr = a, .size = n, .src = src});
    char msg[512];
    snprintf(msg, sizeof msg, "data race on %s: T%d %s at %s conflicts with %s by T%d at %s; neither happens before the other",
             symbolize(a).c_str(), t.id, verbs[kind],
             shortSrc(src).c_str(), names[x.kind], x.tid, shortSrc(x.src).c_str());
    failRace(src, ev, {x.tid, x.clk, x.ev, x.src, names[x.kind]}, msg);
  };
  bool shared = false;
  for (uintptr_t b = a; b < a + n; ++b) {
    Shadow &s = shadows[b];
    s.threads |= 1u << t.id;
    shared |= s.threads != 1u << t.id;
    check(s.write);
    for (const Shadow::Access &x : s.others) check(x);
    s.add(now);
    for (const Unseen &u : unseenCalls)
      if (u.meets(b, now, u.tid != t.id && u.clk <= t.vc.c[u.tid])) u.note();
  }
  return shared;
}

bool access(uintptr_t a, uint64_t n, bool write, bool atomicKind, const char *src) {
  return addAccess(a, n, atomicKind ? write ? AtomicWrite : AtomicRead : write ? PlainWrite : PlainRead, src);
}

void newMemory(uintptr_t a, uint64_t n) {
  std::erase_if(unseenCalls, [&](const Unseen &u) { return u.at - a < n; });
  auto drop = [](Shadow &s) { s.setWriter(-1, 0); return true; };
  if (n > shadows.size()) std::erase_if(shadows, [&](auto &x) { return x.first - a < n && drop(x.second); });
  else
    for (uintptr_t b = a; b < a + n; ++b)
      if (auto it = shadows.find(b); it != shadows.end() && drop(it->second)) shadows.erase(it);
  eraseLocs(a, n);
  forgetLocks(a, n);
}

void freeMemory(uintptr_t a, uint64_t n, const char *src) {
  addAccess(a, n, Free, src);
  for (uintptr_t b = a; b < a + n; ++b) {
    Shadow &s = shadows[b];
    s.setWriter(-1, 0);
    s.others.clear();
  }
  eraseLocs(a, n);
}

// ---------------------------------------------------------------- racy scopes
void racyRead(uintptr_t a, uint64_t n, uint8_t *out, const char *src) {
  hbPre(src);
  for (uintptr_t b = a; b < a + n;) {
    sched(NtStores::Stay);
    Loc &L = racyUnit(b, src);
    access(b, std::min<uint64_t>(L.addr + L.size, a + n) - b, false, true, src);
    // The analysis has no verdict on plain reads. But after a read that it
    // cleared, nothing that the thread does reaches another thread.
    int verdict = self->clearedEv >= 0 ? NoPromises : 0;
    uint64_t v = readLoc(L, Relaxed, {ReadUse::Load, mayTakePromise(verdict, src)}, src);
    for (; b < a + n && b < L.addr + L.size; ++b) out[b - a] = (uint8_t)(v >> (8 * (b - L.addr)));
  }
  hbPost(src);
}

// Writes bytes [b, e) of racy unit L; returns the write. `last`: the write
// goes last in modification order.
static int racyStore(Loc &L, uintptr_t b, uintptr_t e, const uint8_t *in, const char *src, bool last) {
  access(b, e - b, true, true, src);
  // The other bytes of a partly written unit keep their newest values,
  // so the write goes last in modification order.
  bool partial = b != L.addr || e != L.addr + L.size;
  if (partial) noteUnpromised(L, true);
  last |= partial;
  uint64_t v = W[L.mo.back()].val;
  for (uintptr_t x = b; x < e; ++x) {
    int sh = 8 * (x - L.addr);
    v = (v & ~(0xffull << sh)) | ((uint64_t)in[x - b] << sh);
  }
  return insertWrite(logAtomic(EvStore, Relaxed, L, v, src), {last ? Place::Last : Place::Any});
}

void racyWrite(uintptr_t a, uint64_t n, const uint8_t *in, const char *src, bool string) {
  hbPre(src);
  string &= !O.ntPlain;
  Thread &t = *self;
  for (uintptr_t b = a; b < a + n;) {
    t.strOpen = string && b != a; // the first point ends an earlier operation's window
    sched(NtStores::Stay);
    Loc &L = racyUnit(b, src);
    uintptr_t e = std::min<uint64_t>(L.addr + L.size, a + n);
    int w = racyStore(L, b, e, in + (b - a), src, false);
    if (string) {
      Thread::StrUnit u{&L, b, e, {}, src, w};
      memcpy(u.bytes, in + (b - a), e - b);
      t.str.push_back(u);
    }
    b = e;
    opDone();
  }
  t.strOpen = false;
  hbPost(src);
}

// A fast-string instruction (REP MOVS, REP STOS) may store a byte again after
// another processor's store to it, until the instruction ends (Rattle's x86
// hardware notes, entry 6). So a unit may be stored again if another thread
// wrote it after this thread's write. That can happen at each scheduling point
// during a string operation, and at the thread's first one after it.
void strRepeat() {
  Thread &t = *self;
  for (auto &u : t.str) {
    Loc &L = *u.L;
    bool later = false;
    for (int i = (int)L.mo.size() - 1; i >= 0 && L.mo[i] != u.w; --i) later |= W[L.mo[i]].tid != t.id;
    if (!later || !choose(2, ChStr)) continue;
    operationStarts();
    u.w = racyStore(L, u.b, u.e, u.bytes, u.src, true);
    opDone();
  }
  if (!t.strOpen) t.str.clear();
}

// ---------------------------------------------------------------- non-temporal stores
// x86 orders non-temporal stores (MOVNT*) only by SFENCE, MFENCE and locked
// instructions. It keeps their order only against accesses to the same bytes
// (SDM 3A §11.2.2, APM 2 Table 7-4). So a thread's non-temporal store may be
// performed at any later point, up to the first of these:
//  * the thread's next fence, RMW, seq_cst store or synchronisation call;
//  * its next access to those bytes;
//  * its end.
// The non-x86 hardware models order them as plain stores (O.ntPlain).
static void ntPerform(size_t i) {
  Thread &t = *self;
  auto hits = [](const Thread::NtStore &x, uintptr_t a, uint64_t n) { return x.a < a + n && a < x.a + x.bytes.size(); };
  for (size_t j = 0; j < i; ++j)
    if (hits(t.nt[j], t.nt[i].a, t.nt[i].bytes.size())) { // first the older ones to the same bytes, all before i
      size_t n = t.nt.size();
      ntPerform(j);
      return ntPerform(i - (n - t.nt.size()));
    }
  Thread::NtStore x = std::move(t.nt[i]);
  t.nt.erase(t.nt.begin() + i);
  if (x.racy) racyWrite(x.a, x.bytes.size(), x.bytes.data(), x.src);
  else plainWrite(x.a, x.bytes.size(), x.bytes.data(), x.src);
}

void ntDrain() {
  while (!self->nt.empty()) ntPerform(choose(self->nt.size(), ChNt));
}

void ntBefore(uintptr_t a, uint64_t n, uintptr_t a2, uint64_t n2) {
  Thread &t = *self;
  for (size_t i = 0; i < t.nt.size();) {
    const auto &x = t.nt[i];
    uintptr_t e = x.a + x.bytes.size();
    if ((x.a < a + n && a < e) || (x.a < a2 + n2 && a2 < e)) ntPerform(i), i = 0; // may perform older ones too
    else ++i;
  }
  for (uint32_t k; !t.nt.empty() && (k = choose(t.nt.size() + 1, ChNt));) ntPerform(k - 1);
}

// ---------------------------------------------------------------- plain accesses
// Logs a plain access if it may matter to a reader of the execution. --graphs:
// every access, for an external race check. Returns the event, or -1.
static int logPlain(EvKind kind, uintptr_t a, uint64_t n, const void *bytes, bool shared, const char *src) {
  if (!shared && !hbWatched(src) && O.graphs.empty()) return -1;
  uint64_t v = 0;
  memcpy(&v, bytes, std::min<uint64_t>(n, 8));
  return logEv({.kind = kind, .addr = a, .size = n, .value = v, .src = src});
}

void plainRead(uintptr_t a, uint64_t n, void *out, const char *src) {
  hbPre(src);
  bool shared = access(a, n, false, false, src);
  memmove(out, (void *)a, n);
  logPlain(EvRead, a, n, out, shared, src);
  hbPost(src);
}

// Whether the current thread's stack in use holds a. Thread::observe reads it.
static bool onOwnStack(uintptr_t a) { return a >= (uintptr_t)__builtin_frame_address(0) && a < (uintptr_t)self->stackTop; }

void plainWrite(uintptr_t a, uint64_t n, const void *in, const char *src) {
  hbPre(src);
  bool shared = access(a, n, true, false, src);
  memmove((void *)a, in, n);
  if (!onOwnStack(a))
    for (uintptr_t b = a; b < a + n; ++b) shadows[b].setWriter(self->id, mix(b, *(uint8_t *)b));
  plainWriteLocs(a, n, logPlain(EvWrite, a, n, in, shared, src));
  hbPost(src);
}

void unseenWrite(uintptr_t a, uint64_t n, const char *src) {
  access(a, n, true, false, src);
  if (!onOwnStack(a)) shadows[a].setWriter(self->id, mix(self->written, a));
}

} // namespace adbg
