#include "memory.h"

#include "access.h"
#include "analysis.h"
#include "certify.h"
#include "choice.h"
#include "commute.h"
#include "execution.h"
#include "heap.h"
#include "offers.h"
#include "order.h"
#include "sched.h"
#include "symbols.h"
#include "tables.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace adbg {

std::vector<AOp> Ops;
std::vector<SyncOp> SyncOps;
std::vector<WriteRec> W;
std::map<uintptr_t, Loc *> Locs;
std::vector<Loc *> AllLocs;

constexpr uint64_t kMaxAtomic = 256;

// Operations on locks, semaphores, condition variables and futexes have one
// order in each execution. An unlock may come after another thread saw the lock taken.
static bool isOrdered(int k) { return k == EvLock || k == EvUnlock || k == EvPoll || k == EvWait || k == EvNotify; }

// Whether the event may bring in other threads' values, or follow their
// operations. Plain reads do not count: one that saw another thread's write
// without happens-before is a race.
static bool isInput(int k) { return k == EvLoad || k == EvRmw || k == EvCasFail || k == EvJoin || isOrdered(k); }

static bool isSyncAcquire(int k) { return k == EvStart || k == EvJoin || k == EvLock; }
static bool isSyncRelease(int k) { return k == EvSpawn || k == EvEnd || k == EvUnlock; }

int logEv(Event e) {
  if (S->nevents >= kMaxEvents) cutOff(CapEvents, "event log full");
  Thread &t = *self;
  int id = S->nevents++;
  e.tid = t.id;
  S->events[id] = e;
  ++t.nev;
  if (e.src) t.lastSrc = e.src;
  if (isInput(e.kind)) t.lastInput = id;
  if (e.kind >= EvLock && e.kind != EvAssert && e.kind != EvFree) stepIsOther();
  if (isOrdered(e.kind)) // counts as depending on everything before it
    for (uint32_t &c : t.dep.c) c = id;
  if (e.kind == EvWrite || e.kind == EvUnlock || e.kind == EvNotify) markSpread();
  if (O.mca && (isSyncAcquire(e.kind) || isSyncRelease(e.kind) || e.kind == EvPoll)) SyncOps.push_back({id, t.id, isSyncAcquire(e.kind), t.vc});
  if (isAtomic(e.kind)) {
    if (e.src) noteCovered(e.src);
    Loc *L = e.loc < 0 ? nullptr : AllLocs[e.loc];
    if (L) L->ops.push_back(Ops.size());
    Ops.push_back({id, t.id, e.order == SeqCst, e.kind == EvFence, L, -1, -1, t.vc, {}, e.kind, e.order});
  }
  return id;
}

int logAtomic(EvKind kind, int order, const Loc &L, uint64_t value, const char *src) {
  bool pair = kind == EvRmw && O.mca && O.rmwPairs == RmwPairsAll;
  return logEv({.kind = kind, .order = (uint8_t)order, .pair = pair, .loc = L.uid, .addr = L.addr,
                .size = (uint64_t)L.size, .value = value, .src = src});
}

int logRacy(EvKind kind, const Loc &L, Span span, uint64_t value, const char *src) {
  Event e{.kind = kind, .order = Relaxed, .racy = true, .loc = L.uid, .addr = L.addr + span.lo,
          .size = (uint64_t)(span.hi - span.lo), .value = value, .src = src};
  if (e.size != (uint64_t)L.size) {
    uint8_t b[kMaxAtomic];
    fromVal(b, value, L.size);
    e.value = toVal(b + span.lo, e.size);
  }
  int ev = logEv(e);
  Ops.back().span = span;
  return ev;
}

// ---------------------------------------------------------------- values
uint64_t mask(uint64_t v, int n) { return n >= 8 ? v : v & ((1ull << (8 * n)) - 1); }

static std::unordered_map<uint64_t, std::string> Blobs; // the bytes of values larger than 8, by their hash

uint64_t toVal(const void *p, uint64_t n) {
  uint64_t v = 0;
  if (n <= 8) { memcpy(&v, p, n); return v; }
  std::string b((const char *)p, n);
  v = std::hash<std::string>()(b) | 1; // the same in every execution; 0 marks an empty slot in the shared table
  auto [it, fresh] = Blobs.try_emplace(v, b);
  WideVal *w = n <= kMaxPromisedBytes ? wideSlot(v) : nullptr;
  if ((!fresh && it->second != b) || (w && w->key && memcmp(w->bytes, p, n)))
    fail(StError, nullptr, "hash collision between %lu-byte atomic values", (unsigned long)n);
  if (w && !w->key) memcpy(w->bytes, p, n), w->key = v;
  if (!w && n <= kMaxPromisedBytes && O.cxx) S->capped |= CapWide;
  return v;
}

bool promisable(uint64_t v, uint64_t n) {
  if (n <= 8) return true;
  WideVal *w = n <= kMaxPromisedBytes ? wideSlot(v) : nullptr;
  return w && w->key == v;
}

void fromVal(void *out, uint64_t v, uint64_t n) {
  if (n <= 8) { memcpy(out, &v, n); return; }
  auto it = Blobs.find(v);
  if (it == Blobs.end()) it = Blobs.emplace(v, std::string((const char *)wideSlot(v)->bytes, n)).first; // a promised value
  memcpy(out, it->second.data(), n);
}

// ---------------------------------------------------------------- locations
// First Locs key that can overlap address a.
static uintptr_t overlapFrom(uintptr_t a) { return a >= kMaxAtomic ? a - (kMaxAtomic - 1) : 0; }

static Loc *findOverlap(uintptr_t a, uint64_t n) {
  auto it = Locs.lower_bound(overlapFrom(a));
  for (; it != Locs.end() && it->first < a + n; ++it)
    if (it->first + it->second->size > a) return it->second;
  return nullptr;
}

const Loc *findLoc(uintptr_t a) {
  auto it = Locs.find(a);
  return it == Locs.end() ? nullptr : it->second;
}

bool pointerHeld(uintptr_t a, uintptr_t end) {
  auto into = [=](uint64_t v) { return (v & 0xffffffffffff) - a < end - a; };
  return std::any_of(W.begin(), W.end(), [&](const WriteRec &w) {
    if (into(w.val)) return true;
    auto it = Blobs.find(w.val);
    if (it == Blobs.end()) return false;
    for (size_t i = 0; i + 8 <= it->second.size(); i += 8) {
      uint64_t v;
      memcpy(&v, it->second.data() + i, 8);
      if (into(v)) return true;
    }
    return false;
  });
}

// Adds the value in memory as L's newest write, a non-atomic one. w: by whom.
static void appendPlain(Loc &L, WriteRec w = {}) {
  w.val = toVal((void *)L.addr, L.size);
  w.plain = true;
  L.mo.push_back(W.size());
  W.push_back(w);
}

static Loc &newLoc(uintptr_t a, int n, bool racy) {
  Loc &L = *(Locs[a] = new Loc);
  L.uid = AllLocs.size();
  AllLocs.push_back(&L);
  L.addr = a;
  L.key = heapKey(a);
  L.size = n;
  L.racy = racy;
  appendPlain(L);
  return L;
}

// Drops overlapping atomic locations that no atomic access has written:
// nothing has synchronized through them, and memory holds their value.
static void dropUnwritten(uintptr_t a, uint64_t n) {
  auto plain = [](int w) { return W[w].plain; };
  while (Loc *o = findOverlap(a, n)) {
    if (!std::all_of(o->mo.begin(), o->mo.end(), plain)) return;
    noteUnpromised(*o, true);
    eraseLocs(o->addr, o->size);
  }
}

// Memory holds each location's newest value, unless code that is not
// instrumented wrote there (strcpy, a system call). Its value then becomes the
// newest for every thread. Races with that code are reported at its call.
static Loc &takeOutsideWrite(Loc &L) {
  if (toVal((void *)L.addr, L.size) == W[L.mo.back()].val) return L;
  stepIsOther();
  appendPlain(L);
  progress();
  return L;
}

// ---------------------------------------------------------------- racy units
constexpr uintptr_t kWord = 8;
static uintptr_t wordOf(uintptr_t a) { return a & ~(kWord - 1); }

[[noreturn]] static void unitsChanged() { discard("the units of racy accesses change"); }

// Notes that a racy access starts or ends at a. Returns whether that is new.
static bool cutAt(uintptr_t a) {
  int i = a - wordOf(a);
  return i % O.racyGranule && noteRacyWord({heapKey(wordOf(a)), (uint8_t)(1 << i), 0, 0, 0});
}

// Notes that [a, a+n) is an atomic location. Returns whether that is new.
static bool noteAtomic(uintptr_t a, uint64_t n) {
  uintptr_t w = wordOf(a), i = a - w;
  if (i + n <= kWord) {
    unsigned ends = (1u << i | 1u << (i + n)) & 0xfe, inner = (1u << (i + n)) - (2u << i);
    return noteRacyWord({heapKey(w), (uint8_t)ends, (uint8_t)inner, 0, 0});
  }
  bool fresh = false;
  for (; !i && w < a + n; w += kWord) fresh |= noteRacyWord({heapKey(w), 0, 0, (uint16_t)(w - a), (uint16_t)n});
  return fresh;
}

Loc &racyUnit(uintptr_t b, uintptr_t e) {
  if (Loc *o = findOverlap(b, 1)) {
    uintptr_t end = o->addr + o->size;
    if (o->racy && (b != o->addr || e < end)) {
      bool fresh = cutAt(b);
      if (cutAt(std::min(e, end)) || fresh) unitsChanged();
    }
    return takeOutsideWrite(*o);
  }
  const uintptr_t w = wordOf(b);
  const RacyWord *r = racyWord(heapKey(w));
  if (r && r->size) return atomicLoc(w - r->before, r->size, nullptr);
  auto inner = [&](uintptr_t a) { return r && r->inner >> (a - w) & 1; };
  auto splits = [&](uintptr_t a) { return a == w || a == w + kWord || (!inner(a) && ((a - w) % O.racyGranule == 0 || (r && r->cuts >> (a - w) & 1))); };
  uintptr_t lo = b, hi = b + 1;
  while (!splits(lo)) --lo;
  while (!splits(hi)) ++hi;
  if (inner(hi - 1) && hi - lo > 1) return atomicLoc(lo, hi - lo, nullptr);
  // The search starts again after this execution if it notes a new cut.
  cutAt(b), cutAt(std::min(e, hi));
  lo = b, hi = std::min(e, hi);
  auto next = Locs.lower_bound(b);
  if (next != Locs.end()) hi = std::min(hi, next->first);
  return newLoc(lo, hi - lo, true);
}

// ---------------------------------------------------------------- atomic locations
Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src) {
  if (n > kMaxAtomic) fail(StError, src, "%lu-byte atomics are not supported", (unsigned long)n);
  auto it = Locs.find(a);
  if (it != Locs.end() && it->second->size == (int)n) {
    it->second->racy = false;
    return takeOutsideWrite(*it->second);
  }
  if (Loc *o = findOverlap(a, n); o && o->racy && noteAtomic(a, n)) unitsChanged();
  dropUnwritten(a, n);
  if (Loc *o = findOverlap(a, n))
    fail(StError, src, "atomic access to %s (%lu bytes) overlaps %s location %s (%d bytes); mixed-size access is not supported",
           symbolize(a).c_str(), (unsigned long)n, o->racy ? "racy-scope" : "atomic", symbolize(o->addr).c_str(), o->size);
  if (src) checkLocked(a, n, src);
  return newLoc(a, n, false);
}

// ---------------------------------------------------------------- reads and writes
int pos(const Loc &L, int w) {
  for (size_t i = L.mo.size(); i-- > 0;) // most queries are for a new one
    if (L.mo[i] == w) return i;
  return 0;
}

// Whether write w happens before what t does next.
static bool happensBefore(const WriteRec &w, const Thread &t) { return w.tid < 0 || t.vc.c[w.tid] >= w.clk; }

int oldestReadable(const Loc &L, const Thread &t, Span span) {
  int lo = 0;
  for (int i = L.mo.size() - 1; i > 0; --i)
    if (happensBefore(W[L.mo[i]], t)) { lo = i; break; }
  for (const ReadRec &r : L.reads)
    if (t.vc.c[r.tid] >= r.clk && r.span.meets(span))
      for (int i = L.mo.size() - 1; i > lo; --i)
        if (L.mo[i] == r.w) lo = i;
  return lo;
}

std::vector<int> candidates(const Loc &L, const ReadUse &use, const char *src) {
  Thread &t = *self;
  t.observe();
  int newest = L.mo.size() - 1, lo = oldestReadable(L, t, use.span);
  if (use.atLeast >= 0) lo = std::max(lo, pos(L, use.atLeast));
  std::vector<int> c;
  for (int i = newest; i >= lo; --i)
    if (i == newest || use.kind != ReadUse::Rmw || !W[L.mo[i]].rmwTaken) c.push_back(L.mo[i]);
  // Bound how often a thread reads stale values of L in a row, so spin loops
  // eventually observe newer writes. Rereading the last write read is no loss if nothing else changed.
  const uintptr_t at = L.addr + use.span.lo;
  if (c.size() > 1 && !t.spin.mayReadStale(at)) {
    for (size_t i = 1; i < c.size(); ++i)
      if (!t.spin.wouldRepeat(at, src, c[i])) S->capped |= CapStale;
    c.resize(1);
  }
  return c;
}

void applyRead(int ev, int w) {
  Thread &t = *self;
  Event &e = S->events[ev];
  Loc &L = *AllLocs[e.loc];
  const WriteRec &wr = W[w];
  Ops.back().rw = w;
  e.rf = wr.ev;
  e.stale = w != L.mo.back();
  if (wr.tid >= 0 && wr.tid != t.id) checkAnalysis(wr.tid, wr.ev, e.src, "this read reads a later write of it");
  t.dep.join(wr.dep);
  if (isAcq(e.order)) {
    t.vc.join(wr.msg);
    e.sync = wr.relEv;
  } else {
    t.pendAcq.join(wr.msg);
    if (wr.relEv >= 0) t.pendRelEv = wr.relEv;
  }
  // A later read of the same bytes at the same clock replaces the earlier one.
  const Span span = Ops.back().span;
  ReadRec *last = L.reads.empty() ? nullptr : &L.reads.back();
  if (last && last->tid == t.id && last->clk == t.clock() && span.covers(last->span)) *last = {t.id, last->clk, w, span, last->mixed};
  else L.reads.push_back({t.id, t.clock(), w, span});
  t.spin.read(e.addr, wr.val, e.src, w, e.stale);
}

// Chooses the index in L.mo for a new write. rmw: the open promise that the
// write's RMW read, or null.
static int choosePlace(Loc &L, const EarlierPromises &earlier, const Promise *rmw) {
  int n = L.mo.size(), lo = oldestReadable(L, *self), hi = rmw && rmw->high >= 0 ? pos(L, rmw->high) : n;
  std::vector<int> places;
  for (int q = hi; q > lo; --q)
    if ((q == n || !W[L.mo[q - 1]].rmwTaken) && earlier.mayWriteAt(q)) places.push_back(q);
  if (places.empty()) discard("no place in modification order fits the promises");
  filterPlaces(L, places);
  return places[choose(places.size(), ChMo)];
}

int insertWrite(int ev, Place at) {
  Thread &t = *self;
  const Event &e = S->events[ev];
  Loc &L = *AllLocs[e.loc];
  certifyWrite(L, e.value);
  EarlierPromises earlier(L);
  WriteRec w;
  w.tid = t.id;
  w.clk = t.clock();
  w.val = e.value;
  w.ev = ev;
  w.dep = t.dep;
  w.dep.c[t.id] = ev + 1;
  if (isRel(e.order)) w.msg = t.vc, w.relEv = ev;
  else w.msg = t.fenceRel, w.relEv = t.fenceRelEv;
  if (at.kind == Place::AfterWrite) {
    // Release sequence: an RMW passes on what the write it read released.
    WriteRec &r = W[at.id];
    w.msg.join(r.msg);
    if (w.relEv < 0) w.relEv = r.relEv;
    r.rmwTaken = true;
  }
  uint64_t newest = W[L.mo.back()].val;
  // Writes that change the newest value end a spin, unless they restore the
  // writer's earlier state. Plain writes count only through a later atomic
  // write or unlock, which others must see first.
  bool restored = w.val != newest && t.spin.wrote(L.addr, w.val, newest);
  int id = W.size(), n = L.mo.size(), p = n;
  W.push_back(w);
  if (at.kind == Place::AfterWrite) p = pos(L, at.id) + 1;
  else if (at.kind != Place::Last) {
    p = choosePlace(L, earlier, at.kind == Place::AfterPromise ? &Promises[at.id] : nullptr);
    notePlace(L, id, p);
  }
  L.mo.insert(L.mo.begin() + p, id);
  Ops.back().ww = id;
  earlier.precede(id);
  promisesSeeWrite(L, id, e.order, at.kind == Place::AfterPromise ? at.id : -1);
  if (p == n) {
    fromVal((void *)L.addr, w.val, L.size);
    if (w.val != newest) progress(restored ? &t : nullptr, L.addr);
  }
  if (isRel(e.order)) t.tick();
  return id;
}

void opDone() {
  S->promisesOpen = promisesOpen();
  AOp &o = Ops.back();
  o.post = self->vc;
  bool kept = takeAllKept();
  checkOrders(o, kept);
  if (kept) promisesKept();
}

void plainWriteLocs(uintptr_t a, uint64_t n, int ev) {
  if (Locs.empty()) return;
  auto it = Locs.lower_bound(overlapFrom(a));
  for (; it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a) continue;
    WriteRec w;
    w.tid = self->id;
    w.clk = self->clock();
    w.ev = ev;
    stepIsOther();
    appendPlain(L, w);
    progress();
  }
}

void eraseLocs(uintptr_t a, uint64_t n) {
  auto it = Locs.lower_bound(a);
  if (it != Locs.end() && it->first < a + n) stepIsOther();
  while (it != Locs.end() && it->first < a + n) it = Locs.erase(it);
}

bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src) {
  auto it = Locs.find(a);
  if (n > 8 || (it != Locs.end() && it->second->size == (int)n)) return false;
  dropUnwritten(a, n);
  Loc *o = findOverlap(a, n);
  if (!o || o->racy) return false;
  access(a, n, AtomicRead, src);
  self->observe();
  for (it = Locs.lower_bound(overlapFrom(a)); it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a) continue;
    int w = L.mo.back();
    if (oldestReadable(L, *self) < (int)L.mo.size() - 1) S->capped |= CapMixed;
    applyRead(logAtomic(EvLoad, order, L, W[w].val, src), w);
    L.reads.back().mixed = true;
    opDone();
  }
  memcpy(out, (void *)a, n); // memory holds the newest values
  return true;
}

} // namespace adbg
