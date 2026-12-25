#include "memory.h"

#include "access.h"
#include "analysis.h"
#include "certify.h"
#include "choice.h"
#include "execution.h"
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
std::vector<WriteRec> W;
std::map<uintptr_t, Loc *> Locs;
std::vector<Loc *> AllLocs;

// Whether the event may bring in other threads' values. Plain reads do not
// count: one that saw another thread's write without happens-before is a race.
static bool isInput(int k) { return k == EvLoad || k == EvRmw || k == EvCasFail || k == EvLock || k == EvPoll || k == EvJoin || k == EvWait; }

int logEv(Event e) {
  if (S->nevents >= kMaxEvents) cutOff(CapEvents, "event log full");
  Thread &t = *self;
  int id = S->nevents++;
  e.tid = t.id;
  S->events[id] = e;
  ++t.nev;
  if (e.src) t.lastSrc = e.src;
  if (isInput(e.kind)) t.lastInput = id;
  if (e.kind == EvLock || e.kind == EvPoll || e.kind == EvWait)
    for (uint32_t &c : t.dep.c) c = id;
  if (e.kind == EvWrite || e.kind == EvUnlock || e.kind == EvNotify) markSpread();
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
  return logEv({.kind = kind, .order = (uint8_t)order, .racy = L.racy, .pair = pair, .loc = L.uid, .addr = L.addr,
                .size = (uint64_t)L.size, .value = value, .src = src});
}

// ---------------------------------------------------------------- values
uint64_t mask(uint64_t v, int n) { return n >= 8 ? v : v & ((1ull << (8 * n)) - 1); }

constexpr uint64_t kMaxAtomic = 256;
static std::unordered_map<uint64_t, std::string> Blobs; // the bytes of larger values, by hash (the same in every execution)

uint64_t toVal(const void *p, uint64_t n) {
  uint64_t v = 0;
  if (n <= 8) { memcpy(&v, p, n); return v; }
  std::string b((const char *)p, n);
  v = std::hash<std::string>()(b) | 1;
  auto [it, fresh] = Blobs.try_emplace(v, b);
  WideVal *w = n <= kMaxPromised ? wideSlot(v) : nullptr;
  if ((!fresh && it->second != b) || (w && w->key && memcmp(w->bytes, p, n)))
    fail(StError, nullptr, "hash collision between %lu-byte atomic values", (unsigned long)n);
  if (w && !w->key) memcpy(w->bytes, p, n), w->key = v;
  if (!w && n <= kMaxPromised && O.cxx) S->capped |= CapWide;
  return v;
}

bool promisable(uint64_t v, uint64_t n) {
  if (n <= 8) return true;
  WideVal *w = n <= kMaxPromised ? wideSlot(v) : nullptr;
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

struct Block {
  uintptr_t end;
  int tid;
  uint32_t n;       // how many the thread had allocated before
  int freedBy = -1; // thread
};
static std::map<uintptr_t, Block> Blocks; // by start

// Whether an atomic location has held a pointer into [a, end), perhaps with a
// tag in its upper bits or beside it.
static bool pointerHeld(uintptr_t a, uintptr_t end) {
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

void heapAllocated(uintptr_t a, uint64_t n) {
  // The order in which threads free blocks decides which one an allocation
  // gets, and the state hash does not have that order. It matters if an
  // atomic has held a pointer to one of them.
  bool byOther = false, held = false;
  for (auto &[b, x] : Blocks)
    if (x.freedBy >= 0 && x.end - b >= n) byOther |= x.freedBy != self->id, held = held || pointerHeld(b, x.end);
  if (byOther && held) S->capped |= CapReuse;
  auto old = Blocks.lower_bound(a), end = Blocks.lower_bound(a + n);
  if (old != end) self->tell(heapKey(a));
  Blocks.erase(old, end);
  Blocks[a] = {a + n, self->id, self->nallocs++};
}

void heapFreed(uintptr_t a) {
  if (auto it = Blocks.find(a); it != Blocks.end()) it->second.freedBy = self->id;
}

std::pair<uintptr_t, uintptr_t> heapBlock(uintptr_t a) {
  auto it = Blocks.upper_bound(a);
  if (it == Blocks.begin() || (--it)->second.end <= a) return {a, a};
  return {it->first, it->second.end};
}

uint64_t heapBlockSize(uintptr_t a) {
  auto it = Blocks.find(a);
  return it == Blocks.end() ? 0 : it->second.end - a;
}

uint64_t heapKey(uintptr_t a) {
  auto it = Blocks.upper_bound(a);
  if (it == Blocks.begin() || (--it)->second.end <= a) return a;
  return mix(mix(it->second.tid + 1, it->second.n), a - it->first);
}

static Loc &newLoc(uintptr_t a, int n, bool racy) {
  Loc &L = *(Locs[a] = new Loc);
  L.uid = AllLocs.size();
  AllLocs.push_back(&L);
  L.addr = a;
  L.key = heapKey(a);
  L.size = n;
  L.racy = racy;
  WriteRec w;
  w.val = toVal((void *)a, n);
  w.plain = true;
  L.mo.push_back(W.size());
  W.push_back(w);
  return L;
}

// Drops overlapping atomic locations that no atomic access has written:
// nothing has synchronized through them, and memory holds their value.
static void dropUnwritten(uintptr_t a, uint64_t n) {
  auto plain = [](int w) { return W[w].plain; };
  for (Loc *o; (o = findOverlap(a, n)) && !o->racy && std::all_of(o->mo.begin(), o->mo.end(), plain);) {
    noteUnpromised(*o, true);
    eraseLocs(o->addr, o->size);
  }
}

// Memory holds each location's newest value. If it does not, code that is not
// instrumented has written there, such as strcpy or a system call. That value
// is then the newest for every thread: an access in no order with the call is
// reported where the call is.
static Loc &refreshed(Loc &L) {
  uint64_t v = toVal((void *)L.addr, L.size);
  if (v == W[L.mo.back()].val) return L;
  WriteRec w;
  w.val = v;
  w.plain = true;
  L.mo.push_back(W.size());
  W.push_back(w);
  progress();
  return L;
}

Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src) {
  if (n > kMaxAtomic) fail(StError, src, "%lu-byte atomics are not supported", (unsigned long)n);
  auto it = Locs.find(a);
  if (it != Locs.end() && it->second->size == (int)n && !it->second->racy) return refreshed(*it->second);
  dropUnwritten(a, n);
  if (Loc *o = findOverlap(a, n))
    fail(StError, src, "atomic access to %s (%lu bytes) overlaps %s location %s (%d bytes); mixed-size access is not supported",
           symbolize(a).c_str(), (unsigned long)n, o->racy ? "racy-scope" : "atomic", symbolize(o->addr).c_str(), o->size);
  return newLoc(a, n, false);
}

// Racy-scope bytes are grouped into units of up to O.racyGranule bytes that
// never overlap an atomic location. Each unit tears independently.
Loc &racyUnit(uintptr_t b, const char *src) {
  uintptr_t G = O.racyGranule;
  uintptr_t lo = b & ~(G - 1), hi = lo + G;
  auto it = Locs.lower_bound(overlapFrom(lo));
  for (; it != Locs.end() && it->first < hi; ++it) {
    Loc &L = *it->second;
    uintptr_t s = L.addr, e = L.addr + L.size;
    if (e <= lo) continue;
    if (L.racy && b >= s && b < e) return refreshed(L);
    if (L.racy) { if (e <= b) lo = std::max(lo, e); else hi = std::min(hi, s); continue; }
    if (b >= s && b < e) fail(StError, src, "racy-scope access to %s overlaps atomic %s", symbolize(b).c_str(), symbolize(s).c_str());
    if (e <= b) lo = std::max(lo, e); else hi = std::min(hi, s);
  }
  return newLoc(lo, hi - lo, true);
}

// ---------------------------------------------------------------- reads and writes
int pos(const Loc &L, int w) {
  for (size_t i = L.mo.size(); i-- > 0;) // most queries are for a new one
    if (L.mo[i] == w) return i;
  return 0;
}

static bool hbW(const WriteRec &w, const Thread &t) { return w.tid < 0 || t.vc.c[w.tid] >= w.clk; }

int lowBound(const Loc &L, const Thread &t) {
  int lo = 0;
  for (int i = L.mo.size() - 1; i > 0; --i)
    if (hbW(W[L.mo[i]], t)) { lo = i; break; }
  for (const ReadRec &r : L.reads)
    if (t.vc.c[r.tid] >= r.clk)
      for (int i = L.mo.size() - 1; i > lo; --i)
        if (L.mo[i] == r.w) lo = i;
  return lo;
}

std::vector<int> candidates(const Loc &L, const ReadUse &use, const char *src) {
  Thread &t = *self;
  t.observe();
  int newest = L.mo.size() - 1, lo = lowBound(L, t);
  if (use.atLeast >= 0) lo = std::max(lo, pos(L, use.atLeast));
  std::vector<int> c;
  for (int i = newest; i >= lo; --i)
    if (i == newest || use.kind != ReadUse::Rmw || !W[L.mo[i]].rmwTaken) c.push_back(L.mo[i]);
  // Bound how often a thread reads stale values of L in a row, so spin loops
  // eventually observe newer writes. Rereading the last write read is no loss if nothing else changed.
  if (c.size() > 1 && !t.spin.mayReadStale(L.addr)) {
    for (size_t i = 1; i < c.size(); ++i)
      if (!t.spin.wouldRepeat(L.addr, src, c[i])) S->capped |= CapStale;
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
  if (!L.reads.empty() && L.reads.back().tid == t.id && L.reads.back().clk == t.clock()) L.reads.back().w = w;
  else L.reads.push_back({t.id, t.clock(), w});
  t.spin.read(L.addr, wr.val, e.src, w, e.stale);
}

// Chooses the index in L.mo for a new write. rmw: the open promise that the
// write's RMW read, or null.
static int choosePlace(Loc &L, const EarlierPromises &earlier, const Promise *rmw) {
  int n = L.mo.size(), lo = lowBound(L, *self), hi = rmw && rmw->high >= 0 ? pos(L, rmw->high) : n;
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

// Plain writes to bytes of a modelled location become non-atomic writes in its history.
void plainWriteLocs(uintptr_t a, uint64_t n, int ev) {
  if (Locs.empty()) return;
  auto it = Locs.lower_bound(overlapFrom(a));
  for (; it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a) continue;
    WriteRec w;
    w.tid = self->id;
    w.clk = self->clock();
    w.val = toVal((void *)L.addr, L.size); // real memory already holds the new bytes
    w.ev = ev;
    w.plain = true;
    W.push_back(w);
    L.mo.push_back(W.size() - 1);
    progress();
  }
}

void eraseLocs(uintptr_t a, uint64_t n) {
  auto it = Locs.lower_bound(a);
  while (it != Locs.end() && it->first < a + n) it = Locs.erase(it);
}

// A load that overlaps atomic locations of other sizes reads the newest value
// of each. For example, std::shared_ptr reads both counts at once. All bytes
// are then from one instant. Bytes in no atomic location come from memory.
// False if there is no such overlap.
bool mixedLoad(uintptr_t a, uint64_t n, int order, void *out, const char *src) {
  auto it = Locs.find(a);
  if (n > 8 || (it != Locs.end() && it->second->size == (int)n && !it->second->racy)) return false;
  dropUnwritten(a, n);
  Loc *o = findOverlap(a, n);
  if (!o || o->racy) return false;
  access(a, n, false, true, src);
  self->observe();
  for (it = Locs.lower_bound(overlapFrom(a)); it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a || L.racy) continue;
    int w = L.mo.back();
    if (lowBound(L, *self) < (int)L.mo.size() - 1) S->capped |= CapMixed;
    applyRead(logAtomic(EvLoad, order, L, W[w].val, src), w);
    L.reads.back().mixed = true;
    opDone();
  }
  memcpy(out, (void *)a, n); // memory holds the newest values
  return true;
}

} // namespace adbg
