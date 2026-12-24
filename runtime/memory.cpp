// Events, atomic locations, and the reads and writes of them.
#include "memory.h"

#include "access.h"
#include "analysis.h"
#include "certify.h"
#include "execution.h"
#include "futex.h"
#include "graph.h"
#include "offers.h"
#include "order.h"
#include "sched.h"
#include "snapshot.h"
#include "symbols.h"

#include <cstring>
#include <link.h>

namespace adbg {

std::vector<AOp> Ops;
static bool anySc, anyScFence;

std::vector<WriteRec> W;
std::map<uintptr_t, Loc *> Locs; // live locations by address
std::vector<Loc *> AllLocs;      // including freed ones

int logEv(EvKind k, int order, Loc *L, uintptr_t addr, uint64_t size, uint64_t val, const char *src) {
  if (S->nevents >= kMaxEvents) finish(StBound, src, "event log full");
  int id = S->nevents++;
  Event &e = S->events[id];
  e = {};
  e.tid = self->id;
  e.kind = k;
  e.order = order;
  e.loc = L ? L->uid : -1;
  e.pair = k == EvRmw && O.mca && O.rmwPairs == RmwPairsAll;
  if (k <= EvFence && src) // record coverage
    for (size_t h = (uintptr_t)src >> 3, n = 0; n < kMaxLocs; ++h, ++n) {
      const char *&c = S->covered[h % kMaxLocs];
      if (c == src) break;
      if (!c) { c = src; break; }
    }
  e.addr = addr;
  e.shared = false;
  e.size = size;
  e.value = val;
  e.rf = -2;
  e.sync = -1;
  e.moNext = -1;
  e.other = -1;
  e.src = src;
  if (src) self->lastSrc = src;
  // Plain reads need no entry: one that saw another thread's write without
  // happens-before is a race.
  if (k == EvLoad || k == EvRmw || k == EvCasFail || k == EvLock || k == EvJoin || k == EvWait) self->lastInput = id;
  if (k == EvLock || k == EvWait)
    for (uint32_t &c : self->dep.c) c = id;
  if (k == EvWrite || k == EvUnlock || k == EvNotify) markSpread();
  evId.push_back({self->id, self->nev++});
  if (k <= EvFence) {
    Ops.push_back({id, self->id, order == SeqCst, k == EvFence, L, -1, -1, self->vc, {}, k, (uint8_t)order});
    if (L) L->ops.push_back(Ops.size() - 1);
  }
  return id;
}

// ---------------------------------------------------------------- locations
uint64_t mask(uint64_t v, int n) { return n >= 8 ? v : v & ((1ull << (8 * n)) - 1); }

// Values of up to 8 bytes are held as integers. Larger ones are held as a
// hash of their bytes (the same in every execution) and kept in Blobs.
constexpr uint64_t kMaxAtomic = 256;
static std::unordered_map<uint64_t, std::string> Blobs;

// The slot of key v in S->wide, or null when it is absent and the table full.
WideVal *wideSlot(uint64_t v) {
  for (uint32_t i = v % kMaxWide, k = 0; k < kMaxWide; ++k, i = (i + 1) % kMaxWide)
    if (S->wide[i].key == v || !S->wide[i].key) return &S->wide[i];
  return nullptr;
}

uint64_t toVal(const void *p, uint64_t n) {
  uint64_t v = 0;
  if (n <= 8) { memcpy(&v, p, n); return v; }
  std::string b((const char *)p, n);
  v = std::hash<std::string>()(b) | 1;
  auto [it, fresh] = Blobs.try_emplace(v, b);
  WideVal *w = n <= kMaxPromised ? wideSlot(v) : nullptr;
  if ((!fresh && it->second != b) || (w && w->key && memcmp(w->bytes, p, n)))
    finish(StError, nullptr, "hash collision between %lu-byte atomic values", (unsigned long)n);
  if (w && !w->key) memcpy(w->bytes, p, n), w->key = v;
  return v;
}

// Whether a promise may give value v of n bytes: its bytes are known.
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

// First Locs key that can overlap address a.
static uintptr_t overlapFrom(uintptr_t a) { return a >= kMaxAtomic ? a - (kMaxAtomic - 1) : 0; }

static Loc *findOverlap(uintptr_t a, uint64_t n) {
  auto it = Locs.lower_bound(overlapFrom(a));
  for (; it != Locs.end() && it->first < a + n; ++it)
    if (it->first + it->second->size > a) return it->second;
  return nullptr;
}
std::map<uintptr_t, Block> Blocks;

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
  W.push_back(w);
  L.mo.push_back(W.size() - 1);
  return L;
}

// Drops overlapping atomic locations that still hold only their initial
// value: nothing has synchronized through them.
static void dropUnwritten(uintptr_t a, uint64_t n) {
  for (Loc *o; (o = findOverlap(a, n)) && !o->racy && o->mo.size() == 1;) eraseLocs(o->addr, o->size);
}

Loc &atomicLoc(uintptr_t a, uint64_t n, const char *src) {
  if (n > kMaxAtomic) finish(StError, src, "%lu-byte atomics are not supported", (unsigned long)n);
  auto it = Locs.find(a);
  if (it != Locs.end() && it->second->size == (int)n && !it->second->racy) return *it->second;
  dropUnwritten(a, n);
  if (Loc *o = findOverlap(a, n))
    finish(StError, src, "atomic access to %s (%lu bytes) overlaps %s location %s (%d bytes); mixed-size access is not supported",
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
    if (L.racy && b >= s && b < e) return L;
    if (L.racy) { if (e <= b) lo = std::max(lo, e); else hi = std::min(hi, s); continue; }
    if (b >= s && b < e) finish(StError, src, "racy-scope access to %s overlaps atomic %s", symbolize(b).c_str(), symbolize(s).c_str());
    if (e <= b) lo = std::max(lo, e); else hi = std::min(hi, s);
  }
  return newLoc(lo, hi - lo, true);
}

int pos(const Loc &L, int w) {
  for (size_t i = L.mo.size(); i-- > 0;) // most queries are for a new one
    if (L.mo[i] == w) return i;
  return 0;
}

static bool hbW(const WriteRec &w, const Thread &t) { return w.tid < 0 || t.vc.c[w.tid] >= w.clk; }

// Oldest mo position thread t may still read (or must write after).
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

// The program's thread_local variables: their offset from `self` and size.
static const std::pair<ptrdiff_t, size_t> tls = [] {
  std::pair<ptrdiff_t, size_t> r{};
  dl_iterate_phdr([](dl_phdr_info *i, size_t, void *r) { // the program comes first
    for (int k = 0; k < i->dlpi_phnum; ++k)
      if (i->dlpi_phdr[k].p_type == PT_TLS)
        *(std::pair<ptrdiff_t, size_t> *)r = {(char *)i->dlpi_tls_data - (char *)&self, i->dlpi_phdr[k].p_memsz};
    return 1;
  }, &r);
  return r;
}();

// Hash of what the test's code keeps for the current thread: its stack (its
// locals, at -O0) and its thread_local variables.
uint64_t localsHash() {
  Thread &t = *self;
  uint64_t h = 0;
  auto add = [&h](const char *p, const char *end) {
    for (uint64_t v = 0; p < end; p += 8) memcpy(&v, p, std::min<size_t>(8, end - p)), h = mix(h, v);
  };
  if (t.frame) add(t.frame, t.stackTop);
  add((char *)&self + tls.first, (char *)&self + tls.first + tls.second);
  return h;
}

std::vector<int> candidates(const Loc &L, const char *src, bool skipTaken) {
  Thread &t = *self;
  t.spin.now.locals = localsHash();
  std::vector<int> c;
  int lo = lowBound(L, t);
  if (t.id == futexTid && futexInWait)
    if (auto it = futexSeen.find(L.addr); it != futexSeen.end()) lo = std::max(lo, pos(L, it->second));
  for (int i = L.mo.size() - 1; i >= lo; --i)
    if (i == (int)L.mo.size() - 1 || !(skipTaken && W[L.mo[i]].rmwTaken)) c.push_back(L.mo[i]);
  // Bound how often a thread reads stale values of L in a row, so spin loops
  // eventually observe newer writes.
  // Rereading the last write read is no loss if nothing else changed.
  if (c.size() > 1 && !t.spin.mayReadStale(L.addr)) {
    const Spin::Read &r = t.spin.last[L.addr];
    bool repeat = r.src == src && r.at == t.spin.now;
    for (size_t i = 1; i < c.size(); ++i)
      if (!repeat || c[i] != r.w) S->capped |= CapStale;
    c.resize(1);
  }
  return c;
}

void applyRead(Loc &L, int w, int order, int ev, const char *src) {
  Thread &t = *self;
  const WriteRec &wr = W[w];
  Event &e = S->events[ev];
  Ops.back().rw = w;
  e.rf = wr.ev;
  if (wr.tid >= 0 && wr.tid != t.id) checkAnalysis(wr.tid, wr.ev, src, "this read reads a later write of it");
  t.dep.join(wr.dep);
  e.stale = w != L.mo.back();
  if (isAcq(order)) {
    t.vc.join(wr.msg);
    e.sync = wr.relEv;
  } else {
    t.pendAcq.join(wr.msg);
    if (wr.relEv >= 0) t.pendRelEv = wr.relEv;
  }
  uint32_t clk = t.vc.c[t.id];
  if (!L.reads.empty() && L.reads.back().tid == t.id && L.reads.back().clk == clk) L.reads.back().w = w;
  else L.reads.push_back({t.id, clk, w});
  t.spin.read(L.addr, wr.val, src, w, e.stale);
}

// Adds a write to L's modification order; returns the write id.
// rmwOf: the write an RMW read, or -1. rp: the index of the promise it read, or
// -1. atEnd: place it last.
int insertWrite(Loc &L, uint64_t v, int order, int ev, int rmwOf, bool atEnd, int rp) {
  Thread &t = *self;
  const CertReq &q = S->certReq;
  if (soloMask && t.lin == q.lin && L.addr == q.addr && L.size == (int)q.size && mask(v, L.size) == q.val) {
    S->certOk = true;
    finish(StOk, nullptr, "certified");
  }
  auto H = promisesBefore(L);
  WriteRec w;
  w.tid = t.id;
  w.clk = t.vc.c[t.id];
  w.val = mask(v, L.size);
  w.ev = ev;
  w.dep = t.dep;
  w.dep.c[t.id] = ev + 1;
  if (isRel(order)) { w.msg = t.vc; w.relEv = ev; }
  else { w.msg = t.fenceRel; w.relEv = t.fenceRelEv; }
  if (rmwOf >= 0) {
    // Release sequence: an RMW passes on what the write it read released.
    w.msg.join(W[rmwOf].msg);
    if (w.relEv < 0) w.relEv = W[rmwOf].relEv;
    W[rmwOf].rmwTaken = true;
  }
  uint64_t prevNewest = W[L.mo.back()].val;
  // Writes that change the newest value end a spin, unless they restore the
  // writer's earlier state. Plain writes count only through a later atomic
  // write or unlock, which others must see first.
  bool restored = w.val != prevNewest && t.spin.wrote(L.addr, w.val, prevNewest);
  W.push_back(w);
  int id = W.size() - 1;
  int n = L.mo.size(), p = rmwOf >= 0 ? pos(L, rmwOf) + 1 : n;
  if (rmwOf < 0 && !atEnd) {
    std::vector<int> ps;
    int lo = lowBound(L, t), hi = rp >= 0 && Promises[rp].high >= 0 ? pos(L, Promises[rp].high) : n;
    for (int q = hi; q > lo; --q)
      if ((q == n || !W[L.mo[q - 1]].rmwTaken) && writeFits(L, H, q)) ps.push_back(q);
    if (ps.empty()) finish(StDiscarded, nullptr, "no place in modification order fits the promises");
    auto next = [&](int q) { return std::find_if(L.mo.begin() + q, L.mo.end(), [](int w) { return w < soloWrites; }); };
    if (soloMask && !S->certEarly && std::erase_if(ps, [&](int q) { return next(q) != L.mo.end(); })) S->earlySkipped = true;
    p = ps[choose(ps.size(), ChMo)];
    if (soloMask && next(p) != L.mo.end()) {
      EarlySet &e = S->early;
      if (e.n < kMaxEarly) e.s[e.n] = {L.addr, W[id].val, (uint32_t)L.size, (uint32_t)*next(p)};
      ++e.n;
    }
  }
  L.mo.insert(L.mo.begin() + p, id);
  Ops.back().ww = id;
  boundBy(L, H, id);
  madeEarly(L, id);
  if (rp >= 0) Promises[rp].adj = true;
  // A promise needs a writer that may depend on its read, and not a release (ownRelease).
  if (t.lastInput >= 0 && !isRel(order)) noteValue(L, W[id].val, t.id);
  markSpread();
  if (!Promises.empty()) keepPromises(L, id);
  if (p == n) {
    fromVal((void *)L.addr, W[id].val, L.size);
    if (W[id].val != prevNewest) progress(restored ? &t : nullptr, L.addr);
  }
  if (isRel(order)) t.vc.c[t.id]++;
  return id;
}

bool scRecheck;  // a seq_cst read got its write: check the seq_cst order again
bool mcaRecheck; // a read got a later write, or happens-before grew: check --model mca again

// Ends the current operation; discards the execution if no seq_cst order
// fits. Once the open promises are kept, checks the whole execution and
// reports what was held back.
void opDone() {
  S->promisesOpen = !Promises.empty();
  AOp &o = Ops.back();
  o.post = self->vc;
  anySc |= o.sc;
  anyScFence |= o.sc && o.fence;
  if (anySc && (o.sc || anyScFence || scRecheck || allKept) && scCyclic())
    finish(StDiscarded, nullptr, "no seq_cst total order is consistent with this execution");
  scRecheck = false;
  if (O.mca) {
    // Only a read of an older write or a write placed before a newer one
    // can close a cycle; the other edges follow execution order.
    bool back = o.L && (o.ww >= 0 ? o.L->mo.back() != o.ww : o.rw >= 0 && o.L->mo.back() != o.rw);
    if ((back || mcaRecheck || allKept) && mcaCyclic())
      finish(StDiscarded, nullptr, "no single order of writes, as multi-copy-atomic hardware has, fits this execution");
    mcaRecheck = false;
  }
  if (allKept) {
    allKept = false;
    if (incoherent()) finish(StDiscarded, nullptr, "the promised writes break coherence");
    promisesKept();
  }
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
    w.clk = self->vc.c[self->id];
    w.val = toVal((void *)L.addr, L.size); // real memory already holds the new bytes
    w.ev = ev;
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
  self->spin.now.locals = localsHash();
  for (it = Locs.lower_bound(overlapFrom(a)); it != Locs.end() && it->first < a + n; ++it) {
    Loc &L = *it->second;
    if (L.addr + L.size <= a || L.racy) continue;
    int w = L.mo.back();
    int ev = logEv(EvLoad, order, &L, L.addr, L.size, W[w].val, src);
    applyRead(L, w, order, ev, src);
    opDone();
  }
  memcpy(out, (void *)a, n); // memory holds the newest values
  return true;
}

} // namespace adbg
