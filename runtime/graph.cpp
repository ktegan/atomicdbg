// The future of an execution depends only on its execution graph so far. The
// graph is each thread's events, the writes they read from, and the
// modification order of each location. An interleaving is pruned if it reaches
// a graph already explored with at least as many preemptions left.
#include "graph.h"

#include "execution.h"
#include "promise.h"
#include "sched.h"

namespace adbg {

Visited *visited;    // shared with the parent
uint32_t roundGen;   // current round of the search
Found *found;        // shared with the parent
uint32_t searchGen;  // current search
std::vector<std::pair<int, uint32_t>> evId; // event -> (thread, index in thread)
static uint32_t folded;   // events already folded into thread hashes

static uint64_t ident(int ev) { return ev < 0 ? (uint64_t)(ev + 3) : mix(evId[ev].first + 16, evId[ev].second); }

static uint64_t eventHash(const Event &e, uint64_t (*id)(int) = ident) {
  uint64_t k = mix(e.kind | e.order << 8 | e.racy << 16 | (uint64_t)(e.other + 1) << 24, e.addr);
  k = mix(k, e.size ^ mix(e.value, e.old));
  return mix(k, id(e.rf) ^ mix(id(e.sync)));
}

bool refold; // a kept promise changed events that may be folded already
static void foldEvents() {
  if (refold) {
    refold = false, folded = 0;
    for (Thread *t : T) if (t) t->h = 0;
  }
  for (; folded < S->nevents; ++folded) T[S->events[folded].tid]->h = mix(T[S->events[folded].tid]->h, eventHash(S->events[folded]));
}

// initVals: hash initial values (a block's earlier contents, for heap memory).
static uint64_t moHash(const Loc &L, uint64_t m, bool initVals = true, uint64_t (*id)(int) = ident) {
  for (int w : L.mo) m = mix(m, W[w].ev >= 0 ? id(W[w].ev) : mix(W[w].tid + 7, initVals ? W[w].val : 0));
  return m;
}

static uint64_t stateHash() {
  foldEvents();
  // Which thread ran last matters to a preemption bound, and to a thread with spin reads left: a switch ends them.
  bool last = O.bound >= 0;
  for (int i = 0; i < nthreads; ++i) last |= T[i]->spin.freeReads != 0;
  uint64_t h = mix(mix((last ? self->id : 0) + 1000 * idleRounds), vclock);
  for (int i = 0; i < nthreads; ++i) {
    Thread &t = *T[i];
    uint64_t th = mix(t.h + t.timedOutAt, i | t.st << 4 | t.spin.kind << 6 | t.wait << 8 | (uint64_t)t.spin.continued << 16 | (uint64_t)t.spin.freeReads << 32);
    if (t.wait == WFutex) th += mix((uintptr_t)t.waitObj, 5); // a requeue may have moved it
    h += mix(th + t.spin.hash());
  }
  auto wid = [](int w) { return w < 0 || W[w].ev < 0 ? (uint64_t)w : ident(W[w].ev); };
  for (const Promise &p : Promises) {
    uint64_t ph = mix(mix(ident(p.rd[0].ev), p.val), mix(wid(p.low) ^ p.rd.size() << 32 ^ (uint64_t)p.adj << 49, wid(p.high)));
    for (auto [b, strict] : p.before)
      for (const Promise &q : Promises)
        if (q.id == b) ph += mix(ident(q.rd[0].ev), strict);
    ph += mix(p.cannot, 11) + p.base;
    for (const Promise::Need &n : p.needs) {
      uint64_t nh = 0;
      for (auto &set : n.sets) {
        uint64_t sh = 0;
        for (const EarlyStore &e : set) sh += mix(mix(e.addr, e.val), wid(e.next));
        nh += mix(sh);
      }
      ph += mix(nh, n.k);
    }
    h += mix(ph);
  }
  for (const Deferred &d : deferred) h = mix(h, d.st | (uint64_t)d.failEvent << 8);
  for (auto &[a, L] : Locs) h += moHash(*L, a);
  return h;
}

// Events of the graph foundBefore hashes: those it skips are logged or not
// depending on the interleaving.
static bool inGraph(const Event &e) { return e.kind != EvFree && ((e.kind != EvRead && e.kind != EvWrite) || e.racy); }

// An event named by its thread and its index among the thread's inGraph events.
static std::vector<uint64_t> graphIds;
static uint64_t graphId(int ev) { return ev < 0 ? (uint64_t)(ev + 3) : graphIds[ev]; }

// True if the search found this execution graph before, e.g. in an earlier round.
bool foundBefore() {
  // Hashed afresh: heapKey names the locations, and the values that point
  // into heap blocks.
  // Plain accesses (logged for --graphs) and frees are left out. Race-free
  // plain reads follow from the rest. Frees, and the threads' own heap
  // bookkeeping, depend on the order threads allocated in.
  std::vector<uint64_t> th(nthreads);
  std::vector<uint32_t> n(nthreads);
  graphIds.resize(S->nevents);
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    graphIds[i] = mix(e.tid + 16, n[e.tid] * 2 + !inGraph(e)); // a skipped event: as the next one, marked
    n[e.tid] += inGraph(e);
  }
  for (uint32_t i = 0; i < S->nevents; ++i) {
    const Event &e = S->events[i];
    if (!inGraph(e)) continue;
    Event k = e;
    if (e.loc >= 0) k.addr = AllLocs[e.loc]->key;
    k.value = heapKey(e.value), k.old = heapKey(e.old); // pointers into heap blocks too
    th[e.tid] = mix(th[e.tid], eventHash(k, graphId));
  }
  uint64_t h = 0;
  for (int i = 0; i < nthreads; ++i) h += mix(th[i], i);
  // A location never written adds nothing to its reads, and accesses of two
  // sizes leave one behind in some interleavings only (dropUnwritten).
  for (Loc *L : AllLocs)
    if (L->mo.size() > 1) h += moHash(*L, L->key, false, graphId);
  // --jobs: other workers' executions use the table at the same time. A slot is
  // claimed by setting gen to searchGen | kBusy, then filled.
  constexpr uint32_t kBusy = 1u << 31;
  for (size_t i = h % kFound, probe = 0, spins = 0; probe < 64;) {
    Found &f = found[i];
    uint32_t g = __atomic_load_n(&f.gen, __ATOMIC_ACQUIRE);
    if (g == (searchGen | kBusy) && ++spins < (1u << 24)) continue;
    if (g != searchGen && g != (searchGen | kBusy)) {
      if (__atomic_compare_exchange_n(&f.gen, &g, searchGen | kBusy, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        f.key = h;
        __atomic_store_n(&f.gen, searchGen, __ATOMIC_RELEASE);
        return false;
      }
      continue;
    }
    if (g == searchGen && f.key == h) return true;
    ++probe, spins = 0, i = (i + 1) % kFound;
  }
  return false;
}

// Records the current state; true if it was explored before with at most
// as many preemptions used.
bool seenState() {
  uint64_t h = stateHash();
  int pre = O.bound < 0 ? 0 : preemptions;
  for (size_t i = h % kVisited, probe = 0; probe < 64; ++probe, i = (i + 1) % kVisited) {
    Visited &v = visited[i];
    if (v.gen != roundGen) { v = {h, roundGen, pre}; return false; }
    if (v.key != h) continue;
    if (v.preempt <= pre) return true;
    v.preempt = pre;
    return false;
  }
  return false;
}

} // namespace adbg
