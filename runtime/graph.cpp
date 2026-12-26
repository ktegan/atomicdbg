// Merges equal states: an interleaving stops if it reaches a state already
// explored with at least as many preemptions left. A state is mostly the
// execution graph so far: each thread's events, the writes they read from, and
// the modification order of each location. stateHash adds the rest of what
// decides the future, such as open promises, virtual time, and the turns that
// a spinning thread has left. New state of that kind belongs there too, or in
// Thread::tell.
#include "graph.h"

#include "execution.h"
#include "heap.h"
#include "promise.h"
#include "sched.h"

#include <cstdlib>
#include <sys/mman.h>

namespace adbg {

// States reached, with the fewest preemptions used. An entry counts if gen is
// the current round.
struct Visited { uint64_t key; uint32_t gen; int32_t preempt; };
constexpr size_t kVisited = 1 << 22;
static Visited *visited;
static uint32_t roundGen; // current round of the search

// Execution graphs found by the current search, across its rounds.
struct Found { uint64_t key; uint32_t gen; };
constexpr size_t kFound = 1 << 20;
static Found *found;
static uint32_t searchGen; // current search

static void *mapShared(void *at, size_t n) {
  void *p = mmap(at, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE | (at ? MAP_FIXED : 0), -1, 0);
  return p == MAP_FAILED ? nullptr : p;
}

bool mapGraphTables() {
  visited = (Visited *)mapShared(nullptr, sizeof(Visited) * kVisited);
  found = (Found *)mapShared(nullptr, sizeof(Found) * kFound);
  return visited && found;
}

void newRound() { ++roundGen; }
void newSearch() { ++roundGen, ++searchGen; }
bool ownStates() { return mapShared(visited, sizeof(Visited) * kVisited); }
std::array<Bytes, 4> savedGraphs() {
  return {{{&roundGen, sizeof roundGen}, {&searchGen, sizeof searchGen}, {found, sizeof(Found) * kFound},
           {visited, S->sleepSets ? sizeof(Visited) * kVisited : 0}}};
}

// Each event's thread, and its index among that thread's events. Not on the
// heap: it is filled when a state is hashed, which a replay does
// not do, and the test's heap addresses must not depend on that.
static struct { int tid; uint32_t index; } evId[kMaxEvents];
static uint32_t named; // events in evId

uint64_t eventId(int ev) { return ev < 0 ? (uint64_t)(ev + 3) : mix(evId[ev].tid + 16, evId[ev].index); }
uint64_t writeId(int w) { return w < 0 || W[w].ev < 0 ? (uint64_t)w : eventId(W[w].ev); }

static uint64_t eventHash(const Event &e, uint64_t (*id)(int) = eventId) {
  uint64_t k = mix(e.kind | e.order << 8 | e.racy << 16 | (uint64_t)(e.other + 1) << 24, e.addr);
  k = mix(k, e.size ^ mix(e.value, e.old));
  return mix(k, id(e.rf) ^ mix(id(e.sync)));
}

static uint32_t folded; // events already folded into Thread::h
static bool refold;
void eventsChanged() { refold = true; }

static void foldEvents() {
  static uint32_t count[kMaxThreads];
  for (; named < S->nevents; ++named) {
    int tid = S->events[named].tid;
    evId[named] = {tid, count[tid]++};
  }
  if (refold) {
    refold = false, folded = 0;
    for (int i = 0; i < nthreads; ++i) T[i]->h = 0;
  }
  for (; folded < S->nevents; ++folded) {
    const Event &e = S->events[folded];
    T[e.tid]->h = mix(T[e.tid]->h, eventHash(e));
  }
}

// initVals: hash initial values (a block's earlier contents, for heap memory).
static uint64_t moHash(const Loc &L, uint64_t m, bool initVals = true, uint64_t (*id)(int) = eventId) {
  for (int w : L.mo) m = mix(m, W[w].ev >= 0 ? id(W[w].ev) : mix(W[w].tid + 7, initVals ? W[w].val : 0));
  return m;
}

static uint64_t stateHash() {
  foldEvents();
  // Which thread ran last matters to a preemption bound, and to a thread with spin reads left: a switch ends them.
  bool last = S->bound >= 0;
  for (int i = 0; i < nthreads; ++i) last |= T[i]->spin.freeReads != 0;
  uint64_t h = mix(mix((last ? self->id : 0) + 1000 * idleRounds), vclock);
  for (int i = 0; i < nthreads; ++i) {
    Thread &t = *T[i];
    uint64_t th = mix(t.h + t.told, i | t.st << 5 | t.spin.kind << 7 | t.wait.kind << 9 |
                                        (uint64_t)t.spin.continued << 16 | (uint64_t)t.spin.freeReads << 32);
    if (t.lastClock.nevents != ~0u) // decides what its next look at a clock shows
      th += mix(t.lastClock.step, t.spin.spinning | (t.lastClock.nevents == S->nevents) << 1);
    if (t.wait.timed) th += mix(t.wait.deadline, 6);
    for (const Thread::NtStore &x : t.nt) th = mix(th, mix(x.a, x.bytes.size())); // it may not have performed them yet
    for (const Thread::StrUnit &u : t.str) th = mix(th, eventId(W[u.w].ev));       // and may store these again
    for (const FutexWait &f : t.futexes) th = mix(th, mix((uintptr_t)f.addr, f.woken + 5)); // a requeue may have moved it
    h += mix(t.st == Finished ? th : th + t.spin.hash());
  }
  h = deferredHash(h + promisesHash());
  for (auto &[a, L] : Locs) h += moHash(*L, a);
  return h;
}

// Events of the graph foundBefore hashes: those it skips are logged or not
// depending on the interleaving.
static bool inGraph(const Event &e) { return e.kind != EvFree && ((e.kind != EvRead && e.kind != EvWrite) || e.racy); }

// An event named by its thread and its index among the thread's inGraph events.
static std::vector<uint64_t> graphIds;
static uint64_t graphId(int ev) { return ev < 0 ? (uint64_t)(ev + 3) : graphIds[ev]; }

// Hash of the execution graph. heapKey names the locations, and the values
// that point into heap blocks. Plain accesses (logged for --graphs) and frees
// are left out. Race-free plain reads follow from the rest. Frees, and the
// threads' own heap bookkeeping, depend on the order threads allocated in.
static uint64_t graphHash() {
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
    if (e.loc >= 0) k.addr = AllLocs[e.loc]->key + (e.addr - AllLocs[e.loc]->addr);
    k.value = heapKey(e.value), k.old = heapKey(e.old); // pointers into heap blocks too
    th[e.tid] = mix(th[e.tid], eventHash(k, graphId));
  }
  uint64_t h = 0;
  for (int i = 0; i < nthreads; ++i) h += mix(th[i], i);
  // A location never written adds nothing to its reads, and accesses of two
  // sizes leave one behind in some interleavings only (dropUnwritten).
  for (Loc *L : AllLocs)
    if (L->mo.size() > 1) h += moHash(*L, L->key, false, graphId);
  return h;
}

// Adds h to the graphs that the search found; true if it is there already.
// --jobs: other workers' executions use the table at the same time. A slot is
// claimed by setting gen to searchGen | kBusy, then filled.
static bool recordFound(uint64_t h) {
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

bool foundBefore() { return recordFound(graphHash()); }

// For the tests: finds the executions that an incomplete stateHash loses.
static const bool noMerge = getenv("ADBG_NO_MERGE");

// Records the current state; true if it was explored before with at most
// as many preemptions used.
bool seenState() {
  if (noMerge) return false;
  uint64_t h = stateHash();
  int pre = S->bound < 0 ? 0 : preemptions;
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
