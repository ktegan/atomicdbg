// --model c++ drops RC11's requirement that sb and rf be acyclic. A load, RMW
// or CAS may read a value from a promise: a write that has not executed yet.
// An execution with promises counts if
//  * a later write keeps each promise (keepPromises);
//  * the writing thread could have promised the value. Running alone from the
//    first read, it must write it (certified). This rules out out-of-thin-air
//    values;
//  * the execution, with all promises kept, satisfies coherence, RMW atomicity
//    (incoherent) and the seq_cst order (scCyclic). Failures found while
//    promises are open are reported only then.
// A keeping write may carry a release. It synchronizes with a reader that
// acquires only if the release came before the acquire (lateSync).
//
// The rest prunes the search.
//  * Promises are for sb/rf cycles only. If a later write does not depend on
//    the read, the search reaches the same execution by running that write
//    first (mayDepend).
//  * The values offered for a location are those written to it in earlier
//    executions (S->offers), by threads that had read something. The search
//    repeats while it finds new ones that some load could take (S->asked).
//  * Each promised write has bounds on its place in modification order
//    (Promise::low, high, adj, before). They stop accesses after a promised
//    read from reading or writing what coherence would reject at the end.
//    Without them, loops after a promised read run on through stale values.
#include "promise.h"

#include "analysis.h"
#include "certify.h"
#include "execution.h"
#include "graph.h"
#include "offers.h"
#include "snapshot.h"

#include <algorithm>

namespace adbg {

std::vector<Promise> Promises;
static int nextPromise;
static std::vector<KeptRead> Kept;    // reads of kept promises and the writes that kept them
bool allKept;

bool mayWrite(int u, int tid, uint32_t clk) {
  auto after = [&](const Thread &x) { return x.vc.c[tid] >= clk; };
  if (u >= nthreads) {
    for (int s = 0; s < u; ++s)
      if (S->spawners[u] >> s & 1 && mayWrite(s, tid, clk)) return true;
    return false;
  }
  const Thread &x = *T[u];
  return x.st != Finished && !after(x) && !(x.joining >= 0 && after(*T[x.joining])) &&
         !(x.st == Blocked && (x.wait == WParked || (x.wait == WJoin && after(*T[x.waitTid]))));
}

// Whether thread u spawned, in some execution, a thread that does not exist yet.
static bool maySpawn(int u) {
  return std::any_of(S->spawners + nthreads, S->spawners + kMaxThreads, [&](uint32_t s) { return s >> u & 1; });
}

static bool mayDepend(int u, const Promise &p);

// The current thread passes on what it may depend on.
void markSpread() {
  for (Promise &p : Promises) p.spread = p.spread || mayDepend(self->id, p);
}

// Discards the execution once no thread can still keep some promise. A thread
// can if it may still write, and may depend on the first read. The dependency
// may exist now, or come later through a thread that is running or not joined.
// Also discards it once a promise stays open for --promise-events events.
void checkKeepable() {
  for (const Promise &p : Promises) {
    if (O.promiseEvents && !S->certifying && S->nevents - p.rd[0].ev > (uint32_t)O.promiseEvents) {
      S->capped |= CapPromise;
      finish(StDiscarded, nullptr, "a promise stayed open for --promise-events events");
    }
    bool live = p.spread, can = false;
    for (int u = 0; u < nthreads && !live; ++u) live = (T[u]->st != Finished || !T[u]->joined) && mayDepend(u, p);
    // A thread that has seen p's upper bound, or a later write, writes after it (coherence).
    for (int u = 0; u < nthreads && live && !can; ++u)
      can = mayWrite(u, p.rd[0].tid, p.rd[0].clk) && (!(p.cannot >> u & 1) || maySpawn(u)) &&
            !(p.high >= 0 && lowBound(*p.L, *T[u]) >= pos(*p.L, p.high));
    if (!can) finish(StDiscarded, nullptr, "a promised value can no longer be written");
  }
}

std::vector<int> promisesBefore(const Loc &L) {
  std::vector<int> r;
  for (size_t i = 0; i < Promises.size(); ++i)
    if (Promises[i].L == &L && self->vc.c[Promises[i].rd[0].tid] >= Promises[i].rd[0].clk) r.push_back(i);
  return r;
}

bool readFits(const Loc &L, const std::vector<int> &H, int w) {
  for (int i : H) {
    const Promise &p = Promises[i];
    if (pos(L, w) <= pos(L, p.low) || (p.adj && pos(L, w) < pos(L, p.high))) return false;
  }
  return true;
}

bool writeFits(const Loc &L, const std::vector<int> &H, int q) {
  for (int i : H)
    if (q <= pos(L, Promises[i].adj ? Promises[i].high : Promises[i].low)) return false;
  return true;
}

void boundBy(const Loc &L, const std::vector<int> &H, int w) {
  for (int i : H)
    if (Promises[i].high < 0 || pos(L, w) < pos(L, Promises[i].high)) Promises[i].high = w;
}

// Promise reads count as stale reads: a thread reads at most O.staleRepeat
// stale or promised values of a location in a row (see candidates).
bool promiseBudget(const Loc &L) {
  return self->spin.mayReadStale(L.addr);
}

bool precedes(int b, const Promise &a) {
  for (auto [x, strict] : a.before) {
    if (x == b) return true;
    for (const Promise &q : Promises)
      if (q.id == x && precedes(b, q)) return true;
  }
  return false;
}

int readPromise(Loc &L, const std::vector<int> &H, int k, uint64_t v, int order, int ev) {
  Thread &t = *self;
  int low = L.mo[lowBound(L, t)];
  Reader r{t.id, t.vc.c[t.id], ev, (int)Ops.size() - 1, t.opChoice, t.opNev, t.opHash};
  bool fresh = k < 0; // a new promise's write is newer than those of H; a joined one's may equal them
  if (fresh) {
    Promises.push_back({nextPromise++, &L, v, {r}, low});
    k = Promises.size() - 1;
  } else {
    Promises[k].rd.push_back(r);
    if (pos(L, low) > pos(L, Promises[k].low)) Promises[k].low = low;
  }
  for (int j : H)
    if (j != k) Promises[k].before.push_back({Promises[j].id, fresh});
  t.spin.readPromised(L.addr, v, S->events[ev].src);
  if (fresh) certifyNew(Promises[k]);
  return k;
}

void promisesKept() {
  releaseHeldValues();
  releaseDeferred();
}

// Whether thread u's next write may depend on p's first read through sb and
// rf. This includes rf from kept promises. It also includes an open promised
// read, whose write may depend on p. If there is no dependency, running u
// first gives the same execution without a promise.
static bool mayDepend(int u, const Promise &p) {
  VC d = T[u]->dep;
  d.c[u] = S->nevents;
  std::vector<bool> used(Kept.size());
  for (bool grew = true; grew;) {
    grew = false;
    for (size_t i = 0; i < Kept.size(); ++i)
      if (!used[i] && d.c[Kept[i].tid] > (uint32_t)Kept[i].ev) { used[i] = grew = true; d.join(W[Kept[i].w].dep); }
  }
  for (const Promise &q : Promises)
    for (const Reader &r : q.rd)
      if (d.c[r.tid] > (uint32_t)r.ev && (&q != &p || &r != &p.rd[0])) return true;
  return d.c[p.rd[0].tid] > (uint32_t)p.rd[0].ev;
}

// Promise p was kept by write id: bounds the promises ordered with it.
static void orderKept(Loc &L, const Promise &p, int id) {
  for (Promise &q : Promises) {
    if (q.L != &L) continue;
    for (size_t e = 0; e < q.before.size(); ++e) {
      auto [b, strict] = q.before[e];
      if (b != p.id) continue;
      if (pos(L, id) > pos(L, q.low)) q.low = id, q.lowEq = !strict;
      else if (q.low == id) q.lowEq &= !strict;
      q.before.erase(q.before.begin() + e--);
    }
    for (auto [b, strict] : p.before) {
      if (b != q.id) continue;
      if (q.adj) { // q's write stays right before its RMW
        if (pos(L, id) < pos(L, q.high)) finish(StDiscarded, nullptr, "promises on one location cannot be ordered");
      } else if (q.high < 0 || pos(L, id) < pos(L, q.high)) q.high = id, q.highEq = !strict;
      else if (q.high == id) q.highEq &= !strict;
    }
    if (q.high >= 0 && (pos(L, q.low) > pos(L, q.high) || (q.low == q.high && !(q.lowEq && q.highEq))))
      finish(StDiscarded, nullptr, "promises on one location cannot be ordered");
  }
}

// Whether w releases through its own thread after p's first read (w is a
// release, or follows a release fence). As in the promising semantics, such
// a write is never promised: hardware orders the thread's reads before it.
static bool ownRelease(const WriteRec &w, const Promise &p) {
  if (w.relEv <= p.rd[0].ev || S->events[w.relEv].tid != w.tid) return false;
  if (unpromisedLoad) S->capped |= CapLateSync;
  return true;
}

// A write executed only now releases msg (from event relEv). Thread tid
// acquired it earlier, at event `at` (a read or acquire fence). This patches
// the clocks of what tid did since. That is exact only if tid passed nothing
// on since. Its plain accesses since must not race with what now happens
// before them, because they would have seen it. Coherence is checked once all
// promises are kept (see incoherent).
static bool lateSync(int tid, int at, const VC &msg, int relEv, bool apply) {
  // A release after `at` would happen before what the thread ran since. The
  // runtime does not see all of that, for example the end of a stack frame.
  // The search reaches the execution by running the release first instead. A release is never
  // promised, as in the promising semantics, so the cycle then needs a promise
  // at another read. Loads of racy locations, or of atomics over 16 bytes,
  // take no promises. With such loads the search is not complete.
  if (relEv > at) {
    if (unpromisedLoad) S->capped |= CapLateSync;
    return false;
  }
  Thread &t = *T[tid];
  for (uint32_t e = at + 1; e < S->nevents; ++e) {
    const Event &E = S->events[e];
    if (E.tid != tid) continue;
    bool rel = (E.kind == EvStore || E.kind == EvRmw || E.kind == EvFence) && isRel(E.order);
    if (rel || E.kind == EvUnlock || E.kind == EvSpawn || E.kind == EvNotify || E.kind == EvWait || (E.kind == EvEnd && t.joined))
      return false;
  }
  for (const Deferred &d : deferred)
    if (d.st == StRace && d.raceTid == tid && d.raceEv > at && msg.c[d.tid] >= d.clk) return false;
  // An acq_rel fence or RMW at `at` also releases msg, through the writes
  // that carry its release: none may have been read by another thread yet.
  for (const WriteRec &x : W)
    if (x.tid == tid && x.relEv == at)
      for (uint32_t e = x.ev + 1; e < S->nevents; ++e)
        if (S->events[e].rf == x.ev && S->events[e].tid != tid) return false;
  if (!apply) return true;
  for (WriteRec &x : W)
    if (x.tid == tid && x.relEv == at) x.msg.join(msg);
  if (t.fenceRelEv == at) t.fenceRel.join(msg);
  t.vc.join(msg);
  size_t first = std::lower_bound(Ops.begin(), Ops.end(), at, [](const AOp &o, int ev) { return o.ev < ev; }) - Ops.begin();
  for (size_t i = first; i < Ops.size(); ++i)
    if (Ops[i].tid == tid) {
      if (Ops[i].ev != at) Ops[i].pre.join(msg);
      Ops[i].post.join(msg);
    }
  // Races of the thread's later accesses with what now happens before them are gone.
  std::erase_if(deferred, [&](const Deferred &d) {
    return d.st == StRace && d.tid == tid && d.failEvent > at && msg.c[d.raceTid] >= d.raceClk;
  });
  S->events[at].sync = relEv;
  scRecheck = mcaRecheck = true;
  return true;
}

void keepPromises(Loc &L, int id) {
  const WriteRec &w = W[id];
  int q = pos(L, id);
  // Used if w releases. acq: the readers of p that acquire it now, as (thread,
  // event of the read or of a later acquire fence). rlx: the relaxed readers,
  // which get it at a later fence. An RMW that reads p passes it on to its own
  // readers, and so on along the release sequence.
  std::vector<std::pair<int, int>> acq, rlx;
  std::vector<int> chain;
  auto readers = [&](const Promise &p) {
    acq.clear(), rlx.clear(), chain.clear();
    auto reader = [&](int tid, int ev) {
      for (uint32_t e = ev; e < S->nevents; ++e) {
        const Event &E = S->events[e];
        if (E.tid == tid && isAcq(E.order) && (e == (uint32_t)ev || E.kind == EvFence)) { acq.push_back({tid, (int)e}); return; }
      }
      rlx.push_back({tid, ev});
    };
    for (const Reader &r : p.rd) reader(r.tid, r.ev);
    if (p.adj) chain.push_back(p.high);
    for (size_t k = 0; k < chain.size(); ++k)
      for (const AOp &o : Ops)
        if (o.L == &L && o.rw == chain[k]) {
          reader(o.tid, o.ev);
          if (o.ww >= 0) chain.push_back(o.ww);
        }
    std::sort(acq.begin(), acq.end()); // the first event per thread covers the rest
    acq.erase(std::unique(acq.begin(), acq.end(), [](auto &a, auto &b) { return a.first == b.first; }), acq.end());
  };
  auto syncs = [&](bool apply) {
    for (auto [tid, ev] : acq)
      if (!lateSync(tid, ev, w.msg, w.relEv, apply)) return false;
    return true;
  };
  for (Promise &p : Promises) p.tried = false;
  for (size_t i = 0; i < Promises.size();) {
    Promise &p = Promises[i];
    if (p.tried) { ++i; continue; }
    p.tried = true;
    bool fits = p.L == &L && p.val == w.val && (q > pos(L, p.low) || (p.lowEq && id == p.low)) &&
                (p.high < 0 || (p.adj ? q + 1 == pos(L, p.high) : q < pos(L, p.high) || (p.highEq && id == p.high))) &&
                mayDepend(w.tid, p) && !ownRelease(w, p);
    if (fits && w.relEv >= 0) {
      readers(p);
      fits = syncs(false);
    }
    if (!fits || !mayKeep(p, w.tid) || choose(2, ChMo)) { ++i; continue; }
    if (p.adj) W[id].rmwTaken = true;
    if (w.relEv >= 0) {
      syncs(true);
      for (int c : chain) {
        W[c].msg.join(w.msg);
        if (W[c].relEv < 0) W[c].relEv = w.relEv;
      }
      for (auto [tid, ev] : rlx) { // for a later acquire fence
        T[tid]->pendAcq.join(w.msg);
        T[tid]->pendRelEv = w.relEv;
      }
    }
    for (const Reader &r : p.rd) {
      T[r.tid]->lastInput = S->nevents; // the value arrives now
      S->events[r.ev].rf = w.ev;
      Ops[r.op].rw = id;
      Kept.push_back({r.tid, r.ev, id});
      if (r.tid != w.tid) checkAnalysis(w.tid, w.ev, S->events[r.ev].src, "a promised read reads a later write of it");
      scRecheck |= Ops[r.op].sc;
      mcaRecheck = true;
      L.reads.push_back({r.tid, r.clk, id});
    }
    Promise kept = std::move(p);
    Promises.erase(Promises.begin() + i);
    orderKept(L, kept, id);
    i = 0; // promises tried before may now fit
    allKept = Promises.empty();
    refold = true;
  }
  for (Promise &p : Promises) p.lowEq = p.highEq = false;
}

} // namespace adbg
