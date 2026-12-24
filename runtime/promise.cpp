// Three things prune the search.
//  * Promises are for sb/rf cycles only. If a later write does not depend on
//    the read, the search reaches the same execution by running that write
//    first (mayDepend).
//  * The values offered for a location are those written to it in earlier
//    executions (offers.h), by threads that had read something. The search
//    repeats while it finds new ones that some load could take.
//  * Each promised write has bounds on its place in modification order
//    (EarlierPromises). Without them, loops after a promised read run on
//    through stale values.
#include "promise.h"

#include "analysis.h"
#include "certify.h"
#include "choice.h"
#include "execution.h"
#include "graph.h"
#include "offers.h"
#include "order.h"
#include "sched.h"

#include <algorithm>
#include <utility>

namespace adbg {

std::vector<Promise> Promises;
static int nextPromise;
struct KeptRead { int tid, ev, w; }; // thread tid's read at ev got write w
static std::vector<KeptRead> Kept;
static bool allKept;

bool promisesOpen() { return !Promises.empty(); }
bool takeAllKept() { return std::exchange(allKept, false); }

bool mayWrite(int u, int tid, uint32_t clk) {
  auto after = [&](const Thread &x) { return x.vc.c[tid] >= clk; };
  if (u >= nthreads) {
    for (int s = 0; s < u; ++s)
      if (S->spawners[u] >> s & 1 && mayWrite(s, tid, clk)) return true;
    return false;
  }
  const Thread &x = *T[u];
  return x.st != Finished && !after(x) && !(x.joining >= 0 && after(*T[x.joining])) &&
         !(x.st == Blocked && (x.wait.kind == WParked || (x.wait.kind == WJoin && after(*T[x.wait.tid]))));
}

// Whether thread u spawned, in some execution, a thread that does not exist yet.
static bool maySpawn(int u) {
  return std::any_of(S->spawners + nthreads, S->spawners + kMaxThreads, [&](uint32_t s) { return s >> u & 1; });
}

static bool mayDepend(int u, const Promise &p);

void markSpread() {
  for (Promise &p : Promises) p.spread = p.spread || mayDepend(self->id, p);
}

// Discards the execution once no thread can still keep some promise. A thread
// can if it may still write, and may depend on the first read. The dependency
// may exist now, or come later through a thread that is running or not joined.
// Also discards it once a promise stays open for --promise-events events.
void checkKeepable() {
  for (const Promise &p : Promises) {
    if (O.promiseEvents && S->mode != Mode::Certify && S->nevents - p.rd[0].ev > (uint32_t)O.promiseEvents) {
      S->capped |= CapPromise;
      discard("a promise stayed open for --promise-events events");
    }
    bool live = p.spread, can = false;
    for (int u = 0; u < nthreads && !live; ++u) live = (T[u]->st != Finished || !T[u]->joined) && mayDepend(u, p);
    // A thread that has seen p's upper bound, or a later write, writes after it (coherence).
    for (int u = 0; u < nthreads && live && !can; ++u)
      can = mayWrite(u, p.rd[0].tid, p.rd[0].clk) && (!(p.cannot >> u & 1) || maySpawn(u)) &&
            !(p.high >= 0 && lowBound(*p.L, *T[u]) >= pos(*p.L, p.high));
    if (!can) discard("a promised value can no longer be written");
  }
}

EarlierPromises::EarlierPromises(Loc &L) : L(L) {
  for (size_t i = 0; i < Promises.size(); ++i)
    if (Promises[i].L == &L && self->vc.c[Promises[i].rd[0].tid] >= Promises[i].rd[0].clk) H.push_back(i);
}

bool EarlierPromises::mayRead(int w) const {
  return std::none_of(H.begin(), H.end(), [&](int i) {
    const Promise &p = Promises[i];
    return pos(L, w) <= pos(L, p.low) || (p.adj && pos(L, w) < pos(L, p.high));
  });
}

bool EarlierPromises::mayWriteAt(int q) const {
  return std::none_of(H.begin(), H.end(), [&](int i) { return q <= pos(L, Promises[i].adj ? Promises[i].high : Promises[i].low); });
}

void EarlierPromises::precede(int w) const {
  for (int i : H)
    if (Promises[i].high < 0 || pos(L, w) < pos(L, Promises[i].high)) Promises[i].high = w;
}

// Whether the write of promise b comes before that of a.
static bool precedes(int b, const Promise &a) {
  for (auto [x, strict] : a.before) {
    if (x == b) return true;
    for (const Promise &q : Promises)
      if (q.id == x && precedes(b, q)) return true;
  }
  return false;
}

// The promises in H that the access may read too: ones whose write can still
// follow what the access must see and every other promise in H. An access that
// writes also needs it unread by RMWs.
std::vector<int> EarlierPromises::joinable(const ReadUse &use) const {
  std::vector<int> J;
  if (!use.mayTakePromise) return J;
  for (int k : H) {
    const Promise &p = Promises[k];
    if ((use.writes(p.val) && p.adj) || (p.high >= 0 && lowBound(L, *self) >= pos(L, p.high))) continue;
    if (std::any_of(H.begin(), H.end(), [&](int j) { return j != k && precedes(p.id, Promises[j]); })) continue;
    J.push_back(k);
  }
  // Promised values count as stale ones: a thread reads at most
  // --stale-repeat of either in a row.
  if (!J.empty() && !self->spin.mayReadStale(L.addr)) S->capped |= CapStale, J.clear();
  return J;
}

std::vector<PromisedValue> EarlierPromises::values(const std::vector<int> &c, const ReadUse &use) const {
  auto J = joinable(use);
  std::vector<uint64_t> known;
  // A write taken by an RMW can only be read without writing: a promise may still give its value.
  for (int w : c)
    if (!use.writes(W[w].val) || !W[w].rmwTaken) known.push_back(W[w].val);
  for (int j : J) known.push_back(Promises[j].val);
  std::vector<PromisedValue> r;
  if (use.mayTakePromise)
    for (uint64_t v : offeredVals(L, self->spin.mayReadStale(L.addr) && (int)H.size() < O.staleRepeat, known)) r.push_back({v, -1});
  for (int j : J) r.push_back({Promises[j].val, j});
  return r;
}

int EarlierPromises::read(const PromisedValue &v, int ev) const {
  Thread &t = *self;
  int low = L.mo[lowBound(L, t)], k = v.promise;
  Reader r{t.id, t.clock(), ev, (int)Ops.size() - 1, t.op};
  bool fresh = k < 0; // a new promise's write is newer than those of H; a joined one's may equal them
  if (fresh) {
    k = Promises.size();
    Promises.push_back({nextPromise++, &L, v.val, {r}, low});
  } else {
    Promises[k].rd.push_back(r);
    if (pos(L, low) > pos(L, Promises[k].low)) Promises[k].low = low;
  }
  for (int j : H)
    if (j != k) Promises[k].before.push_back({Promises[j].id, fresh});
  t.spin.readPromised(L.addr, v.val, S->events[ev].src);
  if (fresh) certifyNew(Promises[k]);
  return k;
}

void promisesKept() {
  releaseHeldValues();
  reportDeferred();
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
        if (pos(L, id) < pos(L, q.high)) discard("promises on one location cannot be ordered");
      } else if (q.high < 0 || pos(L, id) < pos(L, q.high)) q.high = id, q.highEq = !strict;
      else if (q.high == id) q.highEq &= !strict;
    }
    if (q.high >= 0 && (pos(L, q.low) > pos(L, q.high) || (q.low == q.high && !(q.lowEq && q.highEq))))
      discard("promises on one location cannot be ordered");
  }
}

// Whether w releases through its own thread after p's first read (w is a
// release, or follows a release fence). As in the promising semantics, such
// a write is never promised: hardware orders the thread's reads before it.
static bool ownRelease(const WriteRec &w, const Promise &p) {
  if (w.relEv <= p.rd[0].ev || S->events[w.relEv].tid != w.tid) return false;
  if (loadedUnpromised()) S->capped |= CapLateSync;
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
    if (loadedUnpromised()) S->capped |= CapLateSync;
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
  if (racedWith(tid, at, msg)) return false;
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
  dropRaces(tid, at, msg);
  S->events[at].sync = relEv;
  ordersChanged(true);
  return true;
}

// The write id on L, just placed, may keep open promises. Each one that it
// fits is a choice.
static void keepPromises(Loc &L, int id) {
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
      ordersChanged(Ops[r.op].sc);
      L.reads.push_back({r.tid, r.clk, id});
    }
    Promise kept = std::move(p);
    Promises.erase(Promises.begin() + i);
    orderKept(L, kept, id);
    i = 0; // promises tried before may now fit
    allKept = Promises.empty();
    eventsChanged();
  }
  for (Promise &p : Promises) p.lowEq = p.highEq = false;
}

void promisesSeeWrite(Loc &L, int id, int order, int promise) {
  madeEarly(L, id);
  if (promise >= 0) Promises[promise].adj = true;
  // A promise needs a writer that may depend on its read, and not a release (ownRelease).
  if (self->lastInput >= 0 && !isRel(order)) noteValue(L, W[id].val, self->id);
  markSpread();
  if (promisesOpen()) keepPromises(L, id);
}

uint64_t promisesHash() {
  uint64_t h = 0;
  for (const Promise &p : Promises) {
    uint64_t ph = mix(mix(eventId(p.rd[0].ev), p.val), mix(writeId(p.low) ^ p.rd.size() << 32 ^ (uint64_t)p.adj << 49, writeId(p.high)));
    for (auto [b, strict] : p.before)
      for (const Promise &q : Promises)
        if (q.id == b) ph += mix(eventId(q.rd[0].ev), strict);
    ph += mix(p.cannot, 11) + p.base;
    for (const Promise::Need &n : p.needs) {
      uint64_t nh = 0;
      for (auto &set : n.sets) {
        uint64_t sh = 0;
        for (const EarlyStore &e : set) sh += mix(mix(e.addr, e.val), writeId(e.next));
        nh += mix(sh);
      }
      ph += mix(nh, n.k);
    }
    h += mix(ph);
  }
  return h;
}

} // namespace adbg
