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
#include "model.h"

namespace adbg {

std::vector<Promise> Promises; // open ones
static int nextPromise;
static std::vector<KeptRead> Kept;    // reads of kept promises and the writes that kept them
std::vector<Deferred> deferred;
bool parked;      // a thread stopped at a deferred failure
bool allKept;     // the last open promise was kept in the current operation
int soloMask;     // while threads run alone to certify a promise: mask of those that may run, else 0
int soloWrites;   // W.size() when they started to

// Thread u, or a thread it spawns, may still write without happening after
// thread tid's step at clock clk. A thread not spawned yet counts through the
// threads that spawned that thread id in earlier executions.
static bool mayWrite(int u, int tid, uint32_t clk) {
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

// The promise analysis (pass/PromiseAnalysis.cpp) puts its verdict above an
// atomic read's order. Either no later write may depend on the read, or the
// analysis does not cover it (unanalysedWhy has the reason). The verdict holds
// only for a whole program in one instrumented module.
int analysedModules;
std::map<const char *, const char *> &unanalysedWhy() { // filled by constructors
  static std::map<const char *, const char *> m;
  return m;
}
bool readNoPromises; // the current read takes no promised values

const char *whyUnanalysed(const char *src) {
  if (analysedModules != 1) return analysedModules ? "the program has several instrumented translation units" : "built without the analysis";
  auto it = unanalysedWhy().find(src);
  return it == unanalysedWhy().end() ? "not analysed" : it->second;
}

void noteRead(const char *src, int bits) {
  for (uint32_t i = (uintptr_t)src % kMaxAnalysed, k = 0; k < kMaxAnalysed; ++k, i = (i + 1) % kMaxAnalysed) {
    AnalysedRead &a = S->analysed[i];
    if (a.src == src) return;
    if (!a.src) { a = {src, (uint8_t)bits}; return; }
  }
}

// Applies the analysis bits of the current read, after sched().
void analysedRead(int bits, const char *src) {
  if (analysedModules != 1) bits = NotAnalysed;
  readNoPromises = O.cxx && O.promiseAnalysis && bits & NoPromises;
  if (O.promiseAnalysis && bits & NoPromises && self->clearedEv < 0) self->clearedEv = S->nevents;
  if (!O.cxx || S->certifying) return;
  noteRead(src, bits);
  if (bits & NotAnalysed && O.failIfNotSafe && O.promiseAnalysis)
    finish(StError, src, "--fail-if-not-safe: the promise analysis does not cover this read (%s); without the option such reads take the slower search",
           whyUnanalysed(src));
}

// Run-time check of the analysis: a read of thread u's write wev by another
// thread, or a thread u starts, must not follow u's cleared read.
void checkAnalysis(int u, int wev, const char *src, const char *what) {
  int pe = T[u]->clearedEv;
  if (pe >= 0 && wev >= pe)
    finish(StError, src, "the promise analysis is wrong: it found that nothing thread %d does after the read or join at %s reaches another thread, but %s",
           u, pe < (int)S->nevents && S->events[pe].src ? S->events[pe].src : "?", what);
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

static OfferSet *findSet(OfferSet *tab, uint64_t a, uint32_t n, bool create) {
  for (size_t i = mix(a, n) % kMaxOfferSets, k = 0; k < kMaxOfferSets; ++k, i = (i + 1) % kMaxOfferSets) {
    OfferSet &f = tab[i];
    if (f.addr == a && f.size == n) return &f;
    if (!f.addr) {
      if (!create) return nullptr;
      f.addr = a, f.size = n, f.n = 0;
      return &f;
    }
  }
  return nullptr;
}

// Mask of threads that wrote v, or 0.
static uint32_t writers(OfferSet *tab, uint64_t a, uint32_t n, uint64_t v) {
  OfferSet *f = findSet(tab, a, n, false);
  for (uint32_t i = 0; f && i < f->n; ++i)
    if (f->vals[i] == v) return f->tids[i];
  return 0;
}

// Adds v, written by the threads in mask; false if nothing was new or v does not fit.
bool addValue(OfferSet *tab, uint64_t a, uint32_t n, uint64_t v, uint32_t mask) {
  OfferSet *f = findSet(tab, a, n, true);
  if (!f) { S->capped |= CapOffers; return false; }
  uint32_t i = std::find(f->vals, f->vals + f->n, v) - f->vals;
  if (i == f->n) {
    if (f->n == kMaxOfferVals) { S->capped |= CapOffers; return false; }
    f->vals[f->n] = v;
    f->tids[f->n++] = 0;
  }
  if ((f->tids[i] | mask) == f->tids[i]) return false;
  f->tids[i] |= mask;
  return true;
}

// Values written and ADBG_REACHABLE hits while promises are open count once
// they are kept.
struct Held { Loc *L; uint64_t v; int tid; };
static std::vector<Held> heldVals;
std::vector<std::pair<const char *, const char *>> heldReach; // (name, src)

void markReach(const char *name, const char *src, bool hit) {
  for (int i = 0; i < S->nreach; ++i)
    if (S->reach[i].name == name) { S->reach[i].hit |= hit; return; }
  if (S->nreach < kMaxReach) S->reach[S->nreach++] = {name, src, hit};
}

// Thread tid wrote v to L.
void noteValue(Loc &L, uint64_t v, int tid) {
  if (!O.cxx || soloMask || L.racy || L.size > (int)kMaxPromised) return;
  if (!Promises.empty()) heldVals.push_back({&L, v, tid});
  else if (!(writers(S->offers, L.addr, L.size, v) >> tid & 1)) addValue(S->newOffers, L.addr, L.size, v, 1u << tid);
}

// Open promises on L whose first read happens before the current thread's next step.
std::vector<int> promisesBefore(const Loc &L) {
  std::vector<int> r;
  for (size_t i = 0; i < Promises.size(); ++i)
    if (Promises[i].L == &L && self->vc.c[Promises[i].rd[0].tid] >= Promises[i].rd[0].clk) r.push_back(i);
  return r;
}

// An access after the promises H may read w: each promised write can precede w.
bool readFits(const Loc &L, const std::vector<int> &H, int w) {
  for (int i : H) {
    const Promise &p = Promises[i];
    if (pos(L, w) <= pos(L, p.low) || (p.adj && pos(L, w) < pos(L, p.high))) return false;
  }
  return true;
}

// A write after the promises H may go at index q of L.mo: after each promised write.
bool writeFits(const Loc &L, const std::vector<int> &H, int q) {
  for (int i : H)
    if (q <= pos(L, Promises[i].adj ? Promises[i].high : Promises[i].low)) return false;
  return true;
}

// The current access, after the promises H, reads or makes w: each promised write precedes w.
void boundBy(const Loc &L, const std::vector<int> &H, int w) {
  for (int i : H)
    if (Promises[i].high < 0 || pos(L, w) < pos(L, Promises[i].high)) Promises[i].high = w;
}

// Promise reads count as stale reads: a thread reads at most O.staleRepeat
// stale or promised values of a location in a row (see candidates).
bool promiseBudget(const Loc &L) {
  return self->spin.mayReadStale(L.addr);
}

static bool unpromisedLoad; // this execution loaded a location that takes no promises

// The slot of a location in S->asked, or a free one.
static Asked *findAsked(uint64_t a, uint32_t n) {
  for (size_t i = mix(a, n) % kMaxOfferSets, k = 0; k < kMaxOfferSets; ++k, i = (i + 1) % kMaxOfferSets)
    if (Asked &x = S->asked[i]; !x.addr || (x.addr == a && x.size == n)) return &x;
  return nullptr;
}
void noteAsked(uint64_t a, uint32_t n, uint32_t tids) {
  if (Asked *x = findAsked(a, n)) *x = {a, n, x->tids | tids};
  else S->askedFull = true;
}
bool isAsked(uint64_t a, uint32_t n, uint32_t tids) {
  Asked *x = findAsked(a, n);
  return S->askedFull || !x || x->tids & tids;
}

// The values a new promise may give at an access of L: offered ones that no
// candidate c and no joinable promise in J has, written by a thread that may
// still write. None if --stale-repeat promises in H are already open.
std::vector<uint64_t> offeredVals(const Loc &L, const std::vector<int> &H, const std::vector<int> &c,
                                  const std::vector<int> &J) {
  std::vector<uint64_t> r;
  if (O.cxx && (L.racy || L.size > (int)kMaxPromised)) unpromisedLoad = true;
  if (!O.cxx || readNoPromises || soloMask || L.racy || L.size > (int)kMaxPromised) return r;
  uint32_t may = 0; // threads not started yet all count: S->spawners may not know yet who starts them
  for (int u = 0; u < kMaxThreads; ++u) may |= (uint32_t)(u >= nthreads || mayWrite(u, self->id, self->vc.c[self->id])) << u;
  noteAsked(L.addr, L.size, may);
  if (!promiseBudget(L) || (int)H.size() >= O.staleRepeat) {
    if (findSet(S->offers, L.addr, L.size, false)) S->capped |= CapStale;
    return r;
  }
  OfferSet *f = findSet(S->offers, L.addr, L.size, false);
  for (uint32_t i = 0; f && i < f->n; ++i)
    for (int u = 0; u < kMaxThreads; ++u)
      if (f->tids[i] >> u & 1 && mayWrite(u, self->id, self->vc.c[self->id])) {
        if (promisable(f->vals[i], L.size) &&
            std::none_of(c.begin(), c.end(), [&](int w) { return W[w].val == f->vals[i]; }) &&
            std::none_of(J.begin(), J.end(), [&](int k) { return Promises[k].val == f->vals[i]; }))
          r.push_back(f->vals[i]);
        break;
      }
  return r;
}

// Promise b's write precedes promise a's, through `before` edges.
bool precedes(int b, const Promise &a) {
  for (auto [x, strict] : a.before) {
    if (x == b) return true;
    for (const Promise &q : Promises)
      if (q.id == x && precedes(b, q)) return true;
  }
  return false;
}

// Whether a is thread k, or spawned it (or an ancestor of it) after event ev.
static bool descends(int k, int a, int ev) {
  while (k != a && k && T[k]->spawnEv > ev) k = S->events[T[k]->spawnEv].tid;
  return k == a;
}

// Whether write id on L is the last early store that n still needs.
static bool meets(const Promise &p, Promise::Need &n, const Loc &L, int id) {
  int u = W[id].tid, ev = p.rd[0].ev;
  if (!descends(u, n.k, ev) && !descends(n.k, u, ev)) return false;
  bool done = false;
  for (auto &set : n.sets) {
    std::erase_if(set, [&](const EarlyStore &e) {
      return e.addr == L.addr && (int)e.size == L.size && e.val == W[id].val && pos(L, id) < pos(L, e.next);
    });
    done |= set.empty();
  }
  return done;
}

// Notes the result of certifying p for thread k, as of event ev.
static void addCert(Promise &p, int k, const CertEntry &c, int ev) {
  if (c.res == 1) p.cannot |= 1u << k;
  if (c.res != 3) return;
  Promise::Need n{k, {}};
  for (uint32_t i = 0; i < c.nsets; ++i) n.sets.emplace_back(c.sets[i].s, c.sets[i].s + c.sets[i].n);
  for (auto &[a, L] : Locs)
    for (int w : L->mo)
      if (W[w].ev > ev && meets(p, n, *L, w)) return;
  p.needs.push_back(std::move(n));
}

// The threads that wrote p's value in some execution, by id. All threads if
// ids may differ between executions.
static uint32_t wroteIt(const Promise &p) {
  uint32_t by = 0;
  for (uint32_t s : S->spawners) by |= s;
  return by & (by - 1) ? ~0u : writers(S->offers, p.L->addr, p.L->size, p.val);
}

// No out-of-thin-air values, as in the promising semantics. The thread that
// writes p's value must have been able to promise it at p's first read. So it
// must write the value when it runs alone from there, with the threads it
// spawns. If it was spawned after that read, its ancestor that existed runs
// until it spawns it. The parent finds out by replaying to the read (see
// certify), and caches the answer.
//
// The promising semantics asks for this in every memory that other threads
// could leave behind. They may have taken every place before an existing
// store. So the thread makes its stores after all existing ones. It may make
// one earlier only if it could promise that store too (see EarlyStore).
static const CertEntry &certified(const Promise &p, uint64_t hash, uint32_t nch, uint32_t nev, int rtid, uint32_t ks, uint64_t lin) {
  uint64_t key = mix(mix(mix(hash, lin), rtid | (uint64_t)nev << 8 | (uint64_t)ks << 40), mix(mix(p.L->addr, p.L->size), p.val)) | 1;
  for (uint32_t i = key % kMaxCerts, n = 0; n < kMaxCerts && S->certs[i].key; ++n, i = (i + 1) % kMaxCerts)
    if (S->certs[i].key == key) return S->certs[i];
  uint64_t like = mix(mix(p.L->addr, p.val), lin);
  for (uint32_t i = 0; i < S->nevents; ++i)
    if (const Event &e = S->events[i]; ks >> e.tid & 1) like = mix(like, mix(e.addr, mix(e.value, e.old)));
  for (auto &[a, L] : Locs) {
    uint64_t h = a;
    for (int w : L->mo) h = mix(h, W[w].val);
    like += mix(h);
  }
  S->certReq = {key, like, nch, nev, rtid, ks, lin, p.L->addr, p.val, (uint32_t)p.L->size};
  finish(StCert, nullptr, "a promise needs certification");
}

// The certification of p for thread k, from p's first read.
static const CertEntry &certified(const Promise &p, int k) {
  static const CertEntry fails{0, 1, 0, {}};
  const Reader &r = p.rd[0];
  uint64_t lin = T[k]->lin;
  while (k && T[k]->spawnEv > r.ev) k = S->events[T[k]->spawnEv].tid;
  return k == r.tid ? fails : certified(p, r.h, r.nch, r.nev, r.tid, 1u << k, lin);
}

// Certifies p for thread u.
void certifyFor(Promise &p, int u) {
  const Reader &r = p.rd[0];
  if (u != r.tid && wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk)) addCert(p, u, certified(p, u), r.ev);
  else p.cannot |= 1u << u;
}

// Certifies a new promise for every thread that could keep it. Threads
// spawned later are certified then. The state hash covers the results, so
// states that differ in them stay apart. If no thread can keep it, the
// execution is discarded now rather than at its end.
static void certifyNew(Promise &p) {
  const Reader &r = p.rd[0];
  bool any = false, later = false;
  for (int u = 0; u < nthreads; ++u) {
    certifyFor(p, u);
    any |= !(p.cannot >> u & 1);
  }
  for (int u = nthreads; u < kMaxThreads; ++u) later |= wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk);
  if (later)
    for (int u = 0; u < nthreads; ++u) p.base += mix(T[u]->lin, u == r.tid ? r.nev : T[u]->nev);
  if (!any && !later) finish(StDiscarded, nullptr, "a promised value cannot be certified");
}

static bool mayKeep(const Promise &p, int k) {
  return !(p.cannot >> k & 1) && std::none_of(p.needs.begin(), p.needs.end(), [&](const Promise::Need &n) { return n.k == k; });
}

// The current thread made write id: it may be an early store that promises need.
void madeEarly(const Loc &L, int id) {
  for (Promise &p : Promises)
    std::erase_if(p.needs, [&](Promise::Need &n) { return meets(p, n, L, id); });
}

// The current access reads v from promise k, or from a new promise if k < 0.
// The access is event ev, just logged, after the promises H. Returns the
// promise's index.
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
  for (auto &[L, v, tid] : heldVals) noteValue(*L, v, tid);
  heldVals.clear();
  for (auto &[name, src] : heldReach) markReach(name, src, true);
  heldReach.clear();
  if (deferred.empty()) return;
  auto it = std::find_if(deferred.begin(), deferred.end(), [](const Deferred &d) {
    S->raceSrc = d.raceSrc;
    return ignoreSpec(d.st, d.src) < 0;
  });
  const Deferred &d = it == deferred.end() ? deferred[0] : *it;
  S->failEvent = d.failEvent;
  S->raceTid = d.raceTid;
  S->raceSrc = d.raceSrc;
  snprintf(S->raceWhat, sizeof S->raceWhat, "%s", d.raceWhat.c_str());
  finish(d.st, d.src, "%s", d.msg.c_str());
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

// Certifying: only the writing thread and the threads it spawns run on,
// without promises.
static void runSolo() {
  Promises.clear();
  heldVals.clear();
  heldReach.clear();
  deferred.clear();
  soloMask = S->certReq.mask;
  soloWrites = W.size();
}

// At the promise's first read, the reading thread stops.
[[noreturn]] void startSolo() {
  runSolo();
  self->st = Blocked;
  self->wait = WParked;
  for (;;) pickNext(false);
}

// The promising semantics certifies a thread's promises again after each of
// its steps, before other threads run. Called before the current thread's next
// step. A step without a choice that reads nothing new cannot matter: the
// earlier certification ran through it.
void recertify() {
  Thread &t = *self;
  const CertReq &q = S->certReq;
  if (S->certifying && q.mask >> t.id & 1 && t.id == q.rtid && t.nev == q.nev && S->nchoices == q.n0) return runSolo();
  for (Promise &p : Promises) {
    int ev = p.rd[0].ev;
    if (p.cannot >> t.id & 1 || !mayWrite(t.id, p.rd[0].tid, p.rd[0].clk)) continue;
    bool check = t.branched;
    auto news = [&](int from) { return from >= ev && S->events[from].tid != t.id; };
    for (uint32_t e = std::max<uint32_t>(t.certEv, ev); e < S->nevents && !check; ++e)
      check = S->events[e].tid == t.id && (news(S->events[e].rf) || news(S->events[e].sync));
    if (!check) continue;
    uint32_t ks = 0;
    for (int u = 0; u < nthreads; ++u)
      if (descends(u, t.id, ev)) ks |= 1u << u;
    addCert(p, t.id, certified(p, choiceHash, S->nchoices, t.nev, t.id, ks, t.lin), S->nevents);
  }
  t.branched = false;
  t.certEv = S->nevents;
}

// Write id provides the value of the open promises on L it fits; keeping
// each is a choice, as a later write may provide it instead.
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
