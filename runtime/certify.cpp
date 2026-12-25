#include "certify.h"

#include "choice.h"
#include "execution.h"
#include "offers.h"
#include "sched.h"
#include "tables.h"

#include <algorithm>

namespace adbg {

static uint32_t aloneMask; // while threads run alone: mask of those that may run, else 0
static int aloneFrom;      // W.size() when they started to

bool runningAlone() { return aloneMask; }
bool mayRun(int tid) { return !aloneMask || aloneMask >> tid & 1; }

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
static void apply(Promise &p, int k, const CertEntry &c, int ev) {
  if (c.res == CertFails) p.cannot |= 1u << k;
  if (c.res != CertHoldsIfEarly) return;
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
  return by & (by - 1) ? ~0u : offeredBy(p.L->addr, p.L->size, p.val);
}

// Where a certification starts, and which threads (mask) then run alone.
struct Start { int rtid; Thread::Point at; uint32_t mask; };

// Whether the thread with lineage lin writes p's value when threads run alone
// from there. If it is not known yet, the execution stops until the explorer
// has found out.
//
// The promising semantics asks for this in every memory that other threads
// could leave behind. They may have taken every place before an existing
// store. So the thread makes its stores after all existing ones. It may make
// one earlier only if it could promise that store too (see EarlyStore).
static const CertEntry &certified(const Promise &p, const Start &from, uint64_t lin) {
  const Loc &L = *p.L;
  uint64_t start = mix(mix(from.at.h, lin), from.rtid | (uint64_t)from.at.nev << 8 | (uint64_t)from.mask << 40);
  uint64_t key = mix(start, mix(mix(L.addr, L.size), p.val)) | 1; // key 0 marks a free entry
  if (const CertEntry *c = findCert(key)) return *c;
  uint64_t like = mix(mix(L.addr, p.val), lin);
  for (uint32_t i = 0; i < S->nevents; ++i)
    if (const Event &e = S->events[i]; from.mask >> e.tid & 1) like = mix(like, mix(e.addr, mix(e.value, e.old)));
  for (auto &[a, L] : Locs) {
    uint64_t h = a;
    for (int w : L->mo) h = mix(h, W[w].val);
    like += mix(h);
  }
  S->certReq = {key, like, from.at.nch, from.at.nev, from.rtid, from.mask, lin, L.addr, p.val, (uint32_t)L.size};
  end(StCert, "a promise needs certification");
}

// Certifies p for thread u, from p's first read. If u did not exist yet, the
// ancestor of u that did runs instead, until it starts u.
static void certifyFor(Promise &p, int u) {
  const Reader &r = p.rd[0];
  int k = u;
  while (k && T[k]->spawnEv > r.ev) k = S->events[T[k]->spawnEv].tid;
  if (k != r.tid && wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk)) apply(p, u, certified(p, {r.tid, r.at, 1u << k}, T[u]->lin), r.ev);
  else p.cannot |= 1u << u;
}

// Certifies a new promise for every thread that could keep it. Threads
// spawned later are certified then. The state hash covers the results, so
// states that differ in them stay apart. If no thread can keep it, the
// execution is discarded now rather than at its end.
void certifyNew(Promise &p) {
  const Reader &r = p.rd[0];
  bool any = false, later = false;
  for (int u = 0; u < nthreads; ++u) {
    certifyFor(p, u);
    any |= !(p.cannot >> u & 1);
  }
  for (int u = nthreads; u < kMaxThreads; ++u) later |= wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk);
  if (later)
    for (int u = 0; u < nthreads; ++u) p.base += mix(T[u]->lin, u == r.tid ? r.at.nev : T[u]->nev);
  if (!any && !later) discard("a promised value cannot be certified");
}

bool mayKeep(const Promise &p, int k) {
  return !(p.cannot >> k & 1) && std::none_of(p.needs.begin(), p.needs.end(), [&](const Promise::Need &n) { return n.k == k; });
}

void madeEarly(const Loc &L, int id) {
  for (Promise &p : Promises)
    std::erase_if(p.needs, [&](Promise::Need &n) { return meets(p, n, L, id); });
}

void certifySpawned(const Thread &t) {
  if (aloneMask >> self->id & 1) aloneMask = t.lin == S->certReq.lin ? 1u << t.id : aloneMask | 1u << t.id;
  for (Promise &p : Promises) certifyFor(p, t.id);
}

// Only the writing thread and the threads it starts run on, without promises.
static void runAlone() {
  Promises.clear();
  dropHeldValues();
  dropDeferred();
  aloneMask = S->certReq.mask;
  aloneFrom = W.size();
}

// The promising semantics certifies a thread's promises again after each of
// its steps, before other threads run. A step without a choice that reads
// nothing new cannot matter: the earlier certification ran through it.
void certifyStep() {
  if (Promises.empty() || aloneMask) return;
  Thread &t = *self;
  const CertReq &q = S->certReq;
  if (S->mode == Mode::Certify && q.mask >> t.id & 1 && t.id == q.rtid && t.nev == q.nev && S->nchoices == q.n0) return runAlone();
  for (Promise &p : Promises) {
    int ev = p.rd[0].ev;
    if (p.cannot >> t.id & 1 || !mayWrite(t.id, p.rd[0].tid, p.rd[0].clk)) continue;
    bool check = t.branched;
    auto news = [&](int from) { return from >= ev && S->events[from].tid != t.id; };
    for (uint32_t e = std::max<uint32_t>(t.certEv, ev); e < S->nevents && !check; ++e)
      check = S->events[e].tid == t.id && (news(S->events[e].rf) || news(S->events[e].sync));
    if (!check) continue;
    uint32_t mask = 0;
    for (int u = 0; u < nthreads; ++u)
      if (descends(u, t.id, ev)) mask |= 1u << u;
    apply(p, t.id, certified(p, {t.id, {S->nchoices, t.nev, choiceHash}, mask}, t.lin), S->nevents);
  }
  t.branched = false;
  t.certEv = S->nevents;
}

void operationStarts() {
  Thread &t = *self;
  t.op = {S->nchoices, t.nev, choiceHash};
  const CertReq &q = S->certReq;
  // At the promise's first read, the reading thread stops.
  if (S->mode == Mode::Certify && !aloneMask && !(q.mask >> t.id & 1) && t.id == q.rtid && t.nev == q.nev) {
    runAlone();
    park();
  }
}

void certifyWrite(const Loc &L, uint64_t v) {
  const CertReq &q = S->certReq;
  if (!aloneMask || self->lin != q.lin || L.addr != q.addr || L.size != (int)q.size || v != q.val) return;
  S->certOk = true;
  end(StOk, "certified");
}

// The first write at index `place` or later that was there before the threads
// ran alone, or -1.
static int olderAt(const Loc &L, int place) {
  auto it = std::find_if(L.mo.begin() + place, L.mo.end(), [](int w) { return w < aloneFrom; });
  return it == L.mo.end() ? -1 : *it;
}

void filterPlaces(const Loc &L, std::vector<int> &places) {
  if (aloneMask && !S->certEarly && std::erase_if(places, [&](int q) { return olderAt(L, q) >= 0; })) S->earlySkipped = true;
}

void notePlace(const Loc &L, int id, int place) {
  int next = aloneMask ? olderAt(L, place) : -1;
  if (next < 0) return;
  EarlySet &e = S->early;
  if (e.n < kMaxEarly) e.s[e.n] = {L.addr, W[id].val, (uint32_t)L.size, (uint32_t)next};
  ++e.n;
}

} // namespace adbg
