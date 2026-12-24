// The thread that writes a promise's value must have been able to promise it
// at the promise's first read (certified). Early stores: see EarlyStore.
#include "certify.h"

#include "execution.h"
#include "offers.h"
#include "sched.h"
#include "snapshot.h"

#include <algorithm>

namespace adbg {

int soloMask;
int soloWrites;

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

void certifyFor(Promise &p, int u) {
  const Reader &r = p.rd[0];
  if (u != r.tid && wroteIt(p) >> u & 1 && mayWrite(u, r.tid, r.clk)) addCert(p, u, certified(p, u), r.ev);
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
    for (int u = 0; u < nthreads; ++u) p.base += mix(T[u]->lin, u == r.tid ? r.nev : T[u]->nev);
  if (!any && !later) finish(StDiscarded, nullptr, "a promised value cannot be certified");
}

bool mayKeep(const Promise &p, int k) {
  return !(p.cannot >> k & 1) && std::none_of(p.needs.begin(), p.needs.end(), [&](const Promise::Need &n) { return n.k == k; });
}

void madeEarly(const Loc &L, int id) {
  for (Promise &p : Promises)
    std::erase_if(p.needs, [&](Promise::Need &n) { return meets(p, n, L, id); });
}

// Certifying: only the writing thread and the threads it spawns run on,
// without promises.
static void runSolo() {
  Promises.clear();
  dropHeldValues();
  dropDeferred();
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

} // namespace adbg
