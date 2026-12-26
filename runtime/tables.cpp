#include "tables.h"

#include "hash.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace adbg {

void noteCovered(const char *src) {
  if (auto *c = findSlot(S->covered, (uintptr_t)src >> 3, [&](auto c) { return c == src; }, [](auto c) { return !c; })) *c = src;
}

void noteAnalysed(const char *src, int bits) {
  auto *a = findSlot(S->analysed, (uintptr_t)src, [&](auto &a) { return a.src == src; }, [](auto &a) { return !a.src; });
  if (a && !a->src) *a = {src, (uint8_t)bits};
}

void noteReach(const char *name, const char *src, bool hit) {
  Reach *end = S->reach + S->nreach, *r = std::find_if(S->reach, end, [&](const Reach &r) { return r.name == name; });
  if (r != end) r->hit |= hit;
  else if (S->nreach < kMaxReach) S->reach[S->nreach++] = {name, src, hit};
  else S->reachFull = true;
}

// The same values by name, observed in any order.
static bool sameOutcome(const Outcome &a, const Outcome &b) {
  return a.n == b.n && std::all_of(a.names, a.names + a.n, [&](const char *const &name) {
    int64_t v = a.vals[&name - a.names];
    for (uint32_t j = 0; j < b.n; ++j)
      if (!strcmp(name, b.names[j]) && v == b.vals[j]) return true;
    return false;
  });
}

void addOutcome(const Outcome &a) {
  Outcome *end = S->outcomes + S->noutcomes;
  if (std::any_of(S->outcomes, end, [&](const Outcome &b) { return sameOutcome(a, b); })) return;
  if (S->noutcomes == kMaxOutcomes) S->outcomesFull = true;
  else S->outcomes[S->noutcomes++] = a;
}

WideVal *wideSlot(uint64_t v) {
  return findSlot(S->wide, v, [&](auto &w) { return w.key == v; }, [](auto &w) { return !w.key; });
}

// The entry of a location in a table keyed by addr and size, or a free one.
template <class E, size_t N> static E *atLocation(E (&tab)[N], uint64_t a, uint32_t n) {
  return findSlot(tab, mix(a, n), [&](const E &e) { return e.addr == a && e.size == n; }, [](const E &e) { return !e.addr; });
}

const OfferSet *offersFor(uint64_t a, uint32_t n) {
  const OfferSet *f = atLocation(S->offers, a, n);
  return f && f->addr ? f : nullptr;
}

uint32_t offeredBy(uint64_t a, uint32_t n, uint64_t v) {
  const OfferSet *f = offersFor(a, n);
  for (uint32_t i = 0; f && i < f->n; ++i)
    if (f->vals[i] == v) return f->tids[i];
  return 0;
}

// Adds v, written by the threads in mask; false if nothing was new or v does not fit.
static bool addValue(OfferSet (&tab)[kMaxOfferSets], uint64_t a, uint32_t n, uint64_t v, uint32_t mask) {
  OfferSet *f = atLocation(tab, a, n);
  if (!f) { S->capped |= CapOffers; return false; }
  if (!f->addr) f->addr = a, f->size = n, f->n = 0;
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

void addOffer(uint64_t a, uint32_t n, uint64_t v, uint32_t mask) { addValue(S->newOffers, a, n, v, mask); }

void noteAsked(uint64_t a, uint32_t n, uint32_t mask) {
  if (Asked *x = atLocation(S->asked, a, n)) *x = {a, n, x->tids | mask};
  else S->askedFull = true;
}

// Whether some read could take a value that the threads in mask write.
static bool isAsked(uint64_t a, uint32_t n, uint32_t mask) {
  const Asked *x = atLocation(S->asked, a, n);
  return S->askedFull || !x || x->tids & mask;
}

bool mergeOffers() {
  bool grew = false;
  for (const OfferSet &f : S->newOffers)
    for (uint32_t i = 0; f.addr && i < f.n; ++i)
      grew |= addValue(S->offers, f.addr, f.size, f.vals[i], f.tids[i]) && isAsked(f.addr, f.size, f.tids[i]);
  memset(S->newOffers, 0, sizeof S->newOffers);
  return grew;
}

static RacyWord *wordSlot(RacyWord (&tab)[kMaxRacyWords], uint64_t key) {
  return findSlot(tab, key, [&](auto &w) { return w.key == key; }, [](auto &w) { return !w.key; });
}

const RacyWord *racyWord(uint64_t key) {
  const RacyWord *w = wordSlot(S->racyWords, key);
  return w && w->key ? w : nullptr;
}

// Returns whether r says more than the table did.
static bool addRacyWord(RacyWord (&tab)[kMaxRacyWords], const RacyWord &r) {
  RacyWord *w = wordSlot(tab, r.key);
  if (!w) return false;
  bool more = (r.cuts & ~w->cuts) || (r.inner & ~w->inner) || r.size > w->size;
  w->key = r.key, w->cuts |= r.cuts, w->inner |= r.inner;
  if (r.size > w->size) w->before = r.before, w->size = r.size;
  return more;
}

bool noteRacyWord(const RacyWord &r) {
  const RacyWord *w = racyWord(r.key);
  if (w && !(r.cuts & ~w->cuts) && !(r.inner & ~w->inner) && r.size <= w->size) return false;
  addRacyWord(S->newRacyWords, r);
  if (!wordSlot(S->newRacyWords, r.key)) return false;
  return S->racyWordsGrew = true;
}

bool adoptRacyWords() {
  if (!S->racyWordsGrew) return false;
  bool more = false;
  for (const RacyWord &r : S->newRacyWords)
    if (r.key) more |= addRacyWord(S->racyWords, r);
  memset(S->newRacyWords, 0, sizeof S->newRacyWords);
  memset(S->certs, 0, sizeof S->certs); // they depend on the units
  S->racyWordsGrew = false;
  return more;
}

static CertEntry *certSlot(uint64_t key) {
  return findSlot(S->certs, key, [&](auto &c) { return c.key == key; }, [](auto &c) { return !c.key; });
}

const CertEntry *findCert(uint64_t key) {
  const CertEntry *c = certSlot(key);
  return c && c->key ? c : nullptr;
}

bool addCert(const CertEntry &e) {
  static const char *const limit = getenv("ADBG_CERTS"); // a smaller table, for the tests
  static uint32_t added;
  bool fits = certSlot(e.key) && !(limit && added >= (uint32_t)atoi(limit));
  if (!fits) memset(S->certs, 0, sizeof S->certs), added = 0;
  *certSlot(e.key) = e;
  ++added;
  return fits;
}

void startWorkerCopy(Shared &w) {
  memcpy(&w, S, sizeof(Shared));
  w.hbChecks = 0;
  memset(w.ignored, 0, sizeof w.ignored);
  memset(w.newOffers, 0, sizeof w.newOffers);
}

void mergeWorker(const Shared &w) {
  S->boundHit |= w.boundHit;
  if (!S->graphsError) S->graphsError = w.graphsError;
  S->nondeterministic |= w.nondeterministic;
  S->capped |= w.capped;
  if (!S->unseen[0]) memcpy(S->unseen, w.unseen, sizeof S->unseen);
  S->hbChecks += w.hbChecks;
  for (int k = 0; k < kMaxIgnore; ++k) S->ignored[k] += w.ignored[k];
  S->reachFull |= w.reachFull;
  for (int i = 0; i < w.nreach; ++i) noteReach(w.reach[i].name, w.reach[i].src, w.reach[i].hit);
  for (const char *c : w.covered)
    if (c) noteCovered(c);
  for (const AnalysedRead &a : w.analysed)
    if (a.src) noteAnalysed(a.src, a.bits);
  for (uint32_t i = 0; i < w.noutcomes; ++i) addOutcome(w.outcomes[i]);
  S->outcomesFull |= w.outcomesFull;
  for (const OfferSet &f : w.newOffers)
    for (uint32_t i = 0; f.addr && i < f.n; ++i) addOffer(f.addr, f.size, f.vals[i], f.tids[i]);
  for (const Asked &x : w.asked)
    if (x.addr) noteAsked(x.addr, x.size, x.tids);
  S->askedFull |= w.askedFull;
  S->racyWordsGrew |= w.racyWordsGrew;
  for (const RacyWord &r : w.newRacyWords)
    if (r.key) addRacyWord(S->newRacyWords, r);
  for (const WideVal &v : w.wide)
    if (v.key) {
      WideVal *d = wideSlot(v.key);
      if (!d) S->capped |= CapWide;
      else *d = v;
    }
  for (int k = 0; k < kMaxThreads; ++k) S->spawners[k] |= w.spawners[k];
  for (const CertEntry &c : w.certs)
    if (CertEntry *d = c.key ? certSlot(c.key) : nullptr; d && !d->key) *d = c;
}

} // namespace adbg
