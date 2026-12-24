#include "offers.h"

#include "analysis.h"
#include "certify.h"

namespace adbg {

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

uint32_t writers(OfferSet *tab, uint64_t a, uint32_t n, uint64_t v) {
  OfferSet *f = findSet(tab, a, n, false);
  for (uint32_t i = 0; f && i < f->n; ++i)
    if (f->vals[i] == v) return f->tids[i];
  return 0;
}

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

// Values written while promises are open count once they are kept.
struct Held { Loc *L; uint64_t v; int tid; };
static std::vector<Held> heldVals;

void noteValue(Loc &L, uint64_t v, int tid) {
  if (!O.cxx || soloMask || L.racy || L.size > (int)kMaxPromised) return;
  if (!Promises.empty()) heldVals.push_back({&L, v, tid});
  else if (!(writers(S->offers, L.addr, L.size, v) >> tid & 1)) addValue(S->newOffers, L.addr, L.size, v, 1u << tid);
}

void releaseHeldValues() {
  for (auto &[L, v, tid] : heldVals) noteValue(*L, v, tid);
  heldVals.clear();
}
void dropHeldValues() { heldVals.clear(); }

bool unpromisedLoad;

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

} // namespace adbg
