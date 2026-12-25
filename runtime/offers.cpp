#include "offers.h"

#include "certify.h"
#include "tables.h"

#include <algorithm>

namespace adbg {

// Values written while promises are open.
struct Held { Loc *L; uint64_t v; int tid; };
static std::vector<Held> heldVals;

static bool takesPromises(const Loc &L) { return L.size <= (int)kMaxPromisedBytes; }

void noteValue(Loc &L, uint64_t v, int tid) {
  if (!O.cxx || runningAlone() || !takesPromises(L)) return;
  if (promisesOpen()) heldVals.push_back({&L, v, tid});
  else if (!(offeredBy(L.addr, L.size, v) >> tid & 1)) addOffer(L.addr, L.size, v, 1u << tid);
}

void releaseHeldValues() {
  for (auto &[L, v, tid] : heldVals) noteValue(*L, v, tid);
  heldVals.clear();
}
void dropHeldValues() { heldVals.clear(); }

void noteUnpromised(const Loc &L, bool partial) {
  // A thread that has read nothing can write before the read instead.
  if (!O.cxx || runningAlone() || self->lastInput < 0) return;
  partial |= !takesPromises(L);
  for (const ReadRec &r : L.reads)
    if ((partial || r.mixed) && self->vc.c[r.tid] < r.clk) S->capped |= CapUnpromised;
}

std::vector<uint64_t> offeredVals(const Loc &L, bool mayTake, const std::vector<uint64_t> &known) {
  std::vector<uint64_t> r;
  if (!O.cxx || runningAlone() || !takesPromises(L)) return r;
  uint32_t started = 0, later = 0; // threads that may still write, by whether they exist
  for (int u = 0; u < kMaxThreads; ++u)
    if (mayWrite(u, self->id, self->clock())) (u < nthreads ? started : later) |= 1u << u;
  // S->spawners may not know yet who starts a thread, so all later ones ask.
  noteAsked(L.addr, L.size, started | (nthreads < kMaxThreads ? ~0u << nthreads : 0));
  const OfferSet *f = offersFor(L.addr, L.size);
  if (!mayTake) {
    if (f) S->capped |= CapStale;
    return r;
  }
  for (uint32_t i = 0; f && i < f->n; ++i)
    if (f->tids[i] & (started | later) && promisable(f->vals[i], L.size) && std::find(known.begin(), known.end(), f->vals[i]) == known.end())
      r.push_back(f->vals[i]);
  return r;
}

} // namespace adbg
