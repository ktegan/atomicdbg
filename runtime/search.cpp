#include "search.h"

#include "graph.h"
#include "parallel.h"
#include "snapshot.h"
#include "tables.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace adbg {

double now() {
  timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

void Counts::addReason(const char *why, uint64_t k) {
  for (Reason &r : reasons) {
    if (r.n && strcmp(r.why, why)) continue;
    if (!r.n) snprintf(r.why, sizeof r.why, "%s", why);
    r.n += k;
    return;
  }
}

void Counts::add(const Counts &o) {
  execs += o.execs, cutOff += o.cutOff, discarded += o.discarded;
  if (o.cutOff) memcpy(cutOffBy, o.cutOffBy, sizeof cutOffBy);
  certRuns += o.certRuns, certifications += o.certifications;
  for (const Reason &r : o.reasons)
    if (r.n) addReason(r.why, r.n);
}

bool Search::outOfBudget(uint64_t runs) const { return runs >= O.maxExecs || (deadline && now() > deadline); }

int lastOpenChoice(uint32_t floor) {
  int i = (int)S->nchoices - 1;
  while (i >= (int)floor && S->choices[i].idx + 1 >= S->choices[i].count) --i;
  return i >= (int)floor ? i : -1;
}

void takeNextChoice(int i) {
  S->choices[i].idx++;
  S->prefixLen = i + 1;
}

bool nextRound(Search &r) {
  if (!O.cxx || !mergeOffers()) return false;
  if (++r.rounds == kMaxRounds) {
    S->capped |= CapOffers;
    return false;
  }
  newRound();
  return true;
}

// ---------------------------------------------------------------- certifications
// The choices with which a thread wrote a promised value alone. A similar
// certification tries them first, as one success is enough.
struct Witness { uint64_t like; uint32_t n; Choice c[24]; };
static Witness witnesses[1024];

// Adds a set of early stores with which a certification succeeded. False if
// it succeeded without any, or if the set does not fit.
static bool addEarlySet(CertEntry &c, const EarlySet &a) {
  if (!a.n || a.n > kMaxEarly) return false;
  auto has = [](const EarlySet &s, const EarlyStore &x) {
    return std::any_of(s.s, s.s + s.n, [&](const EarlyStore &y) { return !memcmp(&x, &y, sizeof x); });
  };
  for (uint32_t i = 0; i < c.nsets; ++i)
    if (std::all_of(c.sets[i].s, c.sets[i].s + c.sets[i].n, [&](const EarlyStore &x) { return has(a, x); })) return true;
  if (c.nsets == kMaxEarlySets) return false;
  c.sets[c.nsets++] = a;
  return true;
}

// Searches the choices after the first S->certReq.n0 for a success, with or
// without early stores, and notes the result in e. Returns whether kCertRuns
// stopped it.
static bool searchCertification(const Test &t, bool early, CertEntry &e, Witness &wit, Counts &n) {
  const uint32_t n0 = S->certReq.n0;
  S->certEarly = early;
  S->prefixLen = n0;
  for (int runs = 0; runs < kCertRuns; ++runs) {
    runOne(t);
    ++n.certRuns;
    if (S->certOk && !early && S->nchoices - n0 <= std::size(wit.c)) {
      wit.like = S->certReq.like, wit.n = S->nchoices - n0;
      std::copy(S->choices + n0, S->choices + S->nchoices, wit.c);
    }
    if (S->certOk && !addEarlySet(e, S->early)) { e.res = CertHolds; return false; }
    int i = lastOpenChoice(n0);
    if (i < 0) return false;
    takeNextChoice(i);
  }
  return true;
}

// Decides the certification that the last execution stopped for (see
// certify.h): replays the choices before the promise's first read, then
// searches the writing thread's own choices. The next run is then the stopped
// execution again. The states it recorded do not count as explored. It may have
// stopped before the end of its prefix: another worker, or a full table, may
// have had the result.
static void certify(const Test &t, Counts &n) {
  const CertReq q = S->certReq;
  const uint32_t prefix = std::max(S->prefixLen, S->nchoices);
  static Choice saved[kMaxChoices];
  std::copy(S->choices + q.n0, S->choices + prefix, saved);
  S->checkedTo = std::max(S->checkedTo, S->checkedAt);
  // Runs for a certification add nothing to these.
  const Mode mode = S->mode;
  const uint16_t capped = S->capped;
  const bool boundHit = S->boundHit, nondeterministic = S->nondeterministic;
  const uint64_t hbChecks = S->hbChecks;

  CertEntry e{q.key, CertFails, 0, {}};
  bool tooMany = false;
  S->mode = Mode::Certify;
  S->earlySkipped = false;
  ++n.certifications;
  Witness &wit = witnesses[q.like % std::size(witnesses)];
  if (wit.like == q.like) {
    std::copy(wit.c, wit.c + wit.n, S->choices + q.n0);
    S->prefixLen = q.n0 + wit.n;
    S->certEarly = false;
    runOne(t);
    ++n.certRuns;
    if (S->certOk) e.res = CertHolds;
  }
  // First without early stores. If that fails, with them: every set that
  // works, or no condition if there are too many.
  if (e.res == CertFails) {
    tooMany = searchCertification(t, false, e, wit, n);
    if (e.res == CertFails && S->earlySkipped) tooMany = searchCertification(t, true, e, wit, n);
  }
  if (e.res == CertFails && e.nsets) e.res = tooMany ? CertHolds : CertHoldsIfEarly;
  // Without the older results, replays ask for them again, in order from the start.
  if (!addCert(e)) dropSnapshots(0);

  S->mode = mode;
  S->capped = capped | (tooMany && e.res == CertFails ? CapCert : 0);
  S->boundHit = boundHit;
  S->nondeterministic = nondeterministic;
  S->hbChecks = hbChecks;
  std::copy(saved, saved + (prefix - q.n0), S->choices + q.n0);
  S->prefixLen = prefix;
}

// ---------------------------------------------------------------- the search
bool runChoices(const Test &t, Counts &n) {
  while (runOne(t), S->status == StCert) certify(t, n);
  S->checkedTo = 0;
  bool counts = S->status != StDiscarded;
  if (counts || S->ignoredDrop)
    for (size_t k = 0; k < O.ignore.size(); ++k) S->ignored[k] += S->ignoredNow >> k & 1;
  if (counts) ++n.execs;
  else {
    ++n.discarded;
    if (O.stats) n.addReason(S->msg);
  }
  if (S->status == StBound) {
    ++n.cutOff;
    snprintf(n.cutOffBy, sizeof n.cutOffBy, "%s", S->msg);
  }
  return !counts || S->status == StOk || S->status == StBound;
}

static void sample(const Test &t, Search &r) {
  do {
    S->prefixLen = 0;
    S->seed = O.seed * 1000003 + r.n.runs();
    if (!runChoices(t, r.n)) { r.failed = true; return; }
    if (O.cxx) mergeOffers();
  } while (r.n.execs < O.randomRuns && !r.outOfBudget(r.n.runs()));
}

static void searchAlone(const Test &t, Search &r) {
  for (S->prefixLen = 0;;) {
    if (!runChoices(t, r.n)) { r.failed = true; return; }
    if (int i = lastOpenChoice(); i >= 0) takeNextChoice(i);
    else if (nextRound(r)) S->prefixLen = 0;
    else { r.complete = true; return; }
    if (r.outOfBudget(r.n.runs())) return;
  }
}

void search(const Test &t, Search &r) {
  if (!r.resumed) {
    newSearch();
    S->boundHit = false;
    S->bound = r.bound;
    S->mode = O.randomRuns ? Mode::Sample : Mode::Search;
    r.rounds = 0;
    r.complete = false;
  }
  if (O.randomRuns) sample(t, r);
  else if (O.jobs > 1 || !O.checkpoint.empty()) searchParallel(t, r);
  else searchAlone(t, r);
}

} // namespace adbg
