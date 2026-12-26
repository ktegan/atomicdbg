#include "explore.h"

#include "checkpoint.h"
#include "report.h"
#include "search.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace adbg {

// Chooses the next bound to search with --time, and its deadline. Bound 0 may
// take all the time. The others up to kFirstBounds end at half of the time:
// they come early as failures with few preemptions are easy to read. Then no
// bound, which may end sooner than the next one. If that takes too long, the
// higher bounds. Returns false if the time is over.
static bool nextBound(Search &r) {
  constexpr int kFirstBounds = 2;
  if (r.n.runs() >= O.maxExecs || now() >= r.end) return false;
  if (!r.triedUnbounded && (!r.boundComplete || r.bound == kFirstBounds)) {
    r.triedUnbounded = true;
    r.deadline = r.boundComplete ? (now() + r.end) / 2 : r.end;
    r.bound = -1;
    r.cappedBefore = S->capped;
    return true;
  }
  if (!r.boundComplete && r.bound >= 0) return false;
  if (r.bound < 0) S->capped = r.cappedBefore;
  r.bound = r.doneBound + 1;
  r.deadline = r.triedUnbounded ? r.end : r.end - O.timeSec / 2.0;
  return true;
}

// Searches with bound O.bound, or with --time with those of nextBound.
static void searchBounds(const Test &t, Search &r) {
  const bool rising = O.timeSec > 0 && !O.randomRuns;
  r.bound = rising ? 0 : O.bound;
  if (O.timeSec > 0) r.end = r.deadline = now() + O.timeSec;
  if (!O.checkpoint.empty()) openCheckpoint(t, r);
  do {
    search(t, r);
    if (r.failed) return;
    if (!r.boundComplete) continue;
    r.doneBound = r.bound;
    r.cutByBound = S->boundHit && r.bound >= 0;
    if (!r.cutByBound) return;
  } while (rising && nextBound(r));
}

static void setResult(Status st, const char *src = nullptr) {
  S->status = st;
  S->failSrc = src;
  S->nevents = 0;
}

// Fails a passed test if one of its ADBG_REACHABLE conditions never held.
static bool allReached(const TestResult &r) {
  if (S->reachFull) {
    setResult(StError);
    snprintf(S->msg, sizeof S->msg, "more than %d ADBG_REACHABLE conditions", kMaxReach);
    return false;
  }
  for (const Reach *x = S->reach; x < S->reach + S->nreach; ++x) {
    if (x->hit) continue;
    setResult(StAssert, x->src);
    snprintf(S->msg, sizeof S->msg, "ADBG_REACHABLE(\"%s\") was never true in %lu executions%s", x->name,
             (unsigned long)r.search.n.execs, r.exhaustive ? "" : " (the search was not exhaustive)");
    return false;
  }
  return true;
}

// What cut off some part of the search.
static std::vector<Limit> limitsHit(const Search &s) {
  std::vector<Limit> l;
  auto add = [&](bool hit, const char *kind, const std::string &what) { if (hit) l.push_back({kind, what}); };
  auto n = [](long v) { return std::to_string(v); };
  add(s.cutByBound || (O.randomRuns && O.bound >= 0), "bound", n(O.randomRuns ? O.bound : s.doneBound) + " preemptions");
  add(S->capped & CapSteps, "max-steps", n(O.maxSteps) + " operations per execution (--max-steps)");
  add(S->capped & CapEvents, "events", n(kMaxEvents) + " events per execution");
  add(S->capped & CapChoices, "choices", n(kMaxChoices) + " choices per execution");
  add(S->capped & CapStale, "stale-repeat", n(O.staleRepeat) + " stale reads in a row (--stale-repeat)");
  add(S->capped & CapSpurious, "spurious", n(O.spurious) + " spurious CAS failures or wakeups in a row (--spurious)");
  add(S->capped & CapSpin, "spin", n(kMaxContinued) + " continued spin loop iterations");
  add(S->capped & CapOffers, "offers", n(kMaxOfferVals) + " values per location and " +
      n(kMaxRounds) + " rounds for later writes (--model " + O.model + ")");
  add(S->capped & CapPromise, "promise-events", n(O.promiseEvents) + " events with a later write's value unwritten (--promise-events)");
  add(S->capped & CapCert, "certification", n(kCertRuns) + " executions per certification (--model " + O.model + ")");
  add(S->capped & CapUnpromised, "unpromised",
      "some loads that never read later writes (of atomics over 16 bytes or of mixed sizes)");
  add(S->capped & CapUnconfirmed, "unconfirmed", "executions that crashed or timed out before a later write's value was written");
  add(S->capped & CapWide, "wide-values", n(kMaxWide) + " values of 9 to 16 bytes that a load may read before they are written");
  add(S->capped & CapReuse, "heap-reuse", O.noReuse ? "allocations that get no freed memory (--no-reuse)" : "the choice of freed memory for allocations");
  add(S->capped & CapMixed, "mixed-size", "loads of mixed sizes that read only the newest value");
  add(S->capped & CapUnseen, "unseen-call", "what the " + std::string(S->unseen) + " does to shared memory (not modelled)");
  return l;
}

// How far the search went, in words.
static std::string extent(const TestResult &r) {
  const Search &s = r.search;
  const std::string stop = s.n.runs() >= O.maxExecs ? "--max-execs" : "--time";
  if (O.randomRuns)
    return "random sample" + (O.bound >= 0 ? " up to " + std::to_string(O.bound) + " preemptions" : "") +
           (s.n.execs < O.randomRuns ? ", stopped by " + stop : "");
  if (r.exhaustive) return "exhaustive";
  std::string how;
  if (r.complete)
    for (const Limit &l : r.limits) how += (how.empty() ? "exhaustive up to " : ", ") + l.what;
  else if (stop == "--time") how = "--time ran out, not exhaustive";
  else how = "stopped at --max-execs, not exhaustive; " + std::to_string(s.n.discarded) + " other runs discarded as already explored or invalid";
  if (s.deadline && s.doneBound >= 0 && s.cutByBound) how += "; " + (stop == "--time" ? "--time ran out" : "stopped by " + stop) + " at " + std::to_string(s.doneBound + 1);
  return how;
}

// --coverage: the source places of the atomic operations that ran.
static void writeCoverage() {
  if (O.coverage.empty()) return;
  FILE *f = fopen(O.coverage.c_str(), "a");
  if (!f) outputFailed(O.coverage);
  for (const char *c : S->covered)
    if (c) fprintf(f, "%s\n", c);
  fclose(f);
}

bool checkTest(const Test &t) {
  memset(static_cast<TestOut *>(S), 0, sizeof(TestOut));
  Search s;
  searchBounds(t, s);
  TestResult r{.test = t.name, .search = s, .limits = {}, .how = {}, .output = {}};
  if (s.failed) r.output = runOutput();
  else {
    r.complete = s.doneBound != Search::kNone;
    r.exhaustive = r.complete && !s.cutByBound && !S->capped && !s.n.cutOff;
    // Every execution was cut off, or there was none.
    if (s.n.cutOff == s.n.execs) setResult(StCutOff);
    else if (allReached(r)) {
      setResult(StOk);
      S->msg[0] = 0;
      r.limits = limitsHit(s);
      r.how = extent(r);
    }
  }
  if ((errno = S->graphsError)) outputFailed(O.graphs);
  printResult(r);
  writeJson(r);
  writeResults(r);
  writeCoverage();
  return S->status == StOk;
}

} // namespace adbg
