#include "commute.h"

#include "certify.h"
#include "execution.h"
#include "memory.h"
#include "promise.h"

#include <algorithm>

namespace adbg {

// What a step does: the address and size of the one location it accesses, and flags. 0: not known.
using Step = uint64_t;
constexpr int kSizeAt = 48;
constexpr Step kKnown = 1ull << 63, kOther = 1ull << 62, kRead = 1ull << 59, kWrite = 1ull << 58, kRmw = 1ull << 57, kAlloc = 1ull << 56, kFree = 1ull << 55,
               kPromise = 1ull << 54, kPlace = kPromise - 1, kAddress = (1ull << kSizeAt) - 1, kMaxSize = kPlace >> kSizeAt;

static Step both(Step a, Step b) {
  Step x = a & kPlace, y = b & kPlace;
  return x && y && x != y ? kKnown | kOther : a | b;
}

static bool overlap(Step a, Step b) {
  auto begin = [](Step s) { return s & kAddress; };
  auto end = [](Step s) { return (s & kAddress) + ((s & kPlace) >> kSizeAt); };
  return begin(a) < end(b) && begin(b) < end(a);
}

static Step step;         // the current one, so far
static Step *record;      // where the explorer keeps it, or null
static bool known = true; // stepIs was called in this operation
static int explored = 0;  // readExplored: the writes with a lower id

// A thread whose next step was explored in an earlier state.
struct Sleeper {
  Step step = 0; // 0: none
  int writes = 0; // W.size() in that state
  bool awake = false; // it must run again, but only to read later writes or promises
};
static Sleeper sleepers[kMaxThreads];

// With a preemption bound the order of steps matters.
bool mayUseSleepSets() { return S->mode == Mode::Search && S->bound < 0 && O.jobs == 1 && O.ignore.empty(); }

// A certification replays the choices of the search before threads run alone.
static bool enabled() { return S->sleepSets && (S->mode == Mode::Search || (S->mode == Mode::Certify && !runningAlone())); }

static void add(Step s) {
  step = both(step, s | kKnown);
  if (record) *record = both(*record, s | kKnown);
}

void stepIs(StepKind k, uintptr_t a, uint64_t n) {
  known = true;
  constexpr Step flags[] = {0, kRead, kWrite, kRmw};
  add(a > kAddress || n > kMaxSize ? kOther : flags[k] | n << kSizeAt | a);
}

void stepMayReadPromise() { add(kPromise); }
void stepAllocates() { add(kAlloc); }
void stepFrees() { add(kFree); }
void stepIsOther() { add(kOther); }

void stepOperationEnds() {
  if (!known) stepIsOther();
  known = true;
}
void stepOperationBegins() { known = false; }

// Thread x's step was explored, then step s of another ran.
static void after(Sleeper &x, Step s) {
  // An allocation may get the memory of a free before it.
  if (s & kOther || (s & kAlloc && x.step & kFree) || (s & kFree && x.step & kAlloc)) x = {};
  if (!x.step || !overlap(s, x.step)) return;
  if ((s & kPlace) != (x.step & kPlace)) { // two sizes
    x = {};
    return;
  }
  if (s & (kWrite | kRmw) && x.step & (kRead | kRmw)) x.awake = true;
  // Two stores commute, as each may go anywhere in modification order. A read
  // may be stale if it comes after a write, but only so often (--stale-repeat).
  else if (s & (kRead | kRmw) && x.step & (kWrite | kRmw)) x = {};
}

void stepEnds() {
  explored = 0;
  if (!enabled()) return;
  if (promisesOpen()) std::fill(sleepers, sleepers + nthreads, Sleeper{});
  else
    for (int i = 0; i < nthreads; ++i) after(sleepers[i], step);
}

bool asleep(int tid) { return enabled() && sleepers[tid].step && !sleepers[tid].awake; }

void stepBegins(uint32_t i, uint32_t n, uint32_t idx, int tid, const int *earlier) {
  step = 0, record = nullptr;
  if (!enabled()) return;
  explored = sleepers[tid].step ? sleepers[tid].writes : 0;
  sleepers[tid] = {};
  if (n < 2) return;
  uint64_t *steps = S->explored[i];
  if (i >= S->prefixLen) std::fill(steps, steps + n, 0);
  for (uint32_t k = 0; k < idx && !promisesOpen(); ++k)
    if (earlier[k] >= 0 && steps[k] && !(steps[k] & kOther)) sleepers[earlier[k]] = {steps[k], (int)W.size(), (steps[k] & kPromise) != 0};
  if (S->mode == Mode::Search) record = &steps[idx];
}

bool readExplored(int w) { return explored && enabled() && (w < explored || W[w].tid < 0); }

} // namespace adbg
