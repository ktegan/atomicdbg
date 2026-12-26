// The depth-first search over the choices of a test's executions.
//
// The choices of the last execution are in S->choices. The next one replays
// the first S->prefixLen of them and then takes the first alternative at every
// choice. When no choice has an alternative left, the search is done.
#pragma once
#include "run.h"

namespace adbg {

// How many runs there were, and what became of them.
struct Counts {
  uint64_t execs = 0;     // executions that count
  uint64_t cutOff = 0;    // of those: ended by a limit
  char cutOffBy[80] = {}; // the limit that ended the last of them
  uint64_t discarded = 0; // runs that do not count
  uint64_t certRuns = 0, certifications = 0;
  // --stats: discarded runs by reason.
  struct Reason { char why[sizeof S->msg] = {}; uint64_t n = 0; } reasons[32];

  uint64_t runs() const { return execs + discarded; }
  void addReason(const char *why, uint64_t n = 1);
  void add(const Counts &o);
};

// The search of one test: with a preemption bound, or with --time with several. Trivially copyable, for checkpoints.
struct Search {
  static constexpr int kNone = -2;
  Counts n;
  double end = 0;        // --time: when to stop, or 0
  double deadline = 0;   // when to stop the search with the current bound, or 0
  int bound = -1;        // being searched; -1: none
  int doneBound = kNone; // the largest bound searched completely
  bool cutByBound = false; // that bound cut off some schedule
  bool triedUnbounded = false; // --time: the search without a bound began
  uint32_t cappedBefore = 0;   // S->capped before it
  int rounds = 0;        // --model c++: rounds of the current bound
  uint64_t execsBefore = 0, cutOffBefore = 0; // those of the smaller bounds
  bool boundComplete = false; // the current bound is searched
  bool failed = false;   // the last execution failed; its result is in S
  bool resumed = false;  // from a checkpoint, and not gone on yet

  // Whether --max-execs or --time ends it, after so many runs.
  bool outOfBudget(uint64_t runs) const;
};

double now(); // s

// ---------------------------------------------------------------- the search loop, shared with --jobs
// Runs the execution that S->choices and S->prefixLen select, and counts it.
// First runs any certifications it needs. Returns false if the test failed.
// Allocates nothing on the heap: children inherit the explorer's heap, and
// addresses identify locations across executions.
bool runChoices(const Test &t, Counts &n);
// The last choice, from the floor'th on, that has an alternative left, or -1.
int lastOpenChoice(uint32_t floor = 0);
// Makes the next run take the next alternative there.
void takeNextChoice(int i);
// If the executions found new units of racy accesses (RacyWord), makes the
// search of this bound start again.
bool startAgain(Search &r);
// All choices are explored. --model c++: whether to search again, because this
// round found values that some read could take.
bool nextRound(Search &r);

// ---------------------------------------------------------------- a whole search
// Searches with bound r.bound, or samples with --random.
void search(const Test &t, Search &r);

constexpr int kCertRuns = 64; // executions one certification may try
constexpr int kMaxRounds = 8;

} // namespace adbg
