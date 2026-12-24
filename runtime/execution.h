// How an execution starts, fails and ends.
#pragma once
#include "shared.h"
#include "thread.h"

namespace adbg {

struct Test { const char *name; void (*fn)(); };

extern bool g_active; // this process is an execution, and the test is running

// Whether an interposed function is called by a test thread. Otherwise it
// must do what the C library does.
inline bool active() { return g_active && self; }

// The same for instrumented code. A thread that adbg did not start would run
// unchecked: it ends the execution with an error.
bool checked();

// Runs the test in this process, a child of the explorer. Its output goes to outFd.
[[noreturn]] void runChild(const Test &t, int outFd);

// Ends the execution with status st (a Status) and a message. src: the
// failing operation, or null. While promises are open, a failure stops only
// the current thread. It is reported once the promises are kept.
[[noreturn]] void finish(int st, const char *src, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

// Failures found while promises are open, reported once they are kept. For a
// race, the later access is at failEvent, by thread tid at clock clk. The
// earlier one is by raceTid at clock raceClk, at event raceEv or later. A race
// stops no thread.
struct Deferred {
  int st;
  const char *src;
  std::string msg, raceWhat;
  int failEvent, raceTid;
  const char *raceSrc;
  int tid;
  uint32_t clk, raceClk;
  int raceEv;
};
extern std::vector<Deferred> deferred;
extern bool parked; // a thread stopped at a deferred failure

// Notes a failure to report once the open promises are kept. For a race,
// raceClk and raceEv are those of the earlier access.
void deferFailure(int st, const char *src, const char *msg, uint32_t raceClk = 0, int raceEv = 0);

// ADBG_REACHABLE(name) at src ran, and its condition held if `hit`.
void noteReach(const char *name, const char *src, bool hit);
// The open promises are kept: counts the ADBG_REACHABLE hits noted since, and
// reports a deferred failure.
void releaseDeferred();
// Forgets both (for a certification).
void dropDeferred();

// --ignore: the index of the spec that a failure matches, or -1.
int ignoreSpec(int st, const char *src);
void countIgnored(int spec);
extern const char *const kIgnoreNotify;

// Adds the ADBG_OBSERVE values of an execution to the test's distinct outcomes.
void addOutcome(const Outcome &a);

// Pipe on which an execution writes its pid just before it exits, so that the
// explorer can go on while the kernel tears the process down.
extern int doneFd[2];

} // namespace adbg
