// An execution: a forked child that runs the test once. This is how it
// starts, fails and ends.
//
// Threads are real pthreads, but only one runs at a time, all on one kernel
// thread (see switchTo). The runtime picks which thread performs the next
// atomic operation, and which write each atomic load reads from. It records
// every choice, so that the explorer can enumerate the alternatives. All state
// of an execution is in this process: globals here are per execution.
#pragma once
#include "shared.h"
#include "thread.h"

namespace adbg {

struct Test { const char *name; void (*fn)(); };
std::vector<Test> &tests(); // all ADBG_TESTs of the program

extern bool g_active; // this process is an execution, and the test is running

// Whether an interposed function is called by a test thread. Otherwise it
// must do what the C library does.
inline bool active() { return g_active && self; }
// The same for instrumented code. A thread that adbg did not start would run
// unchecked: it ends the execution with an error.
bool checked();

// Every entry point starts with one of these. If the runtime handles the call
// they return true and note where the instrumented caller's stack starts:
// above the entry point's return address. So they must be inlined into it.
[[gnu::always_inline]] inline void noteCaller() { self->frame = (char *)__builtin_frame_address(0) + 2 * sizeof(void *); }
[[gnu::always_inline]] inline bool interposed() {
  if (!active()) return false;
  noteCaller();
  return true;
}
[[gnu::always_inline]] inline bool instrumented() {
  if (!checked()) return false;
  noteCaller();
  return true;
}

// Runs the test in this process, a child of the explorer. Its output goes to outFd.
[[noreturn]] void runChild(const Test &t, int outFd);

// ---------------------------------------------------------------- ends
// Ends the execution with a result. The functions below are for the usual ones.
[[noreturn]] void end(Status st, const char *msg, const char *src = nullptr);
// The execution does not count. why: also the name of the reason in --stats.
[[noreturn]] void discard(const char *why);
// A limit stops the execution.
[[noreturn]] void cutOff(Cap limit, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

// The test fails, or needs something not supported (StError). src: the failing
// operation, or null. While promises are open this only stops the current
// thread: the failure is reported once they are kept.
[[noreturn]] void fail(Status st, const char *src, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

// The earlier access of a data race, made by thread tid at its clock clk, at
// event ev or later.
struct RaceWith { int tid = -1; uint32_t clk = 0; int ev = 0; const char *src = nullptr; const char *what = ""; };
// The current thread's access at src, event ev, races. Returns if promises are
// open: the race counts once they are kept, and the thread goes on.
void failRace(const char *src, int ev, const RaceWith &with, const char *msg);
// --ignore: whether such a race is ignored. The thread then goes on.
bool raceIgnored(const char *src, const char *earlier);
extern const char *const kIgnoreNotify; // the spec for libstdc++'s lost wakeup

// ---------------------------------------------------------------- while promises are open
// A failure found by thread tid at its clock clk. with: for a race.
struct Failure {
  Status st;
  const char *src;
  std::string msg;
  int ev;
  RaceWith with;
  int tid;
  uint32_t clk;
};
// ADBG_REACHABLE(name) at src ran, and its condition held if `hit`. A hit
// counts once the open promises are kept.
void reached(const char *name, const char *src, bool hit);
// The open promises are kept: counts the hits, and reports a deferred failure.
void reportDeferred();
void dropDeferred(); // for a certification
bool threadStopped(); // some thread stopped at a deferred failure
uint64_t deferredHash(uint64_t h);
// The next two: since event `after`, thread tid also knows the clock `known`.
// Whether an access of tid since then has a deferred race with a later access
// that `known` covers.
bool racedWithKnown(int tid, int after, const VC &known);
// Drops the deferred races of tid's accesses since then with earlier accesses
// that `known` covers. Those now happen before them.
void dropKnownRaces(int tid, int after, const VC &known);

} // namespace adbg
