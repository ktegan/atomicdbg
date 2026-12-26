// The threads of an execution.
#pragma once
#include "event.h"
#include "spin.h"

#include <ctime>
#include <pthread.h>
#include <vector>

namespace adbg {

// A vector clock: for each thread, how much of it is known.
struct VC {
  uint32_t c[kMaxThreads] = {};
  void join(const VC &o) {
    for (int i = 0; i < kMaxThreads; ++i) c[i] = std::max(c[i], o.c[i]);
  }
};

enum TState { Runnable, Blocked, Finished };
enum WaitKind {
  WNone,
  WJoin,   // for the end of thread Wait::tid
  WAll,    // for the end of all other threads
  WLock,   // for a mutex, rwlock, semaphore or one-time initialization
  WCond, WFutex,
  WSleep,
  WParked, // for good: at a failure, or while another thread is certified
};

// What a blocked thread waits for.
struct Wait {
  WaitKind kind = WNone;
  const void *obj = nullptr;   // of WLock and WCond
  const char *what = ""; // WLock: what kind of object it is
  const void *mutex = nullptr; // of a condition variable's waiter
  int tid = -1;
  // The time on `clock` at which it gives up, in ns, if `timed`.
  bool timed = false;
  clockid_t clock = 0;
  int64_t deadline = 0;
};

// A futex that a thread is queued on.
struct FutexWait {
  int *addr;
  int val; // the value it expects there
  uint32_t bits;
  bool priv;
  bool woken = false;
};

struct Loc;

struct Thread {
  int id;
  uint64_t lin = 1;    // lineage: the same in every execution, unlike id
  uint32_t nspawned = 0;
  const char *lastSrc = nullptr; // of its last event
  char *frame = nullptr, *stackTop = nullptr; // instrumented code's stack: [frame, stackTop)

  // Scheduling.
  TState st = Runnable;
  bool noChoice = false;  // its current step went on at an operation that commutes (schedCommuting)
  bool started = false;   // it has reached its first operation
  Wait wait;              // if Blocked
  std::vector<FutexWait> futexes; // several for futex_waitv
  bool timedOut = false;  // its last wait ended by timing out
  int timeouts = 0;       // timeouts in a row
  Spin spin;
  int joining = -1;       // at the scheduling point of a join of this thread
  bool joined = false, detached = false;
  int spawnEv = -1, endEv = -1;

  // Happens-before.
  VC vc;
  VC pendAcq;             // clocks from relaxed reads, joined by an acquire fence
  int pendRelEv = -1;     // the release that the last of those reads saw, for the trace
  VC fenceRel;            // clock at the last release fence, zero before one
  int fenceRelEv = -1;
  uint32_t clock() const { return vc.c[id]; }
  // Called after each release: what the thread does next does not happen
  // before what synchronizes with that release.
  void tick() { ++vc.c[id]; }

  // Notes in spin.now what the test's code keeps for this thread, the current
  // one, before a read or wait that may be part of a spin loop.
  void observe();
  // The plain memory it wrote last, but for its own stack: a sum of the hashes
  // of address and value of each byte. So it depends on what the memory holds
  // now, not on how often it was written.
  uint64_t written = 0;

  // Its own events.
  uint32_t nev = 0;
  uint64_t h = 0;           // hash of them (graph.cpp)
  // Hash of what the runtime told it that its events do not show: that a wait
  // timed out, and what time it is.
  uint64_t told = 0;
  void tell(uint64_t what) { told = mix(told, mix(nev, what)); }
  // Its last look at a clock (see readClock).
  struct ClockRead {
    uint32_t nevents = ~0u; // S->nevents then
    int64_t step = 0;       // how far the clock moved for it
    int64_t time = 0;
  } lastClock;
  uint32_t nallocs = 0;     // heap blocks allocated so far (see heapKey)

  // --model c++.
  // The next event may depend on thread j's events with an index below
  // dep.c[j], through sb and rf from writes already made.
  VC dep;
  int lastInput = -1; // last event that may have brought in other threads' values (a read, lock, join...)
  // The first read that the promise analysis cleared, or join of a thread with
  // one. No other thread reads what this thread writes after it.
  int clearedEv = -1;
  // The start of an operation. Certifications replay to there.
  struct Point { uint32_t nch = 0, nev = 0; uint64_t h = 0; } op; // choices made, own events, hash of the choices
  bool branched = false; // made a choice since it was last certified (see recertify)
  uint32_t certEv = 0;   // S->nevents when it was last certified

  // Non-temporal stores not yet performed, oldest first (ntPerform).
  struct NtStore { uintptr_t a; std::vector<uint8_t> bytes; const char *src; bool racy; };
  std::vector<NtStore> nt;
  int racyDepth = 0; // adbg::RacyScopes entered
  // Units written by the thread's current or just-ended string operation
  // (strRepeat); strOpen while it runs.
  struct StrUnit { Loc *L; uint8_t bytes[8]; const char *src; int w; };
  std::vector<StrUnit> str;
  bool strOpen = false;

  // The pthread behind it.
  pthread_t handle{};
  void *(*fn)(void *) = nullptr;
  void *arg = nullptr;
  void *ret = nullptr;  // for pthread_join
  void *sp = nullptr;   // its saved stack pointer while another thread runs (see switchTo)
  int saved = 0;        // 1 once sp is set for the first time
};

extern Thread *T[kMaxThreads]; // by id
extern int nthreads;           // so far
extern constinit thread_local Thread *self; // the current thread; null outside a test's threads

} // namespace adbg
