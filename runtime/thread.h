// The threads of an execution.
#pragma once
#include "event.h"
#include "spin.h"

#include <ctime>
#include <pthread.h>
#include <vector>

namespace adbg {

struct VC {
  uint32_t c[kMaxThreads] = {};
  void join(const VC &o) {
    for (int i = 0; i < kMaxThreads; ++i) c[i] = std::max(c[i], o.c[i]);
  }
};

enum TState { Runnable, Blocked, Finished };
enum WaitKind { WNone, WJoin, WAll, WMutex, WCond, WFutex, WParked };

struct Loc;

struct Thread {
  int id;
  TState st = Runnable;
  bool started = false; // it has reached its first operation
  VC vc;
  VC pendAcq;          // clocks from relaxed reads, joined by an acquire fence
  int pendRelEv = -1;
  VC fenceRel;         // clock at the last release fence, zero before one
  int fenceRelEv = -1;
  Spin spin;
  char *frame = nullptr, *stackTop = nullptr; // instrumented code's stack: [frame, stackTop)
  int racy = 0;
  WaitKind wait = WNone;
  const void *waitObj = nullptr;
  uint32_t futexBits = 0; bool futexPrivate = false; // of the futex wait it is in
  bool timed = false, timedOut = false; // blocked with a deadline; woke by timing out
  int timeouts = 0;                     // timeouts in a row
  clockid_t dlClock;
  int64_t deadline;                     // ns on dlClock
  uint32_t clockEv = ~0u;               // events at its last clock_gettime
  int waitTid = -1;
  int joining = -1;                     // at the scheduling point of a join of this thread
  bool joined = false;
  pthread_t handle{};
  void *ret = nullptr;                  // for pthread_join
  void *sp = nullptr;                   // its saved stack pointer while another thread runs (see switchTo)
  int saved = 0;                        // 1 once sp is set for the first time
  // Non-temporal stores not yet performed, oldest first (ntPerform).
  struct NtStore { uintptr_t a; std::vector<uint8_t> bytes; const char *src; bool racy; };
  std::vector<NtStore> nt;
  // Units written by the thread's current or just-ended string operation
  // (strRepeat); strOpen while it runs.
  struct StrUnit { Loc *L; uintptr_t b, e; uint8_t bytes[8]; const char *src; int w; };
  std::vector<StrUnit> str;
  bool strOpen = false;
  void *(*fn)(void *) = nullptr;
  void *arg = nullptr;
  int spawnEv = -1, endEv = -1;
  uint64_t lin = 1;    // lineage: the same in every execution, unlike id
  uint32_t nspawned = 0;
  int lastInput = -1;  // last event that may have brought in other threads' values (a read, lock, join...)
  int clearedEv = -1;  // first read the promise analysis cleared, or join of a thread with one: no other
                       // thread reads what this thread writes later
  uint32_t nallocs = 0; // heap blocks allocated so far (see heapKey)
  VC dep;              // this thread's next event may depend on thread j's first dep.c[j] events, through
                       // sb and rf from writes already made. Locks and waits depend on all events
  const char *lastSrc = nullptr;
  // At the start of its current operation: choices made, own events, hash of
  // the choices. Certifications replay to there.
  uint32_t opChoice = 0, opNev = 0;
  uint64_t opHash = 0;
  bool branched = false;            // made a choice since it was last certified (see recertify)
  uint32_t certEv = 0;              // S->nevents when it was last certified
  uint64_t h = 0;      // hash of this thread's events so far
  uint32_t nev = 0;    // events so far
  uint64_t timedOutAt = 0; // hash of the values of nev at which a wait timed out
};

extern Thread *T[kMaxThreads];
extern int nthreads;
extern constinit thread_local Thread *self;

} // namespace adbg
