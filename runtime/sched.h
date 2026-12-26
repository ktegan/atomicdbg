// Which thread runs, blocking, waking and virtual time.
#pragma once
#include "thread.h"

namespace adbg {

// ---------------------------------------------------------------- scheduling points
// What a scheduling point does with the thread's non-temporal stores. Fences,
// RMWs and synchronisation calls drain them: they land first.
enum class NtStores { Land, Stay };

// A scheduling point: called before each visible operation of the current
// thread. Steps of other threads may run here.
void sched(NtStores nt = NtStores::Land);
// The same before a step that gives the same graph before or after any step of
// the others, up to thread numbers. So it needs no choice. If the thread then
// looks at the clock, it makes the choice there: time may have passed.
void schedCommuting();
// While one exists, no other thread runs at the current thread's scheduling points.
class NoSwitch {
public:
  NoSwitch();
  ~NoSwitch();
};

extern int preemptions; // so far in this execution
extern int idleRounds;  // scheduling rounds in which every thread was spinning

// ---------------------------------------------------------------- blocking
// Blocks the current thread until wake().
void block(const Wait &w);
void wake(Thread *t);
// Blocks until woken or, if abs is set, until that time on w.clock; true on timeout.
bool blockUntil(Wait w, const timespec *abs);
// Stops the current thread for good. The others run on.
[[noreturn]] void park();
// The current thread has ended: others run on.
void leaveToOthers();
// The threads blocked in a wait of this kind on obj.
std::vector<Thread *> waiters(WaitKind k, const void *obj);
bool othersFinished(); // all threads but the first have ended

// Whether the current wait on obj returns spuriously: up to --spurious times in a row.
bool spuriousWake(const void *obj);
// An operation failed spuriously and is tried again: that is progress.
void retryMaySucceed();
// Something changed that spinning threads may be waiting for. a: address of
// the atomic write that changed it, if any. restorer: the writing thread, if
// the write only restored its earlier state.
void progress(const Thread *restorer = nullptr, uintptr_t a = 0);

// ---------------------------------------------------------------- virtual time
// Clocks show the time the run started plus vclock, the same in every
// execution. Timeouts advance vclock to their deadline.
constexpr int kClocks = 12;
extern int64_t vclock;         // ns
extern int64_t clockBase[kClocks]; // ns, when the run started; saved in checkpoints
int64_t ns(const timespec &ts);
timespec toTimespec(int64_t ns);
timespec readTime(const timespec *ts); // a plain read by the current thread
int64_t clockNow(clockid_t c); // ns
// The current thread starts to wait for the time d: the end on clock c.
timespec fromNow(clockid_t c, const timespec &d);
// clock_gettime. A thread that reads a clock again with no event in between, or
// in a spin loop, may wait for a time: the clock then moves by 1 ms, and by
// twice as much each further time, so any deadline passes soon. It stops after
// a total of 24 days, so that a loop without a deadline is still a livelock.
int64_t readClock(clockid_t c);
void initClocks();

} // namespace adbg
