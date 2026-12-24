// Which thread runs, blocking, waking and virtual time.
#pragma once
#include "thread.h"

namespace adbg {

extern int preemptions; // so far in this execution
extern int idleRounds;  // scheduling rounds in which every thread was spinning

// Picks the thread that performs the next operation and hands it the turn.
// commutes: the current thread's next step gives the same graph before or
// after any step of the others, up to thread numbers. So it needs no choice.
void pickNext(bool countSteps, bool commutes = false);
void opStart();

// Blocks the current thread until wake(). obj, tid: what it waits for.
void block(WaitKind k, const void *obj, int tid);
void wake(Thread *t);
// Blocks until woken or, if abs is set, until that time on clk; true on timeout.
bool blockUntil(WaitKind k, const void *obj, const timespec *abs, clockid_t clk);
// Whether the current wait on obj returns spuriously: up to --spurious times in a row.
bool spuriousWake(const void *obj);

// Something changed that spinning threads may be waiting for. a: address of
// the atomic write that changed it, if any. restorer: the writing thread, if
// the write only restored its earlier state.
void progress(const Thread *restorer = nullptr, uintptr_t a = 0);

// Virtual time: clocks show the time the run started plus vclock.
constexpr int kClocks = 12;
extern int64_t vclock; // ns
int64_t ns(const timespec &ts);
int64_t clockNow(clockid_t c);
void initClocks();

// A scheduling point: the current thread's next operation comes
// after any steps of other threads that the search puts here. Unless `drain` is
// false, the thread's non-temporal stores land first (fences, RMWs and
// synchronisation calls drain them). commutes: see pickNext.
void schedulingPoint(bool drain, bool commutes);

// The same, for entry points. Inlined into them, because it notes where the
// instrumented caller's frame starts: above the entry point's return address.
[[gnu::always_inline]] inline void sched(bool drain = true, bool commutes = false) {
  if (self) self->frame = (char *)__builtin_frame_address(0) + 2 * sizeof(void *);
  schedulingPoint(drain, commutes);
}

} // namespace adbg
