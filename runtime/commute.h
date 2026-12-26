// Sleep sets (P. Godefroid, "Partial-Order Methods for the Verification of
// Concurrent Systems", 1996). If a thread's step was explored first from some
// state, and other threads then take steps that commute with it, it need not
// run after them: that gives execution graphs already explored. If one of them
// wrote what the step reads, the step must only read the new writes. While
// promises are open no thread sleeps, as their certification sees all steps.
//
// A step is what a thread does from one scheduling point to the next. Steps
// commute if both orders give the same graphs.
#pragma once
#include "sched.h"

namespace adbg {

enum StepKind : uint8_t { StepAlone, StepRead, StepWrite, StepRmw };

// The current operation is only an atomic access of the n bytes at a, or
// commutes with all others (StepAlone), such as a fence.
void stepIs(StepKind k, uintptr_t a = 0, uint64_t n = 0);
// The current read may take a promise. What promises it may take depends on the other threads' steps.
void stepMayReadPromise();
// The current step also allocates or frees memory.
void stepAllocates();
void stepFrees();
// The current step may not commute with any other.
void stepIsOther();
// The current operation ends. Without a stepIs it commutes with no other.
void stepOperationEnds();
void stepOperationBegins();

// Whether the search that starts now can use sleep sets. It must explore each
// state's successors before it leaves the state: then sleeping is sound
// together with seenState. Several workers do not do so.
bool mayUseSleepSets();
// The current step ends.
void stepEnds();
// Whether thread tid's next step was explored before: it is asleep.
bool asleep(int tid);
// Choice i picked alternative idx of n, which is thread tid's step.
// earlier: the threads of the alternatives before it, or -1 for those that may not sleep.
void stepBegins(uint32_t i, uint32_t n, uint32_t idx, int tid, const int *earlier);

// Whether the current operation reading write w was explored before.
bool readExplored(int w);

} // namespace adbg
