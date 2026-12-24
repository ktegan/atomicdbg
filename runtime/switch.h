// Switching between the test's threads.
//
// pthread_create gives each test thread its stack and its thread-local
// storage. On x86-64 the first thread's kernel thread then runs them all: a
// switch changes the stack pointer and the FS register, which points to the
// thread-local storage. The new kernel threads stop at once and never run
// again. Elsewhere each thread keeps its kernel thread and waits for its turn.
#pragma once
#include "thread.h"

namespace adbg {

// Whether one kernel thread runs all test threads. If not, there are no snapshots.
#ifdef __x86_64__
extern const bool oneKernelThread;
#else
constexpr bool oneKernelThread = false;
#endif

// Continues thread `next`; returns when another thread switches back.
void switchTo(Thread *next);
// The thread that runs. `self`, except in a signal handler, which any kernel
// thread may run.
Thread *running();
void firstTurn(); // of the first thread
// A new thread waits here to be switched to for the first time.
void waitFirstTurn();
// Its creator waits here until it can be switched to.
void waitUntilReady(Thread *t);

} // namespace adbg
