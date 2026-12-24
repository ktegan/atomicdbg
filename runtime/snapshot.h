// Switches between threads, makes choices, and leaves stopped copies of the
// execution from which later runs start.
#pragma once
#include "shared.h"
#include "thread.h"

#include <atomic>
#include <random>

namespace adbg {

// Chooses one of n alternatives: the recorded one while replaying, else the
// first, or a random one with --random. kind: a ChoiceKind.
uint32_t choose(uint32_t n, uint8_t kind);
extern uint64_t choiceHash; // of all choices so far
extern std::mt19937_64 rng; // for --random

// Whether one kernel thread runs all test threads. If not, there are no snapshots.
#ifdef __x86_64__
extern const bool oneKernelThread;
#else
constexpr bool oneKernelThread = false;
#endif

// Continues thread `next`; returns when another thread switches back.
void switchTo(Thread *next);
// A new thread waits here to be switched to for the first time.
void waitFirstTurn();
extern std::atomic<int> g_turn; // the running thread's id, if each has its kernel thread

// System calls without the runtime's interposed syscall(), and futex flags
// shared with the explorer.
long rawCall(long nr, long a = 0, long b = 0, long c = 0, long d = 0);
void waitWhile(int *f, int v);
void setFlag(int *f, int v);
// Ends this process when the explorer ends, or now if it has.
void endWithExplorer();

} // namespace adbg
