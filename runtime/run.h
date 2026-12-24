// Running one execution: the explorer's side.
#pragma once
#include "execution.h"

namespace adbg {

// Called once by main, before any run.
void initRuns(void *mainFrame);
// For a --jobs worker: its runs report to it, not to the explorer.
void initWorkerRuns();
// The address below which the test's stack lies.
const void *runStack();

// Runs one execution of t in a child process. It replays the first
// S->prefixLen choices. Leaves its result in S.
void runOne(const Test &t);
// What the last execution printed.
std::string runOutput();
void setRunOutput(const char *text, size_t n);

// Called by an execution whose result is in S, just before it exits: the
// explorer goes on while the kernel tears the process down.
void reportEnd();

} // namespace adbg
