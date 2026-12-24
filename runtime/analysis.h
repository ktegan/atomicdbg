// What the pass found out about each module: the functions it defines, and the
// promise analysis.
//
// The verdicts of the promise analysis (pass/PromiseAnalysis.cpp) on each
// atomic read (ReadBits). Either no later write may depend on the read, or
// the analysis does not cover it. They hold only for a whole program in one
// instrumented module.
#pragma once
#include "memory.h"

namespace adbg {

// A module's functions, but for its static ones.
void addFunctions(void *const *tab, int n);
// Whether f is one of them. If not, the runtime does not see what it does.
bool isInstrumented(void *f);

// A module's table of reads that the analysis does not cover: n pairs of a
// source place and the reason.
void addUnanalysed(const char *const *tab, int n);
// Why the analysis does not cover the read at src.
const char *whyUnanalysed(const char *src);
// The current thread is about to read at src, with this verdict. Returns
// whether the read may take a promised value.
bool mayTakePromise(int verdict, const char *src);
// Run-time check of the analysis: a read of thread u's write wev by another
// thread, or a thread u starts, must not follow u's cleared read. what: the
// contradiction, for the message.
void checkAnalysis(int u, int wev, const char *src, const char *what);

} // namespace adbg
