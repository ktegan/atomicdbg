// The verdicts of the promise analysis (pass/PromiseAnalysis.cpp).
#pragma once
#include "memory.h"

namespace adbg {

// A module's table of reads that the analysis does not cover (__adbg_analysis).
void addUnanalysed(const char *const *tab, int n);
// Why the analysis does not cover the read at src.
const char *whyUnanalysed(const char *src);
// Applies the analysis bits of the current read, after sched().
void analysedRead(int bits, const char *src);
extern bool readNoPromises; // the current read takes no promised values
// Adds a read to those executed (Shared::analysed).
void noteRead(const char *src, int bits);
// Run-time check of the analysis: a read of thread u's write wev by another
// thread, or a thread u starts, must not follow u's cleared read.
void checkAnalysis(int u, int wev, const char *src, const char *what);

} // namespace adbg
