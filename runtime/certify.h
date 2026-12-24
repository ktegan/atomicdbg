// --model c++: no out-of-thin-air values. The thread that keeps a promise must
// be able to write the value when it runs alone.
#pragma once
#include "promise.h"

namespace adbg {

// Certifies a new promise for every thread that could keep it.
void certifyNew(Promise &p);
// Certifies p for thread u.
void certifyFor(Promise &p, int u);
// Certifies the open promises again before the current thread's next step.
void recertify();
// Whether thread k may keep p, by its certifications so far.
bool mayKeep(const Promise &p, int k);
// The current thread made write id: it may be an early store that promises need.
void madeEarly(const Loc &L, int id);

extern int soloMask;   // while threads run alone to certify a promise: mask of those that may run, else 0
extern int soloWrites; // W.size() when they started to
[[noreturn]] void startSolo();

} // namespace adbg
