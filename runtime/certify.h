// --model c++: no out-of-thin-air values, as in the promising semantics. The
// thread that keeps a promise must be able to write the value when it runs
// alone from the promise's first read, with the threads it starts.
//
// An execution that needs to know this stops (StCert). The explorer runs
// other executions (Mode::Certify) that replay it up to there and then run
// only that thread. They find out, and the first execution runs again. See
// certify in explore.cpp.
#pragma once
#include "promise.h"

namespace adbg {

// ---------------------------------------------------------------- what a normal execution asks
// Certifies a new promise for every thread that could keep it.
void certifyNew(Promise &p);
// Whether thread k may keep p, by its certifications so far.
bool mayKeep(const Promise &p, int k);
// The current thread made write id: it may be an early store that promises need.
void madeEarly(const Loc &L, int id);
// The current thread started thread t.
void certifySpawned(const Thread &t);

// ---------------------------------------------------------------- called at every operation
// Before the scheduling point: certifies the open promises again for the
// current thread. In a certification, starts the part where threads run alone.
void certifyStep();
// After it: notes where the operation starts, for certifications to replay to.
void operationStarts();

// ---------------------------------------------------------------- while threads run alone
bool runningAlone();
// Whether thread tid may run: always, except while others run alone.
bool mayRun(int tid);
// The current thread writes v to L: ends the certification if it asked for that.
void certifyWrite(const Loc &L, uint64_t v);
// Removes the places in L.mo that the certification may not use.
void filterPlaces(const Loc &L, std::vector<int> &places);
// Write id goes to index `place` of L.mo: notes it if it is an early store.
void notePlace(const Loc &L, int id, int place);

} // namespace adbg
