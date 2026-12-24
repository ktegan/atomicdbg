// --model c++: the values offered to reads as promises. They are values that
// earlier executions wrote (Shared::offers).
#pragma once
#include "promise.h"

namespace adbg {

// The values a new promise may give at an access of L, after the promises H:
// offered ones that no candidate c and no joinable promise in J has.
std::vector<uint64_t> offeredVals(const Loc &L, const std::vector<int> &H, const std::vector<int> &c,
                                  const std::vector<int> &J);
// Thread tid wrote v to L: later rounds of the search offer it.
void noteValue(Loc &L, uint64_t v, int tid);
// Values noted while promises are open count once they are kept.
void releaseHeldValues();
void dropHeldValues();
extern bool unpromisedLoad; // this execution loaded a location that takes no promises

// Mask of threads that wrote v to a location in some execution, or 0.
uint32_t writers(OfferSet *tab, uint64_t a, uint32_t n, uint64_t v);
// Adds v, written by the threads in mask; false if nothing was new or v does not fit.
bool addValue(OfferSet *tab, uint64_t a, uint32_t n, uint64_t v, uint32_t mask);
void noteAsked(uint64_t a, uint32_t n, uint32_t tids);
bool isAsked(uint64_t a, uint32_t n, uint32_t tids);

} // namespace adbg
