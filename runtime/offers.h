// --model c++: the values offered to reads as promises. They are those that
// other threads wrote to the location in earlier executions (tables.h).
#pragma once
#include "promise.h"

namespace adbg {

// The values that a new promise may give at an access of L, in the order they
// were first written. known: values that the access gets otherwise. mayTake:
// whether the access may take another promise; if not, a value left out is
// noted as a limit of the search.
std::vector<uint64_t> offeredVals(const Loc &L, bool mayTake, const std::vector<uint64_t> &known);

// Thread tid wrote v to L: later rounds of the search offer it. While
// promises are open it counts only once they are kept.
void noteValue(Loc &L, uint64_t v, int tid);
void releaseHeldValues();
void dropHeldValues(); // for a certification

// The current thread is about to write L. If an earlier read by another thread
// might read this write, but cannot be offered its value, notes that as a limit
// of the search. partial: a racy write to part of L. Its value has bytes that
// other writes may change before the write executes, so an offer may not match.
void noteUnpromised(const Loc &L, bool partial);

} // namespace adbg
