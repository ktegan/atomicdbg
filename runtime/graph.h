// States and execution graphs explored before.
#pragma once
#include "shared.h"

#include <array>
#include <cstddef>

namespace adbg {

struct Bytes { void *p; size_t n; };

// ---------------------------------------------------------------- in an execution
// Records the current state; true if it was explored before with at most as
// many preemptions used.
bool seenState();
// Records the finished execution; true if the search found its graph before.
bool foundBefore();

// Names event ev in a hash by its thread and its index in it, so that the name
// does not depend on the interleaving.
uint64_t eventId(int ev);
// The same for write w.
uint64_t writeId(int w);
// Kept promises changed events that may be in a thread's hash already.
void eventsChanged();

// ---------------------------------------------------------------- in the explorer
// Makes the tables, shared with the executions. False if there is no memory.
bool mapGraphTables();
void newSearch(); // forgets all states and graphs
void newRound();  // forgets the states
// For a --jobs worker: gives it a table of states of its own, at the same
// address. All workers share the table of graphs. False if there is no memory.
bool ownStates();
// What a checkpoint must save of this module.
std::array<Bytes, 3> savedGraphs();

} // namespace adbg
