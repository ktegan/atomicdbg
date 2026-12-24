// States and execution graphs explored before.
#pragma once
#include "shared.h"

#include <cstddef>

namespace adbg {

// States reached. An entry counts if gen is the current round.
struct Visited { uint64_t key; uint32_t gen; int32_t preempt; };
constexpr size_t kVisited = 1 << 22;
extern Visited *visited;  // shared with the explorer
extern uint32_t roundGen; // current round of the search

// Execution graphs found by the current search, across its rounds.
struct Found { uint64_t key; uint32_t gen; };
constexpr size_t kFound = 1 << 20;
extern Found *found;       // shared with the explorer and the --jobs workers
extern uint32_t searchGen; // current search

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

} // namespace adbg
