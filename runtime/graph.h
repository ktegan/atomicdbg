// States and execution graphs explored before.
#pragma once
#include "shared.h"

#include <vector>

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

extern std::vector<std::pair<int, uint32_t>> evId; // event -> (thread, index in thread)
extern bool refold; // a kept promise changed events that may be folded already

// Records the current state; true if it was explored before with at most as
// many preemptions used.
bool seenState();
// Records the finished execution; true if the search found its graph before.
bool foundBefore();

} // namespace adbg
