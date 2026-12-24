// The choices of an execution.
#pragma once
#include "shared.h"

namespace adbg {

// Chooses one of n alternatives, from 0. A replayed choice is as recorded. A
// new one is the first alternative, or with --random any. All that differs
// between two executions of a test comes from here.
uint32_t choose(uint32_t n, ChoiceKind kind);
extern uint64_t choiceHash; // of all choices so far
void seedChoices(uint64_t seed); // for --random

} // namespace adbg
