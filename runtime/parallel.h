// --jobs and --checkpoint: the search in worker processes.
#pragma once
#include "search.h"
#include "work.h"

namespace adbg {

// The subtrees to search. Made on first use.
Work &work();
// The search with bound r.bound, in O.jobs processes.
void searchParallel(const Test &t, Search &r);

} // namespace adbg
