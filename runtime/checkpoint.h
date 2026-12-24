// --checkpoint FILE: the explorer saves the search to FILE every
// --checkpoint-every seconds, and when SIGINT or SIGTERM stops it. The same
// command resumes from FILE.
#pragma once
#include "search.h"

namespace adbg {

// Before the search of t: resumes it if FILE exists. Exits if FILE does not fit.
void openCheckpoint(const Test &t, Search &r);
bool checkpointDue();
// Saves the search while no worker runs. Then exits if a signal came.
void saveCheckpoint(const Test &t, const Search &r);

} // namespace adbg
