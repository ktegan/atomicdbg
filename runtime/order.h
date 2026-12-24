// Checks of the execution so far against the model as a whole.
#pragma once
#include "memory.h"

namespace adbg {

bool scCyclic();   // no total order of the seq_cst operations fits
bool mcaCyclic();  // --model mca: no single order of all operations fits
bool incoherent(); // coherence or RMW atomicity is violated, with all promises kept

} // namespace adbg
