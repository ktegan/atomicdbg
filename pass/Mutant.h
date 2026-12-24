// Bugs planted in the promise analysis, to check that the differential tests
// (validate/analysis_fuzz.py) catch analysis bugs. ADBG_ANALYSIS_MUTANT=n plants bug n.
#pragma once

#include <cstdlib>

namespace adbg {

enum class Mutant {
  LosesStoresThroughLoadedPointers = 1,
  IgnoresOwnReads,           // of other instances of the thread's own entry
  LosesMemcpy,
  LosesIndirectCalls,
  IgnoresCallees,
  IgnoresBranchesAndLoops,   // after the read
  IgnoresCallers,            // what runs after the read's function returns
  PrunesEveryRead,
  IgnoresJoins,
};

inline bool planted(Mutant m) {
  static const char *const n = getenv("ADBG_ANALYSIS_MUTANT");
  return n && atoi(n) == int(m);
}

} // namespace adbg
