// Snapshots: stopped copies of an execution, from which later runs start, so
// that they need not replay the choices before.
#pragma once
#include <cstdint>
#include <sys/types.h>

namespace adbg {

// ---------------------------------------------------------------- in an execution
// Leaves a stopped copy of this process at choice `depth`. Returns in this
// execution, and in each run that starts from the copy. It needs all threads
// on one kernel thread, and otherwise does nothing.
void leaveSnapshot(uint32_t depth);
// Ends this process when the explorer ends, or now if it has.
void endWithExplorer();

// ---------------------------------------------------------------- in the explorer
// Starts the next run from the deepest snapshot on its path. Returns its
// process id, or -1 if there is none.
pid_t startFromSnapshot();
// Drops the snapshots taken at choice `depth` or later.
void dropSnapshots(uint32_t depth);
// Child p has ended or will at once: a later reapEnded waits for it.
void reapLater(pid_t p);
void reapEnded();

} // namespace adbg
