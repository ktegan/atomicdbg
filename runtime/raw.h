// System calls that bypass the runtime's own syscall(), and waiting on flags
// that the explorer and its children share.
#pragma once

namespace adbg {

long rawCall(long nr, long a = 0, long b = 0, long c = 0, long d = 0);
void waitWhile(int *f, int v); // returns once *f != v
// Stores v and wakes all who wait on f. All: a copy just killed may still wait
// on the slot of the one that is meant.
void setFlag(int *f, int v);

} // namespace adbg
