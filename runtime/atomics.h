// The atomic operations: for the entry points, and for what the runtime does
// in place of the kernel or the C library. Each is a scheduling point.
#pragma once
#include <cstdint>

namespace adbg {

// verdict: the ReadBits of a read. atLeast: a write id: the load reads that
// write or a newer one.
void atomicLoad(void *p, uint64_t n, int order, int verdict, void *out, const char *src, int atLeast = -1);
void atomicStore(void *p, uint64_t n, int order, const void *in, const char *src);
// op: an RmwOp.
void atomicRmw(void *p, uint64_t n, int op, int order, int verdict, const void *in, void *out, const char *src);
void atomicFence(int order, const char *src);

} // namespace adbg
