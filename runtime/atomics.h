// The atomic operations: for the entry points, and for what the runtime does
// in place of the kernel or the C library. Each is a scheduling point.
#pragma once
#include "memory.h"

namespace adbg {

// verdict: the ReadBits of a read. atLeast: a write id: the load reads that
// write or a newer one.
void atomicLoad(void *p, uint64_t n, int order, int verdict, void *out, const char *src, int atLeast = -1);
void atomicStore(void *p, uint64_t n, int order, const void *in, const char *src);
// op: an RmwOp.
void atomicRmw(void *p, uint64_t n, int op, int order, int verdict, const void *in, void *out, const char *src);
// Whether it succeeded. out: the value read.
bool atomicCas(void *p, uint64_t n, int succOrder, int failOrder, bool weak, int verdict, const void *expected, const void *desired,
               void *out, const char *src);
void atomicFence(int order, const char *src);

// The value that op, an RmwOp, makes of `old` and the operand v, both of n bytes.
uint64_t rmwApply(int op, uint64_t old, uint64_t v, int n);
// A load of all of L: chooses the write or promise it reads, and returns the value.
uint64_t readLoc(Loc &L, int order, const ReadUse &use, const char *src);

} // namespace adbg
