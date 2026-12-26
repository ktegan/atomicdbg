// The heap blocks that the test allocated.
#pragma once
#include <cstdint>
#include <utility>

namespace adbg {

// Before the test. Later the list could take a block that the test has freed.
void initHeap();
// The current thread allocated [a, a+n). Freed blocks are remembered until a
// new one overlaps them.
void heapAllocated(uintptr_t a, uint64_t n);
void heapFreed(uintptr_t a); // by the current thread
// The execution ends. Notes the limit CapReuse if it matters which freed block an allocation got.
void noteReuse();
// The bounds of the block that contains a, or {a, a} if there is none.
std::pair<uintptr_t, uintptr_t> heapBlock(uintptr_t a);
// The size of the block that starts at a, or 0 if the test did not allocate it.
uint64_t heapBlockSize(uintptr_t a);
// Identity of address a in execution graphs. An address in a heap block is
// named by the allocating thread, its count of allocations and the offset. The
// address itself depends on the order in which threads allocated.
uint64_t heapKey(uintptr_t a);

// The size of a block from malloc.
uint64_t blockSize(void *p);

// Frees a block that a library allocated for the runtime, maybe with a malloc of the program.
void freeFromLibrary(void *p);

// Whether the runtime sees each malloc: the program does not replace it (alloc.cpp).
bool ownMalloc();

} // namespace adbg
