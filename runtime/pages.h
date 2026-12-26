// --no-reuse: each block of the test gets pages of its own. They are locked
// when it is freed, so that any code that uses it afterwards gets a SIGSEGV.
#pragma once
#include <cstddef>
#include <cstdint>

namespace adbg {

struct PagedBlock {
  uint64_t size;  // 0: no block starts at this page
  bool freed;
  int8_t freedBy; // thread
  const char *freedAt;
};

// Reserves the address space. Exits if that fails.
void reservePages();

// Safe in any kernel thread, as glibc allocates and frees when one starts or ends.
void *pagedAlloc(size_t align, size_t n); // null if the address space is used up
void pagedFree(void *p);

// The block that contains a, or null.
const PagedBlock *pagedBlock(uintptr_t a);

} // namespace adbg
