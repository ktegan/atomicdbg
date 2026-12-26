#include "pages.h"

#include "execution.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <sys/mman.h>
#include <unistd.h>

namespace adbg {

constexpr uint64_t kSpace = 1ull << 38;
static uint64_t pageSize;
static uintptr_t base;
static PagedBlock *blocks; // by first page
static std::atomic<uint64_t> used;

void reservePages() {
  pageSize = sysconf(_SC_PAGESIZE);
  auto reserve = [](size_t n) {
    void *p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) perror("adbg: --no-reuse: mmap"), exit(2);
    return p;
  };
  base = (uintptr_t)reserve(kSpace);
  blocks = (PagedBlock *)reserve(kSpace / pageSize * sizeof(PagedBlock));
}

void *pagedAlloc(size_t align, size_t n) {
  uint64_t at = used.load(), start, end;
  do {
    start = align > pageSize ? ((base + at + align - 1) & -align) - base : at;
    if (start > kSpace || n > kSpace - start - pageSize) return errno = ENOMEM, nullptr;
    end = (start + n + !n + pageSize - 1) & -pageSize;
  } while (!used.compare_exchange_weak(at, end));
  blocks[start / pageSize] = {.size = n + !n, .freed = false, .freedBy = -1, .freedAt = nullptr};
  return (void *)(base + start);
}

void pagedFree(void *p) {
  PagedBlock &b = blocks[((uintptr_t)p - base) / pageSize];
  if (b.freed) *(volatile char *)p; // a second free: onSignal reports it
  b.freed = true, b.freedBy = self ? self->id : -1, b.freedAt = self ? self->lastSrc : nullptr;
  size_t n = (b.size + pageSize - 1) & -pageSize;
  madvise(p, n, MADV_DONTNEED);
  if (mprotect(p, n, PROT_NONE)) fail(StError, b.freedAt, "too many blocks for --no-reuse (vm.max_map_count)");
}

const PagedBlock *pagedBlock(uintptr_t a) {
  if (!base || a < base || a >= base + used) return nullptr;
  uint64_t i = (a - base) / pageSize;
  while (!blocks[i].size && i) --i;
  return &blocks[i];
}

} // namespace adbg
