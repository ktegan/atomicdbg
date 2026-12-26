#include "heap.h"

#include "commute.h"
#include "memory.h"

#include <map>

namespace adbg {

struct Block {
  uintptr_t end;
  int tid;
  uint32_t n;       // how many the thread had allocated before
  int freedBy = -1; // thread
};
static std::map<uintptr_t, Block> Blocks; // by start

void heapAllocated(uintptr_t a, uint64_t n) {
  stepAllocates();
  // The order in which threads free blocks decides which one an allocation
  // gets, and the state hash does not have that order. It matters if an
  // atomic has held a pointer to one of them.
  bool fits = false, byOther = false, held = false;
  for (auto &[b, x] : Blocks)
    if (x.freedBy >= 0 && x.end - b >= n) fits = true, byOther |= x.freedBy != self->id, held = held || pointerHeld(b, x.end);
  if (O.noReuse ? fits : byOther && held) S->capped |= CapReuse;
  auto old = Blocks.lower_bound(a), end = Blocks.lower_bound(a + n);
  if (old != end) self->tell(heapKey(a)); // the state records whose freed block this was
  Blocks.erase(old, end);
  Blocks[a] = {a + n, self->id, self->nallocs++};
}

void heapFreed(uintptr_t a) {
  stepFrees();
  if (auto it = Blocks.find(a); it != Blocks.end()) it->second.freedBy = self->id;
}

// The block that contains a, or end().
static std::map<uintptr_t, Block>::iterator containing(uintptr_t a) {
  auto it = Blocks.upper_bound(a);
  return it == Blocks.begin() || (--it)->second.end <= a ? Blocks.end() : it;
}

std::pair<uintptr_t, uintptr_t> heapBlock(uintptr_t a) {
  auto it = containing(a);
  if (it == Blocks.end()) return {a, a};
  return {it->first, it->second.end};
}

uint64_t heapBlockSize(uintptr_t a) {
  auto it = Blocks.find(a);
  return it == Blocks.end() ? 0 : it->second.end - a;
}

uint64_t heapKey(uintptr_t a) {
  auto it = containing(a);
  if (it == Blocks.end()) return a;
  return mix(mix(it->second.tid + 1, it->second.n), a - it->first);
}

} // namespace adbg
