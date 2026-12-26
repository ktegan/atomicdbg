#include "heap.h"

#include "commute.h"
#include "memory.h"

#include <algorithm>
#include <map>
#include <vector>

namespace adbg {

struct Block {
  uintptr_t end;
  int tid;
  uint32_t n;       // how many the thread had allocated before
  uint32_t clk;     // the thread's clock then
  int freedBy = -1; // thread
};
static std::map<uintptr_t, Block> Blocks; // by start

// Freed blocks that another thread's allocation could have got, in this order of the threads or in another.
static std::vector<std::pair<uintptr_t, uintptr_t>> reusable;
static void addReusable(uintptr_t a, uintptr_t end) {
  std::pair b{a, end};
  if (std::find(reusable.begin(), reusable.end(), b) == reusable.end()) reusable.push_back(b);
}

void initHeap() { reusable.reserve(1024); }

void heapAllocated(uintptr_t a, uint64_t n) {
  stepAllocates();
  for (auto &[b, x] : Blocks) {
    if (x.freedBy < 0 || x.end - b < n) continue;
    if (O.noReuse) S->capped |= CapReuse;
    else if (x.freedBy != self->id) addReusable(b, x.end);
  }
  auto old = Blocks.lower_bound(a), end = Blocks.lower_bound(a + n);
  if (old != end) self->tell(heapKey(a)); // the state records whose freed block this was
  Blocks.erase(old, end);
  Blocks[a] = {a + n, self->id, self->nallocs++, self->clock()};
}

void heapFreed(uintptr_t a) {
  stepFrees();
  auto it = Blocks.find(a);
  if (it == Blocks.end()) return;
  it->second.freedBy = self->id;
  const uintptr_t end = it->second.end;
  auto couldGetIt = [&](auto &block) { return block.second.end - block.first <= end - a && block.second.clk > self->vc.c[block.second.tid]; };
  if (!O.noReuse && std::any_of(Blocks.begin(), Blocks.end(), couldGetIt)) addReusable(a, end);
}

// Which block an allocation gets depends on glibc, on what the runtime itself
// allocates, and on the order of the frees, which the state hash does not
// have. An allocation is also no scheduling point: no free comes just before
// it. All that matters if an atomic has held a pointer to the block.
void noteReuse() {
  if (std::any_of(reusable.begin(), reusable.end(), [](auto &b) { return pointerHeld(b.first, b.second); })) S->capped |= CapReuse;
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
