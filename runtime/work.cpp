#include "work.h"

#include <algorithm>
#include <ctime>
#include <sched.h>

namespace adbg {

Work::Lock::Lock(Work &w) : w(w) {
  for (int z = 0; !w.lock.compare_exchange_weak(z, 1, std::memory_order_acquire); z = 0) sched_yield();
}

void Work::startRound(uint64_t runsSoFar) {
  idle = 0;
  done = stop = pause = false;
  runs = runsSoFar;
  for (int k = 0; k < kMaxThreads; ++k) spawners[k] = S->spawners[k];
}

void Work::addWholeTree() {
  size = {1, 0};
  items[0] = {0, 0};
}

// Adds the subtree of choices S->choices[0, d) followed by alternative k at
// choice d. False if it does not fit.
bool Work::push(uint32_t d, uint32_t k) {
  if (size.items == kMaxItems || size.choices + d + 1 > kPool) return false;
  items[size.items++] = {size.choices, d + 1};
  Choice *c = pool + size.choices;
  std::copy(S->choices, S->choices + d + 1, c);
  c[d].idx = k;
  size.choices += d + 1;
  return true;
}

bool Work::take(uint32_t &len) {
  ++idle;
  for (;; ) {
    {
      Lock l(*this);
      if (stop || done || pause) return false;
      if (size.items) {
        const Item &it = items[--size.items];
        std::copy(pool + it.off, pool + it.off + it.len, S->choices);
        len = it.len;
        size.choices = it.off;
        --idle;
        return true;
      }
      if (idle == O.jobs) { done = true; return false; }
    }
    timespec ts{0, 100000};
    nanosleep(&ts, nullptr);
  }
}

void Work::donate(uint32_t &floor) {
  Lock l(*this);
  for (uint32_t d = floor; d < S->nchoices; ++d) {
    const Choice &c = S->choices[d];
    if (c.idx + 1 >= c.count) continue;
    Sizes before = size;
    for (uint32_t k = c.count - 1; k > c.idx; --k)
      if (!push(d, k)) { size = before; return; }
    floor = d + 1;
    return;
  }
}

bool Work::putBack(uint32_t floor) {
  Lock l(*this);
  for (uint32_t d = floor; d < S->nchoices; ++d)
    for (uint32_t k = S->choices[d].idx + 1; k < S->choices[d].count; ++k)
      if (!push(d, k)) return false;
  return true;
}

} // namespace adbg
