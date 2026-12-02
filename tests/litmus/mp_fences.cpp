// Message passing with fences instead of release/acquire operations.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

template <bool RelFence, bool AcqFence>
void mp(bool allowed) {
  atomic<int> data{0}, flag{0};
  int r1 = 0, r2 = 0;
  thread a([&] {
    data.store(1, memory_order_relaxed);
    if (RelFence) atomic_thread_fence(memory_order_release);
    flag.store(1, memory_order_relaxed);
  });
  thread b([&] {
    r1 = flag.load(memory_order_relaxed);
    if (AcqFence) atomic_thread_fence(memory_order_acquire);
    r2 = data.load(memory_order_relaxed);
  });
  a.join(); b.join();
  if (allowed) ADBG_REACHABLE(r1 == 1 && r2 == 0, "stale data");
  else ADBG_ASSERT(!(r1 == 1 && r2 == 0), "stale data must be impossible");
}

ADBG_TEST(mp_both_fences) { mp<true, true>(false); }
ADBG_TEST(mp_release_fence_only) { mp<true, false>(true); }
ADBG_TEST(mp_acquire_fence_only) { mp<false, true>(true); }
