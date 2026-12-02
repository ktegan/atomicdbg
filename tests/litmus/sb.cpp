// Store buffering: each thread stores then loads the other variable.
// (0,0) is allowed unless both sides are seq_cst (or use seq_cst fences).
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

template <memory_order St, memory_order Ld, bool Fence>
void sb(bool allowed) {
  atomic<int> x{0}, y{0};
  int r1 = -1, r2 = -1;
  thread a([&] { x.store(1, St); if (Fence) atomic_thread_fence(memory_order_seq_cst); r1 = y.load(Ld); });
  thread b([&] { y.store(1, St); if (Fence) atomic_thread_fence(memory_order_seq_cst); r2 = x.load(Ld); });
  a.join(); b.join();
  if (allowed) ADBG_REACHABLE(r1 == 0 && r2 == 0, "(0,0)");
  else ADBG_ASSERT(!(r1 == 0 && r2 == 0), "(0,0) must be impossible");
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "(1,1)");
}

ADBG_TEST(sb_relaxed) { sb<memory_order_relaxed, memory_order_relaxed, false>(true); }
ADBG_TEST(sb_release_acquire) { sb<memory_order_release, memory_order_acquire, false>(true); }
ADBG_TEST(sb_seq_cst) { sb<memory_order_seq_cst, memory_order_seq_cst, false>(false); }
ADBG_TEST(sb_relaxed_sc_fences) { sb<memory_order_relaxed, memory_order_relaxed, true>(false); }

// seq_cst store + acquire load is not enough.
ADBG_TEST(sb_seq_cst_store_acquire_load) { sb<memory_order_seq_cst, memory_order_acquire, false>(true); }
