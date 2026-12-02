// Coherence, load buffering and 2+2W.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

// CoRR: two reads of the same location cannot go backwards in modification order.
ADBG_TEST(corr) {
  atomic<int> x{0};
  int r1 = 0, r2 = 0;
  thread a([&] { x.store(1, memory_order_relaxed); x.store(2, memory_order_relaxed); });
  thread b([&] { r1 = x.load(memory_order_relaxed); r2 = x.load(memory_order_relaxed); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 2 && r2 == 1) && !(r1 > 0 && r2 == 0), "read went backwards");
  ADBG_REACHABLE(r1 == 0 && r2 == 2, "skip");
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "repeat");
}

// Readers agree on the order of two independent writers' stores to one location.
ADBG_TEST(corr_two_writers) {
  atomic<int> x{0};
  int a1 = 0, a2 = 0, b1 = 0, b2 = 0;
  thread w1([&] { x.store(1, memory_order_relaxed); });
  thread w2([&] { x.store(2, memory_order_relaxed); });
  thread ra([&] { a1 = x.load(memory_order_relaxed); a2 = x.load(memory_order_relaxed); });
  thread rb([&] { b1 = x.load(memory_order_relaxed); b2 = x.load(memory_order_relaxed); });
  w1.join(); w2.join(); ra.join(); rb.join();
  ADBG_ASSERT(!(a1 == 1 && a2 == 2 && b1 == 2 && b2 == 1), "readers disagree on modification order");
  ADBG_REACHABLE(a1 == 1 && a2 == 2, "1 then 2");
  ADBG_REACHABLE(b1 == 2 && b2 == 1, "2 then 1");
}

// Load buffering (1,1) is forbidden in RC11 (no out-of-thin-air / po-rf cycles).
ADBG_TEST(lb_relaxed) {
  atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  thread a([&] { r1 = x.load(memory_order_relaxed); y.store(1, memory_order_relaxed); });
  thread b([&] { r2 = y.load(memory_order_relaxed); x.store(1, memory_order_relaxed); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 1), "load buffering");
  ADBG_REACHABLE(r1 == 0 && r2 == 0, "(0,0)");
}

// 2+2W: final values (1,1) need modification order against program order.
template <memory_order M>
void w22(bool allowed) {
  atomic<int> x{0}, y{0};
  thread a([&] { x.store(1, M); y.store(2, M); });
  thread b([&] { y.store(1, M); x.store(2, M); });
  a.join(); b.join();
  bool both1 = x.load() == 1 && y.load() == 1;
  if (allowed) ADBG_REACHABLE(both1, "x==1 && y==1");
  else ADBG_ASSERT(!both1, "2+2W must be impossible");
}
ADBG_TEST(w22_relaxed) { w22<memory_order_relaxed>(true); }
ADBG_TEST(w22_release) { w22<memory_order_release>(true); }
ADBG_TEST(w22_seq_cst) { w22<memory_order_seq_cst>(false); }
