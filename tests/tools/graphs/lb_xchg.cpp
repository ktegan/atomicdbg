// Load buffering where the promised write is an exchange.
#include <atomic>
#include <thread>
#include "atomicdbg.h"

ADBG_TEST(lb_xchg) {
  std::atomic<int> x{0}, y{0};
  int r1 = 0, r2 = 0;
  std::thread a([&] { r1 = x.load(std::memory_order_relaxed); y.exchange(1, std::memory_order_relaxed); });
  std::thread b([&] { r2 = y.load(std::memory_order_relaxed); x.store(1, std::memory_order_relaxed); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "load buffering");
}
