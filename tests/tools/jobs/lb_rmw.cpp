// Load buffering through read-modify-writes, for --model c++. Both need a
// value from a later write at a fetch_add, which certification checks.
#include <atomic>
#include <atomicdbg.h>
#include <thread>

// a == 1 && b == 1: T2's fetch_add writes x = 1 whatever it read from y.
ADBG_TEST(lb_rmw_dep) {
  std::atomic<int> x{0}, y{0};
  int a = 0, b = 0;
  std::thread t1([&] { a = x.fetch_add(1, std::memory_order_relaxed); y.store(a, std::memory_order_relaxed); });
  std::thread t2([&] { b = y.load(std::memory_order_relaxed); x.fetch_add(1, std::memory_order_relaxed); });
  t1.join();
  t2.join();
  ADBG_ASSERT(!(a == 1 && b == 1), "load buffering through an RMW");
}

// Modification orders x: T2 then T1, y: T1 then T2 make a fourth execution.
ADBG_TEST(lb_rmw_unused) {
  std::atomic<int> x{0}, y{0};
  std::thread t1([&] { x.fetch_add(1, std::memory_order_relaxed); y.fetch_add(1, std::memory_order_relaxed); });
  std::thread t2([&] { y.fetch_add(1, std::memory_order_relaxed); x.fetch_add(1, std::memory_order_relaxed); });
  t1.join();
  t2.join();
}
