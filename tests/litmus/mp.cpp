// expect: pass
// Message passing. Relaxed: the reader may see the flag but stale data.
// Release/acquire: it may not.
#include <atomic>
#include <thread>
#include "atomicdbg.h"

ADBG_TEST(mp_relaxed_allows_stale) {
  std::atomic<int> data{0}, flag{0};
  int r1 = 0, r2 = 0;
  std::thread a([&] { data.store(1, std::memory_order_relaxed); flag.store(1, std::memory_order_relaxed); });
  std::thread b([&] { r1 = flag.load(std::memory_order_relaxed); r2 = data.load(std::memory_order_relaxed); });
  a.join(); b.join();
  ADBG_REACHABLE(r1 == 1 && r2 == 0, "flag seen, data stale");
}

ADBG_TEST(mp_release_acquire) {
  std::atomic<int> data{0}, flag{0};
  int r1 = 0, r2 = 0;
  std::thread a([&] { data.store(1, std::memory_order_relaxed); flag.store(1, std::memory_order_release); });
  std::thread b([&] { r1 = flag.load(std::memory_order_acquire); r2 = data.load(std::memory_order_relaxed); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 1 && r2 == 0), "acquire saw flag but stale data");
  ADBG_REACHABLE(r1 == 1 && r2 == 1, "both seen");
  ADBG_REACHABLE(r1 == 0, "flag not yet seen");
}
