#include <atomic>
#include <atomicdbg.h>
#include <thread>
ADBG_TEST(mp_race) {
  int data = 0; std::atomic<int> flag{0};
  std::thread t([&] { data = 1; flag.store(1, std::memory_order_relaxed); });
  if (flag.load(std::memory_order_acquire)) ADBG_ASSERT(data == 1);
  t.join();
}
