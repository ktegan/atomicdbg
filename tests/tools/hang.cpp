#include <atomicdbg.h>
#include <atomic>
#include <thread>

ADBG_TEST(hang_in_t1) {
  std::atomic<int> x{0};
  std::thread t([&] {
    x.store(1);
    for (volatile int i = 0;; i = i + 1) {}
  });
  t.join();
}
