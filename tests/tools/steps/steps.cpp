// One of the two outcomes takes more steps than the other.
#include <atomic>
#include <atomicdbg.h>
#include <thread>

ADBG_TEST(one_long_branch) {
  std::atomic<int> x{0};
  std::thread t([&] { x.store(1); });
  if (x.load())
    for (int i = 0; i < 20; ++i) x.store(i);
  t.join();
}
