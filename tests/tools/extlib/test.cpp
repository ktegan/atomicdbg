// The producer is in lib.cpp, compiled without the pass.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
extern "C" void ext_publish(int *data, std::atomic<int> *flag);

ADBG_TEST(uninstrumented_producer) {
  int data = 0;
  std::atomic<int> flag{0};
  std::thread a([&] { ext_publish(&data, &flag); });
  if (flag.load(std::memory_order_acquire)) ADBG_ASSERT(data == 1, "stale");
  a.join();
}
