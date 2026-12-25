// The README's first example: the writer publishes `data` with a relaxed store,
// so the reader's access races with the write.
//
//   adbg check examples/publish_test.cpp
//
// expect publish: data_race
#include <atomicdbg.h>
#include <atomic>
#include <thread>

ADBG_TEST(publish) {
  std::atomic<int> flag{0};
  int data = 0;
  std::thread t([&] {
    data = 42;
    flag.store(1, std::memory_order_relaxed); // must be release
  });
  if (flag.load(std::memory_order_acquire))
    ADBG_ASSERT(data == 42, "saw the flag but not the data");
  t.join();
}
