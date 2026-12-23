#include <atomicdbg.h>
#include <atomic>
#include <thread>
static std::atomic<int> flag{0}, sent{0};
static int payload;
ADBG_TEST(mp) {
  std::thread t([] {
    payload = 42;
    flag.store(1, std::memory_order_seq_cst);
    sent.fetch_add(1, std::memory_order_seq_cst);
  });
  if (flag.load(std::memory_order_seq_cst)) ADBG_ASSERT(payload == 42, "stale");
  std::atomic_thread_fence(std::memory_order_seq_cst);
  t.join();
  ADBG_ASSERT(sent.load(std::memory_order_seq_cst) == 1, "count");
}
