#include <atomic>
#include <atomicdbg.h>
#include <thread>
ADBG_TEST(quoted) {
  std::atomic<int> x{0};
  std::thread t([&] { x = 1; });
  int r = x;
  t.join();
  ADBG_OBSERVE("a \"b\"", r);
}
ADBG_TEST(steps) {
  std::atomic<int> x{0};
  std::thread t([&] { for (int i = 0; i < 30; ++i) x.fetch_add(1, std::memory_order_relaxed); });
  t.join();
}
ADBG_TEST(polls) {
  std::atomic<int> x{0};
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  std::thread t([&] { pthread_mutex_lock(&m); x = 1; pthread_mutex_unlock(&m); });
  if (!pthread_mutex_trylock(&m)) pthread_mutex_unlock(&m);
  t.join();
}
