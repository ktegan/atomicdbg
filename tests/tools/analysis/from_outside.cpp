// Load buffering on atomics whose addresses the analysis cannot know.
#include <atomicdbg.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>

constexpr auto rlx = std::memory_order_relaxed;
struct Two { std::atomic<int> *a, *b; };
extern "C" Two outside_struct(int);
extern "C" uint64_t outside_integer(int, int);

ADBG_TEST(returned_struct) {
  static Two w;
  w = outside_struct(0);
  std::thread s([] { (void)w.a->load(rlx); w.b->store(1, rlx); });
  std::thread t([] { w.a->store(w.b->load(rlx), rlx); });
  s.join(), t.join();
}

ADBG_TEST(returned_integers) {
  static Two w;
  uint64_t n[] = {outside_integer(0, 9), outside_integer(1, 9)};
  memcpy(&w, n, sizeof w);
  std::thread s([] { (void)w.a->load(rlx); w.b->store(1, rlx); });
  std::thread t([] { w.a->store(w.b->load(rlx), rlx); });
  s.join(), t.join();
}
