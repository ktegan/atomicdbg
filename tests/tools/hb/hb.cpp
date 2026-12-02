// --hb fixtures; tests/tools.py refers to the marked lines.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
#include "ab.h"
#include "b.h"
std::atomic<int> f{0}, g{0};
int d = 0, e = 0;

// before() (ab.h:6) runs before the release, after() (b.h:6) after it.
ADBG_TEST(suffix) {
  std::thread t([] {
    before();
    f.store(1, std::memory_order_release);
    after();
  });
  while (!f.load(std::memory_order_acquire)) {}
  (void)g.load(std::memory_order_relaxed); // @hb_b
  t.join();
}

ADBG_TEST(once) {
  g.store(1, std::memory_order_relaxed); // @hb_once
}
