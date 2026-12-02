// The consumer receives every value in order, and slot reuse never races.
//
//   adbg check examples/spsc_test.cpp
//   adbg weaken examples/spsc_test.cpp --target examples/spsc_ring.h
#include "spsc_ring.h"
#include <atomicdbg.h>
#include <thread>

ADBG_TEST(spsc_in_order) {
  SpscRing<int, 2> q;
  std::thread producer([&] {
    for (int i = 1; i <= 3; ++i)
      while (!q.push(i)) {
      }
  });
  for (int want = 1; want <= 3; ++want) {
    int v;
    while (!q.pop(v)) {
    }
    ADBG_ASSERT(v == want, "values arrived out of order or corrupted");
  }
  producer.join();
}
