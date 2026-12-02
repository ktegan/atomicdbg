// The header is included through a subdirectory.
#include "lib/mp.h"
#include <atomicdbg.h>
#include <thread>
ADBG_TEST(mp_a) {
  Chan c;
  std::thread t([&] { c.send(true, 42); });
  if (c.ready(true)) ADBG_ASSERT(c.data == 42, "stale data");
  t.join();
}
