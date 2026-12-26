// A reader that copies a message while the writer laps it must see Overrun,
// never a torn or newer message.
//
//   adbg check examples/fastqueue_test.cpp
//   adbg reorder examples/fastqueue_test.cpp --func write
#include "fastqueue.h"
#include <thread>

// Fails as portable C++. On x86 it depends on the compiler: see fastqueue.h.
// expect fastqueue_talk: assertion

struct Msg {
  uint64_t seq, check; // check == seq in every message
};

template <bool Fixed>
void overrunTest() {
  using Q = FastQueue<Msg, 2, Fixed>;
  Q q;
  std::thread writer([&] {
    for (uint64_t i = 1; i <= 3; ++i) q.write({i, i}); // message 3 overwrites message 1
  });
  typename Q::Reader r{q};
  Msg m;
  if (r.read(m) == Q::Ok)
    ADBG_ASSERT(m.seq == 1 && m.check == 1, "reader accepted a torn or overwritten message");
  writer.join();
}

ADBG_TEST(fastqueue_talk) { overrunTest<false>(); }
ADBG_TEST(fastqueue_fixed) { overrunTest<true>(); }
