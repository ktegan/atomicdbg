// --ignore: executions whose failure matches a spec are skipped.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

void race() {
  int x = 0;
  thread t([&] { x = 1; });
  x = 2;
  t.join();
}

// args race_ignored: --ignore data_race
ADBG_TEST(race_ignored) { race(); }
// args race_ignored_here: --ignore data_race:ignore.cpp
ADBG_TEST(race_ignored_here) { race(); }
// expect race_elsewhere: data_race
// args race_elsewhere: --ignore data_race:gnore.cpp --ignore deadlock
ADBG_TEST(race_elsewhere) { race(); }

// The order of two racing writes decides the value, although nothing else
// shows it.
// args race_order: --ignore data_race --bound -1
// expect race_order: assertion
ADBG_TEST(race_order) {
  int d = 0;
  atomic<int> a{0}, b{0};
  thread t([&] { d = 1; a.store(1, memory_order_relaxed); });
  thread u([&] { d = 2; b.store(1, memory_order_relaxed); });
  t.join(), u.join();
  ADBG_ASSERT(d != 1);
}
