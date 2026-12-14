// --ignore: executions whose failure matches a spec are skipped.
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
