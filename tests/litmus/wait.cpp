// std::atomic::wait/notify and the primitives built on them.
//
// libstdc++'s notify skips the futex wake when its seq_cst load of the waiter
// count reads 0. The waiter adds to the count (seq_cst) and then reads the
// value. The notifier writes the value and then loads the count. C++ lets both
// reads see the old values (store buffering), and the wakeup is then lost.
// Only a seq_cst write by the notifier prevents this. In hardware, x86-TSO
// allows it for a plain release store, but not for an RMW. ARM and POWER
// forbid it. The report names these, and --ignore libstdc++-notify skips them.
#include <atomic>
#include <barrier>
#include <latch>
#include <semaphore>
#include <thread>
#include "atomicdbg.h"
using namespace std;

void handoff() {
  atomic<int> flag{0};
  int data = 0;
  thread t([&] { flag.wait(0, memory_order_acquire); ADBG_ASSERT(data == 42, "data"); });
  data = 42;
  flag.store(1, memory_order_release);
  flag.notify_one();
  t.join();
}
// expect wait_notify_handoff: deadlock
ADBG_TEST(wait_notify_handoff) { handoff(); }
// args wait_notify_handoff_ignored: --ignore libstdc++-notify
ADBG_TEST(wait_notify_handoff_ignored) { handoff(); }

// A seq_cst store and the kernel's barrier in futex wait forbid the lost wakeup.
ADBG_TEST(wait_notify_handoff_sc) {
  atomic<int> flag{0};
  int data = 0;
  thread t([&] { flag.wait(0); ADBG_ASSERT(data == 42, "data"); });
  data = 42;
  flag.store(1);
  flag.notify_one();
  t.join();
}

// The waiter checks `ready` but waits on `seq`, which the notifier never
// changes: if the notify comes between the check and the wait, it is lost.
void lostWakeup() {
  atomic<int> ready{0}, seq{0};
  thread t([&] { while (!ready.load()) seq.wait(0); });
  ready.store(1);
  seq.notify_one();
  t.join();
}
// expect wait_lost_wakeup: deadlock
ADBG_TEST(wait_lost_wakeup) { lostWakeup(); }
// The test's own bug is still found.
// expect wait_lost_wakeup_ignore: deadlock
// args wait_lost_wakeup_ignore: --ignore libstdc++-notify
ADBG_TEST(wait_lost_wakeup_ignore) { lostWakeup(); }

// count_down is a release fetch_sub.
void latchCountDown() {
  latch done(2);
  int a = 0, b = 0;
  thread t1([&] { a = 1; done.count_down(); });
  thread t2([&] { b = 1; done.count_down(); });
  done.wait();
  ADBG_ASSERT(a == 1 && b == 1, "latch released early");
  t1.join(); t2.join();
}
// expect latch_count_down: deadlock
ADBG_TEST(latch_count_down) { latchCountDown(); }
// args latch_count_down_ignored: --ignore libstdc++-notify
ADBG_TEST(latch_count_down_ignored) { latchCountDown(); }

// release always calls futex wake.
ADBG_TEST(semaphore_handoff) {
  binary_semaphore ready(0);
  int data = 0;
  thread t([&] { ready.acquire(); ADBG_ASSERT(data == 42, "data"); });
  data = 42;
  ready.release();
  t.join();
}

// The phase is one byte, so libstdc++ waits on a proxy, and notify adds to
// it with a seq_cst RMW before loading the waiter count: no lost wakeup.
ADBG_TEST(barrier_phases) {
  barrier sync(2);
  int a = 0, b = 0;
  thread t([&] { a = 1; sync.arrive_and_wait(); ADBG_ASSERT(b == 1, "b"); });
  b = 1;
  sync.arrive_and_wait();
  ADBG_ASSERT(a == 1, "a");
  t.join();
}

