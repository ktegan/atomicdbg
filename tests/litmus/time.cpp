// Clocks, deadlines and sleeping, on the virtual clock.
#include "atomicdbg.h"
#include <atomic>
#include <chrono>
#include <poll.h>
#include <semaphore.h>
#include <sys/select.h>
#include <sys/time.h>
#include <thread>
#include <threads.h>
#include <unistd.h>
using namespace std;
using namespace std::chrono_literals;
using Clock = chrono::steady_clock;

// Waits for x until a deadline; returns whether it timed out.
static bool poll(atomic<int> &x, Clock::duration d) {
  auto end = Clock::now() + d;
  while (!x.load(memory_order_acquire))
    if (Clock::now() > end) return true;
  return false;
}
template <class D> static void pollDeadline(D d) {
  atomic<int> x{0};
  thread t([&] { x.store(1, memory_order_release); });
  bool late = poll(x, d);
  t.join();
  ADBG_REACHABLE(late, "timed out");
  ADBG_REACHABLE(!late, "in time");
}
ADBG_TEST(poll_2ms) { pollDeadline(2ms); }
ADBG_TEST(poll_1h) { pollDeadline(1h); }
ADBG_TEST(poll_without_writer) {
  atomic<int> x{0};
  ADBG_ASSERT(poll(x, 1s));
}

// expect clock_without_deadline: livelock
ADBG_TEST(clock_without_deadline) {
  atomic<int> x{0};
  auto start = Clock::now();
  auto d = start - start;
  while (!x.load()) d = Clock::now() - start;
}

// The time a thread sees is part of its state.
ADBG_TEST(clock_after_timeout) {
  sem_t s;
  sem_init(&s, 0, 0);
  thread t([&] {
    timespec at;
    clock_gettime(CLOCK_REALTIME, &at);
    at.tv_sec += 5;
    sem_timedwait(&s, &at);
  });
  auto t0 = Clock::now();
  atomic<int> x{0};
  x.store(1);
  bool late = Clock::now() - t0 > 4s;
  x.store(2);
  t.join();
  ADBG_REACHABLE(late, "after the timeout");
  ADBG_REACHABLE(!late, "before the timeout");
}

ADBG_TEST(sleep_takes_its_time) {
  auto t0 = Clock::now();
  this_thread::sleep_for(20ms);
  this_thread::sleep_for(1h);
  this_thread::sleep_until(Clock::now() + 5s);
  ADBG_ASSERT(Clock::now() - t0 >= 1h + 5s);
}

// Sleeping orders nothing.
ADBG_TEST(sleep_is_no_order) {
  atomic<int> x{0};
  thread t([&] { x.store(1); });
  this_thread::sleep_for(1s);
  int r = x.load();
  t.join();
  ADBG_REACHABLE(r == 0, "the other thread was slower");
}

// A wait also times out while another thread loops and counts its passes.
ADBG_TEST(sleep_beside_counting_loop) {
  atomic<int> go{0}, n{0};
  thread t([&] { while (!go.load()) n.fetch_add(1); });
  this_thread::sleep_for(1s);
  go.store(1);
  t.join();
}

ADBG_TEST(timeout_beside_counting_loop) {
  atomic<int> go{0}, n{0};
  sem_t s;
  sem_init(&s, 0, 0);
  thread t([&] {
    while (!go.load()) n.fetch_add(1);
    sem_post(&s);
  });
  timespec at;
  clock_gettime(CLOCK_REALTIME, &at);
  ++at.tv_sec;
  ADBG_ASSERT(sem_timedwait(&s, &at) == -1 && errno == ETIMEDOUT);
  go.store(1);
  t.join();
}

// Every clock and sleep uses the virtual time. Each look at a clock may move it a little.
ADBG_TEST(one_virtual_time) {
  auto now = [] { timespec t; clock_gettime(CLOCK_REALTIME, &t); return t.tv_sec; };
  auto near = [&](time_t t) { ADBG_ASSERT(llabs(t - now()) < 100); };
  auto check = [&] {
    timeval v;
    timespec s;
    gettimeofday(&v, nullptr), timespec_get(&s, TIME_UTC);
    near(time(nullptr)), near(v.tv_sec), near(s.tv_sec);
  };
  time_t start = now();
  timespec d{1000, 0};
  timeval e{1000, 0};
  thrd_sleep(&d, nullptr);
  check();
  select(0, nullptr, nullptr, nullptr, &e);
  poll(nullptr, 0, 1000000);
  check();
  ADBG_ASSERT(now() >= start + 3000);
}
// The seconds stay the same for many passes.
ADBG_TEST(poll_seconds) {
  atomic<int> go{0};
  time_t end = time(nullptr) + 100;
  while (!go.load() && time(nullptr) < end) usleep(1000);
}

// A sleep ends some time after it began, not some time after the test did.
// args sleep_begins_late: --bound -1
ADBG_TEST(sleep_begins_late) {
  auto start = Clock::now(), end = start;
  thread t([&] { this_thread::sleep_for(10ms); end = Clock::now(); });
  thread u([&] { this_thread::sleep_for(5ms); });
  t.join(), u.join();
  ADBG_REACHABLE(end - start < 14ms, "it began before the other ended");
  ADBG_REACHABLE(end - start >= 14ms, "it began after the other ended");
}
