// Library locks and synchronization primitives beyond plain mutexes.
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <pthread.h>
#include <semaphore.h>
#include <shared_mutex>
#include <thread>
#include "atomicdbg.h"
using namespace std;
using namespace std::chrono_literals;

// `if` instead of `while`: a spurious wakeup returns with ready == false.
// expect condvar_if_not_while: assertion
ADBG_TEST(condvar_if_not_while) {
  mutex m;
  condition_variable cv;
  bool ready = false;
  thread t([&] { unique_lock l(m); if (!ready) cv.wait(l); ADBG_ASSERT(ready, "woke without ready"); });
  { lock_guard l(m); ready = true; }
  cv.notify_one();
  t.join();
}

ADBG_TEST(recursive_mutex_ok) {
  recursive_mutex m;
  int data = 0;
  thread t([&] { lock_guard a(m); lock_guard b(m); data++; });
  { lock_guard a(m); data++; }
  t.join();
  ADBG_ASSERT(data == 2, "lost update");
}

// The inner lock logs no event; the search must not take the state after it
// for an explored one.
ADBG_TEST(recursive_lock_order) {
  recursive_mutex m;
  int x = 0;
  thread t([&] { lock_guard a(m); lock_guard b(m); x = 1; });
  { lock_guard a(m); x = 2; }
  t.join();
  ADBG_REACHABLE(x == 1, "t last");
  ADBG_REACHABLE(x == 2, "main last");
}

ADBG_TEST(shared_mutex_ok) {
  shared_mutex m;
  int data = 0, r = -1;
  thread w([&] { unique_lock l(m); data = 1; });
  thread rd([&] { shared_lock l(m); r = data; });
  w.join();
  rd.join();
  ADBG_REACHABLE(r == 1, "reader after writer");
  ADBG_REACHABLE(r == 0, "reader before writer");
}

ADBG_TEST(timed_mutex_ok) {
  timed_mutex m;
  int data = 0;
  thread t([&] { if (m.try_lock_for(1ms)) { data++; m.unlock(); } });
  { lock_guard l(m); data++; }
  t.join();
  ADBG_REACHABLE(data == 2, "both got the lock");
}

ADBG_TEST(condvar_wait_for_ok) {
  mutex m;
  condition_variable cv;
  bool ready = false;
  thread t([&] { unique_lock l(m); while (!ready) cv.wait_for(l, 1ms); });
  { lock_guard l(m); ready = true; }
  cv.notify_one();
  t.join();
}

// A long deadline: the wait times out only at the deadline.
ADBG_TEST(condvar_wait_until_long) {
  mutex m;
  condition_variable cv;
  bool ready = false, got = false;
  thread t([&] { unique_lock l(m); got = cv.wait_until(l, chrono::system_clock::now() + 10s, [&] { return ready; }); });
  { lock_guard l(m); ready = true; }
  cv.notify_one();
  t.join();
  ADBG_REACHABLE(got, "woken by the notify");
}

struct Config { int v; Config() : v(7) {} };
Config &config() { static Config c; return c; }

ADBG_TEST(static_local_ok) {
  int a = 0, b = 0;
  thread t([&] { a = config().v; });
  b = config().v;
  t.join();
  ADBG_ASSERT(a == 7 && b == 7, "saw an uninitialized static");
}

ADBG_TEST(call_once_ok) {
  once_flag once;
  int data = 0, a = 0, b = 0;
  thread t([&] { call_once(once, [&] { data = 5; }); a = data; });
  call_once(once, [&] { data = 5; });
  b = data;
  t.join();
  ADBG_ASSERT(a == 5 && b == 5, "call_once");
}

ADBG_TEST(pthread_spin_ok) {
  pthread_spinlock_t s;
  pthread_spin_init(&s, 0);
  int n = 0;
  auto f = [&] { pthread_spin_lock(&s); n++; pthread_spin_unlock(&s); };
  thread t(f);
  f();
  t.join();
  ADBG_ASSERT(n == 2, "lost update");
}

ADBG_TEST(sem_handoff_ok) {
  sem_t sem;
  sem_init(&sem, 0, 0);
  int data = 0;
  thread t([&] { sem_wait(&sem); ADBG_ASSERT(data == 42, "data"); });
  data = 42;
  sem_post(&sem);
  t.join();
}

// Undefined behaviour: waiting or unlocking without the mutex.
// expect wait_without_mutex: assertion
ADBG_TEST(wait_without_mutex) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t c = PTHREAD_COND_INITIALIZER;
  timespec soon;
  clock_gettime(CLOCK_REALTIME, &soon);
  pthread_cond_timedwait(&c, &m, &soon);
}

// expect unlock_without_mutex: assertion
ADBG_TEST(unlock_without_mutex) {
  mutex m;
  m.unlock();
}
