// Library locks and synchronization primitives beyond plain mutexes.
#include <chrono>
#include <cerrno>
#include <climits>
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
// expect unlock_shared_of_other: assertion
ADBG_TEST(unlock_shared_of_other) {
  shared_mutex m;
  m.lock_shared();
  thread t([&] { m.unlock_shared(); });
  t.join();
}
// expect spin_unlock_unheld: assertion
ADBG_TEST(spin_unlock_unheld) {
  pthread_spinlock_t s;
  pthread_spin_init(&s, 0);
  pthread_spin_unlock(&s);
}
// expect one_condvar_two_mutexes: assertion
ADBG_TEST(one_condvar_two_mutexes) {
  mutex a, b;
  condition_variable cv;
  auto wait = [&](mutex &m) { unique_lock l(m); cv.wait_for(l, 1s); };
  thread t([&] { wait(a); });
  wait(b);
  t.join();
}
// expect use_destroyed_mutex: assertion
ADBG_TEST(use_destroyed_mutex) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_destroy(&m);
  pthread_mutex_lock(&m);
}
// expect join_detached: assertion
ADBG_TEST(join_detached) {
  pthread_t t;
  pthread_create(&t, nullptr, [](void *) -> void * { return nullptr; }, nullptr);
  pthread_detach(t);
  pthread_join(t, nullptr);
}

// This type of lock stops new readers while a writer waits, also a thread
// that reads already.
// expect recursive_read_deadlock: deadlock
ADBG_TEST(recursive_read_deadlock) {
  static pthread_rwlock_t l = PTHREAD_RWLOCK_WRITER_NONRECURSIVE_INITIALIZER_NP;
  thread t([] { pthread_rwlock_wrlock(&l); pthread_rwlock_unlock(&l); });
  pthread_rwlock_rdlock(&l), pthread_rwlock_rdlock(&l);
  pthread_rwlock_unlock(&l), pthread_rwlock_unlock(&l);
  t.join();
}

// Another thread may take the mutex between a spurious wakeup and the
// waiter's return.
ADBG_TEST(spurious_wakeup_in_the_middle) {
  mutex m;
  condition_variable cv;
  int st = 0;
  bool waited = false;
  thread t([&] {
    { lock_guard l(m); st = 1; }
    { lock_guard l(m); st = 2; }
    cv.notify_one();
  });
  {
    unique_lock l(m);
    while (!st) waited = true, cv.wait(l);
    ADBG_REACHABLE(waited && st == 1, "woke in between");
  }
  t.join();
}

// A run that throws happens before the next one.
ADBG_TEST(once_throws_then_runs) {
  once_flag f;
  int n = 0;
  auto g = [&] { try { call_once(f, [&] { if (!n++) throw 1; }); } catch (int) {} };
  thread t(g);
  g();
  t.join();
}

// Errors that Linux returns.
ADBG_TEST(lock_errors) {
  timespec bad{0, 1000000000}, past{0, 0};
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
  pthread_mutex_t checks, m = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t c = PTHREAD_COND_INITIALIZER;
  pthread_mutex_init(&checks, &a);
  ADBG_ASSERT(pthread_cond_wait(&c, &checks) == EPERM);
  pthread_mutex_lock(&m);
  ADBG_ASSERT(pthread_cond_timedwait(&c, &m, &bad) == EINVAL);
  ADBG_ASSERT(pthread_cond_clockwait(&c, &m, CLOCK_BOOTTIME, &past) == EINVAL);
  ADBG_ASSERT(pthread_mutex_timedlock(&m, &bad) == EINVAL);
  ADBG_ASSERT(pthread_mutex_timedlock(&m, &past) == ETIMEDOUT);
  pthread_mutex_unlock(&m);
  sem_t s;
  sem_init(&s, 0, SEM_VALUE_MAX);
  ADBG_ASSERT(sem_post(&s) == -1 && errno == EOVERFLOW);
  ADBG_ASSERT(sem_init(&s, 0, SEM_VALUE_MAX + 1u) == -1);
  int v;
  sem_getvalue(&s, &v);
  ADBG_ASSERT(v == SEM_VALUE_MAX);
}
