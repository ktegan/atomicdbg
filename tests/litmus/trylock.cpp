// Calls that fail instead of waiting: their result is a choice of the search.
#include "atomicdbg.h"
#include <atomic>
#include <cerrno>
#include <mutex>
#include <pthread.h>
#include <semaphore.h>
#include <shared_mutex>
#include <thread>
using namespace std;

// expect sem_trywait_both: data_race
// args sem_trywait_both: --bound -1
ADBG_TEST(sem_trywait_both) {
  sem_t s;
  sem_init(&s, 0, 0);
  int d = 0;
  thread t([&] { sem_post(&s); d = 1; });
  if (sem_trywait(&s) == 0) d = 2;
  t.join();
}

// A failed try_lock followed by a read of what came after the unlock.
template <class M> void failedThenLater(M &m, bool (M::*tryIt)(), void (M::*unlock)()) {
  atomic<int> x{0};
  thread t([&] {
    m.lock();
    m.unlock();
    x.store(1, memory_order_relaxed);
  });
  bool ok = (m.*tryIt)();
  if (ok) (m.*unlock)();
  int r = x.load(memory_order_relaxed);
  t.join();
  ADBG_REACHABLE(!ok && r == 1, "failed, then saw the later store");
}
// args mutex_try_lock: --bound -1
ADBG_TEST(mutex_try_lock) { mutex m; failedThenLater(m, &mutex::try_lock, &mutex::unlock); }
// args shared_try_lock: --bound -1
ADBG_TEST(shared_try_lock) { shared_mutex m; failedThenLater(m, &shared_mutex::try_lock_shared, &shared_mutex::unlock_shared); }

ADBG_TEST(sem_getvalue_is_a_step) {
  sem_t s;
  sem_init(&s, 0, 0);
  atomic<int> x{0};
  thread t([&] {
    while (!x.load()) {}
    sem_post(&s);
  });
  x.store(1);
  int v;
  sem_getvalue(&s, &v);
  t.join();
  ADBG_REACHABLE(v == 0, "before the post");
  ADBG_REACHABLE(v == 1, "after the post");
}

ADBG_TEST(errorcheck_mutex) {
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
  pthread_mutex_t m;
  pthread_mutex_init(&m, &a);
  ADBG_ASSERT(pthread_mutex_unlock(&m) == EPERM);
  ADBG_ASSERT(pthread_mutex_lock(&m) == 0);
  ADBG_ASSERT(pthread_mutex_lock(&m) == EDEADLK);
  ADBG_ASSERT(pthread_mutex_unlock(&m) == 0);
}

ADBG_TEST(try_lock_by_the_writer) {
  pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER;
  pthread_rwlock_wrlock(&l);
  ADBG_ASSERT(pthread_rwlock_tryrdlock(&l) == EBUSY);
  ADBG_ASSERT(pthread_rwlock_rdlock(&l) == EDEADLK);
  pthread_rwlock_unlock(&l);
}

// expect unlock_of_anothers_mutex: assertion
ADBG_TEST(unlock_of_anothers_mutex) {
  mutex m;
  m.lock();
  thread t([&] { m.unlock(); });
  t.join();
}
