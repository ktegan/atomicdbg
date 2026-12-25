// Calls of the C library and of libstdc++ that the runtime replaces.
#include <atomicdbg.h>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <future>
#include <linux/futex.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <sstream>
#include <string>
#include <sys/syscall.h>
#include <thread>
#include <threads.h>
#include <time.h>
#include <unistd.h>

// ---------------------------------------------------------------- threads
// expect exit_in_thread: error
ADBG_TEST(exit_in_thread) {
  std::atomic<int> x{0};
  std::thread t([&] { if (x.load() == 0) exit(1); });
  t.join();
}

// A recursive lock that names its owner by thread id.
ADBG_TEST(gettid_differs) {
  std::atomic<int> owner{0};
  int n = 0, c = 0;
  auto lock = [&](int me) {
    int z = 0;
    if (owner.load(std::memory_order_relaxed) == me) { ++n; return; }
    while (!owner.compare_exchange_strong(z, me, std::memory_order_acquire)) z = 0;
    n = 1;
  };
  auto unlock = [&] { if (--n == 0) owner.store(0, std::memory_order_release); };
  std::thread t([&] { lock(gettid()); ++c; unlock(); });
  lock(syscall(SYS_gettid));
  lock(gettid());
  ++c;
  unlock();
  unlock();
  t.join();
  ADBG_ASSERT(c == 2);
}

// expect join_created_detached: assertion
ADBG_TEST(join_created_detached) {
  pthread_attr_t a;
  pthread_attr_init(&a);
  pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
  pthread_t t;
  pthread_create(&t, &a, [](void *p) { return p; }, nullptr);
  pthread_join(t, nullptr);
}
// expect join_thrd_detached: assertion
ADBG_TEST(join_thrd_detached) {
  thrd_t t;
  thrd_create(&t, [](void *) { return 0; }, nullptr);
  thrd_detach(t);
  thrd_join(t, nullptr);
}
// expect join_detaches_itself: assertion
ADBG_TEST(join_detaches_itself) {
  pthread_t t;
  pthread_create(&t, nullptr, [](void *p) { pthread_detach(pthread_self()); return p; }, nullptr);
  pthread_join(t, nullptr);
}
// expect join_each_other: deadlock
ADBG_TEST(join_each_other) {
  static pthread_t main;
  main = pthread_self();
  std::thread t([] { pthread_join(main, nullptr); });
  t.join();
}

// expect kill_unsupported: error
ADBG_TEST(kill_unsupported) {
  std::thread t([] {});
  pthread_kill(t.native_handle(), SIGUSR1);
  t.join();
}

// expect ready_at_thread_exit: error
ADBG_TEST(ready_at_thread_exit) {
  std::promise<int> p;
  std::thread t([&] { p.set_value_at_thread_exit(3); });
  t.join();
}

// ---------------------------------------------------------------- locks taken by a global constructor
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER, twice = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static pthread_rwlock_t written = PTHREAD_RWLOCK_INITIALIZER, readBy2 = PTHREAD_RWLOCK_INITIALIZER;
static pthread_spinlock_t spin;
static struct Init {
  Init() {
    pthread_mutex_lock(&m);
    pthread_mutex_lock(&twice);
    pthread_mutex_lock(&twice);
    pthread_rwlock_wrlock(&written);
    pthread_rwlock_rdlock(&readBy2);
    pthread_rwlock_rdlock(&readBy2);
    pthread_spin_init(&spin, 0);
    pthread_spin_lock(&spin);
  }
} init;

ADBG_TEST(held_before_test) {
  std::thread t([] {
    ADBG_ASSERT(pthread_mutex_trylock(&m) == EBUSY);
    ADBG_ASSERT(pthread_mutex_trylock(&twice) == EBUSY);
    ADBG_ASSERT(pthread_rwlock_tryrdlock(&written) == EBUSY);
    ADBG_ASSERT(pthread_rwlock_trywrlock(&readBy2) == EBUSY);
    ADBG_ASSERT(pthread_spin_trylock(&spin) == EBUSY);
  });
  t.join();
  pthread_mutex_unlock(&m);
  pthread_mutex_unlock(&twice);
  pthread_mutex_unlock(&twice);
  pthread_rwlock_unlock(&written);
  pthread_rwlock_unlock(&readBy2);
  pthread_rwlock_unlock(&readBy2);
  pthread_spin_unlock(&spin);
  ADBG_ASSERT(pthread_mutex_trylock(&m) == 0);
  ADBG_ASSERT(pthread_rwlock_trywrlock(&readBy2) == 0);
  ADBG_ASSERT(pthread_spin_trylock(&spin) == 0);
}
// expect relock_held_before_test: deadlock
ADBG_TEST(relock_held_before_test) { pthread_mutex_lock(&m); }
// expect unlock_too_often: assertion
ADBG_TEST(unlock_too_often) {
  pthread_mutex_unlock(&m);
  pthread_mutex_unlock(&m);
}

// ---------------------------------------------------------------- times
static timespec ts;
template <class F> static void raceWith(F f) {
  std::thread t(f);
  ts.tv_nsec = 1;
  t.join();
}
// expect race_nanosleep: data_race
ADBG_TEST(race_nanosleep) { raceWith([] { nanosleep(&ts, nullptr); }); }
// expect race_clock_nanosleep: data_race
ADBG_TEST(race_clock_nanosleep) { raceWith([] { clock_nanosleep(CLOCK_MONOTONIC, 0, &ts, nullptr); }); }
// expect race_sem_deadline: data_race
ADBG_TEST(race_sem_deadline) {
  raceWith([] {
    sem_t s;
    sem_init(&s, 0, 0);
    sem_timedwait(&s, &ts);
  });
}
// expect race_futex_timeout: data_race
ADBG_TEST(race_futex_timeout) {
  raceWith([] {
    std::atomic<int> f{0};
    syscall(SYS_futex, &f, FUTEX_WAIT, 0, &ts, nullptr, 0);
  });
}

// As Linux 7.0 and glibc do.
ADBG_TEST(invalid_times) {
  pthread_mutex_t free = PTHREAD_MUTEX_INITIALIZER;
  pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER;
  sem_t s;
  sem_init(&s, 0, 1);
  int f = 0;
  timespec bad = {0, 1000000000}, ms = {0, 1000000};
  ADBG_ASSERT(pthread_mutex_timedlock(&free, &bad) == 0);
  ADBG_ASSERT(pthread_mutex_unlock(&free) == 0);
  ADBG_ASSERT(pthread_mutex_clocklock(&free, CLOCK_BOOTTIME, &ms) == EINVAL);
  ADBG_ASSERT(pthread_rwlock_timedrdlock(&l, &bad) == EINVAL);
  ADBG_ASSERT(sem_timedwait(&s, &bad) == -1 && errno == EINVAL);
  ADBG_ASSERT(clock_nanosleep(CLOCK_THREAD_CPUTIME_ID, 0, &ms, nullptr) == EINVAL);
  ADBG_ASSERT(clock_nanosleep(99, 0, &ms, nullptr) == EINVAL);
  ADBG_ASSERT(syscall(SYS_futex, &f, FUTEX_WAIT | FUTEX_CLOCK_REALTIME, 0, &ms, nullptr, 0) == -1 && errno == ENOSYS);
}
ADBG_TEST(sleeps_past_the_clock) {
  timespec before, after;
  clock_gettime(CLOCK_REALTIME, &before);
  for (int i = 0; i < 4; ++i) sleep(-1u);
  clock_gettime(CLOCK_REALTIME, &after);
  ADBG_ASSERT(after.tv_sec > before.tv_sec && after.tv_nsec >= 0);
}

// ---------------------------------------------------------------- new memory
// A thread frees blocks. get returns one of them, as its own.
template <class Get> static void reuse(size_t n, Get get) {
  static std::atomic<bool> freed;
  static char *p[1000];
  for (char *&q : p) q = (char *)malloc(n), (void)!malloc(16);
  std::thread t([] {
    for (char *q : p) free(q);
    freed.store(true, std::memory_order_relaxed);
  });
  if (freed.load(std::memory_order_relaxed))
    for (int i = 0; i < 300; ++i) get()[1] = 'c';
  t.join();
}
ADBG_TEST(new_reallocarray) { reuse(100, [] { return (char *)reallocarray(malloc(24), 1, 100); }); }
ADBG_TEST(new_getcwd) { reuse(100, [] { return getcwd(nullptr, 100); }); }
ADBG_TEST(new_realpath) { reuse(24, [] { return realpath("/usr/", nullptr); }); }
ADBG_TEST(new_getline) {
  reuse(120, [] {
    char *s = nullptr;
    size_t n = 0;
    FILE *f = fmemopen((void *)"abc\n", 4, "r");
    (void)!getline(&s, &n, f);
    return s;
  });
}
ADBG_TEST(new_in_libstdcxx) {
  reuse(101, [] {
    std::ostringstream o;
    o << std::string(100, 'x');
    return (new std::string(o.str()))->data();
  });
}
