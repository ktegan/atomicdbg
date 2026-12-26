// --model c++: load buffering through locks. A store after an unlock, post or
// notify may take effect before it. A thread that sees the store may then
// still find the lock taken, or start to wait and get the notify.
#include <atomicdbg.h>
#include <atomic>
#include <climits>
#include <linux/futex.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>

constexpr auto RLX = std::memory_order_relaxed, ACQ = std::memory_order_acquire, REL = std::memory_order_release;
static constexpr timespec kFar{LONG_MAX / 2, 0};

static void both(auto a, auto b) {
  std::thread t(a), u(b);
  t.join();
  u.join();
}

// args lb_mutex_cxx: --model c++
ADBG_TEST(lb_mutex_cxx) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  std::atomic<int> y{0};
  both([&] { pthread_mutex_lock(&m); pthread_mutex_unlock(&m); y.store(1, RLX); },
       [&] { ADBG_REACHABLE(y.load(ACQ) && pthread_mutex_trylock(&m), "y=1, still locked"); });
}

// A release store does not take effect before the unlock.
// args lb_mutex_release_cxx: --model c++
ADBG_TEST(lb_mutex_release_cxx) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  std::atomic<int> y{0};
  both([&] { pthread_mutex_lock(&m); pthread_mutex_unlock(&m); y.store(1, REL); },
       [&] { if (y.load(ACQ)) ADBG_ASSERT(!pthread_mutex_trylock(&m), "locked"); });
}

// The store also takes effect before the lock.
// args lb_mutex_taken_cxx: --model c++
ADBG_TEST(lb_mutex_taken_cxx) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  std::atomic<int> y{0};
  int busy = 0;
  both([&] { busy = pthread_mutex_trylock(&m); y.store(1, RLX); },
       [&] { ADBG_REACHABLE(y.load(ACQ) && !pthread_mutex_trylock(&m), "y=1, not locked yet"); });
  ADBG_REACHABLE(busy, "found it locked");
}

// args lb_rwlock_writer_cxx: --model c++
ADBG_TEST(lb_rwlock_writer_cxx) {
  pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER;
  std::atomic<int> y{0};
  both([&] { pthread_rwlock_wrlock(&l); pthread_rwlock_unlock(&l); y.store(1, RLX); },
       [&] { ADBG_REACHABLE(y.load(ACQ) && pthread_rwlock_tryrdlock(&l), "y=1, still locked"); });
}

// args lb_rwlock_reader_cxx: --model c++
ADBG_TEST(lb_rwlock_reader_cxx) {
  pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER;
  std::atomic<int> y{0};
  both([&] { pthread_rwlock_rdlock(&l); pthread_rwlock_unlock(&l); y.store(1, RLX); },
       [&] { ADBG_REACHABLE(y.load(ACQ) && pthread_rwlock_trywrlock(&l), "y=1, still locked"); });
}

// The posting thread has read nothing.
// args lb_semaphore_cxx: --model c++
ADBG_TEST(lb_semaphore_cxx) {
  sem_t s;
  sem_init(&s, 0, 0);
  std::atomic<int> y{0};
  both([&] { sem_post(&s); y.store(1, RLX); },
       [&] { ADBG_REACHABLE(y.load(ACQ) && sem_trywait(&s), "y=1, no post yet"); });
}

// args lb_semaphore_taken_cxx: --model c++
ADBG_TEST(lb_semaphore_taken_cxx) {
  sem_t s;
  sem_init(&s, 0, 1);
  std::atomic<int> y{0};
  int busy = 0;
  bool r = false;
  both([&] { busy = sem_trywait(&s); y.store(1, RLX); },
       [&] { r = y.load(ACQ) && !sem_trywait(&s); });
  ADBG_REACHABLE(busy && r, "each before the other");
}

// Notifies and waits have one order, but notify does not synchronize with the
// wait. Without spurious wakeups, the wait ends only by the notify or its timeout.
// args lb_notify_cxx: --model c++ --spurious 0
ADBG_TEST(lb_notify_cxx) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t c = PTHREAD_COND_INITIALIZER;
  std::atomic<int> y{0};
  both([&] { pthread_cond_signal(&c); y.store(1, RLX); },
       [&] {
         pthread_mutex_lock(&m);
         ADBG_REACHABLE(y.load(ACQ) && !pthread_cond_timedwait(&c, &m, &kFar), "y=1, then notified");
         pthread_mutex_unlock(&m);
       });
}

// The kernel locks its queue for the wait and for the wake, so the store comes
// after the wait.
// args lb_futex_cxx: --model c++ --spurious 0
ADBG_TEST(lb_futex_cxx) {
  std::atomic<int> y{0}, f{0};
  both([&] { syscall(SYS_futex, &f, FUTEX_WAKE, 1); y.store(1, RLX); },
       [&] { if (y.load(ACQ)) ADBG_ASSERT(syscall(SYS_futex, &f, FUTEX_WAIT_BITSET, 0, &kFar, nullptr, ~0u), "woken"); });
}

// ---------------------------------------------------------------- the hardware models
// Taking the semaphore is an acquire. On x86 it comes before the store, so a
// thread that sees the store sees it taken. C++ allows the old count.
static bool oldCount() {
  sem_t s;
  sem_init(&s, 0, 1);
  std::atomic<int> y{0};
  int v = 0;
  both([&] { sem_wait(&s); y.store(1, RLX); },
       [&] { if (y.load(ACQ)) sem_getvalue(&s, &v); });
  return v == 1;
}
// args sem_old_count_x86: --model x86
ADBG_TEST(sem_old_count_x86) { ADBG_ASSERT(!oldCount()); }
// args sem_old_count_cxx: --model c++
ADBG_TEST(sem_old_count_cxx) { ADBG_REACHABLE(oldCount(), "the old count"); }

// Store buffering between a lock and a variable. The fences forbid it.
static void lockAndStore() {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  std::atomic<int> y{0};
  int seen = 0, busy = 0;
  both([&] {
         pthread_mutex_lock(&m);
         pthread_mutex_unlock(&m);
         std::atomic_thread_fence(std::memory_order_seq_cst);
         seen = y.load(RLX);
       },
       [&] {
         y.store(1, RLX);
         std::atomic_thread_fence(std::memory_order_seq_cst);
         busy = pthread_mutex_trylock(&m);
         if (!busy) pthread_mutex_unlock(&m);
       });
  ADBG_ASSERT(seen || !busy);
}
// args sb_mutex_x86: --model x86
ADBG_TEST(sb_mutex_x86) { lockAndStore(); }
// args sb_mutex_aarch64: --model aarch64
ADBG_TEST(sb_mutex_aarch64) { lockAndStore(); }
// args sb_mutex_riscv: --model riscv
ADBG_TEST(sb_mutex_riscv) { lockAndStore(); }
