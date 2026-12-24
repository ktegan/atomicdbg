// Mutexes, condition variables and spinlocks protecting plain data.
#include <atomic>
#include <condition_variable>
#include <future>
#include <mutex>
#include <pthread.h>
#include <thread>
#include "atomicdbg.h"
using namespace std;

int counter;

ADBG_TEST(mutex_counter) {
  mutex m;
  counter = 0;
  auto inc = [&] { for (int i = 0; i < 2; ++i) { lock_guard<mutex> g(m); ++counter; } };
  thread a(inc), b(inc);
  a.join(); b.join();
  ADBG_ASSERT(counter == 4, "lost update");
}

// expect unprotected_counter: data_race
ADBG_TEST(unprotected_counter) {
  counter = 0;
  thread a([] { ++counter; }), b([] { ++counter; });
  a.join(); b.join();
}

// expect lock_order_inversion: deadlock
ADBG_TEST(lock_order_inversion) {
  mutex m1, m2;
  thread a([&] { lock_guard<mutex> g1(m1); lock_guard<mutex> g2(m2); });
  thread b([&] { lock_guard<mutex> g2(m2); lock_guard<mutex> g1(m1); });
  a.join(); b.join();
}

ADBG_TEST(condvar_handoff) {
  mutex m;
  condition_variable cv;
  bool ready = false;
  int value = 0;
  thread consumer([&] {
    unique_lock<mutex> l(m);
    cv.wait(l, [&] { return ready; });
    ADBG_ASSERT(value == 7, "value");
  });
  thread producer([&] {
    { lock_guard<mutex> g(m); value = 7; ready = true; }
    cv.notify_one();
  });
  producer.join(); consumer.join();
}

// Waiting without checking a predicate loses the wakeup if notify runs first.
// expect condvar_lost_wakeup: deadlock
ADBG_TEST(condvar_lost_wakeup) {
  mutex m;
  condition_variable cv;
  thread consumer([&] { unique_lock<mutex> l(m); cv.wait(l); });
  thread producer([&] { cv.notify_one(); });
  producer.join(); consumer.join();
}

template <memory_order Acq, memory_order Rel>
void spinlock_counter() {
  atomic<bool> locked{false};
  counter = 0;
  auto inc = [&] {
    while (locked.exchange(true, Acq)) {}
    ++counter;
    locked.store(false, Rel);
  };
  thread a(inc), b(inc);
  a.join(); b.join();
  ADBG_ASSERT(counter == 2, "lost update");
}
ADBG_TEST(spinlock_acquire_release) { spinlock_counter<memory_order_acquire, memory_order_release>(); }
// expect spinlock_relaxed: data_race
ADBG_TEST(spinlock_relaxed) { spinlock_counter<memory_order_relaxed, memory_order_relaxed>(); }

// Test-and-test-and-set with compare_exchange_weak.
ADBG_TEST(ttas_cas_lock) {
  atomic<int> lock{0};
  counter = 0;
  auto inc = [&] {
    for (;;) {
      while (lock.load(memory_order_relaxed)) {}
      int e = 0;
      if (lock.compare_exchange_weak(e, 1, memory_order_acquire, memory_order_relaxed)) break;
    }
    ++counter;
    lock.store(0, memory_order_release);
  };
  thread a(inc), b(inc);
  a.join(); b.join();
  ADBG_ASSERT(counter == 2, "lost update");
}

// A thread waits forever for a flag nobody sets.
// expect spin_forever: livelock
ADBG_TEST(spin_forever) {
  atomic<int> flag{0};
  thread a([&] { while (!flag.load(memory_order_acquire)) {} });
  a.join();
}

// pthread key destructors run at thread exit, before join returns, while the
// thread is still scheduled.
atomic<int> keyX, keyY;
pthread_key_t key;

ADBG_TEST(key_destructor) {
  keyX.store(0, memory_order_relaxed);
  keyY.store(0, memory_order_relaxed);
  pthread_key_create(&key, [](void *) { keyY.store(keyY.load(memory_order_relaxed) + 1, memory_order_relaxed); });
  thread a([] { int x = keyX.load(memory_order_relaxed); pthread_setspecific(key, &key); ADBG_OBSERVE("x", x); });
  thread b([] { int y = keyY.load(memory_order_relaxed); keyX.store(1, memory_order_relaxed); ADBG_OBSERVE("y", y); });
  a.join();
  ADBG_ASSERT(keyY.load(memory_order_relaxed) == 1, "key destructor had not run when join returned");
  b.join();
  pthread_key_delete(key);
}

// expect spurious_is_not_timeout: assertion
// A spurious wakeup and a timeout leave the same events, but the caller can tell them apart.
ADBG_TEST(spurious_is_not_timeout) {
  mutex m;
  condition_variable cv;
  atomic<int> x{0};
  unique_lock<mutex> l(m);
  bool timedOut = cv.wait_for(l, chrono::milliseconds(1)) == cv_status::timeout;
  x.store(1);
  ADBG_ASSERT(timedOut, "woke spuriously");
}

int initLocal(bool fail) {
  once_flag f;
  int n = 0;
  for (int i = 0; i < 2; ++i)
    try { call_once(f, [&] { if (fail && !i) throw 1; ++n; }); } catch (int) {}
  return n;
}

// The second call's flag is a new object in the same place. An initialization that throws runs again.
ADBG_TEST(once_flag_reused_or_throws) {
  ADBG_ASSERT(initLocal(false) == 1, "first flag");
  ADBG_ASSERT(initLocal(false) == 1, "second flag");
  ADBG_ASSERT(initLocal(true) == 1, "after an exception");
}

// Threads keep their thread_local variables apart, run the destructors when
// they end, and pass on their result, also through pthread_exit.
static atomic<int> ended;
static thread_local int mine = 5;
struct AtEnd { ~AtEnd() { ended.fetch_add(10); } };
static void *returns(void *) { thread_local AtEnd d; (void)d; ended.fetch_add(1); return (void *)(long)++mine; }
static void *exits(void *) { AtEnd d; ended.fetch_add(1); pthread_exit((void *)7L); }
ADBG_TEST(thread_results) {
  pthread_t s, t;
  void *a, *b;
  mine = 40;
  pthread_create(&s, nullptr, returns, nullptr);
  pthread_create(&t, nullptr, exits, nullptr);
  pthread_join(s, &a);
  pthread_join(t, &b);
  ADBG_ASSERT((long)a == 6 && (long)b == 7 && ended == 22 && mine == 40, "results, destructors or thread_local");
}

// While there is one thread, shared_ptr reads both of its counts with one
// load and updates them with plain writes. Later it updates each atomically.
// expect task_in_thread: bounded
ADBG_TEST(task_in_thread) {
  std::packaged_task<int()> task([] { return 3; });
  auto f = task.get_future();
  std::thread t(std::move(task));
  ADBG_ASSERT(f.get() == 3);
  t.join();
}
