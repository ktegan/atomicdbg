// ADBG_POOL_FREE and ADBG_POOL_ALLOC: blocks of the program's own memory pool.
#include <atomic>
#include <new>
#include <thread>
#include <atomicdbg.h>

using namespace std;

// One block at a time, handed over by an atomic pointer.
template <class T, memory_order Free = memory_order_release, memory_order Alloc = memory_order_acquire> struct Pool {
  alignas(T) char mem[sizeof(T)];
  atomic<void *> next{mem};

  Pool() { ADBG_POOL_FREE(mem, sizeof mem); }
  T *get() {
    void *p = next.exchange(nullptr, Alloc);
    if (!p) return nullptr;
    ADBG_POOL_ALLOC(p, sizeof(T));
    return new (p) T();
  }
  void put(T *p) {
    ADBG_POOL_FREE(p, sizeof(T));
    next.store(p, Free);
  }
};

ADBG_TEST(correct) {
  auto *pool = new Pool<int>;
  auto use = [=] {
    if (int *p = pool->get()) ++*p, pool->put(p);
  };
  thread a(use), b(use);
  a.join(), b.join();
  delete pool; // with a free block in it
}

// expect used_after_put: use_after_free
ADBG_TEST(used_after_put) {
  Pool<int> pool;
  int *p = pool.get();
  pool.put(p);
  *p = 1;
}

// expect atomic_after_put: use_after_free
ADBG_TEST(atomic_after_put) {
  Pool<atomic<int>> pool;
  auto *p = pool.get();
  thread([&] { pool.put(p); }).join();
  p->load();
}

// expect put_during_use: data_race
ADBG_TEST(put_during_use) {
  Pool<atomic<int>> pool;
  auto *p = pool.get();
  thread t([&] { p->store(1); });
  pool.put(p);
  t.join();
}

// expect put_twice: use_after_free
ADBG_TEST(put_twice) {
  Pool<int> pool;
  int *p = pool.get();
  pool.put(p), pool.put(p);
}

// Malloc orders a free before the next allocation of the block. A pool must do that itself.
template <memory_order Free, memory_order Alloc> static void reuse() {
  Pool<atomic<int>, Free, Alloc> pool;
  auto *p = pool.get();
  thread t([&] { p->store(1, memory_order_relaxed), pool.put(p); });
  if (auto *q = pool.get()) ADBG_ASSERT(q->load(memory_order_relaxed) == 0);
  t.join();
}
ADBG_TEST(ordered) { reuse<memory_order_release, memory_order_acquire>(); }
// expect relaxed_put: data_race
ADBG_TEST(relaxed_put) { reuse<memory_order_relaxed, memory_order_acquire>(); }
// expect relaxed_get: data_race
ADBG_TEST(relaxed_get) { reuse<memory_order_release, memory_order_relaxed>(); }

// expect freed_with_pool: use_after_free
ADBG_TEST(freed_with_pool) {
  auto *pool = new Pool<int>;
  int *p = pool->get();
  delete pool;
  *p = 1;
}

// Two threads allocate one block, and one of them has just freed it.
// args allocated_twice: --bound -1
// expect allocated_twice: data_race
ADBG_TEST(allocated_twice) {
  static long block;
  thread a([] { ADBG_POOL_ALLOC(&block, sizeof block); });
  thread b([] { ADBG_POOL_FREE(&block, sizeof block); ADBG_POOL_ALLOC(&block, sizeof block); });
  a.join(), b.join();
}

// A use right after a store that lets the other thread go on.
// expect use_after_signal: data_race
ADBG_TEST(use_after_signal) {
  static long block;
  atomic<int> go{0};
  thread t([&] { if (go.load(memory_order_relaxed)) (void)*(volatile long *)&block; });
  go.store(1, memory_order_relaxed);
  ADBG_POOL_ALLOC(&block, sizeof block);
  t.join();
}

// A use without a pointer from the pool is found only before the next ADBG_POOL_ALLOC.
// args use_before_alloc: --bound -1
// expect use_before_alloc: data_race
ADBG_TEST(use_before_alloc) {
  static long block;
  atomic<int> x{0}, y{0};
  thread t([&] {
    x.load(memory_order_relaxed);
    (void)*(volatile long *)&block;
  });
  y.store(1, memory_order_relaxed);
  ADBG_POOL_ALLOC(&block, sizeof block);
  y.load(memory_order_relaxed);
  t.join();
}
