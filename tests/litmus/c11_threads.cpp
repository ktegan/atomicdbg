// C11 threads: the checker must control them as it does pthreads.
#include <atomicdbg.h>
#include <atomic>
#include <dlfcn.h>
#include <pthread.h>
#include <threads.h>

static std::atomic<int> x, y;
static int plain;
static thrd_t a, b;

// expect c11_sb: assertion
ADBG_TEST(c11_sb) {
  x = 0, y = 0;
  int r = -1, s = -1;
  thrd_create(&a, [](void *) { x.store(1, std::memory_order_relaxed); return y.load(std::memory_order_relaxed); }, nullptr);
  thrd_create(&b, [](void *) { y.store(1, std::memory_order_relaxed); return x.load(std::memory_order_relaxed); }, nullptr);
  thrd_join(a, &r), thrd_join(b, &s);
  ADBG_ASSERT(r | s, "store buffering");
}

// expect c11_race: data_race
ADBG_TEST(c11_race) {
  thrd_create(&a, [](void *) { return plain = 1; }, nullptr);
  plain = 2;
  thrd_join(a, nullptr);
}

// expect c11_locks: exhaustive
// args c11_locks: --bound -1
ADBG_TEST(c11_locks) {
  static mtx_t m;
  static cnd_t c;
  static once_flag once;
  static tss_t key;
  static int ready, dtors;
  mtx_init(&m, mtx_plain), cnd_init(&c), tss_create(&key, [](void *) { ++dtors; });
  once = ONCE_FLAG_INIT, ready = dtors = plain = 0;
  auto init = [] { ++plain; };
  thrd_create(&a, [](void *f) {
    call_once(&once, *(decltype(init) *)f);
    tss_set(key, &plain);
    mtx_lock(&m);
    ready = 1;
    cnd_signal(&c);
    mtx_unlock(&m);
    thrd_exit(7);
    return 0;
  }, &init);
  call_once(&once, init);
  mtx_lock(&m);
  while (!ready) cnd_wait(&c, &m);
  mtx_unlock(&m);
  int r;
  thrd_join(a, &r);
  ADBG_ASSERT(r == 7 && plain == 1 && dtors == 1, "result, call_once, destructor");
  tss_delete(key);
}

// expect thread_not_ours: error
ADBG_TEST(thread_not_ours) {
  auto create = (decltype(&pthread_create))dlsym(RTLD_NEXT, "pthread_create");
  pthread_t t;
  create(&t, nullptr, [](void *) -> void * { x.store(1); return nullptr; }, nullptr);
  ((decltype(&pthread_join))dlsym(RTLD_NEXT, "pthread_join"))(t, nullptr);
}

// expect barrier_unsupported: error
ADBG_TEST(barrier_unsupported) {
  pthread_barrier_t w;
  pthread_barrier_init(&w, nullptr, 1);
  pthread_barrier_wait(&w);
}
