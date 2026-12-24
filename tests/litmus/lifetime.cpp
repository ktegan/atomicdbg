// Objects that threads create, destroy or reuse too early, and memory that is
// used again.
#include <atomicdbg.h>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <pthread.h>
#include <semaphore.h>
#include <sys/mman.h>
#include <thread>
using namespace std;

// ---- destroyed while another thread may still use it
// The waiter may see `ready` and destroy the queue before the notify.
struct Queue { mutex m; condition_variable cv; bool ready = false; };
template <bool UnderLock> void handOver() {
  auto *q = new Queue;
  thread t([=] {
    unique_lock l(q->m);
    q->ready = true;
    if (!UnderLock) l.unlock();
    q->cv.notify_one();
  });
  {
    unique_lock l(q->m);
    q->cv.wait(l, [&] { return q->ready; });
  }
  delete q;
  t.join();
}
// expect notify_after_unlock: data_race
ADBG_TEST(notify_after_unlock) { handOver<false>(); }
ADBG_TEST(notify_under_lock) { handOver<true>(); }

// expect mutex_after_delete: data_race
ADBG_TEST(mutex_after_delete) {
  auto *m = new mutex;
  thread t([=] { lock_guard l(*m); });
  delete m;
  t.join();
}
ADBG_TEST(sem_then_delete) {
  auto *s = new sem_t;
  sem_init(s, 0, 0);
  thread t([=] { sem_post(s); });
  sem_wait(s);
  delete s;
  t.join();
}
// expect sem_init_race: data_race
ADBG_TEST(sem_init_race) {
  static sem_t s;
  thread t([] { sem_post(&s); });
  sem_init(&s, 0, 0);
  t.join();
}
// expect destroy_with_waiter: assertion
ADBG_TEST(destroy_with_waiter) {
  static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  static pthread_cond_t c = PTHREAD_COND_INITIALIZER;
  static bool waits, late;
  waits = late = false;
  thread t([] {
    pthread_mutex_lock(&m);
    waits = !late;
    if (waits) pthread_cond_wait(&c, &m);
    pthread_mutex_unlock(&m);
  });
  pthread_mutex_lock(&m);
  late = !waits;
  if (waits) pthread_cond_destroy(&c);
  pthread_mutex_unlock(&m);
  t.join();
}

// ---- results written through pointers
// The new thread may run before pthread_create stores its handle.
// expect handle_race: data_race
ADBG_TEST(handle_race) {
  static pthread_t t;
  static volatile unsigned long seen;
  pthread_create(&t, nullptr, [](void *) -> void * { seen = t; return nullptr; }, nullptr);
  pthread_join(t, nullptr);
}

// ---- memory that is used again
// One thread frees blocks that the library may give to the other. What the
// first did with them is no race with the new owner.
template <class F> void reuse(size_t n, F alloc) {
  void *b[24];
  for (void *&p : b) p = malloc(n);
  atomic<int> freed{0};
  thread t([&] {
    for (int i = 0; i < 24; i += 2) free(b[i]);
    freed.store(1, memory_order_relaxed);
  });
  if (freed.load(memory_order_relaxed))
    for (int i = 0; i < 12; ++i) alloc()[0] = 'x';
  t.join();
}
ADBG_TEST(reuse_by_strdup) { reuse(40, [] { return strdup("0123456789012345678901234567890123456"); }); }
ADBG_TEST(reuse_by_posix_memalign) {
  reuse(40, [] { void *p; return posix_memalign(&p, 16, 40) ? nullptr : (char *)p; });
}
ADBG_TEST(reuse_by_asprintf) {
  reuse(40, [] { char *p; return asprintf(&p, "%037d", 1) < 0 ? nullptr : p; });
}
ADBG_TEST(reuse_by_mmap) {
  static atomic<int> done;
  done = 0;
  auto map = [] { return (char *)mmap(nullptr, 1 << 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); };
  char *p = map();
  thread t([=] { p[0] = 1; munmap(p, 1 << 16); done.store(1, memory_order_relaxed); });
  if (done.load(memory_order_relaxed)) map()[0] = 2;
  t.join();
}
// A new mutex at the old address does not order what the old one did.
// expect new_mutex_same_address: data_race
ADBG_TEST(new_mutex_same_address) {
  static int data;
  static atomic<bool> gone;
  gone = false;
  auto *m = new mutex;
  thread t([=] {
    data = 1;
    { lock_guard l(*m); }
    delete m;
    gone.store(true, memory_order_relaxed);
  });
  if (gone.load(memory_order_relaxed)) {
    auto *n = new mutex;
    lock_guard l(*n);
    data = 2;
  }
  t.join();
}
