// Plain data under a rwlock and semaphores, for the graph checks.
#include <atomicdbg.h>
#include <pthread.h>
#include <semaphore.h>
#include <thread>

ADBG_TEST(readers_then_writer) {
  static pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER;
  static int data;
  data = 0;
  auto read = [] { pthread_rwlock_rdlock(&l); ADBG_ASSERT(data >= 0, "data"); pthread_rwlock_unlock(&l); };
  std::thread a(read), b(read), c([] { pthread_rwlock_wrlock(&l); data = 1; pthread_rwlock_unlock(&l); });
  a.join(), b.join(), c.join();
}

ADBG_TEST(two_posts) {
  sem_t s;
  sem_init(&s, 0, 0);
  int a = 0, b = 0;
  std::thread t([&] { a = 1; sem_post(&s); }), u([&] { b = 1; sem_post(&s); });
  sem_wait(&s), sem_wait(&s);
  ADBG_ASSERT(a + b == 2, "both posts");
  t.join(), u.join();
}
