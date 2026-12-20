// A C global named like a mangled type ("v" is void) keeps its name in traces.
#include <atomicdbg.h>
#include <pthread.h>
#include <stdatomic.h>
static atomic_int v;
static void *w(void *p) { atomic_store_explicit(&v, 1, memory_order_relaxed); return p; }
ADBG_TEST(c_name) {
  pthread_t t; pthread_create(&t, 0, w, 0);
  ADBG_ASSERT(atomic_load_explicit(&v, memory_order_relaxed) == 0, "v");
  pthread_join(t, 0);
}
