// C11 threads. glibc's types are the pthread ones, and its functions call
// pthread's without passing through the runtime's.
#include <cerrno>
#include <cstdint>
#include <pthread.h>
#include <threads.h>

static int c11(int r) { return r == 0 ? thrd_success : r == EBUSY ? thrd_busy : r == ETIMEDOUT ? thrd_timedout : thrd_error; }
static pthread_mutex_t *mtx(mtx_t *m) { return (pthread_mutex_t *)m; }
static pthread_cond_t *cnd(cnd_t *c) { return (pthread_cond_t *)c; }

extern "C" {

// As in glibc, the int result is returned in the register of a pointer result.
int thrd_create(thrd_t *t, thrd_start_t fn, void *arg) { return c11(pthread_create(t, nullptr, (void *(*)(void *))(void *)fn, arg)); }
int thrd_join(thrd_t t, int *res) {
  void *r;
  int e = pthread_join(t, &r);
  if (res && !e) *res = (int)(intptr_t)r;
  return c11(e);
}
void thrd_exit(int res) { pthread_exit((void *)(intptr_t)res); }
int mtx_lock(mtx_t *m) { return c11(pthread_mutex_lock(mtx(m))); }
int mtx_trylock(mtx_t *m) { return c11(pthread_mutex_trylock(mtx(m))); }
int mtx_timedlock(mtx_t *m, const struct timespec *abs) { return c11(pthread_mutex_timedlock(mtx(m), abs)); }
int mtx_unlock(mtx_t *m) { return c11(pthread_mutex_unlock(mtx(m))); }
int cnd_wait(cnd_t *c, mtx_t *m) { return c11(pthread_cond_wait(cnd(c), mtx(m))); }
int cnd_timedwait(cnd_t *c, mtx_t *m, const struct timespec *abs) { return c11(pthread_cond_timedwait(cnd(c), mtx(m), abs)); }
int cnd_signal(cnd_t *c) { return c11(pthread_cond_signal(cnd(c))); }
int cnd_broadcast(cnd_t *c) { return c11(pthread_cond_broadcast(cnd(c))); }
void call_once(once_flag *o, void (*fn)()) { pthread_once((pthread_once_t *)o, fn); }
int tss_create(tss_t *key, tss_dtor_t dtor) { return c11(pthread_key_create(key, dtor)); }
void tss_delete(tss_t key) { pthread_key_delete(key); }

} // extern "C"
