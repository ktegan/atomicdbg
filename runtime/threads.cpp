// Creating, joining and ending threads.
#include "access.h"
#include "analysis.h"
#include "certify.h"
#include "execution.h"
#include "interpose.h"
#include "sched.h"
#include "snapshot.h"

#include <climits>
#include <limits.h>

namespace adbg {

// pthread_key_create's destructors, by key (pthread_key_create below).
static std::atomic<void (*)(void *)> keyDtors[PTHREAD_KEYS_MAX];

// Runs the thread's pthread key destructors as glibc would after it, so that
// they run while the thread is still scheduled.
static void runKeyDtors() {
  for (int round = 0; round < PTHREAD_DESTRUCTOR_ITERATIONS; ++round) {
    bool ran = false;
    for (unsigned k = 0; k < PTHREAD_KEYS_MAX; ++k) {
      auto d = keyDtors[k].load(std::memory_order_acquire);
      void *v = d ? pthread_getspecific(k) : nullptr;
      if (!v) continue;
      pthread_setspecific(k, nullptr);
      d(v);
      ran = true;
    }
    if (!ran) return;
  }
}

static void threadExit() {
  if (!self->str.empty()) sched(false); // a string operation's last units may repeat
  runKeyDtors();
  ntDrain();
  Thread *t = self;
  t->st = Finished;
  t->endEv = logEv(EvEnd, Relaxed, nullptr, 0, 0, 0, nullptr);
  bool allDone = true;
  for (int i = 1; i < nthreads; ++i) allDone &= T[i]->st == Finished;
  for (int i = 0; i < nthreads; ++i) {
    Thread *u = T[i];
    if (u->st != Blocked) continue;
    if ((u->wait == WJoin && u->waitTid == t->id) || (u->wait == WAll && allDone)) wake(u);
  }
  progress();
  pickNext(false);
}

} // namespace adbg

using namespace adbg;

extern "C" {

extern "C" int __cxa_thread_atexit_impl(void (*)(void *), void *, void *);
extern "C" void *__dso_handle;

static void *trampoline(void *p) {
  Thread *t = (Thread *)p;
  self = t;
  t->stackTop = (char *)__builtin_frame_address(0);
  waitFirstTurn();
  // glibc reuses the stacks (with their static TLS) of threads that have
  // ended, after they have exited: to this thread they are new memory.
  pthread_attr_t at;
  if (!pthread_getattr_np(pthread_self(), &at)) {
    void *lo;
    size_t n;
    if (!pthread_attr_getstack(&at, &lo, &n)) eraseRange((uintptr_t)lo, n);
    pthread_attr_destroy(&at);
  }
  int ev = logEv(EvStart, Relaxed, nullptr, 0, 0, 0, nullptr);
  S->events[ev].sync = t->spawnEv;
  // Registered first, so it runs last of the thread's thread_local
  // destructors: their effects come before the thread ends. With one kernel
  // thread it does not return.
  __cxa_thread_atexit_impl([](void *) { threadExit(); }, nullptr, &__dso_handle);
  return t->ret = t->fn(t->arg);
}

// Newest first: handles of joined threads are reused.
static Thread *byHandle(pthread_t h) {
  for (int i = nthreads - 1; i > 0; --i)
    if (pthread_equal(T[i]->handle, h)) return T[i];
  return nullptr;
}

int pthread_create(pthread_t *th, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
  if (!active()) return REAL(pthread_create)(th, attr, fn, arg);
  sched(true, true);
  if (nthreads >= kMaxThreads) finish(StError, self->lastSrc, "more than %d threads", kMaxThreads);
  checkAnalysis(self->id, S->nevents, self->lastSrc, "it starts a thread");
  Thread *n = new Thread;
  n->id = nthreads;
  n->vc = self->vc;
  n->vc.c[n->id] = 1;
  n->lastInput = self->lastInput;
  n->dep = self->dep;
  n->fn = fn;
  n->arg = arg;
  n->spawnEv = logEv(EvSpawn, Release, nullptr, 0, 0, 0, self->lastSrc);
  n->dep.c[self->id] = n->spawnEv + 1;
  S->events[n->spawnEv].other = n->id;
  T[nthreads++] = n;
  S->spawners[n->id] |= 1u << self->id;
  n->lin = mix(self->lin, ++self->nspawned);
  if (soloMask >> self->id & 1) soloMask = n->lin == S->certReq.lin ? 1 << n->id : soloMask | 1 << n->id;
  n->branched = true;
  for (Promise &p : Promises) certifyFor(p, n->id);
  self->vc.c[self->id]++;
  int r = REAL(pthread_create)(&n->handle, attr, trampoline, n);
  *th = n->handle;
  if (oneKernelThread && !r) waitWhile(&n->saved, 0);
  return r;
}

int pthread_key_create(pthread_key_t *key, void (*dtor)(void *)) {
  int r = REAL(pthread_key_create)(key, dtor);
  if (r == 0 && *key < PTHREAD_KEYS_MAX) keyDtors[*key].store(dtor, std::memory_order_release);
  return r;
}

int pthread_key_delete(pthread_key_t key) {
  if (key < PTHREAD_KEYS_MAX) keyDtors[key].store(nullptr, std::memory_order_release);
  return REAL(pthread_key_delete)(key);
}

int pthread_join(pthread_t th, void **ret) {
  Thread *t = active() ? byHandle(th) : nullptr;
  if (!t) return REAL(pthread_join)(th, ret);
  self->joining = t->id;
  sched(true, true);
  self->joining = -1;
  while (t->st != Finished) block(WJoin, nullptr, t->id);
  self->vc.join(t->vc);
  self->dep.join(t->dep);
  self->dep.c[t->id] = t->endEv + 1;
  t->joined = true;
  if (t->clearedEv >= 0 && self->clearedEv < 0) self->clearedEv = S->nevents;
  int ev = logEv(EvJoin, Acquire, nullptr, 0, 0, 0, self->lastSrc);
  S->events[ev].sync = t->endEv;
  S->events[ev].other = t->id;
  if (ret) *ret = t->ret;
  return 0;
}

void pthread_exit(void *ret) {
  if (active()) self->ret = ret;
  ((void (*)(void *))dlsym(RTLD_NEXT, "pthread_exit"))(ret);
  __builtin_unreachable();
}

} // extern "C"
