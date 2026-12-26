// Creating, joining and ending threads.
#include "access.h"
#include "analysis.h"
#include "certify.h"
#include "execution.h"
#include "interpose.h"
#include "commute.h"
#include "sched.h"
#include "switch.h"

#include <climits>
#include <future>
#include <limits.h>
#include <unistd.h>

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
  if (!self->str.empty()) sched(NtStores::Stay); // a string operation's last units may repeat
  runKeyDtors();
  ntDrain();
  Thread *t = self;
  t->st = Finished;
  t->endEv = logEv({.kind = EvEnd});
  for (Thread *u : waiters(WJoin, nullptr))
    if (u->wait.tid == t->id) wake(u), u->joins = true;
  if (othersFinished())
    for (Thread *u : waiters(WAll, nullptr)) wake(u);
  progress();
  leaveToOthers();
}

} // namespace adbg

using namespace adbg;

extern "C" {

int __cxa_thread_atexit_impl(void (*)(void *), void *, void *);
extern void *__dso_handle;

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
    if (!pthread_attr_getstack(&at, &lo, &n)) newMemory((uintptr_t)lo, n);
    pthread_attr_destroy(&at);
  }
  logEv({.kind = EvStart, .sync = t->spawnEv});
  // Registered first, so it runs last of the thread's thread_local
  // destructors: their effects come before the thread ends. With one kernel
  // thread it does not return.
  __cxa_thread_atexit_impl([](void *) { threadExit(); }, nullptr, &__dso_handle);
  __adbg_clear();
  return t->ret = t->fn(t->arg);
}

// Newest first: handles of joined threads are reused.
static Thread *byHandle(pthread_t h) {
  for (int i = nthreads - 1; i >= 0; --i)
    if (pthread_equal(T[i]->handle, h)) return T[i];
  return nullptr;
}

int pthread_create(pthread_t *th, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
  if (!interposed()) return REAL(pthread_create)(th, attr, fn, arg);
  schedCommuting();
  stepIs(StepAlone);
  if (nthreads >= kMaxThreads) fail(StError, self->lastSrc, "more than %d threads", kMaxThreads);
  checkAnalysis(self->id, S->nevents, self->lastSrc, "it starts a thread");
  Thread *n = new Thread;
  n->id = nthreads;
  n->vc = self->vc;
  n->vc.c[n->id] = 1;
  n->lastInput = self->lastInput;
  n->dep = self->dep;
  n->fn = fn;
  n->arg = arg;
  n->spawnEv = logEv({.kind = EvSpawn, .order = Release, .other = n->id, .src = self->lastSrc});
  n->dep.c[self->id] = n->spawnEv + 1;
  T[nthreads++] = n;
  S->spawners[n->id] |= 1u << self->id;
  n->lin = mix(self->lin, ++self->nspawned);
  n->branched = true;
  certifySpawned(*n);
  self->tick();
  if (int e = REAL(pthread_create)(&n->handle, attr, trampoline, n)) { // refused: as if the thread had ended at once
    n->st = Finished;
    n->joined = true;
    return e;
  }
  plainWrite((uintptr_t)th, sizeof *th, &n->handle, self->lastSrc); // the new thread may not rely on it
  int state = PTHREAD_CREATE_JOINABLE;
  if (attr) pthread_attr_getdetachstate(attr, &state);
  n->detached = state == PTHREAD_CREATE_DETACHED;
  waitUntilReady(n);
  return 0;
}

// The threads share a kernel thread. These ids are the same in all executions.
pid_t gettid() { return interposed() ? 1000000 + self->id : REAL(gettid)(); }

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
  Thread *t = interposed() ? byHandle(th) : nullptr;
  if (!t) return REAL(pthread_join)(th, ret);
  if (t == self) return EDEADLK;
  self->joining = t->id;
  schedCommuting();
  self->joining = -1;
  stepIs(StepAlone);
  for (;;) {
    if (t->joined || t->detached)
      fail(StAssert, self->lastSrc, "undefined behavior: T%d joins T%d, which was %s before", self->id, t->id, t->joined ? "joined" : "detached");
    if (t->st == Finished) break;
    block({.kind = WJoin, .tid = t->id});
  }
  self->vc.join(t->vc);
  self->dep.join(t->dep);
  self->dep.c[t->id] = t->endEv + 1;
  t->joined = true;
  if (t->clearedEv >= 0 && self->clearedEv < 0) self->clearedEv = S->nevents;
  logEv({.kind = EvJoin, .order = Acquire, .sync = t->endEv, .other = t->id, .src = self->lastSrc});
  if (ret) plainWrite((uintptr_t)ret, sizeof *ret, &t->ret, self->lastSrc);
  return 0;
}

int pthread_detach(pthread_t th) {
  if (Thread *t = interposed() ? byHandle(th) : nullptr) {
    if (t->joined || t->detached)
      fail(StAssert, self->lastSrc, "undefined behavior: T%d detaches T%d, which was %s before", self->id, t->id, t->joined ? "joined" : "detached");
    for (Thread *u : waiters(WJoin, nullptr))
      if (u->wait.tid == t->id) fail(StAssert, self->lastSrc, "undefined behavior: T%d detaches T%d, which T%d joins", self->id, t->id, u->id);
    t->detached = true;
  }
  return REAL(pthread_detach)(th);
}

void pthread_exit(void *ret) {
  if (active() && !self->id) fail(StError, self->lastSrc, "pthread_exit in the test function is not supported");
  if (active()) self->ret = ret;
  ((void (*)(void *))dlsym(RTLD_NEXT, "pthread_exit"))(ret);
  __builtin_unreachable();
}

// At once: exit would run the thread's destructors, and so end the thread.
void exit(int code) {
  if (active()) fail(StError, self->lastSrc, "the test calls exit(%d)", code);
  REAL(exit)(code);
  __builtin_unreachable();
}

} // extern "C"

// libstdc++ stores the result where nothing is instrumented.
void std::__future_base::_State_baseV2::_Make_ready::_M_set() {
  fail(StError, self ? self->lastSrc : nullptr, "a result made ready at thread exit is not supported");
}
