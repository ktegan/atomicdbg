// Native stress runs of ADBG_TEST tests (adbg stress). The tests are built
// with the real compiler and optimization and no instrumentation, and run
// many times on this machine's hardware. Prints how many runs failed an
// assertion and how often each set of ADBG_OBSERVE values came up. Seeing an
// outcome proves it can happen here; not seeing it proves nothing. So an
// ADBG_REACHABLE condition that was never true is printed, but is no failure.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_OBS 32
#define MAX_OUTCOMES 4096

static struct test { const char *name; void (*fn)(void); } *tests;
static int ntests;

void __adbg_register_test(const char *name, void (*fn)(void)) {
  tests = realloc(tests, (ntests + 1) * sizeof *tests);
  tests[ntests++] = (struct test){name, fn};
}

static void too_many(const char *what, int max) {
  printf("adbg: more than %d %s\n", max, what);
  fflush(stdout);
  _exit(2);
}

// The test that runs, for one that exits or crashes.
static const char *running;
static long run;
static void at_exit(void) {
  if (!running) return;
  printf("FAIL  %s  exit called in run %ld\n", running, run);
  fflush(stdout);
  _exit(1);
}
static void on_crash(int sig) {
  char b[256];
  int n = snprintf(b, sizeof b, "FAIL  %.150s  %s in run %ld\n", running ? running : "(no test)", strsignal(sig), run);
  if (write(1, b, n) < 0) {}
  raise(sig); // the default action: SA_RESETHAND
}

static const char *names[MAX_OBS];
static long long vals[MAX_OBS];
static int nobs, seen[MAX_OBS];
static struct { long long v[MAX_OBS]; int seen[MAX_OBS]; long count; } outs[MAX_OUTCOMES];
static int nouts, outs_full;

void __adbg_observe(const char *name, long long v) {
  int i = 0;
  while (i < nobs && strcmp(names[i], name)) ++i;
  if (i == MAX_OBS) too_many("ADBG_OBSERVE names", MAX_OBS);
  if (i == nobs) names[nobs++] = name;
  vals[i] = v;
  seen[i] = 1;
}

static atomic_long fails;
static _Atomic(const char *) fail_msg, fail_src;

void __adbg_assert_fail(const char *msg, const char *src) {
  const char *none = NULL;
  if (atomic_fetch_add(&fails, 1) == 0) { atomic_store(&fail_src, src); atomic_compare_exchange_strong(&fail_msg, &none, msg); }
}

#define MAX_REACH 64
static struct { const char *name; long hits; } reach[MAX_REACH];
static int nreach;

void __adbg_reachable(const char *name, int hit, const char *src) {
  (void)src;
  int i = 0;
  while (i < nreach && strcmp(reach[i].name, name)) ++i;
  if (i == MAX_REACH) too_many("ADBG_REACHABLE conditions", MAX_REACH);
  if (i == nreach) reach[nreach++].name = name;
  reach[i].hits += hit;
}

void __adbg_racy(int enter) { (void)enter; }

// Threads. A test's threads run on a pool of workers that spin while idle, as
// in litmus7. Runs alternate between two schedules.
// - Even runs: a new thread is held until its creator joins a thread, or for
//   at most `hold` spins. Threads that only the joining thread waits for then
//   start together.
// - Odd runs: a new thread starts at once, and its creator waits a random
//   number of spins. The two then overlap if the creator takes part in the
//   test.
// Every thread also waits a random number of spins before it starts.
// thread_local variables keep their values between runs.
static unsigned max_delay = 40;
static long hold = 20000;
static atomic_uint go;  // bumped by each join: held threads start
static int hold_run;    // this run holds new threads
static int fresh_threads;
static atomic_uint delay_seq;

typedef int (*create_t)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static create_t real_create;
static int (*real_join)(pthread_t, void **);
static int (*real_detach)(pthread_t);
static __typeof__(&pthread_exit) real_exit;

// Idle -> Claimed (its creator fills it in) -> Assigned (its worker may run it) -> Done -> Idle
enum { Idle, Claimed, Assigned, Done };
#define POOL 64
#define POOL_TAG ((pthread_t)0x5a5a000000000000ull)
static struct slot {
  atomic_int state;
  atomic_int detached;
  int started; // a worker runs for this slot
  void *(*fn)(void *);
  void *arg, *ret;
  unsigned spins, go;
} pool[POOL];

static unsigned next_delay(void) {
  unsigned x = atomic_fetch_add(&delay_seq, 1) * 2654435761u;
  x ^= x >> 15;
  return max_delay ? x % (max_delay + 1) : 0;
}

static void pause_cpu(long n) {
#if defined(__x86_64__) || defined(__i386__)
  if (n & 1) __builtin_ia32_pause();
#elif defined(__aarch64__)
  if (n & 1) __asm__ volatile("yield");
#endif
  if (n > 1000000) sched_yield();
}

static void resolve(void) {
  if (real_create) return;
  real_join = (int (*)(pthread_t, void **))dlsym(RTLD_NEXT, "pthread_join");
  real_detach = (int (*)(pthread_t))dlsym(RTLD_NEXT, "pthread_detach");
  real_exit = (__typeof__(&pthread_exit))dlsym(RTLD_NEXT, "pthread_exit");
  real_create = (create_t)dlsym(RTLD_NEXT, "pthread_create");
}

static _Thread_local struct slot *mine; // the slot this worker runs for

// The slot's thread has ended. The one that joins or detaches it frees the slot.
static void publish(struct slot *s) {
  atomic_store(&s->state, Done);
  int done = Done;
  if (atomic_load(&s->detached)) atomic_compare_exchange_strong(&s->state, &done, Idle);
}

// pthread_exit ends the worker too: the slot gets a new one.
static void worker_exits(void *p) {
  struct slot *s = p;
  real_detach(pthread_self());
  s->started = 0;
  publish(s);
}

void pthread_exit(void *ret) {
  resolve();
  if (mine) mine->ret = ret;
  real_exit(ret);
}

static void *worker(void *p) {
  struct slot *s = mine = p;
  pthread_cleanup_push(worker_exits, s);
  for (;;) {
    for (long n = 0; atomic_load_explicit(&s->state, memory_order_acquire) != Assigned; ++n) pause_cpu(n);
    for (long n = 0; n < hold && atomic_load_explicit(&go, memory_order_acquire) == s->go; ++n) pause_cpu(0);
    for (volatile unsigned i = 0; i < s->spins; ++i) {}
    s->ret = s->fn(s->arg);
    publish(s);
  }
  pthread_cleanup_pop(0);
  return NULL;
}

struct start { void *(*fn)(void *); void *arg; unsigned spins; };

static void *trampoline(void *p) {
  struct start s = *(struct start *)p;
  free(p);
  for (volatile unsigned i = 0; i < s.spins; ++i) {}
  return s.fn(s.arg);
}

int pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg) {
  resolve();
  if (!fresh_threads && !a)
    for (int i = 0; i < POOL; ++i) {
      struct slot *s = &pool[i];
      int idle = Idle;
      if (atomic_load(&s->state) != Idle || !atomic_compare_exchange_strong(&s->state, &idle, Claimed)) continue;
      if (!s->started) {
        pthread_t w;
        if (real_create(&w, NULL, worker, s)) { atomic_store(&s->state, Idle); break; }
        s->started = 1;
      }
      s->fn = fn, s->arg = arg, s->detached = 0, s->spins = next_delay(), s->go = atomic_load(&go) - !hold_run;
      atomic_store_explicit(&s->state, Assigned, memory_order_release);
      *t = POOL_TAG | (pthread_t)i;
      if (!hold_run)
        for (volatile unsigned k = 0, n = 4 * next_delay(); k < n; ++k) {}
      return 0;
    }
  struct start *s = malloc(sizeof *s);
  *s = (struct start){fn, arg, next_delay()};
  return real_create(t, a, trampoline, s);
}

static struct slot *pooled(pthread_t t) {
  return (t & ~(pthread_t)0xffff) == POOL_TAG && (t & 0xffff) < POOL ? &pool[t & 0xffff] : NULL;
}

int pthread_join(pthread_t t, void **ret) {
  resolve();
  atomic_fetch_add_explicit(&go, 1, memory_order_release);
  struct slot *s = pooled(t);
  if (!s) return real_join(t, ret);
  for (long n = 0; atomic_load_explicit(&s->state, memory_order_acquire) != Done; ++n) pause_cpu(n);
  if (ret) *ret = s->ret;
  atomic_store(&s->state, Idle);
  return 0;
}

int pthread_detach(pthread_t t) {
  resolve();
  struct slot *s = pooled(t);
  if (!s) return real_detach(t);
  atomic_store(&s->detached, 1); // before the state is read here: see publish()
  int done = Done;
  atomic_compare_exchange_strong(&s->state, &done, Idle);
  return 0;
}

static void record(void) {
  int k = 0;
  for (; k < nouts; ++k) {
    int same = 1;
    for (int i = 0; i < nobs && same; ++i) same = outs[k].seen[i] == seen[i] && (!seen[i] || outs[k].v[i] == vals[i]);
    if (same) break;
  }
  if (k == nouts) {
    if (nouts == MAX_OUTCOMES) { outs_full = 1; return; }
    memcpy(outs[k].v, vals, sizeof vals);
    memcpy(outs[k].seen, seen, sizeof seen);
    outs[k].count = 0;
    ++nouts;
  }
  ++outs[k].count;
}

static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
  const char *only = NULL;
  long iters = 100000;
  double secs = 0;
  for (int i = 1; i < argc; ++i) {
    if (!strcmp(argv[i], "--test") && i + 1 < argc) only = argv[++i];
    else if (!strcmp(argv[i], "--iterations") && i + 1 < argc) iters = atol(argv[++i]);
    else if (!strcmp(argv[i], "--time") && i + 1 < argc) secs = atof(argv[++i]);
    else if (!strcmp(argv[i], "--delay") && i + 1 < argc) max_delay = (unsigned)atol(argv[++i]);
    else if (!strcmp(argv[i], "--fresh-threads")) fresh_threads = 1;
    else if (!strcmp(argv[i], "--hold") && i + 1 < argc) hold = atol(argv[++i]);
    else { fprintf(stderr, "usage: %s [--test NAME] [--iterations N] [--time SEC] [--delay SPINS] [--hold SPINS] [--fresh-threads]\n", argv[0]); return 2; }
  }
  setvbuf(stdout, NULL, _IOLBF, 0);
  atexit(at_exit);
  int crashes[] = {SIGSEGV, SIGBUS, SIGFPE, SIGABRT, SIGILL};
  for (int i = 0; i < 5; ++i) sigaction(crashes[i], &(struct sigaction){.sa_handler = on_crash, .sa_flags = SA_RESETHAND | SA_NODEFER}, NULL);
  int bad = 0, ran = 0;
  for (int t = 0; t < ntests; ++t) {
    if (only && strcmp(only, tests[t].name)) continue;
    ++ran;
    nobs = nouts = outs_full = nreach = 0;
    atomic_store(&fails, 0);
    atomic_store(&fail_msg, NULL);
    long n = 0, failed = 0;
    double t0 = now();
    running = tests[t].name;
    for (; !n || (secs > 0 ? now() - t0 < secs : n < iters); ++n) {
      run = n + 1;
      memset(seen, 0, sizeof seen);
      hold_run = !(n & 1);
      long before = atomic_load(&fails);
      tests[t].fn();
      if (atomic_load(&fails) != before) ++failed;
      else record();
    }
    running = NULL;
    printf("%s  %s  %ld runs in %.1fs, %ld failed\n", failed ? "FAIL" : "PASS", tests[t].name, n, now() - t0, failed);
    if (failed) printf("  first failure: %s\n  at %s\n", atomic_load(&fail_msg), atomic_load(&fail_src));
    for (int r = 0; r < nreach; ++r)
      printf("  reachable %s: %s (%ld times)\n", reach[r].name, reach[r].hits ? "seen" : "NOT SEEN", reach[r].hits);
    if (!nobs) nouts = 0;
    if (nouts) printf("    %d outcome(s) in passing runs%s:\n", nouts, outs_full ? " (table full)" : "");
    for (int k = 0; k < nouts; ++k) {
      printf("      %10ld  ", outs[k].count);
      int any = 0;
      for (int i = 0; i < nobs; ++i)
        if (outs[k].seen[i]) any = printf("%s=%lld; ", names[i], outs[k].v[i]);
      printf(any ? "\n" : "(nothing observed)\n");
    }
    bad |= failed > 0;
  }
  if (!ran) { fprintf(stderr, "no test named %s\n", only ? only : "(any)"); return 2; }
  return bad;
}
