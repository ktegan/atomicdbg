// Seqlock variants, in C11 atomics and pthreads so that both atomicdbg and
// GenMC check the same code. One writer publishes {1,1} then {2,2}. A reader
// copies the pair, and retries until the sequence number is even and the same
// before and after. It must never return a torn pair.
//
//   adbg check examples/seqlock_cases.c                       (atomicdbg)
//   genmc -- -DRUN_CASE=fences_atomic_data examples/seqlock_cases.c  (GenMC)
//   validate/genmc_diff.py examples/seqlock_cases.c   (both, compared with the expectations below)
//   adbg stress examples/seqlock_cases.c         (native runs on this machine)
//
// Cases not listed pass.
// expect plain_data: data_race
// expect no_fences: assertion
// expect acquire_second_load: assertion
// expect seq_cst_counter: assertion
// expect rmw_odd_increment: assertion
// expect read_dont_modify_write: assertion
#include <pthread.h>
#include <stdatomic.h>

#ifndef RUN_CASE
#include <atomicdbg.h>
#define CASE(name) ADBG_TEST(name)
#define CHECK(c, msg) ADBG_ASSERT(c, msg)
#define OBSERVE(name, v) ADBG_OBSERVE(name, v)
#else
#include <assert.h>
#define CASE(name) void name(void)
#define CHECK(c, msg) assert(c)
#define OBSERVE(name, v) ((void)0)
#endif

#define RLX memory_order_relaxed
#define ACQ memory_order_acquire
#define REL memory_order_release
#define SC memory_order_seq_cst

static atomic_uint seq;
static int pa, pb;               // plain payload
static atomic_int aa, ab;        // payload as relaxed atomics (Boehm 2012)
static int ra, rb;               // what the reader returned

// Plain payload: the reader's copy races with the writer's, which C++ makes
// undefined behaviour even though the copy is discarded on a retry.
static void *plain_writer(void *p) {
  for (int v = 1; v <= 2; ++v) {
    unsigned s = atomic_load_explicit(&seq, RLX);
    atomic_store_explicit(&seq, s + 1, RLX);
    atomic_thread_fence(REL);
    pa = v;
    pb = v;
    atomic_store_explicit(&seq, s + 2, REL);
  }
  return p;
}
static void plain_reader(void) {
  for (;;) {
    unsigned s0 = atomic_load_explicit(&seq, ACQ);
    if (s0 & 1) continue;
    ra = pa;
    rb = pb;
    atomic_thread_fence(ACQ);
    if (atomic_load_explicit(&seq, RLX) == s0) return;
  }
}

// Relaxed atomic payload. WFENCE/RFENCE select the fences; the counter's
// orders are parameters too.
#define WRITER(name, odd_order, wfence, even_order)                         \
  static void *name(void *p) {                                              \
    for (int v = 1; v <= 2; ++v) {                                          \
      unsigned s = atomic_load_explicit(&seq, RLX);                         \
      atomic_store_explicit(&seq, s + 1, odd_order);                        \
      if (wfence) atomic_thread_fence(REL);                                 \
      atomic_store_explicit(&aa, v, RLX);                                   \
      atomic_store_explicit(&ab, v, RLX);                                   \
      atomic_store_explicit(&seq, s + 2, even_order);                       \
    }                                                                       \
    return p;                                                               \
  }
#define READER(name, first_order, rfence, second_order)                     \
  static void name(void) {                                                  \
    for (;;) {                                                              \
      unsigned s0 = atomic_load_explicit(&seq, first_order);                \
      if (s0 & 1) continue;                                                 \
      ra = atomic_load_explicit(&aa, RLX);                                  \
      rb = atomic_load_explicit(&ab, RLX);                                  \
      if (rfence) atomic_thread_fence(ACQ);                                 \
      if (atomic_load_explicit(&seq, second_order) == s0) return;           \
    }                                                                       \
  }

// Boehm's recommendation: release fence after the odd store, acquire fence
// before the second counter load.
WRITER(fences_writer, RLX, 1, REL)
READER(fences_reader, ACQ, 1, RLX)
// No fences: nothing orders the payload stores after the odd store, or the
// payload loads before the second counter load.
WRITER(nofence_writer, RLX, 0, REL)
READER(nofence_reader, ACQ, 0, RLX)
// An acquire second load orders what comes after it, not the payload loads
// before it.
READER(acq2_reader, ACQ, 0, ACQ)
// seq_cst on the counter alone: the payload accesses are still relaxed and
// unordered with it.
WRITER(sc_writer, SC, 0, SC)
READER(sc_reader, SC, 0, SC)
// Linux style. The reader uses relaxed counter loads, with acquire fences
// (smp_rmb) on both sides of the payload. The writer uses release fences
// (smp_wmb).
WRITER(linux_writer, RLX, 1, REL)
READER(linux_reader, RLX, 1, RLX)
static void linux_reader_full(void) {
  for (;;) {
    unsigned s0 = atomic_load_explicit(&seq, RLX);
    atomic_thread_fence(ACQ);
    if (s0 & 1) continue;
    ra = atomic_load_explicit(&aa, RLX);
    rb = atomic_load_explicit(&ab, RLX);
    atomic_thread_fence(ACQ);
    if (atomic_load_explicit(&seq, RLX) == s0) return;
  }
}

// Acquire payload loads and release payload stores, no fences: a payload
// load that sees a new value synchronizes with its store.
static void *relacq_writer(void *p) {
  for (int v = 1; v <= 2; ++v) {
    unsigned s = atomic_load_explicit(&seq, RLX);
    atomic_store_explicit(&seq, s + 1, RLX);
    atomic_store_explicit(&aa, v, REL);
    atomic_store_explicit(&ab, v, REL);
    atomic_store_explicit(&seq, s + 2, REL);
  }
  return p;
}
static void acq_payload_reader(void) {
  for (;;) {
    unsigned s0 = atomic_load_explicit(&seq, ACQ);
    if (s0 & 1) continue;
    ra = atomic_load_explicit(&aa, ACQ);
    rb = atomic_load_explicit(&ab, ACQ);
    if (atomic_load_explicit(&seq, RLX) == s0) return;
  }
}
// The odd increment as an acq_rel RMW instead of a store and a release fence.
// Its acquire half orders the later payload stores only for a thread that
// synchronizes with the writer. The reader's payload loads are relaxed, so
// they do not. A reader can see a new payload and the old counter.
static void *rmw_writer(void *p) {
  for (int v = 1; v <= 2; ++v) {
    atomic_fetch_add_explicit(&seq, 1, memory_order_acq_rel);
    atomic_store_explicit(&aa, v, RLX);
    atomic_store_explicit(&ab, v, RLX);
    atomic_fetch_add_explicit(&seq, 1, REL);
  }
  return p;
}
// Boehm's read-don't-modify-write: the second counter read is fetch_add(0,
// release). In C++ its release half orders the payload loads only for a thread
// that acquires from it. This writer's counter accesses are relaxed, so the
// RMW may read the old even value.
static void rdmw_reader(void) {
  for (;;) {
    unsigned s0 = atomic_load_explicit(&seq, ACQ);
    if (s0 & 1) continue;
    ra = atomic_load_explicit(&aa, RLX);
    rb = atomic_load_explicit(&ab, RLX);
    if (atomic_fetch_add_explicit(&seq, 0, REL) == s0) return;
  }
}
// Everything seq_cst.
static void *allsc_writer(void *p) {
  for (int v = 1; v <= 2; ++v) {
    unsigned s = atomic_load(&seq);
    atomic_store(&seq, s + 1);
    atomic_store(&aa, v);
    atomic_store(&ab, v);
    atomic_store(&seq, s + 2);
  }
  return p;
}
static void allsc_reader(void) {
  for (;;) {
    unsigned s0 = atomic_load(&seq);
    if (s0 & 1) continue;
    ra = atomic_load(&aa);
    rb = atomic_load(&ab);
    if (atomic_load(&seq) == s0) return;
  }
}

static void run(void *(*writer)(void *), void (*reader)(void)) {
  pthread_t w;
  pa = pb = 0;  // adbg stress runs a case many times in one process
  atomic_store_explicit(&aa, 0, RLX);
  atomic_store_explicit(&ab, 0, RLX);
  pthread_create(&w, 0, writer, 0);
  reader();
  CHECK(ra == rb, "reader returned a torn value");
  OBSERVE("returned", ra);  // 0, 1 or 2: which version the reader saw
  pthread_join(w, 0);
}

CASE(plain_data) { run(plain_writer, plain_reader); }
CASE(fences_atomic_data) { run(fences_writer, fences_reader); }
CASE(no_fences) { run(nofence_writer, nofence_reader); }
CASE(acquire_second_load) { run(nofence_writer, acq2_reader); }
CASE(seq_cst_counter) { run(sc_writer, sc_reader); }
CASE(linux_style) { run(linux_writer, linux_reader_full); }
CASE(acquire_payload) { run(relacq_writer, acq_payload_reader); }
CASE(rmw_odd_increment) { run(rmw_writer, fences_reader); }
CASE(read_dont_modify_write) { run(fences_writer, rdmw_reader); }
CASE(all_seq_cst) { run(allsc_writer, allsc_reader); }

#ifdef RUN_CASE
int main(void) {
  RUN_CASE();
  return 0;
}
#endif
