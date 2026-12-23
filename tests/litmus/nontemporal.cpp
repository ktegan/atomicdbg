// Non-temporal stores (MOVNT*). x86 orders them only by SFENCE, MFENCE and
// locked instructions. A release store does not publish them.
#include <atomic>
#include <atomicdbg.h>
#include <cstdlib>
#include <immintrin.h>
#include <thread>

using namespace std;
#define RLX memory_order_relaxed
#define REL memory_order_release
#define ACQ memory_order_acquire

// expect mp_release: data_race
// expect seqlock_release: assertion
// args mp_release_aarch64: --model aarch64

static int gdata;
static atomic<int> flag;

template <int Publish> // 0: release store, 1: SFENCE then release, 2: seq_cst store
static void mp() {
  gdata = 0;
  flag.store(0, RLX);
  thread w([] {
    __builtin_nontemporal_store(1, &gdata);
    if (Publish == 1) _mm_sfence();
    if (Publish == 2) flag.store(1);
    else flag.store(1, REL);
  });
  if (flag.load(ACQ)) ADBG_ASSERT(gdata == 1, "published data is stale");
  w.join();
}

ADBG_TEST(mp_release) { mp<0>(); }
ADBG_TEST(mp_sfence) { mp<1>(); }
ADBG_TEST(mp_seq_cst) { mp<2>(); }
ADBG_TEST(mp_release_aarch64) { mp<0>(); } // STNP is ordered as a plain store

// A thread sees its own non-temporal store.
ADBG_TEST(own_store) {
  thread t([] {
    __builtin_nontemporal_store(2, &gdata);
    ADBG_ASSERT(gdata == 2, "own store not seen");
  });
  t.join();
  ADBG_ASSERT(gdata == 2, "joined thread's store not seen");
}

// A seqlock whose writer streams the payload: the counter's release does
// not order it, and a reader can return a torn pair.
struct Pair { long a, b; };
static Pair payload;
static atomic<long> seq;

template <bool Sfence>
static void seqlock() {
  payload = {0, 0};
  seq.store(0, RLX);
  thread w([] {
    seq.store(1, RLX);
    atomic_thread_fence(REL);
    {
      ADBG_RACY_SCOPE();
      __builtin_nontemporal_store(1L, &payload.a);
      __builtin_nontemporal_store(1L, &payload.b);
    }
    if (Sfence) _mm_sfence();
    seq.store(2, REL);
  });
  for (;;) {
    long s0 = seq.load(ACQ);
    if (s0 & 1) continue;
    Pair p;
    {
      ADBG_RACY_SCOPE();
      p = payload;
    }
    atomic_thread_fence(ACQ);
    if (seq.load(RLX) == s0) {
      ADBG_ASSERT(p.a == p.b, "reader returned a torn value");
      break;
    }
  }
  w.join();
}

ADBG_TEST(seqlock_release) { seqlock<false>(); }
ADBG_TEST(seqlock_sfence) { seqlock<true>(); }

alignas(16) static int buf[4];

// Overlapping stores land in program order, whichever is performed first.
ADBG_TEST(overlapping_in_order) {
  _mm_stream_si32(buf, 1);
  _mm_stream_si128((__m128i *)buf, _mm_set1_epi32(2));
  _mm_stream_si32(buf + 1, 3);
  _mm_sfence();
  ADBG_ASSERT(buf[0] == 2 && buf[1] == 3 && buf[2] == 2, "order of overlapping stores");
}

// A store lands before its memory is freed.
ADBG_TEST(performed_before_free) {
  atomic<int> x{0};
  int *p = (int *)malloc(64);
  _mm_stream_si32(p, 1);
  free(p);
  x.store(1);
  void *q = malloc(64);
  ADBG_ASSERT(q, "malloc");
  free(q);
}
