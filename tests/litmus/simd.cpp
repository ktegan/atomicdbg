// Vector instructions that access memory element by element: each element is an
// access of its own, and an element that the mask leaves out is none.
#include <atomicdbg.h>
#include <atomic>
#include <cstring>
#include <thread>
ADBG_TEST(vector_types_only_on_x86) {} // so that the file has a test elsewhere
#ifdef __x86_64__
#include <immintrin.h>
#define AVX2 [[gnu::target("avx2")]]
constexpr auto RLX = std::memory_order_relaxed;

static void together(auto f, auto g) {
  std::thread a(f), b(g);
  a.join(), b.join();
}
static int x[8];
static long y[4];
static volatile int sink;

AVX2 static __m256i first(int n) { return _mm256_cmpgt_epi32(_mm256_set1_epi32(n), _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7)); }
AVX2 static int gather(const int *p, int i, int j) { // p[i] + p[j]
  __m128i v = _mm_i32gather_epi32(p, _mm_setr_epi32(i, j, i, j), 4);
  return _mm_extract_epi32(v, 0) + _mm_extract_epi32(v, 1);
}
AVX2 static int loadFirst(const int *p, int n) { // the sum of p[0, n)
  alignas(32) int r[8];
  _mm256_store_si256((__m256i *)r, _mm256_maskload_epi32(p, first(n)));
  int s = 0;
  for (int e : r) s += e;
  return s;
}
AVX2 static void storeFirst(int *p, int n, int v) { _mm256_maskstore_epi32(p, first(n), _mm256_set1_epi32(v)); }

// expect gather_values: exhaustive
ADBG_TEST(gather_values) {
  for (int i = 0; i < 8; ++i) x[i] = 1 << i;
  for (int i = 0; i < 4; ++i) y[i] = -1 - i;
  ADBG_ASSERT(gather(x, 1, 6) == 66);
  ADBG_ASSERT(gather(x + 4, -4, 3) == 129, "negative index");
  [] AVX2 {
    alignas(32) long r[4];
    __m256i mask = _mm256_setr_epi64x(-1, 0, 0, -1), at = _mm256_setr_epi64x(24, 0, 8, 16);
    _mm256_store_si256((__m256i *)r, _mm256_mask_i64gather_epi64(_mm256_set1_epi64x(7), (long long *)y, at, mask, 1));
    ADBG_ASSERT(r[0] == -4 && r[1] == 7 && r[2] == 7 && r[3] == -3);
    // Two 4-byte elements for two 8-byte indices: the rest is zero.
    alignas(16) int s[4];
    _mm_store_si128((__m128i *)s, _mm_i64gather_epi32(x, _mm_set_epi64x(2, 5), 4));
    ADBG_ASSERT(s[0] == 32 && s[1] == 4 && s[2] == 0 && s[3] == 0);
    alignas(16) double d[2], from[2] = {1.5, 2.5};
    _mm_store_pd(d, _mm_i32gather_pd(from, _mm_setr_epi32(1, 0, 9, 9), 8));
    ADBG_ASSERT(d[0] == 2.5 && d[1] == 1.5);
  }();
}
// expect masked_values: exhaustive
ADBG_TEST(masked_values) {
  for (int i = 0; i < 8; ++i) x[i] = 1 << i;
  ADBG_ASSERT(loadFirst(x, 0) == 0 && loadFirst(x, 3) == 7 && loadFirst(x, 8) == 255);
  storeFirst(x, 2, 9);
  ADBG_ASSERT(x[0] == 9 && x[1] == 9 && x[2] == 4 && x[7] == 128);
}

// expect gather_races: data_race
ADBG_TEST(gather_races) {
  together([] { x[6] = 1; }, [] { sink = gather(x, 1, 6); });
}
// All addresses are in the index vector.
// expect gather_null: data_race
AVX2 static int gatherNull(int *p) {
  __m256i at = _mm256_setr_epi64x((long)p, (long)(p + 1), (long)(p + 2), (long)(p + 3));
  return _mm_cvtsi128_si32(_mm256_i64gather_epi32(nullptr, at, 1));
}
ADBG_TEST(gather_null) {
  static int x[4];
  together([] { x[3] = 1; }, [] { sink = gatherNull(x); });
}
// expect gather_of_others: exhaustive
ADBG_TEST(gather_of_others) {
  together([] { x[5] = 1, x[7] = 1, x[0] = 1; }, [] { sink = gather(x, 1, 6); });
}
// expect masked_load_races: data_race
ADBG_TEST(masked_load_races) {
  together([] { x[2] = 1; }, [] { sink = loadFirst(x, 3); });
}
// expect masked_store_races: data_race
ADBG_TEST(masked_store_races) {
  together([] { storeFirst(x, 3, 1); }, [] { sink = x[2]; });
}
// expect mask_off: exhaustive
ADBG_TEST(mask_off) {
  together([] { x[3] = 1; }, [] { storeFirst(x, 3, loadFirst(x, 3) + 1); });
  ADBG_ASSERT(x[2] == 1 && x[3] == 1);
}
// A masked load may start in memory that the program may not use.
// expect mask_off_unmapped: exhaustive
ADBG_TEST(mask_off_unmapped) { ADBG_ASSERT(loadFirst((const int *)16, 0) == 0); }

// A seqlock whose reader gathers. Each element may be old or new.
// expect seqlock_gather_unchecked: assertion
// expect seqlock_gather: exhaustive
// args seqlock_gather: --bound -1
static void seqlock(bool check) {
  static std::atomic<int> seq;
  together([] {
    seq.store(1, RLX);
    std::atomic_thread_fence(std::memory_order_release);
    { adbg::RacyScope r; storeFirst(x, 2, 1); }
    seq.store(2, std::memory_order_release);
  }, [=] {
    int s = seq.load(std::memory_order_acquire), sum;
    { adbg::RacyScope r; sum = gather(x, 0, 1); }
    std::atomic_thread_fence(std::memory_order_acquire);
    if (!check || (s % 2 == 0 && seq.load(RLX) == s)) ADBG_ASSERT(sum != 1, "torn");
  });
}
ADBG_TEST(seqlock_gather_unchecked) { seqlock(false); }
ADBG_TEST(seqlock_gather) { seqlock(true); }
#endif
