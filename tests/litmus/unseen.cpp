// Calls and inline assembly: what the checker models, and what it does not see.
#include <atomicdbg.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/futex.h>
#include <map>
#include <mutex>
#include <string>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#ifdef __x86_64__
#include <immintrin.h>
#endif

constexpr auto RLX = std::memory_order_relaxed;
static char text[64];
static const char *volatile hello = "hello";
static volatile int sink;

// One thread runs W while the other runs R.
template <class Write, class Read> void together(Write w, Read r) {
  std::thread t(w);
  r();
  t.join();
}

// ---- modelled: the race is found
// expect strcpy_writes: data_race
ADBG_TEST(strcpy_writes) { together([] { strcpy(text, hello); }, [] { sink = text[5]; }); }
// expect strncpy_pads: data_race
ADBG_TEST(strncpy_pads) { together([] { strncpy(text, hello, 20); }, [] { sink = text[19]; }); }
// args strncpy_stops: --bound -1
// expect strncpy_stops: exhaustive
ADBG_TEST(strncpy_stops) { together([] { strncpy(text, hello, 20); }, [] { sink = text[20]; }); }
// expect mempcpy_writes: data_race
ADBG_TEST(mempcpy_writes) { together([] { mempcpy(text, hello, 4); }, [] { sink = text[3]; }); }
// expect strcpy_reads: data_race
ADBG_TEST(strcpy_reads) {
  together([] { text[0] = 0; }, [] { char b[64]; strcpy(b, text); sink = b[0]; });
}
// expect strdup_reads: data_race
ADBG_TEST(strdup_reads) {
  static char s[8];
  strcpy(s, "abc");
  together([] { s[1] = 'x'; }, [] { free(strdup(s)); });
}
// expect strchr_reads: data_race
ADBG_TEST(strchr_reads) { together([] { text[0] = 1; }, [] { sink = strchr(text, 'x') != nullptr; }); }

// A struct passed by value is copied by the call itself, without a load.
struct Big { long a[8]; };
static Big big;
[[gnu::noinline]] static long last(Big b) { return b.a[7]; }
// args byval_reads: --opt -O1
// expect byval_reads: data_race
ADBG_TEST(byval_reads) { together([] { big.a[7] = 1; }, [] { sink = last(big); }); }

// What strcpy wrote is the newest value for the racy scope that follows.
// expect strcpy_then_racy_read: exhaustive
ADBG_TEST(strcpy_then_racy_read) {
  auto racyCopy = [] { adbg::RacyScope r; char b[8]; memcpy(b, text, 8); return b[0]; };
  (void)racyCopy();
  std::thread([] { strcpy(text, hello); }).join();
  ADBG_ASSERT(racyCopy() == 'h');
  std::thread([] { adbg::RacyScope r; strcpy(text, "x"); }).join();
  ADBG_ASSERT(racyCopy() == 'x');
}

// ---- not modelled: the result is not exhaustive
// In a racy scope, memcmp sees only the newest bytes.
// expect racy_memcmp: bounded
// args racy_memcmp: --bound -1
ADBG_TEST(racy_memcmp) {
  together([] { adbg::RacyScope r; memcpy(text, "abcdefgh", 8); }, [] { adbg::RacyScope r; sink = memcmp(text, hello, 5); });
}
// expect sprintf_writes: bounded
ADBG_TEST(sprintf_writes) { together([] { sprintf(text, "%d", 3); }, [] { sink = text[0]; }); }
// args sprintf_writes: --bound -1
// expect snprintf_reads: bounded
// args snprintf_reads: --bound -1
ADBG_TEST(snprintf_reads) {
  together([] { text[0] = 0; }, [] { char b[64]; snprintf(b, sizeof b, "%s", text); sink = b[0]; });
}
// The library links the new node.
// expect map_insert: bounded
// args map_insert: --bound -1
ADBG_TEST(map_insert) {
  std::map<int, int> m{{1, 1}, {2, 2}};
  together([&] { m[3] = 3; }, [&] { sink = m.count(1); });
}
#ifdef __x86_64__
// A gather whose addresses are all in the index vector.
// expect gather_null: bounded
// args gather_null: --bound -1
[[gnu::target("avx2")]] static int gatherNull(int *p) {
  __m256i at = _mm256_setr_epi64x((long)p, (long)(p + 1), (long)(p + 2), (long)(p + 3));
  return _mm_cvtsi128_si32(_mm256_i64gather_epi32(nullptr, at, 1));
}
ADBG_TEST(gather_null) {
  static int x[4];
  together([] { x[3] = 1; }, [] { sink = gatherNull(x); });
}
// expect asm_store: bounded
// args asm_store: --bound -1
ADBG_TEST(asm_store) {
  static int x;
  together([] { asm volatile("movl $1, %0" : "=m"(x)); }, [] { sink = x; });
}
// expect asm_atomic: bounded
// args asm_atomic: --bound -1
ADBG_TEST(asm_atomic) {
  static std::atomic<int> x;
  together([] { int one = 1; asm volatile("lock; xaddl %0, %1" : "+r"(one), "+m"(x) : : "memory"); }, [] { sink = x.load(RLX); });
}
#endif

// ---- not modelled, but in no conflict with the other thread: exhaustive
// args locked_map: --bound -1
// expect locked_map: exhaustive
ADBG_TEST(locked_map) {
  std::map<int, int> m;
  std::mutex mu;
  together([&] { std::lock_guard g(mu); m[3] = 3; }, [&] { std::lock_guard g(mu); m[4] = 4; });
  ADBG_ASSERT(m.size() == 2);
}
static long futex(std::atomic<int> *a, int op, int val) { return syscall(SYS_futex, a, op, val, nullptr, nullptr, 0); }
// args futex_call: --bound -1
// expect futex_call: exhaustive
ADBG_TEST(futex_call) {
  static std::atomic<int> f;
  f.store(0, RLX);
  together([] { futex(&f, FUTEX_WAIT_PRIVATE, 0); }, [] { f.store(1, RLX), futex(&f, FUTEX_WAKE_PRIVATE, 1); });
}
// args own_buffers: --bound -1
// expect own_buffers: exhaustive
ADBG_TEST(own_buffers) {
  auto print = [] {
    char b[32];
    snprintf(b, sizeof b, "%d", 5);
    std::string s = "thirty-six characters, on the heap: ";
    s += b;
    ADBG_ASSERT(atoi(b) + s.size() == 42);
  };
  together(print, print);
}

// ---- store buffering: only a real fence between the store and the load forbids 0, 0
template <class Fence> void storeBuffering(Fence fence) {
  std::atomic<int> a{0}, b{0};
  int r1 = 0, r2 = 0;
  together([&] { a.store(1, RLX); fence(); r1 = b.load(RLX); }, [&] { b.store(1, RLX); fence(); r2 = a.load(RLX); });
  ADBG_ASSERT(r1 || r2);
}
// expect comment_is_no_fence: assertion
ADBG_TEST(comment_is_no_fence) { storeBuffering([] { asm volatile("# unlock here" : : : "memory"); }); }
#ifdef __x86_64__
// args lock_prefix: --bound -1
// expect lock_prefix: exhaustive
ADBG_TEST(lock_prefix) { storeBuffering([] { asm volatile("lock; orl $0, (%%rsp)" : : : "memory", "cc"); }); }
// args mfence_asm: --bound -1
// expect mfence_asm: exhaustive
ADBG_TEST(mfence_asm) { storeBuffering([] { asm volatile("/* full */ mfence" : : : "memory"); }); }
// expect pause_is_no_fence: assertion
ADBG_TEST(pause_is_no_fence) { storeBuffering([] { asm volatile("rep; nop" : : : "memory"); }); }
#endif
