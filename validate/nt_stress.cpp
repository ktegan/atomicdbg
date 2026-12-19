// Native stress of a seqlock whose writer stores the payload with
// non-temporal stores (MOVNTI). Usage: nt_stress MODE [READS], MODE 0: no
// SFENCE before the closing counter store, 1: SFENCE, 2: plain stores. Prints
// how many accepted reads were torn (a != b) or stale (older than the counter
// says). atomicdbg fails mode 0 and passes 1 and 2 (tests/litmus/nontemporal.cpp).
// Build: clang++ -O2 -pthread validate/nt_stress.cpp -o nt_stress
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <immintrin.h>
#include <thread>
struct alignas(64) S { std::atomic<uint64_t> seq{0}; };
static S s;
alignas(64) static uint64_t da, db;
static std::atomic<bool> stop{false};
int main(int argc, char **argv) {
  int sf = argc > 1 ? atoi(argv[1]) : 0;
  long iters = argc > 2 ? atol(argv[2]) : 100000000;
  std::thread w([&] {
    for (uint64_t v = 1; !stop.load(std::memory_order_relaxed); ++v) {
      uint64_t q = s.seq.load(std::memory_order_relaxed);
      s.seq.store(q + 1, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_release);
      if (sf == 2) { *(volatile uint64_t *)&da = v; *(volatile uint64_t *)&db = v; }
      else { __builtin_nontemporal_store(v, &da); __builtin_nontemporal_store(v, &db); }
      if (sf == 1) _mm_sfence();
      s.seq.store(q + 2, std::memory_order_release);
    }
  });
  long torn = 0, stale = 0, ok = 0;
  for (long i = 0; i < iters; ++i) {
    uint64_t s0 = s.seq.load(std::memory_order_acquire);
    if (s0 & 1) continue;
    uint64_t a = *(volatile uint64_t *)&da, b = *(volatile uint64_t *)&db;
    std::atomic_thread_fence(std::memory_order_acquire);
    if (s.seq.load(std::memory_order_relaxed) != s0) continue;
    if (a != b) ++torn; else if (a != s0 / 2) ++stale; else ++ok;
  }
  stop = true;
  w.join();
  printf("sfence=%d accepted=%ld torn=%ld stale=%ld\n", sf, ok + torn + stale, torn, stale);
}
