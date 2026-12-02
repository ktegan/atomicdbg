// C++20 seq_cst (P0668): the total order S only has to agree with
// "strongly happens before", not with every happens-before edge.
#include <atomic>
#include <thread>
#include "atomicdbg.h"
using namespace std;

// x's store synchronizes with an acquire load, but nothing is sequenced
// after the store, so it is not strongly ordered before b's load of y.
// S = (b, y=1, c, x=1) explains a=1, b=0, c=0.
ADBG_TEST(sc_store_acquire_chain) {
  atomic<int> x{0}, y{0};
  int a = -1, b = -1, c = -1;
  thread t1([&] { x.store(1, memory_order_seq_cst); });
  thread t2([&] { a = x.load(memory_order_acquire); b = y.load(memory_order_seq_cst); });
  thread t3([&] { y.store(1, memory_order_seq_cst); c = x.load(memory_order_seq_cst); });
  t1.join(); t2.join(); t3.join();
  ADBG_REACHABLE(a == 1 && b == 0 && c == 0, "a=1 b=0 c=0");
}

// The same with the acquire load made seq_cst: x=1 now precedes b in S,
// and the outcome is forbidden.
ADBG_TEST(sc_store_sc_chain) {
  atomic<int> x{0}, y{0};
  int a = -1, b = -1, c = -1;
  thread t1([&] { x.store(1, memory_order_seq_cst); });
  thread t2([&] { a = x.load(memory_order_seq_cst); b = y.load(memory_order_seq_cst); });
  thread t3([&] { y.store(1, memory_order_seq_cst); c = x.load(memory_order_seq_cst); });
  t1.join(); t2.join(); t3.join();
  ADBG_ASSERT(!(a == 1 && b == 0 && c == 0), "a=1 b=0 c=0");
}

// A seq_cst load may still read an older value than the newest store, as
// long as some S explains it.
ADBG_TEST(sc_load_reads_older) {
  atomic<int> x{0};
  int r = -1;
  thread t1([&] { x.store(1, memory_order_seq_cst); });
  thread t2([&] { r = x.load(memory_order_seq_cst); });
  t1.join(); t2.join();
  ADBG_REACHABLE(r == 0, "0");
  ADBG_REACHABLE(r == 1, "1");
}

// Fences: a relaxed store before a seq_cst fence, and a seq_cst fence
// before a relaxed load, are ordered through S (SB with one fence and one
// seq_cst access on the other side).
ADBG_TEST(sb_fence_and_sc_access) {
  atomic<int> x{0}, y{0};
  int r1 = -1, r2 = -1;
  thread a([&] { x.store(1, memory_order_relaxed); atomic_thread_fence(memory_order_seq_cst); r1 = y.load(memory_order_relaxed); });
  thread b([&] { y.store(1, memory_order_seq_cst); r2 = x.load(memory_order_seq_cst); });
  a.join(); b.join();
  ADBG_ASSERT(!(r1 == 0 && r2 == 0), "(0,0)");
}
