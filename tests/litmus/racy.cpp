// Racy scopes: plain accesses modelled as relaxed atomics in tearing units.
#include <cstring>
#include <thread>
#include "atomicdbg.h"
using namespace std;

struct P { int a, b; };

// Different fields of one unit are different memory locations: a write to
// one never loses or reorders the other.
ADBG_TEST(racy_disjoint_fields) {
  P p{0, 0};
  thread t1([&] { adbg::RacyScope s; p.a = 1; });
  thread t2([&] { adbg::RacyScope s; p.b = 2; });
  t1.join();
  t2.join();
  ADBG_ASSERT(p.a == 1 && p.b == 2, "a disjoint field write was lost");
}

ADBG_TEST(racy_disjoint_fields_coherence) {
  P p{0, 0};
  int r1 = -1, r2 = -1;
  thread t1([&] { adbg::RacyScope s; p.a = 1; });
  thread t2([&] { adbg::RacyScope s; p.b = 2; });
  thread t3([&] { adbg::RacyScope s; r1 = p.b; r2 = p.b; });
  t1.join();
  t2.join();
  t3.join();
  ADBG_ASSERT(!(r1 == 2 && r2 == 0), "b went back from 2 to 0");
}

// x86 may store a byte of a fast-string instruction (REP STOS, REP MOVS)
// again after another thread's store to it. b reads the memset's 5, stores
// 2, and reads 5 again: only a repeated store gives that.
template <bool Copy>
void string_repeat(bool allowed) {
  static char buf[32], five[32];
  memset(five, 5, sizeof five);
  int a = 0, c = 0;
  thread s([] {
    adbg::RacyScope r;
    if (Copy) memcpy(buf, five, sizeof buf);
    else memset(buf, 5, sizeof buf);
  });
  thread b([&] {
    adbg::RacyScope r;
    a = buf[0];
    buf[0] = 2;
    c = buf[0];
  });
  s.join(); b.join();
  memset(buf, 0, sizeof buf);
  bool repeated = a == 5 && c == 5;
  if (allowed) ADBG_REACHABLE(repeated, "string store repeated");
  else ADBG_ASSERT(!repeated, "string store repeated");
}

ADBG_TEST(memset_repeat) { string_repeat<false>(true); }
ADBG_TEST(memcpy_repeat) { string_repeat<true>(true); }
// args memset_repeat_aarch64: --model aarch64
ADBG_TEST(memset_repeat_aarch64) { string_repeat<false>(false); }
