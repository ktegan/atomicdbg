// Racy scopes: plain accesses modelled as relaxed atomics in tearing units.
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
