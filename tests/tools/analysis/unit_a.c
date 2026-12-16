// With unit_b.c: a program of two instrumented translation units, which the
// promise analysis does not cover (tests/tools.py).
#include <atomicdbg.h>
#include <stdatomic.h>

atomic_int x;
void touch(void);

ADBG_TEST(two_units) {
  int r = atomic_load_explicit(&x, memory_order_relaxed);
  touch();
  ADBG_OBSERVE("r", r);
}
