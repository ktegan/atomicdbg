// The verdict of adbg binary depends on the compiler: `ready` is no atomic, so the stores have no order in C++.
#include <atomicdbg.h>
#include <thread>

static int a[2], b[2];
static bool ready;
static __attribute__((noinline)) void publish() {
  a[0] = b[0];
  ready = true;
  a[1] = b[1];
}

ADBG_TEST(plain_flag) {
  b[0] = b[1] = 1;
  std::thread t(publish);
  if (*(volatile bool *)&ready) ADBG_ASSERT(*(volatile int *)&a[0] == 1);
  t.join();
}
