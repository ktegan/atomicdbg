// Uses pool_lib.cpp, built without adbg. tests/tools.py runs it.
#include <cstdlib>
#include <thread>
#include <atomicdbg.h>

ADBG_TEST(pool_reused) {
  int *p = new int(1);
  std::thread([=] { delete p; }).join();
  int *q = new int(2);
  std::thread([=] { ADBG_ASSERT(*q == 2); }).join();
  delete q;
}

// expect malloc_still_checked: use_after_free
ADBG_TEST(malloc_still_checked) {
  int *p = (int *)malloc(sizeof *p);
  std::thread([=] { free(p); }).join();
  *p = 1;
}

// A library gets the block that the test deleted.
int *newInLibrary();
ADBG_TEST(pool_reused_by_library) {
  int *p = new int(1);
  std::thread([=] { *p = 2; }).join();
  delete p;
  int *q = newInLibrary();
  ADBG_ASSERT(q == p);
  std::thread([=] { ADBG_ASSERT(*q == 3); }).join();
}
