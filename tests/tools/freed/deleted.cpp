// Runs with delete_calls_free.cpp.
#include <map>
#include <thread>
#include <atomicdbg.h>

ADBG_TEST(deleted_once) {
  std::map<int, int> m;
  for (int i = 0; i < 9; ++i) m[i] = i;
  std::thread([&] { m.erase(3); }).join();
  ADBG_ASSERT(m.size() == 8);
}

ADBG_TEST(deleted_and_used) {
  int *p = new int(1);
  std::thread([=] { *p = 2; }).join();
  delete p;
  *p = 3;
}
