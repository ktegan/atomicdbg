// Runs with own_malloc.cpp.
#include <cstdlib>
#include <sstream>
#include <thread>
#include <atomicdbg.h>

namespace names { template <class T> struct Shared { static inline T value; }; }

ADBG_TEST(allocates) {
  std::ostringstream o;
  for (int i = 0; i < 99; ++i) o << i;
  int *p = new int(1);
  std::thread([&] { *p = o.str().size(); }).join();
  ADBG_ASSERT(*p == 188);
  delete p;
}
// The report has a demangled name.
ADBG_TEST(race) {
  std::thread t([] { names::Shared<long>::value = 1; });
  names::Shared<long>::value = 2;
  t.join();
}
