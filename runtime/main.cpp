// main() of a test binary, linked into it by adbg check.
#include "explore.h"
#include "graph.h"
#include "heap.h"
#include "options.h"
#include "pages.h"
#include "run.h"
#include "sched.h"
#include "symbols.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <sys/personality.h>
#include <unistd.h>

using namespace adbg;

// Runs this program again if its memory layout may vary.
static void fixLayout(int argc, char **argv) {
  // glibc's per-thread cache (tcache) returns its blocks to the heap when the
  // OS thread exits, at a time the scheduler does not control. Heap addresses,
  // and with them pointer values and state hashes, would then differ between
  // runs. Run without it.
  constexpr const char *kNoTcache = "glibc.malloc.tcache_count=0";
  // A checkpoint is resumed in another process, which must lay out memory
  // the same way: no address randomization.
  bool ck = false;
  for (int i = 1; i < argc; ++i) ck |= !strcmp(argv[i], "--checkpoint");
  int pers = personality(0xffffffff);
  const char *e = getenv("GLIBC_TUNABLES");
  bool tcache = !e || !strstr(e, kNoTcache);
  bool randomized = ck && pers != -1 && !(pers & ADDR_NO_RANDOMIZE);
  if (!tcache && !randomized) return;
  if (tcache) setenv("GLIBC_TUNABLES", (e && *e ? std::string(e) + ":" + kNoTcache : std::string(kNoTcache)).c_str(), 1);
  if (randomized) personality(pers | ADDR_NO_RANDOMIZE);
  execv("/proc/self/exe", argv); // if it fails, run as it is
}

int main(int argc, char **argv) {
  fixLayout(argc, argv);
  initRuns(__builtin_frame_address(0));
  parseOptions(argc, argv);
  if (O.noReuse) reservePages();
  initClocks();
  initHeap();
  loadSymbols();
  void *m = mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED || !mapGraphTables()) { perror("mmap"); return 2; }
  S = (Shared *)m;
  auto wanted = [](const Test &t) { return O.test.empty() || O.test == t.name; };
  for (const Test &t : tests()) O.ntests += wanted(t);
  int failed = 0;
  for (const Test &t : tests()) {
    if (!wanted(t)) continue;
    failed += !checkTest(t);
    if (!O.checkpoint.empty()) unlink(O.checkpoint.c_str());
  }
  if (!O.ntests) fprintf(stderr, "no tests found%s%s\n", O.test.empty() ? "" : " named ", O.test.c_str());
  // Not exit(): the tests' global destructors would run instrumented code
  // after the runtime's own globals are gone.
  fflush(nullptr);
  _exit(!O.ntests ? 2 : failed ? 1 : 0);
}
