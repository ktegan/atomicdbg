// Options and main().
#include "explore.h"

#include <cstdio>
#include <cstdlib>
#include <set>
#include <signal.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <unistd.h>

namespace adbg {

Options O;
std::vector<Test> &tests() { static std::vector<Test> t; return t; }

static uint64_t parseNum(const char *s) { return strtoull(s, nullptr, 10); }

static void usage() {
  fprintf(stderr,
          "usage: %s [options]\n"
          "  --test NAME         run only this test\n"
          "  --model M           rc11 (default); c++ (also allows load buffering); mca (c++ where writes\n"
          "                      reach all other threads at once); or hardware: x86, aarch64/arm64,\n"
          "                      riscv (= mca with their RMW instructions), power, armv7 (= c++)\n"
          "  --bound N           preemption bound (default 2, -1 = unbounded)\n"
          "  --random N          sample N random executions instead of systematic search\n"
          "  --seed N            random seed\n"
          "  --max-execs N       stop after N runs, discarded ones included (default 1000000)\n"
          "  --max-steps N       prune executions longer than N operations (default 20000)\n"
          "  --stale-repeat N    a thread may read stale values of one location N times in a row (default 2)\n"
          "  --promise-events N  --model c++: drop executions where a load's value from a later write stays\n"
          "                      unwritten for N events (default 0: no limit)\n"
          "  --no-promise-analysis  --model c++: offer later writes' values at every read, also where the\n"
          "                      static analysis found that no later write can depend on the read\n"
          "  --fail-if-not-safe  --model c++: fail at a read the static analysis does not cover\n"
          "  --spurious N        a compare_exchange_weak may fail spuriously N times in a row, and a condition\n"
          "                      variable or futex wait may wake spuriously N times in a row (default 1)\n"
          "  --time SEC          raise the preemption bound from 0 until SEC seconds are spent\n"
          "  --granule N         bytes per tearing unit in racy scopes: 1,2,4,8 (default 8)\n"
          "  --timeout SEC       per-execution timeout (default 10)\n"
          "  --hb A B            check that every B is preceded (happens-before) by some A;\n"
          "                      A and B are file:line or line\n"
          "  --json FILE         write a machine-readable report\n"
          "  --graphs FILE       append each execution's graph to FILE, one JSON object per line\n"
          "  --jobs N            search in N processes (default 1)\n"
          "  --checkpoint FILE   save the search to FILE every 10 minutes and on SIGINT or SIGTERM;\n"
          "                      the same command resumes from it (needs --test)\n"
          "  --checkpoint-every SEC  save every SEC seconds instead\n"
          "  --quiet             only print the result line\n",
          "adbg-test");
}

static bool parseArgs(int argc, char **argv) {
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    static const std::set<std::string> free = {"--jobs", "--checkpoint-every", "--max-execs", "--timeout", "--quiet", "--stats"};
    bool fixed = !free.count(a);
    if (fixed) O.fixedArgs += a + '\n';
    auto next = [&]() -> const char * {
      if (i + 1 >= argc) { fprintf(stderr, "missing value for %s\n", a.c_str()); exit(2); }
      if (fixed) O.fixedArgs += argv[i + 1] + std::string("\n");
      return argv[++i];
    };
    if (a == "--test") O.test = next();
    else if (a == "--model") {
      // Hardware names: x86, AArch64 and RISC-V are multi-copy atomic; POWER and ARMv7 are not.
      static const std::map<std::string, const char *> base = {
          {"rc11", "rc11"}, {"c++", "c++"}, {"mca", "mca"}, {"x86", "mca"}, {"aarch64", "mca"},
          {"arm64", "mca"}, {"riscv", "mca"}, {"power", "c++"}, {"armv7", "c++"}};
      auto it = base.find(O.model = next());
      if (it == base.end()) {
        fprintf(stderr, "--model must be rc11, c++, mca, x86, aarch64, arm64, riscv, power or armv7\n");
        return false;
      }
      O.cxx = it->second != std::string("rc11");
      O.mca = it->second == std::string("mca");
      O.rmwPairs = O.model == "x86" ? RmwPairsNone : O.model == "riscv" ? RmwPairsCas : RmwPairsAll;
      O.ntPlain = O.model != it->second && O.model != "x86"; // the non-x86 hardware
    }
    else if (a == "--bound") O.bound = atoi(next());
    else if (a == "--random") O.randomRuns = parseNum(next());
    else if (a == "--seed") O.seed = parseNum(next());
    else if (a == "--max-execs") O.maxExecs = parseNum(next());
    else if (a == "--max-steps") O.maxSteps = parseNum(next());
    else if (a == "--stale-repeat") O.staleRepeat = atoi(next());
    else if (a == "--promise-events") O.promiseEvents = atoi(next());
    else if (a == "--no-promise-analysis") O.promiseAnalysis = false;
    else if (a == "--fail-if-not-safe") O.failIfNotSafe = true;
    else if (a == "--spurious") O.spurious = atoi(next());
    else if (a == "--time") O.timeSec = atoi(next());
    else if (a == "--granule") O.racyGranule = atoi(next());
    else if (a == "--timeout") O.timeoutSec = atoi(next());
    else if (a == "--hb") { O.hbA = next(); O.hbB = next(); }
    else if (a == "--json") O.json = next();
    else if (a == "--graphs") O.graphs = next();
    else if (a == "--coverage") O.coverage = next();
    else if (a == "--quiet") O.quiet = true;
    else if (a == "--stats") O.stats = true;
    else if (a == "--jobs") O.jobs = std::clamp(atoi(next()), 1, kMaxJobs);
    else if (a == "--checkpoint") O.checkpoint = next();
    else if (a == "--checkpoint-every") O.checkpointSec = std::max(1, atoi(next()));
    else if (a == "--ignore") {
      std::string s = next(), kind = s.substr(0, s.find(':'));
      bool ok = s == kIgnoreNotify || kind == "*";
      for (int st = StAssert; st <= StHang; ++st) ok |= kind == statusName(st);
      if (!ok || (int)O.ignore.size() == kMaxIgnore) {
        fprintf(stderr, "--ignore %s: expected KIND[:PLACE] with KIND a failure kind or *, or %s (at most %d)\n",
                s.c_str(), kIgnoreNotify, kMaxIgnore);
        return false;
      }
      O.ignore.push_back(s);
    }
    else { usage(); return false; }
  }
  if (!O.checkpoint.empty() && (O.test.empty() || O.randomRuns)) {
    fprintf(stderr, "--checkpoint needs --test and no --random\n");
    return false;
  }
  if (O.racyGranule != 1 && O.racyGranule != 2 && O.racyGranule != 4 && O.racyGranule != 8) {
    fprintf(stderr, "--granule must be 1, 2, 4 or 8\n");
    return false;
  }
  return true;
}

} // namespace adbg

using namespace adbg;

int main(int argc, char **argv) {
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
  if (!e || !strstr(e, kNoTcache) || (ck && pers != -1 && !(pers & ADDR_NO_RANDOMIZE))) {
    if (!e || !strstr(e, kNoTcache))
      setenv("GLIBC_TUNABLES", (e && *e ? std::string(e) + ":" + kNoTcache : std::string(kNoTcache)).c_str(), 1);
    if (ck && pers != -1) personality(pers | ADDR_NO_RANDOMIZE);
    execv("/proc/self/exe", argv); // if it fails, run as it is
  }
  // 64 KB aligned: the same for command lines of slightly different length.
  runBase = (char *)(((uintptr_t)__builtin_frame_address(0) - kRunDepth) & ~(uintptr_t)0xffff);
  if (!parseArgs(argc, argv)) return 2;
  initClocks();
  loadSymbols();
  S = (Shared *)mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  V = (Visited *)mmap(nullptr, sizeof(Visited) * kVisited, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  F = (Found *)mmap(nullptr, sizeof(Found) * kFound, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (S == MAP_FAILED || V == MAP_FAILED || F == MAP_FAILED) { perror("mmap"); return 2; }
  int outFd = memfd_create("adbg-output", 0);
  for (const Test &t : tests()) O.ntests += O.test.empty() || O.test == t.name;
  int failed = 0, ran = 0;
  for (const Test &t : tests()) {
    if (!O.test.empty() && O.test != t.name) continue;
    ++ran;
    failed += !explore(t, outFd);
    if (!O.checkpoint.empty()) unlink(O.checkpoint.c_str());
  }
  if (!ran) fprintf(stderr, "no tests found%s%s\n", O.test.empty() ? "" : " named ", O.test.c_str());
  // Not exit(): the tests' global destructors would run instrumented code
  // after the runtime's own globals are gone.
  fflush(nullptr);
  _exit(!ran ? 2 : failed ? 1 : 0);
}
