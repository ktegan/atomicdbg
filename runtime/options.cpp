#include "options.h"

#include "execution.h"
#include "report.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <unistd.h>

namespace adbg {

Options O;

// Not exit(): the tests' global destructors would run instrumented code.
[[noreturn]] [[gnu::format(printf, 1, 2)]] static void usage(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  _exit(2);
}

namespace {

// The arguments that are not read yet.
struct Args {
  char **next, **end;
  std::string opt; // the option being read

  const char *str() {
    if (next == end) usage("missing value for %s", opt.c_str());
    return *next++;
  }
  long num(long lo = 0, long hi = INT_MAX) {
    const char *s = str();
    char *e;
    errno = 0;
    long v = strtol(s, &e, 10);
    if (*e || e == s || errno || v < lo || v > hi) usage("%s %s: expected a number from %ld to %ld", opt.c_str(), s, lo, hi);
    return v;
  }
};

void readModel(Args &a) {
  // Hardware names: x86, AArch64 and RISC-V are multi-copy atomic; POWER and ARMv7 are not.
  struct Meaning { const char *base; RmwPairs pairs; bool hardware; };
  static const std::map<std::string, Meaning> models = {
      {"rc11", {"rc11", RmwPairsAll, false}},     {"c++", {"c++", RmwPairsAll, false}},
      {"mca", {"mca", RmwPairsAll, false}},       {"x86", {"mca", RmwPairsNone, true}},
      {"aarch64", {"mca", RmwPairsAll, true}},    {"arm64", {"mca", RmwPairsAll, true}},
      {"riscv", {"mca", RmwPairsCas, true}},      {"power", {"c++", RmwPairsAll, true}},
      {"armv7", {"c++", RmwPairsAll, true}}};
  auto it = models.find(O.model = a.str());
  if (it == models.end()) usage("--model must be rc11, c++, mca, x86, aarch64, arm64, riscv, power or armv7");
  O.baseModel = it->second.base;
  O.mca = O.baseModel == std::string("mca");
  O.cxx = O.mca || O.baseModel == std::string("c++");
  O.rmwPairs = it->second.pairs;
  O.ntPlain = it->second.hardware && O.model != "x86";
}

void readIgnore(Args &a) {
  std::string s = a.str(), kind = s.substr(0, s.find(':'));
  bool ok = s == kIgnoreNotify || kind == "*";
  for (int st = StAssert; st <= StHang; ++st) ok |= kind == statusName(st);
  if (!ok || (int)O.ignore.size() == kMaxIgnore)
    usage("--ignore %s: expected KIND[:PLACE] with KIND a failure kind or *, or %s (at most %d)", s.c_str(), kIgnoreNotify, kMaxIgnore);
  O.ignore.push_back(s);
}

bool boundGiven = false;

struct Option {
  void (*read)(Args &);
  bool mayChange = false; // it may differ when a checkpoint is resumed
};

const std::map<std::string, Option> kOptions = {
    // What to check.
    {"--test", {[](Args &a) { if (O.test = a.str(); O.test.empty()) usage("--test: missing name"); }}},
    {"--model", {readModel}},
    {"--ignore", {readIgnore}},
    {"--hb", {[](Args &a) { O.hbA = a.str(), O.hbB = a.str(); }}},
    {"--all-seq-cst", {[](Args &) { O.allSeqCst = true; }}}, // for adbg strengthen
    {"--granule", {[](Args &a) { O.racyGranule = a.num(1); }}},
    {"--no-promise-analysis", {[](Args &) { O.promiseAnalysis = false; }}},
    {"--fail-if-not-safe", {[](Args &) { O.failIfNotSafe = true; }}},
    // How far to search.
    {"--bound", {[](Args &a) { O.bound = a.num(-1), boundGiven = true; }}},
    {"--random", {[](Args &a) { O.randomRuns = a.num(0, LONG_MAX); }}},
    {"--seed", {[](Args &a) { O.seed = a.num(0, LONG_MAX); }}},
    {"--max-execs", {[](Args &a) { O.maxExecs = a.num(0, LONG_MAX); }, true}},
    {"--max-steps", {[](Args &a) { O.maxSteps = a.num(); }}},
    {"--stale-repeat", {[](Args &a) { O.staleRepeat = a.num(); }}},
    {"--promise-events", {[](Args &a) { O.promiseEvents = a.num(); }}},
    {"--spurious", {[](Args &a) { O.spurious = a.num(); }}},
    {"--no-reuse", {[](Args &) { O.noReuse = true; }}},
    {"--time", {[](Args &a) { O.timeSec = a.num(); }}},
    {"--timeout", {[](Args &a) { O.timeoutSec = a.num(); }, true}},
    {"--jobs", {[](Args &a) { O.jobs = std::min<long>(a.num(1), kMaxJobs); }, true}},
    {"--checkpoint", {[](Args &a) { O.checkpoint = a.str(); }}},
    {"--checkpoint-every", {[](Args &a) { O.checkpointSec = a.num(1); }, true}},
    // What to report.
    {"--json", {[](Args &a) { O.json = a.str(); }}},
    {"--results", {[](Args &a) { O.results = a.str(); }}},
    {"--graphs", {[](Args &a) { O.graphs = a.str(); }}},
    {"--coverage", {[](Args &a) { O.coverage = a.str(); }}},
    {"--quiet", {[](Args &) { O.quiet = true; }, true}},
    {"--stats", {[](Args &) { O.stats = true; }, true}},
};

} // namespace

void parseOptions(int argc, char **argv) {
  Args a{argv + 1, argv + argc, ""};
  while (a.next != a.end) {
    char **first = a.next;
    a.opt = a.str();
    auto it = kOptions.find(a.opt);
    if (it == kOptions.end()) usage("unknown option %s: see adbg check --help", a.opt.c_str());
    it->second.read(a);
    if (!it->second.mayChange)
      for (char **p = first; p != a.next; ++p) O.fixedArgs += *p + std::string("\n");
  }
  if (O.randomRuns && !boundGiven) O.bound = -1;
  if (O.randomRuns && O.jobs > 1) usage("--jobs does not work with --random");
  if (!O.checkpoint.empty() && (O.test.empty() || O.randomRuns)) usage("--checkpoint needs --test and no --random");
  for (const std::string &f : {O.json, O.results, O.graphs, O.coverage, O.checkpoint.empty() ? "" : O.checkpoint + ".tmp"}) {
    if (f.empty()) continue;
    bool existed = access(f.c_str(), F_OK) == 0;
    int fd = open(f.c_str(), O_WRONLY | O_CREAT, 0644);
    if (fd < 0) usage("cannot write %s: %s", f.c_str(), strerror(errno));
    close(fd);
    if (!existed) unlink(f.c_str());
  }
  if (O.racyGranule > 8 || O.racyGranule & (O.racyGranule - 1)) usage("--granule must be 1, 2, 4 or 8");
}

} // namespace adbg
