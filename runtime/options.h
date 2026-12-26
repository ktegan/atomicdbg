// The options of adbg check.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace adbg {

constexpr int kMaxIgnore = 32; // --ignore specs
constexpr int kMaxJobs = 64;   // --jobs

// --model mca: the RMWs that run as a load/store-exclusive pair.
enum RmwPairs { RmwPairsNone, RmwPairsCas, RmwPairsAll };

struct Options {
  std::string model = "rc11"; // --model as given
  // What it means:
  const char *baseModel = "rc11"; // rc11, c++ or mca
  bool cxx = false;          // c++ and mca: loads may read later writes (load buffering)
  bool mca = false;          // mca: writes reach all other threads at once
  RmwPairs rmwPairs = RmwPairsNone;
  bool ntPlain = false;      // non-temporal stores are plain stores (the non-x86 hardware models)
  int bound = 2;             // preemption bound, -1 = unbounded (the default with --random)
  uint64_t maxExecs = 1000000;
  uint64_t maxSteps = 20000; // operations per execution
  uint64_t randomRuns = 0;   // > 0: random sampling instead of systematic search
  uint64_t seed = 1;
  int staleRepeat = 2;       // stale reads of one location a thread may make in a row
  int promiseEvents = 0;     // --model c++: events an execution may run while a promise is open (0: any)
  bool promiseAnalysis = true; // --model c++: no promises at reads the analysis clears
  bool failIfNotSafe = false;  // --model c++: fail at a read the analysis does not cover
  int spurious = 1;          // times in a row a weak CAS may fail, or a condition variable or futex wait may wake, spuriously
  int timeSec = 0;           // > 0: raise the preemption bound from 0 until this budget is spent
  bool allSeqCst = false;    // every atomic operation is seq_cst, and racy scopes have a seq_cst fence around each access
  int racyGranule = 8;       // bytes per independently-torn unit in racy scopes
  bool noReuse = false;      // no freed memory is used again, and any use of it is found (pages.h)
  int timeoutSec = 10;
  std::string hbA, hbB;      // happens-before query: every B must be preceded by some A
  std::string json;          // write JSON report here
  std::string results;       // append each test's result here, one JSON object per line
  std::string graphs;        // append each kept execution's graph here, one JSON object per line
  std::string coverage;      // append the source places of executed atomic operations here
  std::string test;          // only run this test
  int ntests = 0;            // tests this run checks
  bool quiet = false;
  bool stats = false; // --stats: count runs by what became of them
  int jobs = 1;       // --jobs: worker processes for the search
  std::string checkpoint; // --checkpoint: save the search here
  int checkpointSec = 600;
  std::string fixedArgs; // the arguments that must be the same to resume from a checkpoint
  std::vector<std::string> ignore; // --ignore specs
};

extern Options O;

// Reads the options of the command line into O. Exits if they are wrong.
void parseOptions(int argc, char **argv);

} // namespace adbg
