// Data shared between the exploring parent process and each forked execution.
#pragma once
#include "abi.h"
#include <cstdint>
#include <string>
#include <vector>

namespace adbg {

constexpr int kMaxThreads = 32;
constexpr uint32_t kMaxChoices = 1 << 16;
constexpr uint32_t kMaxEvents = 1 << 16;
constexpr uint32_t kMaxLocs = 4096;
constexpr int kMaxReach = 64;
constexpr int kMaxIgnore = 32;
constexpr int kMaxObs = 32;          // ADBG_OBSERVE values per execution
constexpr uint32_t kMaxOutcomes = 4096;
constexpr int kMaxJobs = 64;            // --jobs

using namespace adbg;
inline bool isAcq(int o) { return o == Acquire || o == Consume || o == AcqRel || o == SeqCst; }
inline bool isRel(int o) { return o == Release || o == AcqRel || o == SeqCst; }

enum EvKind : uint8_t {
  EvLoad, EvStore, EvRmw, EvCasFail, EvFence, EvRead, EvWrite,
  EvSpawn, EvStart, EvEnd, EvJoin, EvLock, EvUnlock, EvWait, EvNotify, EvAssert, EvFree,
};

// Limits that cut off some choice of the search. The result line names them.
enum Cap : uint8_t {
  CapStale = 1,        // --stale-repeat
  CapSpurious = 2,     // --spurious
  CapSpin = 4,         // iterations of a spin loop
  CapOffers = 8,       // values offered per location, or rounds of offers
  CapCert = 16,        // executions per certification
  CapPromise = 32,     // --promise-events
  CapLateSync = 64,    // releases not promised, after a load that takes no promises
  CapUnconfirmed = 128 // crashed or timed out while a promise was open
};
// How an execution ended.
enum Status : int32_t {
  StOk, StAssert, StRace, StDeadlock, StLivelock, StHb, StSignal, StHang,
  StBound,     // cut off by --max-steps
  StError,     // misuse, something not supported, or a bug in atomicdbg
  StDiscarded, // does not count: found before, not allowed by the model, or ignored
  StCert       // stopped for a certification (Shared::certReq)
};

enum Go : int { GoWait, GoFork, GoRun }; // GoRun: be the run itself

enum ChoiceKind : uint8_t { ChSched, ChRead, ChMo, ChWake, ChNt, ChStr };

struct Choice {
  uint32_t idx, count;
  uint8_t kind;
};

enum { RmwPairsNone, RmwPairsCas, RmwPairsAll };

struct Event {
  int32_t tid;
  uint8_t kind, order;
  uint8_t stale;      // a load returned a value that was not the newest in modification order
  uint8_t racy;       // access inside an adbg::RacyScope
  uint8_t pair;       // --model mca: an RMW the hardware runs as a load/store-exclusive pair
  uint8_t shared;     // a rwlock locked or unlocked by a reader
  int32_t loc;        // index into Shared::locs, -1 if none
  uint64_t addr, size;
  uint64_t value;     // value read or written
  uint64_t old;       // rmw: value before the update
  int32_t rf;         // load/rmw: event that wrote the value read (-1 = initial value, -2 = a promise not yet kept)
  int32_t sync;       // event this one synchronizes with (release, unlock, spawn, thread end), -1 none
  int32_t moNext;     // write: next write to the same location in modification order, -1 none
  int32_t other;      // join/spawn: other thread id
  const char *src;    // "file:line:col"; string lives in the test binary image
};

struct LocInfo {
  uint64_t addr;
  uint32_t size;
  uint8_t racy;
  char name[64];
};

struct Reach {
  const char *name, *src;
  bool hit;
};

// A distinct outcome: the ADBG_OBSERVE values of an execution, in the order
// first observed. Names live in the test binary image.
struct Outcome {
  uint32_t n;
  const char *names[kMaxObs];
  int64_t vals[kMaxObs];
};

// --model c++: values written to one atomic location. Loads are offered them
// as values of writes that have not executed yet.
constexpr uint32_t kMaxOfferSets = 1024, kMaxOfferVals = 16;
struct OfferSet {
  uint64_t addr;  // 0: empty slot
  uint32_t size, n;
  uint64_t vals[kMaxOfferVals];
  uint32_t tids[kMaxOfferVals]; // mask of threads that wrote each value
};
// A location with loads that take promised values, and the threads that could still write it at one of them.
struct Asked { uint64_t addr; uint32_t size, tids; };

// --model c++: the bytes of offered values of 9 to 16 bytes, by their hash
// (toVal). An execution may read such a value before anything writes it.
constexpr uint32_t kMaxWide = 4096, kMaxPromised = 16;
struct WideVal { uint64_t key; uint8_t bytes[kMaxPromised]; }; // key 0: empty

// --model c++: a certification the explorer is to run (see certified). The run
// replays n0 choices. Thread rtid then stops at its event nev, unless it is in
// mask. Only the threads in mask and those they spawn run on. It succeeds if
// the thread with lineage lin writes val at addr.
struct CertReq {
  uint64_t key;  // in Shared::certs
  uint64_t like; // equal for certifications that will likely go the same way (see Witness)
  uint32_t n0, nev;
  int32_t rtid;
  uint32_t mask;
  uint64_t lin, addr, val;
  uint32_t size;
};
// A store placed before another thread's older store, `next` (a write id). In
// some future memory that place is taken, unless the thread promised this
// store too. So the thread must really make it.
struct EarlyStore { uint64_t addr, val; uint32_t size, next; };
constexpr uint32_t kMaxEarly = 2, kMaxEarlySets = 2;
struct EarlySet { uint32_t n; EarlyStore s[kMaxEarly]; }; // n > kMaxEarly: did not fit
constexpr uint32_t kMaxCerts = 1 << 16;
// res: 0 empty, 1 fails, 2 holds, 3 holds if the thread makes one of the sets.
struct CertEntry { uint64_t key; uint8_t res, nsets; EarlySet sets[kMaxEarlySets]; };

// --model c++: an atomic read executed, with the promise analysis's verdict
// bits (ReadBits).
constexpr uint32_t kMaxAnalysed = 1024;
struct AnalysedRead { const char *src; uint8_t bits; };

// What one execution reports. Reset before each.
struct ExecOut {
  uint32_t nchoices = 0;
  int32_t status = StError;
  char msg[1024] = {};
  const char *failSrc = nullptr;
  int32_t failEvent = -1;        // event that triggered the failure (-1 none)
  int32_t raceTid = -1;          // data race: thread and source of the earlier access
  const char *raceSrc = nullptr;
  char raceWhat[32] = {};
  uint32_t nevents = 0, nlocs = 0;
  uint64_t steps = 0;
  uint32_t checkedAt = 0;        // number of events when pickNext last checked the state
  bool promisesOpen = false;     // after the last operation, some promise was not yet kept
  Outcome obs = {};              // ADBG_OBSERVE values
  uint32_t ignoredNow = 0;       // --ignore specs matched
  bool ignoredDrop = false;      // it was dropped by --ignore
  bool certOk = false;           // certifying: it succeeded
  EarlySet early = {};           // ... with these early stores
};

// What the executions of one test add up to. Zeroed before each test.
struct TestOut {
  bool nondeterministic;
  uint8_t capped;                // Cap* limits that cut off some choice
  uint64_t hbChecks;             // happens-before query: B events checked
  uint64_t ignored[kMaxIgnore];  // executions each --ignore spec matched
  int nreach;
  Reach reach[kMaxReach];
  const char *covered[kMaxLocs]; // hash set of src strings of executed atomics
  AnalysedRead analysed[kMaxAnalysed];  // hash set by src
  uint32_t noutcomes;
  bool outcomesFull;                    // more than kMaxOutcomes distinct outcomes
  Outcome outcomes[kMaxOutcomes];
  OfferSet offers[kMaxOfferSets];    // offered to loads in this round of the search
  OfferSet newOffers[kMaxOfferSets]; // found in this round, offered in the next
  Asked asked[kMaxOfferSets];          // hash set by addr and size
  bool askedFull;
  WideVal wide[kMaxWide];               // hash set by key
  uint32_t spawners[kMaxThreads];       // per thread id, mask of threads that spawned it
  CertEntry certs[kMaxCerts];
};

// A stopped copy of an execution, taken at choice `depth` after `nevents` events. Runs start from it.
struct Snap { int pid; uint32_t depth, nevents, slot; };
constexpr uint32_t kMaxSnaps = 64;

// Memory shared by the explorer and the executions it forks.
struct Shared : ExecOut, TestOut {
  // Set by the explorer: choices to replay (the first prefixLen), or a seed.
  uint32_t prefixLen;
  bool random;
  uint64_t seed;
  int explorer;      // its process id
  uint32_t checkedTo; // for a run resumed after a certification: checkedAt when it stopped, else 0
  bool boundHit;     // the preemption bound cut off some schedule of this search
  CertReq certReq;
  bool certifying;   // this execution runs certReq
  bool certEarly;    // ... and may make early stores
  bool earlySkipped; // an execution without them could have made one

  Snap snaps[kMaxSnaps]; // of the current path, shallowest first
  uint32_t nsnaps;
  int go[kMaxSnaps];     // by Snap::slot, what the copy is to do: Go*
  int runner;            // the run it forked, or -1
  int dead[kMaxSnaps];   // copies an execution killed, for the explorer to wait for
  uint32_t ndead;

  Event events[kMaxEvents];
  LocInfo locs[kMaxLocs];
  Choice choices[kMaxChoices];
};

struct Options {
  bool cxx = false;          // --model c++ or mca: loads may read later writes (load buffering)
  bool mca = false;          // --model mca: writes reach all other threads at once
  int rmwPairs = 0;          // --model mca: which RMWs are exclusive pairs (RmwPairs*)
  bool ntPlain = false;      // non-temporal stores are plain stores (the non-x86 hardware models)
  int bound = 2;             // preemption bound for the schedule search, -1 = unbounded
  uint64_t maxExecs = 1000000;
  uint64_t maxSteps = 20000; // operations per execution
  uint64_t randomRuns = 0;   // > 0: random sampling instead of systematic search
  uint64_t seed = 1;
  int staleRepeat = 2;       // stale reads of one location a thread may make in a row
  int promiseEvents = 0;     // --model c++: events an execution may run while a promise is open (0: any)
  bool promiseAnalysis = true; // --model c++: no promises at reads the analysis clears
  bool failIfNotSafe = false;  // --model c++: fail at a read the analysis does not cover
  int spurious = 1;          // times in a row a compare_exchange_weak may fail spuriously
  int timeSec = 0;           // > 0: raise the preemption bound from 0 until this budget is spent
  int racyGranule = 8;       // bytes per independently-torn unit in racy scopes
  int timeoutSec = 10;
  std::string hbA, hbB;      // happens-before query: every B must be preceded by some A
  std::string json;          // write JSON report here
  std::string graphs;        // append each kept execution's graph here, one JSON object per line
  std::string coverage;      // write source lines of executed atomic operations here
  std::string test;          // only run this test
  int ntests = 0;            // tests this run checks
  std::string model = "rc11"; // --model as given
  bool quiet = false;
  bool stats = false; // --stats: count runs by what became of them
  int jobs = 1;       // --jobs: worker processes for the search
  std::string checkpoint; // --checkpoint: save the search here
  int checkpointSec = 600;
  std::string fixedArgs; // the arguments that must be the same to resume from a checkpoint
  std::vector<std::string> ignore; // --ignore specs
};

// symbols.cpp
std::string symbolize(uintptr_t a); // symbol+offset or hex address

// report.cpp
void printReport(const Shared &S, const Options &O, const char *test, uint64_t execs, const std::string &output);
// limits/how: a passing test's search limits and summary, as on the PASS line
void writeJson(const Shared &S, const Options &O, const char *test, uint64_t execs,
               uint64_t pruned, bool complete, const std::string &output,
               const std::vector<std::string> *limits = nullptr, const std::string *how = nullptr);
std::string eventText(const Shared &S, const Event &E);
std::string graphJson(const Shared &S); // "locations":[...],"events":[...]
const char *statusName(int s);

} // namespace adbg
