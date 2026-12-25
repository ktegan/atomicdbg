// Memory shared by the explorer and the executions it forks. Everything here must stay
// trivially copyable: it lies in a shared mapping, and checkpoints write it to a file.
#pragma once
#include "event.h"
#include "options.h"

namespace adbg {

constexpr uint32_t kMaxChoices = 1 << 16;
constexpr int kMaxReach = 256;
constexpr int kMaxObs = 32;          // ADBG_OBSERVE values per execution
constexpr uint32_t kMaxOutcomes = 4096;

// Limits that cut off some choice of the search. The result line names them.
enum Cap : uint16_t {
  CapStale = 1,        // --stale-repeat
  CapSpurious = 2,     // --spurious
  CapSpin = 4,         // iterations of a spin loop
  CapOffers = 8,       // values offered per location, or rounds of offers
  CapCert = 16,        // executions per certification
  CapPromise = 32,     // --promise-events
  CapUnpromised = 64,  // values that an earlier read cannot be offered: see noteUnpromised
  CapUnconfirmed = 128, // crashed or timed out while a promise was open
  CapReuse = 1024,     // which freed heap block an allocation gets
  CapWide = 2048,      // values in TestOut::wide
  CapMixed = 512,       // older values for loads that overlap atomics of other sizes
  CapUnseen = 256,      // a call that the runtime does not see into: see TestOut::unseen
  CapSteps = 4096,     // --max-steps
  CapEvents = 8192,    // kMaxEvents
  CapChoices = 16384   // kMaxChoices
};
// How an execution ended. StAssert to StHang are failures of the test, which
// --ignore can match. report.cpp names them in this order.
enum Status : int32_t {
  StOk, StAssert, StRace, StDeadlock, StLivelock, StHb, StSignal, StHang,
  StBound,     // cut off by one of the limits that cutOff() takes
  StError,     // misuse, something not supported, or a bug in atomicdbg
  StDiscarded, // does not count: found before, not allowed by the model, or ignored
  StCert       // stopped for a certification (Shared::certReq)
};

// What a stopped copy of an execution is to do: wait, fork the next run, or be it.
enum Go : int { GoWait, GoFork, GoRun };

// What the executions are for: the depth-first search, --random, or a certification.
enum class Mode : int { Search, Sample, Certify };

enum ChoiceKind : uint8_t {
  ChSched, // the next thread
  ChRead,  // the write or promise that a read reads
  ChMo,    // a write's place in modification order, or whether it keeps a promise
  ChWake,  // the thread that is woken, or whether a wait ends spuriously
  ChNt,    // the non-temporal store that lands
  ChStr    // whether a string operation stores a unit again
};

// Choice idx of `count` alternatives.
struct Choice {
  uint32_t idx, count;
  uint8_t kind;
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
// A location with loads that take promised values, and the threads that could
// still write it at one of them.
struct Asked { uint64_t addr; uint32_t size, tids; };

// --model c++: the bytes of offered values of 9 to 16 bytes, by their hash
// (toVal). An execution may read such a value before anything writes it.
constexpr uint32_t kMaxWide = 4096, kMaxPromised = 16;
struct WideVal { uint64_t key; uint8_t bytes[kMaxPromised]; }; // key 0: empty

// --model c++: a certification the explorer is to run (see certify.h). The run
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
enum CertResult : uint8_t { CertNone, CertFails, CertHolds, CertHoldsIfEarly }; // IfEarly: if the thread makes one of the sets
struct CertEntry { uint64_t key; CertResult res; uint8_t nsets; EarlySet sets[kMaxEarlySets]; };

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
  uint16_t capped;               // Cap* limits that cut off some choice
  char unseen[160];              // CapUnseen: the first such call
  bool graphsFailed;             // --graphs could not be written
  uint64_t hbChecks;             // happens-before query: B events checked
  uint64_t ignored[kMaxIgnore];  // executions each --ignore spec matched
  int nreach;
  Reach reach[kMaxReach];
  bool reachFull; // there are more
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

// ExecOut is reset before each execution, TestOut before each test. The
// explorer writes the rest, except what the comments say.
struct Shared : ExecOut, TestOut {
  // Set by the explorer: choices to replay (the first prefixLen), or a seed.
  uint32_t prefixLen;
  Mode mode;
  int bound;         // preemption bound of the search, -1: none
  uint64_t seed;
  int explorer;      // its process id
  uint32_t checkedTo; // for a run resumed after a certification: checkedAt when it stopped, else 0
  bool boundHit;     // the preemption bound cut off some schedule of this search
  CertReq certReq;   // StCert: what is to be certified. Mode::Certify: what this execution certifies
  bool certEarly;    // the certification may make early stores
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

extern Shared *S;

} // namespace adbg
