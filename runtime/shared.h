// Memory shared by the explorer and the executions it forks. Everything here must stay
// trivially copyable: it lies in a shared mapping, and checkpoints write it to a file.
#pragma once
#include "certification.h"
#include "event.h"
#include "options.h"

namespace adbg {

constexpr uint32_t kMaxChoices = 1 << 16;
constexpr int kMaxReach = 256;
constexpr int kMaxObs = 32;          // ADBG_OBSERVE values per execution
constexpr uint32_t kMaxOutcomes = 4096;

// Limits that cut off some choice of the search. The result line names them.
enum Cap : uint16_t {
  CapStale = 1 << 0,       // --stale-repeat
  CapSpurious = 1 << 1,    // --spurious
  CapSpin = 1 << 2,        // iterations of a spin loop
  CapOffers = 1 << 3,      // values offered per location, or rounds of offers
  CapCert = 1 << 4,        // executions per certification
  CapPromise = 1 << 5,     // --promise-events
  CapUnpromised = 1 << 6,  // values that an earlier read cannot be offered: see noteUnpromised
  CapUnconfirmed = 1 << 7, // crashed or timed out while a promise was open
  CapReuse = 1 << 8,       // which freed heap block an allocation gets
  CapWide = 1 << 9,        // values in TestOut::wide
  CapMixed = 1 << 10,      // older values for loads that overlap atomics of other sizes
  CapUnseen = 1 << 11,     // a call that the runtime does not see into: see TestOut::unseen
  CapSteps = 1 << 12,      // --max-steps
  CapEvents = 1 << 13,     // kMaxEvents
  CapChoices = 1 << 14     // kMaxChoices
};

// How an execution ended. StAssert to StHang are failures of the test, which
// --ignore can match. report.cpp names them in this order.
enum Status : int32_t {
  StOk, StAssert, StRace, StFreed, StDeadlock, StLivelock, StHb, StSignal, StHang,
  StCutOff,    // stopped by a limit: --max-steps, or the room for events or choices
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
// A location that some load could read a promised value from. tids: mask of
// the threads that could still write it then.
struct Asked { uint64_t addr; uint32_t size, tids; };

// --model c++: the bytes of offered values of 9 to 16 bytes, by their hash
// (toVal). An execution may read such a value before anything writes it.
constexpr uint32_t kMaxWide = 4096, kMaxPromisedBytes = 16;
struct WideVal { uint64_t key; uint8_t bytes[kMaxPromisedBytes]; }; // key 0: empty

// Where the units of racy-scope accesses in one aligned 8-byte word end.
struct RacyWord {
  uint64_t key;    // heapKey of the word, 0: empty slot
  uint8_t cuts;    // bit i: some access starts or ends at byte i
  uint8_t inner;   // bit i: bytes i-1 and i are in one atomic location
  uint16_t before; // the word is part of a larger atomic location, of `size`
  uint16_t size;   // bytes, that starts `before` bytes before it
};
constexpr uint32_t kMaxRacyWords = 4096;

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

// What the executions of one test add up to. Zeroed before each test. A new
// field also needs a line in mergeWorker (tables.cpp), or --jobs loses it.
struct TestOut {
  bool nondeterministic;
  uint16_t capped;               // Cap* limits that cut off some choice
  char unseen[160];              // CapUnseen: the first such call
  int graphsError;               // errno if --graphs could not be written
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
  RacyWord racyWords[kMaxRacyWords];    // in use: hash set by key
  RacyWord newRacyWords[kMaxRacyWords]; // found since
  bool racyWordsGrew;                   // there are some
  uint32_t spawners[kMaxThreads];       // per thread id, mask of threads that spawned it
  CertEntry certs[kMaxCerts];
};

// A stopped copy of an execution, taken at choice `depth` after `nevents` events. Runs start from it.
struct Snap { int pid; uint32_t depth, nevents, slot; };
constexpr uint32_t kMaxSnaps = 64;

// ExecOut is reset before each execution, TestOut before each test.
struct Shared : ExecOut, TestOut {
  // What the explorer tells a run.
  uint32_t prefixLen;  // how many of the choices to replay
  Mode mode;
  int bound;           // preemption bound of the search, -1: none
  uint64_t seed;       // for --random
  int explorer;        // its process id
  uint32_t checkedTo;  // for a run resumed after a certification: checkedAt when it stopped, else 0
  bool certEarly;      // the certification may make early stores

  // What runs tell the explorer.
  bool boundHit;       // the preemption bound cut off some schedule of this search
  CertReq certReq;     // StCert: what is to be certified. Mode::Certify: what this execution certifies
  bool earlySkipped;   // an execution without early stores could have made one

  // Snapshots: see snapshot.cpp.
  Snap snaps[kMaxSnaps]; // of the current path, shallowest first
  uint32_t nsnaps;
  int go[kMaxSnaps];     // by Snap::slot, what the copy is to do: Go*
  int runner;            // the run it forked, or -1
  int dead[kMaxSnaps];   // copies an execution killed, for the explorer to wait for
  uint32_t ndead;

  // The execution. The next run replays its first prefixLen choices.
  Event events[kMaxEvents];
  LocInfo locs[kMaxLocs];
  Choice choices[kMaxChoices];
  bool sleepSets; // the search uses them (commute.cpp)
  uint64_t explored[kMaxChoices][kMaxThreads]; // of a scheduling choice: each alternative's step (commute.cpp). Must be last: see checkpoint.cpp
};

extern Shared *S;

} // namespace adbg
