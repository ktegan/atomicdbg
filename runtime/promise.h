// --model c++: promises, that is, reads of values that are written later.
//
// It drops RC11's requirement that sb and rf be acyclic. A load, RMW or CAS
// may read a value from a promise: a write that has not executed yet. An
// execution with promises counts if
//  * a later write keeps each promise. Which one is a choice;
//  * the writing thread could have promised the value (certify.h);
//  * the execution, with all promises kept, satisfies coherence, RMW atomicity
//    and the seq_cst order (order.h). Failures found while promises are open
//    are reported only then.
// A keeping write may carry a release. It synchronizes with a reader that
// acquires only if the release came before the acquire (lateSync).
#pragma once
#include "memory.h"

namespace adbg {

struct PromisedValue {
  uint64_t val;
  int promise; // the open promise that gives it, as an index; -1: a new one
};

// The open promises on a location that happen before the current access. Each
// promised write has bounds on its place in modification order. They stop the
// access from reading or writing what coherence would reject at the end.
// Reading or keeping a promise changes the open ones: then make a new object.
class EarlierPromises {
public:
  // span: the bytes that the access reads.
  explicit EarlierPromises(Loc &L, Span span = {});
  bool mayRead(int w) const;     // each promised write can precede write w
  bool mayWriteAt(int q) const;  // ... and one placed at index q of L.mo
  void precede(int w) const;     // the access reads or makes w: notes that they do
  // The values that the access may take from promises, given that it may also
  // read the writes c: new promises first, then open ones.
  std::vector<PromisedValue> values(const std::vector<int> &c, const ReadUse &use) const;
  // The access reads v, as event ev, just logged. Returns the promise's index.
  int read(const PromisedValue &v, int ev) const;

private:
  std::vector<int> joinable(const ReadUse &use) const;
  Loc &L;
  Span span;
  std::vector<int> earlier; // indices in Promises of those on L that happen before the access
};

bool promisesOpen();
// The current thread made write id on L, before the write is in memory:
// promises may be kept by it. promise: the index of the one it read as an RMW, or -1.
void promisesSeeWrite(Loc &L, int id, int order, int promise);
// Whether the current operation kept the last open promise. Resets it.
bool takeAllKept();
// Reports what was held back while promises were open.
void promisesKept();
// The current thread passes on what it may depend on, through a plain write,
// unlock or notify.
void markSpread();
// Discards the execution once no thread can still keep some promise.
void checkKeepable();
uint64_t promisesHash();

// ---------------------------------------------------------------- the open promises
struct Reader {
  int tid;
  uint32_t clk; // reading thread's clock at the read
  int ev, op;   // event and its Ops index
  Thread::Point at; // the start of the read
};
struct Promise {
  int id;                 // unique in the execution
  Loc *L;
  uint64_t val;
  std::vector<Reader> rd; // rd[0] happens before the others
  int low;                // the write goes after this write in mo
  int high = -1;          // ... and before this one (-1: no bound)
  bool adj = false;       // ... immediately before it: high is an RMW reading the value
  bool spread = false;    // a write, unlock or notify that may depend on rd[0] was made
  // Open promises on L whose write comes before this one's in mo, or (not
  // strict) may also be the same write.
  struct Before { int id; bool strict; };
  std::vector<Before> before = {};
  bool lowEq = false, highEq = false; // while a write is kept: it may be low or high itself
  uint32_t cannot = 0;    // threads whose certification failed (see certify.h)
  uint64_t base = 0;      // if a thread not yet spawned may keep it: hash of what ran before its first read
  // Thread k may keep it only after making the early stores of one of the sets.
  struct Need { int k; std::vector<std::vector<EarlyStore>> sets; };
  std::vector<Need> needs = {};
};
extern std::vector<Promise> Promises; // open ones

// Whether thread u may still write without happening after thread tid's step
// at clock clk. If u does not exist yet: whether a thread that spawned it in
// some execution may.
bool mayWrite(int u, int tid, uint32_t clk);

} // namespace adbg
