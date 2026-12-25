// What an execution asks the explorer to certify, and the results. See certify.h.
#pragma once
#include <cstdint>

namespace adbg {

// --model c++: a certification the explorer is to run.
struct CertReq {
  uint64_t key;   // in Shared::certs
  uint64_t like;  // equal for certifications that will likely go the same way (see Witness)
  uint32_t n0;    // choices to replay
  uint32_t nev;   // the replay ends at this event of thread rtid
  int32_t rtid;   // it then stops, unless it is in mask
  uint32_t mask;  // the threads that run on, with those they start
  uint64_t lin, addr, val; // success: the thread with lineage lin writes val at addr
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

} // namespace adbg
