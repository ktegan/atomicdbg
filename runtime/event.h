// What an execution records: its events and the atomic locations they name.
#pragma once
#include "abi.h"

#include <cstdint>

namespace adbg {

constexpr int kMaxThreads = 32;

constexpr uint32_t kMaxEvents = 1 << 16;
constexpr uint32_t kMaxLocs = 4096;

// Whether a memory order acquires or releases.
inline bool isAcq(int o) { return o == Acquire || o == Consume || o == AcqRel || o == SeqCst; }
inline bool isRel(int o) { return o == Release || o == AcqRel || o == SeqCst; }

// The atomic operations and fences come first: isAtomic tests for them.
// report.cpp names the kinds in this order.
enum EvKind : uint8_t {
  EvLoad, EvStore, EvRmw, EvCasFail, EvFence, EvRead, EvWrite,
  EvSpawn, EvStart, EvEnd, EvJoin, EvLock, EvUnlock, EvWait, EvNotify, EvAssert, EvFree,
  EvPoll, // looked at a lock or semaphore, without taking it
};
inline bool isAtomic(int kind) { return kind <= EvFence; }

// Event::rf of an event that did not read another one's write.
constexpr int kInitialValue = -1;
constexpr int kNoWrite = -2; // it read a promise that is not kept yet, or reads nothing

struct Event {
  int32_t tid = -1;
  uint8_t kind, order = Relaxed;
  uint8_t stale = false;  // a load returned a value that was not the newest in modification order
  uint8_t racy = false;   // access inside an adbg::RacyScope
  uint8_t pair = false;   // --model mca: an RMW the hardware runs as a load/store-exclusive pair
  uint8_t shared = false; // a rwlock locked or unlocked by a reader
  int32_t loc = -1;       // index into Shared::locs, -1 if none
  uint64_t addr = 0, size = 0;
  uint64_t value = 0;     // value read or written
  uint64_t old = 0;       // rmw: value before the update. wait: whether it timed out
  int32_t rf = kNoWrite;  // load/rmw: event that wrote the value read, or one of the above
  int32_t sync = -1;      // event this one synchronizes with (release, unlock, spawn, thread end), -1 none
  int32_t moNext = -1;    // write: next write to the same location in modification order, -1 none
  int32_t other = -1;     // join/spawn: other thread id
  const char *src = nullptr; // "file:line:col"; string lives in the test binary image
};

// An atomic location, or an object that other events name.
struct LocInfo {
  uint64_t addr;
  uint32_t size;
  uint8_t racy;
  char name[64];
};

} // namespace adbg
