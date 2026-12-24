// What an execution records: its events and the atomic locations they name.
#pragma once
#include "abi.h"

#include <cstdint>

namespace adbg {

constexpr int kMaxThreads = 32;

constexpr uint32_t kMaxEvents = 1 << 16;
constexpr uint32_t kMaxLocs = 4096;

inline bool isAcq(int o) { return o == Acquire || o == Consume || o == AcqRel || o == SeqCst; }
inline bool isRel(int o) { return o == Release || o == AcqRel || o == SeqCst; }

enum EvKind : uint8_t {
  EvLoad, EvStore, EvRmw, EvCasFail, EvFence, EvRead, EvWrite,
  EvSpawn, EvStart, EvEnd, EvJoin, EvLock, EvUnlock, EvWait, EvNotify, EvAssert, EvFree,
};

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

} // namespace adbg
