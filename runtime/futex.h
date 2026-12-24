// The futex system call.
#pragma once
#include <cstdint>
#include <unordered_map>

namespace adbg {

extern int futexTid;     // this thread holds the kernel's futex locks: no other thread runs
extern bool futexInWait; // it is in a wait
extern std::unordered_map<uintptr_t, int> futexSeen; // per futex word: newest write a wake or requeue saw

} // namespace adbg
