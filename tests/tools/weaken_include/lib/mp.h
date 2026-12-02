// Message passing through one of two flags. Both paths need release/acquire.
#pragma once
#include <atomic>
struct Chan {
  std::atomic<int> fa{0}, fb{0};
  int data = 0;
  void send(bool viaA, int v) {
    data = v;
    if (viaA) fa.store(1, std::memory_order_release); else fb.store(1, std::memory_order_release);
  }
  bool ready(bool viaA) { return viaA ? fa.load(std::memory_order_acquire) : fb.load(std::memory_order_acquire); }
};
