// The runtime's entry points, for the instrumentation to call.
#pragma once

#include "../runtime/abi.h"
#include "llvm/IR/Module.h"
#include <type_traits>

namespace adbg {

class RuntimeCalls {
  llvm::Module &M;

  template <class T> llvm::Type *type() {
    if constexpr (std::is_void_v<T>) return Void;
    else if constexpr (std::is_pointer_v<T>) return Ptr;
    else if constexpr (std::is_same_v<T, uint64_t>) return I64;
    else { static_assert(std::is_same_v<T, int>); return I32; }
  }
  // The function called Name, with the type abi.h declares.
  template <class R, class... A> llvm::FunctionCallee entry(llvm::StringRef Name, R (*)(A...)) {
    return M.getOrInsertFunction(Name, llvm::FunctionType::get(type<R>(), {type<A>()...}, false));
  }

public:
  explicit RuntimeCalls(llvm::Module &M) : M(M) {}

  llvm::Type *Ptr = llvm::PointerType::getUnqual(M.getContext()), *I64 = llvm::Type::getInt64Ty(M.getContext()),
             *I32 = llvm::Type::getInt32Ty(M.getContext()), *Void = llvm::Type::getVoidTy(M.getContext());

#define ADBG_ENTRY(f) entry("__adbg_" #f, (decltype(&__adbg_##f))nullptr)
  llvm::FunctionCallee Load = ADBG_ENTRY(load), Store = ADBG_ENTRY(store), Rmw = ADBG_ENTRY(rmw), Cas = ADBG_ENTRY(cas),
                       Fence = ADBG_ENTRY(fence), Sfence = ADBG_ENTRY(sfence);
  llvm::FunctionCallee Read = ADBG_ENTRY(read), Write = ADBG_ENTRY(write), WriteNt = ADBG_ENTRY(write_nt),
                       Memcpy = ADBG_ENTRY(memcpy), Memset = ADBG_ENTRY(memset), Access = ADBG_ENTRY(access),
                       Unseen = ADBG_ENTRY(unseen);
  llvm::FunctionCallee Alloc = ADBG_ENTRY(alloc), Free = ADBG_ENTRY(free), Delete = ADBG_ENTRY(delete), At = ADBG_ENTRY(at), Name = ADBG_ENTRY(name), Clear = ADBG_ENTRY(clear);
  llvm::FunctionCallee Analysis = ADBG_ENTRY(analysis), Functions = ADBG_ENTRY(functions);
#undef ADBG_ENTRY
};

} // namespace adbg
