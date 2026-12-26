// The LLVM pass plugin: inlines the helpers of <atomic>, expands vector
// accesses (VectorAccess.h), then instruments the module (Instrumenter.h).

#include "Instrumenter.h"
#include "SourceNames.h"
#include "VectorAccess.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Transforms/IPO/AlwaysInliner.h"

using namespace llvm;

namespace {

// Marks system-header functions that (transitively) contain atomics as
// always_inline, so each atomic event carries the user's call-site location
// rather than a line inside <atomic>.
struct InlineAtomicHelpers : PassInfoMixin<InlineAtomicHelpers> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    SmallPtrSet<Function *, 32> WithAtomics;
    for (Function &F : M)
      for (Instruction &I : instructions(F))
        if (I.isAtomic()) { WithAtomics.insert(&F); break; }
    for (bool Changed = true; Changed;) {
      Changed = false;
      for (Function &F : M) {
        if (F.isDeclaration() || WithAtomics.count(&F)) continue;
        for (Instruction &I : instructions(F))
          if (auto *CB = dyn_cast<CallBase>(&I))
            if (Function *C = CB->getCalledFunction(); C && WithAtomics.count(C)) {
              WithAtomics.insert(&F); Changed = true; break;
            }
      }
    }
    for (Function *F : WithAtomics) {
      DISubprogram *SP = F->getSubprogram();
      if (!SP || !adbg::inSystemHeader(*SP)) continue;
      F->removeFnAttr(Attribute::NoInline);
      F->removeFnAttr(Attribute::OptimizeNone);
      F->addFnAttr(Attribute::AlwaysInline);
    }
    return PreservedAnalyses::none();
  }
};

struct Instrument : PassInfoMixin<Instrument> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    adbg::expandVectorAccesses(M);
    adbg::instrument(M);
    return PreservedAnalyses::none();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "AtomicDbg", "0.1", [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel, ThinOrFullLTOPhase) {
                  MPM.addPass(InlineAtomicHelpers());
                  MPM.addPass(AlwaysInlinerPass());
                  MPM.addPass(Instrument());
                });
          }};
}
