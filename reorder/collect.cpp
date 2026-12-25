#include "collect.h"

#include "collector.h"

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Tooling/CompilationDatabase.h"
#include "clang/Tooling/Tooling.h"

#include <algorithm>
#include <set>

using namespace clang;

namespace {

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  const CollectOptions &Opt;
  Collected &out;
  std::set<const void *> Seen; // analysed functions

public:
  Visitor(ASTContext &C, const CollectOptions &Opt, Collected &out) : Ctx(C), Opt(Opt), out(out) {}
  bool shouldVisitTemplateInstantiations() const { return true; }
  bool shouldVisitLambdaBody() const { return true; }

  void collect(FunctionDecl *FD, Stmt *Body, std::string name) {
    SourceManager &SM = Ctx.getSourceManager();
    SourceLocation B = SM.getExpansionLoc(Body->getBeginLoc());
    if (SM.isInSystemHeader(B) || !Seen.insert(FD->getCanonicalDecl()).second) return;
    if (!Opt.func.empty() && name.find(Opt.func) == std::string::npos) return;
    Func F;
    F.name = name;
    F.file = SM.getFilename(B).str();
    F.line0 = SM.getExpansionLineNumber(B);
    F.line1 = SM.getExpansionLineNumber(SM.getExpansionLoc(Body->getEndLoc()));
    collectFunction(Ctx, FD, Body, Opt, F, out.sites);
    // Functions whose atomics all come from callees only when asked for by name.
    if (std::any_of(F.ops.begin(), F.ops.end(), [&](const Op &o) { return (o.atomic || o.fence()) && (o.inlinedFrom.empty() || !Opt.func.empty()); }))
      out.funcs.push_back(std::move(F));
  }

  bool VisitFunctionDecl(FunctionDecl *FD) {
    if (!FD->hasBody() || !FD->doesThisDeclarationHaveABody() || FD->isDependentContext()) return true;
    if (auto *M = dyn_cast<CXXMethodDecl>(FD); M && M->getParent()->isLambda()) return true;
    collect(FD, FD->getBody(), FD->getQualifiedNameAsString());
    return true;
  }

  bool VisitLambdaExpr(LambdaExpr *L) {
    CXXMethodDecl *M = L->getCallOperator();
    if (!M) return true;
    SourceManager &SM = Ctx.getSourceManager();
    std::string name = "lambda at line " + std::to_string(SM.getExpansionLineNumber(SM.getExpansionLoc(L->getBeginLoc())));
    auto visit = [&](FunctionDecl *D) {
      if (D->getBody() && !D->isDependentContext()) collect(D, D->getBody(), name);
    };
    visit(M);
    if (FunctionTemplateDecl *Generic = M->getDescribedFunctionTemplate())
      for (FunctionDecl *D : Generic->specializations()) visit(D);
    return true;
  }
};

struct Consumer : ASTConsumer {
  const CollectOptions &opt;
  Collected &out;
  Consumer(const CollectOptions &opt, Collected &out) : opt(opt), out(out) {}
  void HandleTranslationUnit(ASTContext &C) override {
    if (!C.getDiagnostics().hasErrorOccurred()) Visitor(C, opt, out).TraverseDecl(C.getTranslationUnitDecl());
  }
};

struct Action : ASTFrontendAction {
  const CollectOptions &opt;
  Collected &out;
  Action(const CollectOptions &opt, Collected &out) : opt(opt), out(out) {}
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &, StringRef) override {
    return std::make_unique<Consumer>(opt, out);
  }
};

struct Factory : tooling::FrontendActionFactory {
  const CollectOptions &opt;
  Collected &out;
  Factory(const CollectOptions &opt, Collected &out) : opt(opt), out(out) {}
  std::unique_ptr<FrontendAction> create() override { return std::make_unique<Action>(opt, out); }
};

} // namespace

bool collect(const std::string &file, const std::vector<std::string> &args, const CollectOptions &opt, Collected &out) {
  std::vector<std::string> clangArgs{"-w"};
  StringRef ext = StringRef(file).rsplit('.').second;
  if (ext == "h" || ext == "hpp" || ext == "hh") clangArgs.insert(clangArgs.end(), {"-x", "c++"});
  clangArgs.insert(clangArgs.end(), args.begin(), args.end());
  tooling::FixedCompilationDatabase DB(".", clangArgs);
  tooling::ClangTool Tool(DB, {file});
  Factory factory(opt, out);
  if (Tool.run(&factory)) return false;
  std::sort(out.funcs.begin(), out.funcs.end(), [](const Func &a, const Func &b) {
    return a.file != b.file ? a.file < b.file : a.line0 < b.line0;
  });
  return true;
}
