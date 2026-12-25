#include "scan.h"

#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/SourceManager.h"

#include <utility>

using namespace clang;

bool isMemFn(StringRef N) {
  return N == "memcpy" || N == "memmove" || N == "__builtin_memcpy" || N == "__builtin_memmove" || N == "memset" ||
         N == "__builtin_memset";
}

namespace {

// From each `adbg::RacyScope` declaration to the end of its block.
struct RacyFinder : RecursiveASTVisitor<RacyFinder> {
  SourceManager &SM;
  std::vector<SourceRange> &out;
  RacyFinder(SourceManager &SM, std::vector<SourceRange> &out) : SM(SM), out(out) {}
  bool VisitCompoundStmt(CompoundStmt *CS) {
    for (Stmt *S : CS->body())
      if (auto *DS = dyn_cast<DeclStmt>(S))
        for (Decl *D : DS->decls())
          if (auto *V = dyn_cast<VarDecl>(D); V && V->getType().getAsString().find("RacyScope") != std::string::npos)
            out.push_back({SM.getExpansionLoc(DS->getBeginLoc()), SM.getExpansionLoc(CS->getEndLoc())});
    return true;
  }
};

// Locals other threads may reach: captured by reference by a lambda, or
// with their address taken (other than as a memcpy/memset argument).
struct EscapeFinder : RecursiveASTVisitor<EscapeFinder> {
  std::set<const Decl *> &out;
  std::set<const Expr *> exempt;
  explicit EscapeFinder(std::set<const Decl *> &out) : out(out) {}
  static const VarDecl *local(const Decl *D) {
    auto *V = dyn_cast_or_null<VarDecl>(D);
    return V && !V->hasGlobalStorage() ? V : nullptr;
  }
  bool VisitLambdaExpr(LambdaExpr *L) {
    for (const LambdaCapture &C : L->captures())
      if (C.capturesVariable() && C.getCaptureKind() == LCK_ByRef)
        if (const VarDecl *V = local(C.getCapturedVar())) out.insert(V->getCanonicalDecl());
    return true;
  }
  bool VisitCallExpr(CallExpr *C) {
    if (FunctionDecl *D = C->getDirectCallee(); D && D->getIdentifier() && isMemFn(D->getName()))
      for (Expr *A : C->arguments()) exempt.insert(A->IgnoreParenImpCasts());
    return true;
  }
  bool VisitUnaryOperator(UnaryOperator *U) {
    if (U->getOpcode() != UO_AddrOf || exempt.count(U)) return true;
    Expr *E = U->getSubExpr()->IgnoreParenImpCasts();
    while (auto *M = dyn_cast<MemberExpr>(E)) {
      if (M->isArrow()) return true;
      E = M->getBase()->IgnoreParenImpCasts();
    }
    if (auto *D = dyn_cast<DeclRefExpr>(E))
      if (const VarDecl *V = local(D->getDecl())) out.insert(V->getCanonicalDecl());
    return true;
  }
};

// Variables whose value may change after their initialization. They are
// assigned, or something else can assign them: their address is taken, or a
// reference to non-const is bound to them. Or they are declared in a loop, and
// so initialized again each iteration.
struct MutationFinder : RecursiveASTVisitor<MutationFinder> {
  std::set<const Decl *> &out;
  int loops = 0;
  explicit MutationFinder(std::set<const Decl *> &out) : out(out) {}
  bool shouldVisitImplicitCode() const { return true; }
  void mark(const Expr *E) {
    if (auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts()))
      if (auto *V = dyn_cast<VarDecl>(D->getDecl())) out.insert(V->getCanonicalDecl());
  }
  // E initializes a parameter or variable. An lvalue there binds a reference.
  void markBound(const Expr *E) {
    if (E && E->isLValue() && !E->getType().isConstQualified()) mark(E);
  }
  bool VisitCallExpr(CallExpr *C) {
    for (const Expr *A : C->arguments()) markBound(A);
    return true;
  }
  bool VisitCXXConstructExpr(CXXConstructExpr *C) {
    for (const Expr *A : C->arguments()) markBound(A);
    return true;
  }
  bool VisitBinaryOperator(BinaryOperator *B) {
    if (B->isAssignmentOp()) mark(B->getLHS());
    return true;
  }
  bool VisitUnaryOperator(UnaryOperator *U) {
    if (U->isIncrementDecrementOp() || U->getOpcode() == UO_AddrOf) mark(U->getSubExpr());
    return true;
  }
  bool VisitCXXOperatorCallExpr(CXXOperatorCallExpr *C) {
    if (C->isAssignmentOp() || C->getOperator() == OO_PlusPlus || C->getOperator() == OO_MinusMinus) mark(C->getArg(0));
    return true;
  }
  bool VisitVarDecl(VarDecl *V) {
    if (loops) out.insert(V->getCanonicalDecl());
    markBound(V->getInit());
    return true;
  }
  bool shouldVisitLambdaBody() const { return true; }
#define LOOP(T) \
  bool Traverse##T(T *S) { \
    ++loops; \
    bool r = RecursiveASTVisitor::Traverse##T(S); \
    --loops; \
    return r; \
  }
  LOOP(ForStmt) LOOP(WhileStmt) LOOP(DoStmt) LOOP(CXXForRangeStmt)
#undef LOOP
};

// For each statement in a try block, the innermost try around it. And for the
// constructor call that initializes a variable, the variable.
struct ContextFinder : RecursiveASTVisitor<ContextFinder> {
  std::map<const Stmt *, const CXXTryStmt *> &tries;
  std::map<const Expr *, const VarDecl *> &variables;
  const CXXTryStmt *in = nullptr;
  ContextFinder(std::map<const Stmt *, const CXXTryStmt *> &T, std::map<const Expr *, const VarDecl *> &V) : tries(T), variables(V) {}
  bool shouldVisitImplicitCode() const { return true; }
  bool TraverseLambdaExpr(LambdaExpr *) { return true; }
  bool TraverseCXXTryStmt(CXXTryStmt *T) {
    const CXXTryStmt *outer = std::exchange(in, T);
    TraverseStmt(T->getTryBlock());
    in = outer;
    for (unsigned i = 0; i < T->getNumHandlers(); ++i) TraverseStmt(T->getHandler(i));
    return true;
  }
  bool VisitStmt(Stmt *S) {
    if (in) tries[S] = in;
    return true;
  }
  bool VisitVarDecl(VarDecl *V) {
    if (V->getInit())
      if (auto *C = dyn_cast<CXXConstructExpr>(V->getInit()->IgnoreImplicit())) variables[C] = V->getCanonicalDecl();
    return true;
  }
};

} // namespace

void scanBody(Stmt *Body, SourceManager &SM, BodyFacts &Facts) {
  RacyFinder(SM, Facts.racy).TraverseStmt(Body);
  EscapeFinder(Facts.escaped).TraverseStmt(Body);
  MutationFinder(Facts.mutated).TraverseStmt(Body);
  ContextFinder(Facts.tries, Facts.variables).TraverseStmt(Body);
}
