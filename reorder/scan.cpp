#include "scan.h"

#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/SourceManager.h"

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
    for (Stmt *S : CS->body()) {
      while (isa<SwitchCase, LabelStmt>(S)) S = isa<LabelStmt>(S) ? cast<LabelStmt>(S)->getSubStmt() : cast<SwitchCase>(S)->getSubStmt();
      if (auto *DS = dyn_cast<DeclStmt>(S))
        for (Decl *D : DS->decls())
          if (auto *V = dyn_cast<VarDecl>(D); V && V->getType().getAsString().find("RacyScope") != std::string::npos)
            out.push_back({SM.getExpansionLoc(DS->getBeginLoc()), SM.getExpansionLoc(CS->getEndLoc())});
    }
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
// reference to non-const is bound to them.
struct MutationFinder : RecursiveASTVisitor<MutationFinder> {
  std::set<const Decl *> &out;
  explicit MutationFinder(std::set<const Decl *> &out) : out(out) {}
  bool shouldVisitImplicitCode() const { return true; }
  // The lvalue E may be written.
  void mark(const Expr *E) {
    E = E->IgnoreParenCasts();
    if (auto *D = dyn_cast<DeclRefExpr>(E)) {
      if (isa<VarDecl, BindingDecl>(D->getDecl())) out.insert(D->getDecl()->getCanonicalDecl());
    } else if (auto *C = dyn_cast<ConditionalOperator>(E)) {
      mark(C->getTrueExpr());
      mark(C->getFalseExpr());
    } else if (auto *B = dyn_cast<BinaryOperator>(E)) {
      if (B->getOpcode() == BO_Comma) mark(B->getRHS());
    }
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
  bool VisitInitListExpr(InitListExpr *L) {
    for (const Expr *I : L->inits()) markBound(I);
    return true;
  }
  bool VisitGCCAsmStmt(GCCAsmStmt *A) {
    for (const Expr *O : A->outputs()) mark(O);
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
    markBound(V->getInit());
    return true;
  }
  bool shouldVisitLambdaBody() const { return true; }
};

// The context of each statement. And for the constructor call that initializes
// a variable, the variable.
class ContextFinder {
  BodyFacts &Facts;
  ASTContext &Ctx;
  Context at;

  // Whether C++ leaves the order of the operands of E open.
  bool unsequenced(const Expr *E) {
    bool cxx17 = Ctx.getLangOpts().CPlusPlus17;
    if (auto *B = dyn_cast<BinaryOperator>(E))
      return !B->isLogicalOp() && !B->isCommaOp() && !(cxx17 && (B->isAssignmentOp() || B->isShiftOp() || B->isPtrMemOp()));
    if (auto *C = dyn_cast<CXXConstructExpr>(E)) return !C->isListInitialization();
    if (auto *C = dyn_cast<CXXOperatorCallExpr>(E)) {
      OverloadedOperatorKind O = C->getOperator();
      return !(cxx17 && (C->isAssignmentOp() || O == OO_LessLess || O == OO_GreaterGreater || O == OO_ArrowStar || O == OO_Subscript)) &&
             O != OO_AmpAmp && O != OO_PipePipe && O != OO_Comma;
    }
    return isa<CallExpr>(E);
  }

public:
  ContextFinder(ASTContext &Ctx, BodyFacts &Facts) : Facts(Facts), Ctx(Ctx) {}

  void find(const Stmt *S) {
    if (!S) return;
    Facts.contexts[S] = at;
    if (isa<LambdaExpr>(S)) return;
    Context outer = at;
    if (auto *D = dyn_cast<DeclStmt>(S)) {
      for (const Decl *X : D->decls())
        if (auto *V = dyn_cast<VarDecl>(X)) variable(V);
      outer.scope = at.scope; // until the end of the block
    } else if (auto *T = dyn_cast<CXXTryStmt>(S)) {
      at.tryBlock = T;
      find(T->getTryBlock());
      at = outer;
      for (unsigned i = 0; i < T->getNumHandlers(); ++i) find(T->getHandler(i));
    } else if (auto *E = dyn_cast<Expr>(S); E && unsequenced(E)) {
      const Stmt *callee = nullptr;
      if (auto *C = dyn_cast<CallExpr>(E); C && (!isa<CXXOperatorCallExpr>(C) || cast<CXXOperatorCallExpr>(C)->getOperator() == OO_Call))
        callee = isa<CXXOperatorCallExpr>(C) ? C->getArg(0) : C->getCallee(); // runs before the arguments
      int i = 0;
      for (const Stmt *C : E->children()) {
        if (C != callee) {
          at.operand = Facts.operands.size();
          Facts.operands.push_back({E, i++, outer.operand});
        }
        find(C);
        at.operand = outer.operand;
      }
    } else
      for (const Stmt *C : S->children()) find(C);
    at = outer;
  }

private:
  void variable(const VarDecl *V) {
    if (const Expr *I = V->getInit()) {
      find(I);
      if (auto *C = dyn_cast<CXXConstructExpr>(I->IgnoreImplicit())) Facts.variables[C] = V->getCanonicalDecl();
    }
    if (V->hasGlobalStorage() || !V->needsDestruction(Ctx)) return;
    Facts.scopes.push_back({V->getCanonicalDecl(), at.scope});
    at.scope = Facts.scopes.size() - 1;
  }
};

} // namespace

void scanBody(Stmt *Body, ASTContext &Ctx, BodyFacts &Facts) {
  RacyFinder(Ctx.getSourceManager(), Facts.racy).TraverseStmt(Body);
  EscapeFinder(Facts.escaped).TraverseStmt(Body);
  ContextFinder(Ctx, Facts).find(Body);
  scanMutations(Body, Facts);
}

void scanMutations(Stmt *Body, BodyFacts &Facts) { MutationFinder(Facts.mutated).TraverseStmt(Body); }
