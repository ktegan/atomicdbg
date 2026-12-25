#include "collect.h"

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Analysis/CFG.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Lex/Lexer.h"
#include "clang/Tooling/CompilationDatabase.h"
#include "clang/Tooling/Tooling.h"

#include <algorithm>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <utility>

using namespace clang;

namespace {

std::string orderFromName(StringRef n) {
  n.consume_front("memory_order_");
  for (const char *o : {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"})
    if (n == o) return o;
  return "";
}

bool isAtomicType(QualType T) {
  T = T.getNonReferenceType();
  if (T->isPointerType()) T = T->getPointeeType();
  const CXXRecordDecl *R = T->getAsCXXRecordDecl();
  if (!R) return false;
  std::string N = R->getQualifiedNameAsString();
  return StringRef(N).starts_with("std::") && StringRef(N).contains("atomic");
}

bool isMemoryOrder(QualType T) {
  if (const auto *E = T->getAs<EnumType>())
    return E->getDecl()->getName() == "memory_order";
  return T.getAsString().find("memory_order") != std::string::npos;
}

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

bool isMemFn(StringRef N) {
  return N == "memcpy" || N == "memmove" || N == "__builtin_memcpy" || N == "__builtin_memmove" || N == "memset" ||
         N == "__builtin_memset";
}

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
  ASTContext &Ctx;
  std::set<const Decl *> &out;
  int loops = 0;
  MutationFinder(ASTContext &C, std::set<const Decl *> &out) : Ctx(C), out(out) {}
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

// Collects one function's operations and flow graph, inlining calls.
class Collector {
public:
  ASTContext &Ctx;
  SourceManager &SM;
  Func &F;
  const CollectOptions &Opt;
  std::vector<Site> &Sites;
  std::vector<SourceRange> Racy;               // regions guarded by an adbg::RacyScope
  Collector(ASTContext &C, Func &F, const CollectOptions &Opt, std::vector<Site> &Sites)
      : Ctx(C), SM(C.getSourceManager()), F(F), Opt(Opt), Sites(Sites) {}

  // Builds the graph for `FD` and links it in at F.entry.
  void run(FunctionDecl *FD, Stmt *Body) {
    F.ops.clear();
    F.nodeOp.clear();
    F.succ.clear();
    F.entry = node(-1);
    cur = F.entry;
    Stack = {FD};
    int in = build(FD, Body).first;
    edge(F.entry, in);
  }

private:
  int cur = -1;                                // last node of the chain being built
  std::vector<const FunctionDecl *> Stack;     // functions being inlined
  // The function whose body is being built, and what its names mean there. An
  // inlined function starts with its caller's names: a lambda body uses them.
  struct Frame {
    std::string in;                            // its name if inlined
    std::string self = "this";                 // key of *this
    int selfShare = 1;                         // sharedness of its members
    const CXXRecordDecl *closure = nullptr;    // its lambda
    bool racy = false;                         // called inside a racy scope
    std::set<const Stmt *> elems;              // statements its CFG lists itself
    std::map<const Decl *, std::string> alias; // references and parameters -> key
    std::set<const Decl *> varying;            // parameters whose argument varies (see varies)
    std::map<const Decl *, int> share;         // parameters: sharedness of the object referred / pointed to
    std::map<const Decl *, std::string> order; // memory_order parameters -> constant order
  } Fr;
  std::set<const Decl *> Mutated;              // variables that may change (MutationFinder)
  int Unknown = 0;                             // counter for keys that match nothing
  std::map<const FunctionDecl *, std::unique_ptr<CFG>> Cfgs;
  std::set<const Stmt *> RacyDone;
  std::set<const Decl *> Escaped;              // locals other threads may reach
  std::map<const Stmt *, const CXXTryStmt *> Tries;
  std::map<const Expr *, const VarDecl *> Variables;
  std::map<std::string, int> Objects;          // key -> Op::object
  std::vector<std::pair<int, const CXXTryStmt *>> Throws; // nodes after which the try's handlers may run

  int node(int op) {
    F.nodeOp.push_back(op);
    F.succ.emplace_back();
    return F.nodeOp.size() - 1;
  }
  void edge(int a, int b) { F.succ[a].push_back(b); }

  int add(Op o) {
    o.in = Fr.in;
    F.ops.push_back(std::move(o));
    int n = node(F.ops.size() - 1);
    edge(cur, n);
    cur = n;
    return F.ops.size() - 1;
  }

  // Graph of the body of Fr's function: returns (entry node, exit node).
  std::pair<int, int> build(const FunctionDecl *FD, Stmt *Body) {
    if (RacyDone.insert(Body).second) {
      RacyFinder(SM, Racy).TraverseStmt(Body);
      EscapeFinder(Escaped).TraverseStmt(Body);
      MutationFinder(Ctx, Mutated).TraverseStmt(Body);
      ContextFinder(Tries, Variables).TraverseStmt(Body);
    }
    auto *MD = dyn_cast<CXXMethodDecl>(FD);
    Fr.closure = MD && MD->getParent()->isLambda() ? MD->getParent() : nullptr;
    Fr.elems.clear();
    CFG::BuildOptions BO;
    BO.AddInitializers = BO.AddImplicitDtors = BO.AddTemporaryDtors = true;
    auto &G = Cfgs[FD];
    if (!G) G = CFG::buildCFG(FD, Body, &Ctx, BO);
    int in = node(-1);
    cur = in;
    if (!G) { // no CFG: straight-line code
      walk(Body, true);
      return {in, cur};
    }
    for (const CFGBlock *B : *G)
      for (const CFGElement &E : *B)
        if (auto S = E.getAs<CFGStmt>()) Fr.elems.insert(S->getStmt());
    // Reverse post-order: forward edges go to later blocks, then-branches first.
    std::vector<const CFGBlock *> order;
    std::set<const CFGBlock *> seen;
    std::function<void(const CFGBlock *)> dfs = [&](const CFGBlock *B) {
      if (!B || !seen.insert(B).second) return;
      for (auto it = B->succ_rbegin(); it != B->succ_rend(); ++it) dfs(it->getReachableBlock());
      order.push_back(B);
    };
    // First the handlers, which only the edges for Throws below reach.
    std::map<const CXXTryStmt *, const CFGBlock *> handlers;
    for (const CFGBlock *B : *G)
      if (auto *T = dyn_cast_or_null<CXXTryStmt>(B->getTerminatorStmt())) handlers[T] = B, dfs(B);
    dfs(&G->getEntry());
    std::reverse(order.begin(), order.end());
    std::map<const CFGBlock *, std::pair<int, int>> bn;
    for (const CFGBlock *B : order) {
      int b = B == &G->getEntry() ? in : node(-1);
      cur = b;
      for (const CFGElement &E : *B)
        element(E);
      bn[B] = {b, cur};
    }
    for (const CFGBlock *B : order)
      for (const CFGBlock::AdjacentBlock &S : B->succs())
        if (S.getReachableBlock() && bn.count(S.getReachableBlock())) edge(bn[B].second, bn[S.getReachableBlock()].first);
    std::erase_if(Throws, [&](auto &t) {
      auto it = handlers.find(t.second);
      if (it != handlers.end()) edge(t.first, bn[it->second].first);
      return it != handlers.end();
    });
    int out = bn.count(&G->getExit()) ? bn[&G->getExit()].second : node(-1);
    return {in, out};
  }

  void element(const CFGElement &E) {
    if (auto S = E.getAs<CFGStmt>()) return walk(const_cast<Stmt *>(S->getStmt()), true);
    if (auto I = E.getAs<CFGInitializer>()) return walk(I->getInitializer()->getInit(), true);
    auto D = E.getAs<CFGImplicitDtor>();
    if (!D) return;
    auto *Dtor = const_cast<CXXDestructorDecl *>(D->getDestructorDecl(Ctx));
    // The object: a variable, or *this for the destructors of members and bases.
    Callee c{Dtor, unknown(), 0};
    if (auto A = E.getAs<CFGAutomaticObjDtor>()) {
      const VarDecl *V = A->getVarDecl()->getCanonicalDecl();
      c.self = "D" + ptr(V);
      c.selfShare = Escaped.count(V) ? 2 : 0;
    } else if (E.getAs<CFGBaseDtor>()) c.self = Fr.self, c.selfShare = Fr.selfShare;
    else if (auto M = E.getAs<CFGMemberDtor>()) c.self = Fr.self + "." + ptr(M->getFieldDecl()->getCanonicalDecl()), c.selfShare = Fr.selfShare;
    else if (E.getAs<CFGDeleteDtor>()) c.selfShare = 2;
    inlineBody(c, {}, Fr.racy);
  }

  // Post-order walk of a statement; sub-statements the CFG lists separately
  // are visited at their own place.
  void walk(Stmt *S, bool top) {
    if (!S || (!top && Fr.elems.count(S))) return;
    if (isa<LambdaExpr>(S)) return; // analysed separately
    for (Stmt *C : S->children()) walk(C, false);
    int before = cur;
    visit(S);
    // The callee may throw anywhere: before or after its operations.
    if (auto it = Tries.find(S); it != Tries.end() && mayThrow(S)) {
      Throws.push_back({before, it->second});
      if (cur != before) Throws.push_back({cur, it->second});
    }
  }

  static bool mayThrow(const Stmt *S) {
    const FunctionDecl *D = nullptr;
    if (auto *C = dyn_cast<CallExpr>(S)) D = C->getDirectCallee();
    else if (auto *C = dyn_cast<CXXConstructExpr>(S)) D = C->getConstructor();
    else return isa<CXXNewExpr>(S);
    auto *T = D ? D->getType()->getAs<FunctionProtoType>() : nullptr;
    return !T || !T->isNothrow();
  }

  void visit(Stmt *S) {
    if (auto *C = dyn_cast<CXXMemberCallExpr>(S)) visitMemberCall(C);
    else if (auto *C = dyn_cast<CXXOperatorCallExpr>(S)) visitOperatorCall(C);
    else if (auto *C = dyn_cast<CallExpr>(S)) visitCall(C);
    else if (auto *C = dyn_cast<AtomicExpr>(S)) visitBuiltin(C);
    else if (auto *C = dyn_cast<CXXConstructExpr>(S)) visitConstruct(C);
    else if (auto *C = dyn_cast<ImplicitCastExpr>(S)) {
      if (C->getCastKind() == CK_LValueToRValue) plain(C, C->getSubExpr(), Kind::Read, "read");
    } else if (auto *B = dyn_cast<BinaryOperator>(S)) {
      if (B->isAssignmentOp()) plain(B, B->getLHS(), Kind::Write, B->getOpcodeStr());
    } else if (auto *U = dyn_cast<UnaryOperator>(S)) {
      if (U->isIncrementDecrementOp()) plain(U, U->getSubExpr(), Kind::Write, U->getOpcodeStr(U->getOpcode()));
    } else if (auto *D = dyn_cast<DeclStmt>(S)) {
      for (Decl *X : D->decls())
        if (auto *V = dyn_cast<VarDecl>(X); V && V->getInit() && V->getType()->isReferenceType())
          Fr.alias[V->getCanonicalDecl()] = key(V->getInit());
    }
  }

  // ---------------------------------------------------------------- locations

  static std::string ptr(const void *p) { char b[32]; snprintf(b, sizeof b, "%p", p); return b; }
  static std::string deref(const std::string &k) { return !k.empty() && k[0] == '&' ? k.substr(1) : "*" + k; }

  std::string unknown() { return "?" + std::to_string(Unknown++); }

  // A pointer or index value that may differ between two evaluations: only
  // constants, `this`, addresses and locals that are never reassigned are
  // stable.
  bool varies(const Expr *E) {
    E = E->IgnoreParenImpCasts();
    if (auto *D = dyn_cast<DeclRefExpr>(E)) {
      auto *V = dyn_cast<VarDecl>(D->getDecl());
      if (!V) return false;
      const Decl *C = V->getCanonicalDecl();
      if (Mutated.count(C) || Fr.varying.count(C)) return true;
      return !Fr.alias.count(C) && !constant(E) && (V->hasGlobalStorage() || V->getType()->isReferenceType());
    }
    if (isa<CXXThisExpr>(E)) return false;
    if (auto *U = dyn_cast<UnaryOperator>(E)) {
      if (U->getOpcode() == UO_AddrOf) return key(U->getSubExpr()).find('?') != std::string::npos;
      if (U->getOpcode() == UO_Minus || U->getOpcode() == UO_Plus || U->getOpcode() == UO_Not) return varies(U->getSubExpr());
      return true;
    }
    if (auto *B = dyn_cast<BinaryOperator>(E); B && (B->isAdditiveOp() || B->isMultiplicativeOp() || B->isBitwiseOp()))
      return varies(B->getLHS()) || varies(B->getRHS());
    Expr::EvalResult R;
    return E->isValueDependent() || !E->EvaluateAsInt(R, Ctx);
  }

  std::optional<int64_t> constant(const Expr *E) {
    Expr::EvalResult R;
    if (E->isValueDependent() || !E->getType()->isIntegralOrEnumerationType() || !E->EvaluateAsInt(R, Ctx)) return {};
    return R.Val.getInt().getExtValue();
  }

  // Identity of the value of an integer expression: its digits if it is known.
  std::string valueKey(const Expr *E) {
    E = E->IgnoreParenImpCasts();
    if (auto v = constant(E)) return std::to_string(*v);
    if (varies(E)) return unknown();
    if (auto *B = dyn_cast<BinaryOperator>(E)) {
      std::string l = valueKey(B->getLHS()), r = valueKey(B->getRHS());
      int64_t x, y;
      if (!StringRef(l).getAsInteger(10, x) && !StringRef(r).getAsInteger(10, y)) {
        if (B->getOpcode() == BO_Add) return std::to_string(x + y);
        if (B->getOpcode() == BO_Sub) return std::to_string(x - y);
        if (B->getOpcode() == BO_Mul) return std::to_string(x * y);
      }
      return "(" + l + B->getOpcodeStr().str() + r + ")";
    }
    if (auto *U = dyn_cast<UnaryOperator>(E)) return UnaryOperator::getOpcodeStr(U->getOpcode()).str() + valueKey(U->getSubExpr());
    return key(E);
  }

  // Identity of the object an lvalue (or, for pointers, a pointer value)
  // denotes. Equal keys mean the same object. A key is built from these parts:
  //   D<decl>   a variable        <key>.<decl>  its member    <key>[<value>]  its element
  //   this      the object of the function analysed
  //   &<key>    a pointer to it   *<key>        what the pointer <key> points to
  //   ?<n>      not known: matches nothing
  std::string key(const Expr *E) {
    E = E->IgnoreParenImpCasts();
    if (auto *D = dyn_cast<DeclRefExpr>(E)) {
      const Decl *d = D->getDecl()->getCanonicalDecl();
      auto it = Fr.alias.find(d);
      return it != Fr.alias.end() ? it->second : "D" + ptr(d);
    }
    if (isa<CXXThisExpr>(E)) return "&" + Fr.self;
    if (auto *M = dyn_cast<MemberExpr>(E)) {
      std::string b = M->isArrow() ? derefKey(M->getBase()) : key(M->getBase());
      return b + "." + ptr(M->getMemberDecl()->getCanonicalDecl());
    }
    if (auto *U = dyn_cast<UnaryOperator>(E)) {
      if (U->getOpcode() == UO_Deref) return derefKey(U->getSubExpr());
      if (U->getOpcode() == UO_AddrOf) return "&" + key(U->getSubExpr());
    }
    if (auto *A = dyn_cast<ArraySubscriptExpr>(E)) {
      std::string b = A->getBase()->IgnoreParenImpCasts()->getType()->isPointerType() ? derefKey(A->getBase()) : key(A->getBase());
      return b + "[" + valueKey(A->getIdx()) + "]";
    }
    return unknown();
  }

  // Key of what pointer P points to.
  std::string derefKey(const Expr *P) { return varies(P) ? unknown() : deref(key(P)); }

  // The number of the object with this key, or -1 if it is not known.
  int object(const std::string &k) {
    if (k.find('?') != std::string::npos) return -1;
    return Objects.try_emplace(k, Objects.size()).first->second;
  }

  // ---------------------------------------------------------------- operations

  // Plain accesses in a racy scope are modelled as relaxed atomics, as the
  // runtime does (and as P1478 atomic memcpy would make them).
  bool inRacy(const Expr *E) {
    SourceLocation L = SM.getExpansionLoc(E->getExprLoc());
    return Fr.racy || std::any_of(Racy.begin(), Racy.end(), [&](SourceRange R) {
             return !SM.isBeforeInTranslationUnit(L, R.getBegin()) && SM.isBeforeInTranslationUnit(L, R.getEnd());
           });
  }

  int push(Op o, Expr *E) {
    if (!o.atomic && inRacy(E)) {
      o.kind = o.kind == Kind::Read ? Kind::Load : Kind::Store;
      o.atomic = true;
      setOrder(o, "relaxed");
      o.what += ", racy scope";
    }
    return add(o);
  }

  // The source in R as written: a macro's argument, or else the whole macro call.
  std::string text(SourceRange R) {
    CharSourceRange CR = Lexer::makeFileCharRange(CharSourceRange::getTokenRange(R), SM, Ctx.getLangOpts());
    if (CR.isInvalid()) CR = CharSourceRange::getTokenRange(SM.getExpansionRange(R).getAsRange());
    std::string s = Lexer::getSourceText(CR, SM, Ctx.getLangOpts()).str();
    for (char &c : s) if (c == '\n' || c == '\t') c = ' ';
    s.erase(std::unique(s.begin(), s.end(), [](char a, char b) { return a == ' ' && b == ' '; }), s.end());
    return s;
  }

  // The object that E denotes, or with `deref` points to, as written.
  std::string pointeeText(Expr *E, bool deref) {
    std::string s = text(E->getSourceRange());
    return !deref ? s : s.size() > 1 && s[0] == '&' ? s.substr(1) : "*" + s;
  }

  Op base(Expr *E, Kind kind) {
    Op o;
    SourceLocation L = SM.getExpansionLoc(E->getExprLoc());
    o.line = SM.getExpansionLineNumber(L);
    o.col = SM.getExpansionColumnNumber(L);
    o.kind = kind;
    o.text = text(E->getSourceRange());
    return o;
  }

  static void setOrder(Op &o, const std::string &order) {
    o.order = order;
    o.acq = order == "acquire" || order == "consume" || order == "acq_rel" || order == "seq_cst";
    o.rel = order == "release" || order == "acq_rel" || order == "seq_cst";
    o.sc = order == "seq_cst";
    if (o.kind == Kind::Load) o.rel = false;
    if (o.kind == Kind::Store) o.acq = false;
  }

  void site(Site s, Expr *Call) {
    if (Stack.size() != 1) return;
    SourceLocation L = SM.getExpansionLoc(Call->getExprLoc());
    s.callLine = SM.getExpansionLineNumber(L);
    s.callCol = SM.getExpansionColumnNumber(L);
    Sites.push_back(std::move(s));
  }

  // Order of one memory_order argument; records a weakening site.
  std::string orderArg(Expr *A, Kind kind, Expr *Call) {
    Expr *E = A->IgnoreImplicit();
    Site s;
    s.kind = kind;
    if (isa<CXXDefaultArgExpr>(E)) {
      s.implicit = true;
      s.order = "seq_cst";
      SourceLocation L = SM.getExpansionLoc(Call->getBeginLoc());
      s.file = SM.getFilename(L).str();
      s.line = SM.getExpansionLineNumber(L);
      s.text = text(Call->getSourceRange());
      site(s, Call);
      return "seq_cst";
    }
    // The argument as written: a macro such as C's atomic_store_explicit
    // passes on its own argument.
    SourceLocation B = E->getBeginLoc(), En = E->getEndLoc();
    while (SM.isMacroArgExpansion(B) && SM.isMacroArgExpansion(En)) B = SM.getImmediateSpellingLoc(B), En = SM.getImmediateSpellingLoc(En);
    auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts());
    std::string order = D ? orderFromName(D->getDecl()->getName()) : "";
    s.editable = !order.empty() && B.isFileID() && En.isFileID();
    if (order.empty()) order = constOrder(E);
    s.order = order.empty() ? "unknown" : order;
    s.text = text(Call->getSourceRange());
    if (s.editable) {
      s.offset = SM.getFileOffset(B);
      s.length = SM.getFileOffset(Lexer::getLocForEndOfToken(En, 0, SM, Ctx.getLangOpts())) - s.offset;
      StringRef Written = SM.getBufferData(SM.getFileID(B)).substr(s.offset, s.length);
      s.editable = Written.consume_back(order); // not a name for it that a macro defines
      s.prefix = Written.str();
    } else B = SM.getExpansionLoc(E->getBeginLoc());
    s.file = SM.getFilename(B).str();
    s.line = SM.getSpellingLineNumber(B);
    site(s, Call);
    return order.empty() ? "relaxed" : order; // so that no ordering is claimed from it
  }

  // The order a non-literal argument evaluates to; "" if unknown.
  std::string constOrder(Expr *E) {
    static const char *names[] = {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"};
    if (auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts())) {
      auto it = Fr.order.find(D->getDecl()->getCanonicalDecl());
      if (it != Fr.order.end()) return it->second;
    }
    Expr::EvalResult R;
    if (!E->isValueDependent() && E->EvaluateAsRValue(R, Ctx) && R.Val.isInt()) {
      int64_t v = R.Val.getInt().getExtValue();
      if (v >= 0 && v < 6) return names[v];
    }
    return "";
  }

  // Returns the op index, or -1 if this is not a memory operation.
  int atomicOp(Expr *Call, Expr *Obj, StringRef name, ArrayRef<Expr *> args, bool isOperator) {
    Kind kind;
    if (name == "load" || name == "wait" || name.starts_with("operator ") || name == "test") kind = Kind::Load;
    else if (name == "store" || name == "operator=" || name == "clear") kind = Kind::Store;
    else if (name == "exchange" || name.starts_with("fetch_") || name == "test_and_set" ||
             name.starts_with("compare_exchange") || name.starts_with("operator")) kind = Kind::Rmw;
    else return -1; // notify_*, is_lock_free, ...
    Op o = base(Call, kind);
    o.atomic = true;
    o.what = name.str();
    bool ptr = Obj && Obj->getType()->isPointerType(); // p->store(...)
    o.loc = Obj ? pointeeText(Obj, ptr) : "?";
    o.object = Obj ? object(ptr ? derefKey(Obj) : key(Obj)) : -1;
    std::vector<Expr *> orders;
    for (Expr *A : args)
      if (!isOperator && (isMemoryOrder(A->getType()) || isa<AtomicExpr>(Call))) orders.push_back(A);
    std::string order = "seq_cst", fail;
    o.implicitOrder = orders.empty();
    for (size_t i = 0; i < orders.size(); ++i) {
      bool casFailure = name.starts_with("compare_exchange") && i == 1;
      std::string ord = orderArg(orders[i], casFailure ? Kind::Load : kind, Call);
      (i == 0 ? order : fail) = ord;
      if (i == 0 && isa<CXXDefaultArgExpr>(orders[i]->IgnoreImplicit())) o.implicitOrder = true;
    }
    if (isOperator) {
      Site s;
      SourceLocation L = SM.getExpansionLoc(Call->getBeginLoc());
      s.file = SM.getFilename(L).str();
      s.line = SM.getExpansionLineNumber(L);
      s.kind = kind;
      s.order = "seq_cst";
      s.implicit = true;
      s.text = text(Call->getSourceRange());
      site(s, Call);
    }
    setOrder(o, order);
    if (name.starts_with("compare_exchange")) {
      // A failed compare_exchange stores nothing. It is a load with the
      // failure order, which defaults to the success order without release. So
      // a rule holds only if it holds for both outcomes.
      if (fail.empty() || isa<CXXDefaultArgExpr>(orders[1]->IgnoreImplicit()))
        fail = order == "acq_rel" ? "acquire" : order == "release" ? "relaxed" : order;
      Op f;
      f.kind = Kind::Load;
      setOrder(f, fail);
      o.acq = o.acq && f.acq;
      o.sc = o.sc && f.sc;
      o.rel = false;
      o.mayFail = true;
      if (fail != order) o.order = order + "/" + fail;
    }
    return push(o, Call);
  }

  void visitMemberCall(CXXMemberCallExpr *C) {
    Expr *Obj = C->getImplicitObjectArgument();
    CXXMethodDecl *M = C->getMethodDecl();
    if (Obj && M && isAtomicType(Obj->getType())) {
      atomicOp(C, Obj->IgnoreImpCasts(), M->getNameAsString(), {C->getArgs(), C->getNumArgs()}, false);
      return;
    }
    // A virtual call runs an unknown override unless the callee is fixed.
    auto *ME = dyn_cast<MemberExpr>(C->getCallee()->IgnoreParens());
    if (M && M->isVirtual() && !M->hasAttr<FinalAttr>() && !M->getParent()->hasAttr<FinalAttr>() && !(ME && ME->hasQualifier()))
      return;
    inlineCall(C, M, Obj, {C->getArgs(), C->getNumArgs()});
  }

  void visitOperatorCall(CXXOperatorCallExpr *C) {
    auto *M = dyn_cast_or_null<CXXMethodDecl>(C->getDirectCallee());
    if (!M || C->getNumArgs() == 0) return;
    if (isAtomicType(C->getArg(0)->getType())) {
      std::vector<Expr *> args(C->arg_begin() + 1, C->arg_end());
      atomicOp(C, C->getArg(0)->IgnoreImpCasts(), M->getNameAsString(), args, true);
      return;
    }
    if (M->isVirtual()) return;
    inlineCall(C, M, C->getArg(0), {C->getArgs() + 1, C->getNumArgs() - 1});
  }

  void visitCall(CallExpr *C) {
    FunctionDecl *D = C->getDirectCallee();
    if (!D || !D->getIdentifier()) return;
    StringRef N = D->getName();
    if (N.ends_with("atomic_thread_fence") && C->getNumArgs() == 1) { // also __c11_ and __
      Op o = base(C, Kind::Fence);
      o.what = "atomic_thread_fence";
      setOrder(o, orderArg(C->getArg(0), Kind::Fence, C));
      add(o);
    } else if (N == "_mm_mfence" || N == "__builtin_ia32_mfence" || N == "__sync_synchronize") {
      Op o = base(C, Kind::Fence);
      o.what = N.str();
      setOrder(o, "seq_cst");
      add(o);
    } else if (N.starts_with("__sync_") && C->getNumArgs() >= 1) {
      visitSync(C, N);
    } else if (N.starts_with("atomic_") && C->getNumArgs() >= 1 && C->getArg(0)->getType()->isPointerType() &&
               isAtomicType(C->getArg(0)->getType()->getPointeeType())) {
      StringRef M = N.drop_front(7);
      M.consume_back("_explicit");
      M.consume_front("flag_");
      Expr *Obj = C->getArg(0)->IgnoreImpCasts();
      if (auto *U = dyn_cast<UnaryOperator>(Obj); U && U->getOpcode() == UO_AddrOf) Obj = U->getSubExpr();
      std::vector<Expr *> args(C->arg_begin() + 1, C->arg_end());
      atomicOp(C, Obj, M, args, false);
    } else if (isMemFn(N)) {
      if (C->getNumArgs() < 3) return;
      bool set = N.contains("memset");
      auto shared = [&](Expr *P) { return pointee(P) != 0; };
      if (!set && shared(C->getArg(1))) {
        Op r = base(C, Kind::Read);
        r.what = N.str();
        r.loc = pointeeText(C->getArg(1), true);
        r.object = object(derefKey(C->getArg(1)));
        push(r, C);
      }
      if (!shared(C->getArg(0))) return;
      Op w = base(C, Kind::Write);
      w.what = N.str();
      w.loc = pointeeText(C->getArg(0), true);
      w.object = object(derefKey(C->getArg(0)));
      push(w, C);
    } else {
      inlineCall(C, D, nullptr, {C->getArgs(), C->getNumArgs()});
    }
  }

  // GCC's older builtins, such as __sync_fetch_and_add. All are seq_cst but
  // the two for a lock.
  void visitSync(CallExpr *C, StringRef N) {
    bool release = N.starts_with("__sync_lock_release");
    Op o = base(C, release ? Kind::Store : Kind::Rmw);
    o.atomic = true;
    o.what = N.str();
    Expr *P = C->getArg(0)->IgnoreParenImpCasts();
    o.loc = pointeeText(P, true);
    o.object = object(derefKey(P));
    setOrder(o, release ? "release" : N.starts_with("__sync_lock_test_and_set") ? "acquire" : "seq_cst");
    if (N.contains("compare_and_swap")) o.mayFail = true, o.rel = false;
    push(o, C);
  }

  // A function to inline: its object's key, and the sharedness of the
  // object's members.
  struct Callee {
    FunctionDecl *D;
    std::string self;
    int selfShare;
  };

  // `Obj` is the object a method is called on, null for a function.
  void inlineCall(CallExpr *C, FunctionDecl *D, Expr *Obj, ArrayRef<Expr *> args) {
    if (!D) return;
    Callee c{D, Fr.self, Fr.selfShare};
    auto *M = dyn_cast<CXXMethodDecl>(D);
    // In a lambda, `this` is the enclosing function's.
    if (M && !M->isStatic() && !M->getParent()->isLambda() && Obj && !isa<CXXThisExpr>(Obj->IgnoreParenImpCasts())) {
      Expr *O = Obj->IgnoreParenImpCasts();
      c.self = O->getType()->isPointerType() ? derefKey(O) : key(O);
      c.selfShare = 2;
    }
    inlineBody(c, args, inRacy(C));
  }

  // Splices the callee's flow graph in at `cur`.
  void inlineBody(const Callee &c, ArrayRef<Expr *> args, bool racy) {
    if (!c.D || !Opt.inlineCalls) return;
    const FunctionDecl *Def = nullptr;
    Stmt *Body = c.D->getBody(Def);
    if (!Body || !Def || SM.isInSystemHeader(SM.getExpansionLoc(Def->getLocation())) || Stack.size() >= 4 ||
        std::find(Stack.begin(), Stack.end(), Def) != Stack.end())
      return;
    Frame callee = Fr;
    callee.in = Def->getQualifiedNameAsString();
    callee.racy = racy;
    callee.self = c.self;
    callee.selfShare = c.selfShare;
    for (unsigned i = 0; i < Def->getNumParams() && i < args.size(); ++i) {
      const ParmVarDecl *P = Def->getParamDecl(i);
      const Decl *D = P->getCanonicalDecl();
      bool isRef = P->getType()->isReferenceType(), isPtr = P->getType()->isPointerType();
      if (isRef || isPtr) callee.share[D] = isPtr ? pointee(args[i]) : sharedness(args[i]);
      callee.varying.erase(D);
      bool changes = varies(args[i]);
      if (changes) callee.varying.insert(D);
      if (isRef) callee.alias[D] = key(args[i]);
      else if (!changes) callee.alias[D] = isPtr ? key(args[i]) : valueKey(args[i]);
      if (isMemoryOrder(P->getType()))
        if (std::string o = constOrder(args[i]); !o.empty()) callee.order[D] = o;
    }
    Stack.push_back(Def);
    std::swap(Fr, callee);
    int from = cur;
    auto [in, out] = build(Def, Body);
    edge(from, in);
    cur = out;
    std::swap(Fr, callee);
    Stack.pop_back();
  }

  void visitConstruct(CXXConstructExpr *C) {
    if (isAtomicType(C->getType())) return;
    Callee c{C->getConstructor(), unknown(), 0};
    if (auto it = Variables.find(C); it != Variables.end()) {
      c.self = "D" + ptr(it->second);
      c.selfShare = Escaped.count(it->second) ? 2 : 0;
    }
    inlineBody(c, {C->getArgs(), C->getNumArgs()}, inRacy(C));
  }

  // The __c11_atomic, __atomic builtins; <stdatomic.h> uses them in C.
  void visitBuiltin(AtomicExpr *A) {
    StringRef N = A->getOpAsString();
    N.consume_front("__c11_atomic_") || N.consume_front("__atomic_") || N.consume_front("__opencl_atomic_") || N.consume_front("__scoped_atomic_");
    N.consume_back("_n");
    std::vector<Expr *> orders;
    if (A->getOp() != AtomicExpr::AO__c11_atomic_init) orders.push_back(A->getOrder());
    if (A->isCmpXChg()) orders.push_back(A->getOrderFail());
    if (orders.empty()) return;
    std::string name = N.str();
    if (name.find("_fetch") != std::string::npos) name = "fetch_" + name.substr(0, name.find("_fetch")); // __atomic_add_fetch
    atomicOp(A, A->getPtr()->IgnoreParenImpCasts(), name, orders, false);
  }

  // Classifies an lvalue: 0 = not shared (local), 1 = this->member scalar,
  // 2 = possibly shared (global, through a pointer, array element).
  int sharedness(Expr *E) {
    E = E->IgnoreParenImpCasts();
    if (isAtomicType(E->getType())) return 0;
    if (auto *D = dyn_cast<DeclRefExpr>(E)) {
      auto *V = dyn_cast<VarDecl>(D->getDecl());
      if (!V) return 0;
      const Decl *C = V->getCanonicalDecl();
      if (V->getType()->isReferenceType() && Fr.share.count(C)) return Fr.share[C];
      if (V->hasGlobalStorage()) return !V->getType().isConstQualified() && !V->getTLSKind() ? 2 : 0;
      if (Fr.closure && D->refersToEnclosingVariableOrCapture())
        for (const LambdaCapture &LC : Fr.closure->captures())
          if (LC.capturesVariable() && LC.getCapturedVar()->getCanonicalDecl() == C) return LC.getCaptureKind() == LCK_ByRef ? 2 : 0;
      return Escaped.count(C) || D->refersToEnclosingVariableOrCapture() ? 2 : 0;
    }
    if (auto *M = dyn_cast<MemberExpr>(E)) {
      Expr *B = M->getBase()->IgnoreParenImpCasts();
      if (isa<CXXThisExpr>(B)) return Fr.selfShare;
      if (M->isArrow()) return pointee(B);
      return sharedness(B);
    }
    if (auto *A = dyn_cast<ArraySubscriptExpr>(E)) {
      Expr *B = A->getBase()->IgnoreParenImpCasts();
      if (B->getType()->isPointerType()) return pointee(B);
      return sharedness(B) ? 2 : 0; // element of a member or global array
    }
    if (auto *U = dyn_cast<UnaryOperator>(E); U && U->getOpcode() == UO_Deref) return pointee(U->getSubExpr());
    return 0;
  }

  // Sharedness of what a pointer points to.
  int pointee(Expr *P) {
    P = P->IgnoreParenImpCasts();
    if (auto *U = dyn_cast<UnaryOperator>(P); U && U->getOpcode() == UO_AddrOf) return sharedness(U->getSubExpr());
    if (auto *D = dyn_cast<DeclRefExpr>(P)) {
      auto it = Fr.share.find(D->getDecl()->getCanonicalDecl());
      if (it != Fr.share.end() && D->getType()->isPointerType()) return it->second;
    }
    return 2;
  }

  int plain(Expr *Whole, Expr *LV, Kind kind, StringRef what) {
    if (LV->getType()->isAtomicType()) { // C: x, x = 1, x += 1
      StringRef op = kind == Kind::Read ? "operator T" : what == "=" ? "operator=" : "operator+=";
      return atomicOp(Whole, LV, op, {}, true);
    }
    int s = sharedness(LV);
    if (s == 0 || (s == 1 && !Opt.allPlain)) return -1;
    Op o = base(Whole, kind);
    o.what = what.str();
    o.loc = text(LV->getSourceRange());
    o.object = object(key(LV));
    return push(o, Whole);
  }
};

class Visitor : public RecursiveASTVisitor<Visitor> {
  ASTContext &Ctx;
  const CollectOptions &Opt;
  Collected &out;
  std::set<const void *> Seen; // analysed functions

public:
  Visitor(ASTContext &C, const CollectOptions &Opt, Collected &out) : Ctx(C), Opt(Opt), out(out) {}
  bool shouldVisitTemplateInstantiations() const { return true; }
  bool shouldVisitLambdaBody() const { return true; }

  void analyze(FunctionDecl *FD, Stmt *Body, std::string name) {
    SourceManager &SM = Ctx.getSourceManager();
    SourceLocation B = SM.getExpansionLoc(Body->getBeginLoc());
    if (SM.isInSystemHeader(B) || !Seen.insert(FD->getCanonicalDecl()).second) return;
    if (!Opt.func.empty() && name.find(Opt.func) == std::string::npos) return;
    Func F;
    F.name = name;
    F.file = SM.getFilename(B).str();
    F.line0 = SM.getExpansionLineNumber(B);
    F.line1 = SM.getExpansionLineNumber(SM.getExpansionLoc(Body->getEndLoc()));
    Collector(Ctx, F, Opt, out.sites).run(FD, Body);
    // Functions whose atomics all come from callees only when asked for by name.
    if (std::any_of(F.ops.begin(), F.ops.end(), [&](const Op &o) { return (o.atomic || o.fence()) && (o.in.empty() || !Opt.func.empty()); }))
      out.funcs.push_back(std::move(F));
  }

  bool VisitFunctionDecl(FunctionDecl *FD) {
    if (!FD->hasBody() || !FD->doesThisDeclarationHaveABody() || FD->isDependentContext()) return true;
    if (auto *M = dyn_cast<CXXMethodDecl>(FD); M && M->getParent()->isLambda()) return true;
    analyze(FD, FD->getBody(), FD->getQualifiedNameAsString());
    return true;
  }

  bool VisitLambdaExpr(LambdaExpr *L) {
    CXXMethodDecl *M = L->getCallOperator();
    if (!M) return true;
    SourceManager &SM = Ctx.getSourceManager();
    std::string name = "lambda at line " + std::to_string(SM.getExpansionLineNumber(SM.getExpansionLoc(L->getBeginLoc())));
    auto visit = [&](FunctionDecl *D) {
      if (D->getBody() && !D->isDependentContext()) analyze(D, D->getBody(), name);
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
