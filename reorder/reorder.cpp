// adbg-reorder: per-function analysis of which memory operations the C++
// memory model lets the compiler or CPU reorder.
//
// For every function it collects atomic operations, fences and plain
// accesses to possibly shared memory, and links them into a flow graph that
// follows the function's control flow (clang CFG): branches, loops, and the
// bodies of called functions, which are inlined. Two operations x, y with a
// path from x to y are ordered when every such path keeps y after x through
// a chain of these rules:
//   same location     operations on the same object keep their order
//   acquire           nothing after an acquire operation moves above it
//   release           nothing before a release operation moves below it
//   seq_cst pair      two seq_cst operations keep their order
//   release fence     earlier operations stay before later atomic stores
//   acquire fence     earlier atomic loads stay before later operations
//   seq_cst fence     atomic operations on both sides stay on their side
//   dependency        a store whose address or value depends on a loaded
//                     value stays after that load
// Every other pair may be swapped. In a loop, an operation can also pair
// with one on the next iteration.
//
// Approximations: locations are identified by declaration (variable or
// member path); two different pointers are assumed not to alias. Data flow
// through local variables is flow-insensitive. Control dependencies, and
// dependencies between loads (kept only by memory_order_consume), are not
// used. Calls are inlined up to 4 deep when their body is available.

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Analysis/CFG.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Lex/Lexer.h"
#include "clang/Tooling/CompilationDatabase.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <functional>
#include <map>
#include <set>

using namespace clang;

namespace {

struct Options {
  std::string file, func, jsonOut;
  bool json = false, sites = false, allPlain = false, inlineCalls = true;
  std::vector<std::pair<int, int>> queries;
} Opt;

struct Site {
  std::string file, kind, order, text;
  int line = 0;
  int callLine = 0, callCol = 0; // the call, as in runtime coverage
  unsigned offset = 0, length = 0;
  bool implicit = false;
};

struct Op {
  int line = 0, col = 0;
  std::string kind;   // load store rmw fence read write
  std::string order;  // atomics and fences
  std::string loc;    // object, as written
  std::string key;    // object identity
  std::string what;   // method or construct, e.g. fetch_add, memcpy, =
  std::string text;   // source of the whole expression
  std::string in;     // function it was inlined from, "" if none
  bool atomic = false, implicitOrder = false;
  bool acq = false, rel = false, sc = false;
  bool fence() const { return kind == "fence"; }
  bool loads() const { return kind == "load" || kind == "rmw" || kind == "read"; }
  bool stores() const { return kind == "store" || kind == "rmw" || kind == "write"; }
};

struct Func {
  std::string name, file;
  int line0 = 0, line1 = 0;
  std::vector<Op> ops;
  // Flow graph: node -> op (-1 for join points) and successors.
  std::vector<int> nodeOp;
  std::vector<std::vector<int>> succ;
  int entry = -1;
};

std::vector<Func> Funcs;
std::vector<Site> Sites;
std::set<const void *> Seen; // analysed functions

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

// Collects one function's operations and flow graph, inlining calls.
// Locals (not references) assigned after their initialization, or declared
// in a loop and so initialized again each iteration.
struct MutationFinder : RecursiveASTVisitor<MutationFinder> {
  ASTContext &Ctx;
  std::set<const Decl *> &out;
  int loops = 0;
  MutationFinder(ASTContext &C, std::set<const Decl *> &out) : Ctx(C), out(out) {}
  bool shouldVisitImplicitCode() const { return true; }
  void mark(const Expr *E) {
    if (auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts()))
      if (auto *V = dyn_cast<VarDecl>(D->getDecl()); V && !V->getType()->isReferenceType()) out.insert(V->getCanonicalDecl());
  }
  bool VisitBinaryOperator(BinaryOperator *B) {
    if (B->isAssignmentOp()) mark(B->getLHS());
    return true;
  }
  bool VisitUnaryOperator(UnaryOperator *U) {
    if (U->isIncrementDecrementOp()) mark(U->getSubExpr());
    return true;
  }
  bool VisitCXXOperatorCallExpr(CXXOperatorCallExpr *C) {
    if (C->isAssignmentOp() || C->getOperator() == OO_PlusPlus || C->getOperator() == OO_MinusMinus) mark(C->getArg(0));
    return true;
  }
  bool VisitVarDecl(VarDecl *V) {
    if (loops) out.insert(V->getCanonicalDecl());
    return true;
  }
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

class Collector {
public:
  ASTContext &Ctx;
  SourceManager &SM;
  Func &F;
  bool recordSites = false;
  std::vector<SourceRange> Racy;               // regions guarded by an adbg::RacyScope
  Collector(ASTContext &C, Func &F) : Ctx(C), SM(C.getSourceManager()), F(F) {}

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
  std::set<const Stmt *> *Elems = nullptr;     // statements the current CFG lists itself
  std::vector<const FunctionDecl *> Stack;     // functions being inlined
  std::string ThisKey = "this", InFunc;
  std::map<const Decl *, std::string> Alias;   // references and inlined parameters -> key
  std::map<const Decl *, int> Share;           // inlined parameters: sharedness of the object referred / pointed to
  std::map<const Decl *, std::string> Order;   // inlined memory_order parameters -> constant order
  std::set<const Decl *> Mutated;              // locals assigned after their initialization
  int RacyCalls = 0;                           // inlining a call made inside a racy scope
  int Unknown = 0;                             // counter for keys that match nothing
  std::map<const FunctionDecl *, std::unique_ptr<CFG>> Cfgs;
  std::set<const Stmt *> RacyDone;
  std::set<const Decl *> Escaped;              // locals other threads may reach
  const CXXRecordDecl *Closure = nullptr;      // lambda whose body is being built

  int node(int op) {
    F.nodeOp.push_back(op);
    F.succ.emplace_back();
    return F.nodeOp.size() - 1;
  }
  void edge(int a, int b) { F.succ[a].push_back(b); }

  int add(Op o) {
    o.in = InFunc;
    F.ops.push_back(std::move(o));
    int n = node(F.ops.size() - 1);
    edge(cur, n);
    cur = n;
    return F.ops.size() - 1;
  }

  // Graph of one function body: returns (entry node, exit node).
  std::pair<int, int> build(const FunctionDecl *FD, Stmt *Body) {
    if (RacyDone.insert(Body).second) {
      RacyFinder(SM, Racy).TraverseStmt(Body);
      EscapeFinder(Escaped).TraverseStmt(Body);
      MutationFinder(Ctx, Mutated).TraverseStmt(Body);
    }
    const CXXRecordDecl *savedClosure = Closure;
    auto *MD = dyn_cast<CXXMethodDecl>(FD);
    Closure = MD && MD->getParent()->isLambda() ? MD->getParent() : nullptr;
    struct Restore { const CXXRecordDecl *&c, *v; ~Restore() { c = v; } } restore{Closure, savedClosure};
    CFG::BuildOptions BO;
    auto &G = Cfgs[FD];
    if (!G) G = CFG::buildCFG(FD, Body, &Ctx, BO);
    int in = node(-1);
    cur = in;
    if (!G) { // no CFG: straight-line code
      std::set<const Stmt *> none, *saved = Elems;
      Elems = &none;
      walk(Body, true);
      Elems = saved;
      return {in, cur};
    }
    std::set<const Stmt *> elems, *saved = Elems;
    for (const CFGBlock *B : *G)
      for (const CFGElement &E : *B)
        if (auto S = E.getAs<CFGStmt>()) elems.insert(S->getStmt());
    Elems = &elems;
    // Reverse post-order: forward edges go to later blocks, then-branches first.
    std::vector<const CFGBlock *> order;
    std::set<const CFGBlock *> seen;
    std::function<void(const CFGBlock *)> dfs = [&](const CFGBlock *B) {
      if (!B || !seen.insert(B).second) return;
      for (auto it = B->succ_rbegin(); it != B->succ_rend(); ++it) dfs(it->getReachableBlock());
      order.push_back(B);
    };
    dfs(&G->getEntry());
    std::reverse(order.begin(), order.end());
    std::map<const CFGBlock *, std::pair<int, int>> bn;
    for (const CFGBlock *B : order) {
      int b = B == &G->getEntry() ? in : node(-1);
      cur = b;
      for (const CFGElement &E : *B)
        if (auto S = E.getAs<CFGStmt>()) walk(const_cast<Stmt *>(S->getStmt()), true);
      bn[B] = {b, cur};
    }
    for (const CFGBlock *B : order)
      for (const CFGBlock::AdjacentBlock &S : B->succs())
        if (S.getReachableBlock() && bn.count(S.getReachableBlock())) edge(bn[B].second, bn[S.getReachableBlock()].first);
    Elems = saved;
    int out = bn.count(&G->getExit()) ? bn[&G->getExit()].second : node(-1);
    return {in, out};
  }

  // Post-order walk of a statement; sub-statements the CFG lists separately
  // are visited at their own place.
  void walk(Stmt *S, bool top) {
    if (!S || (!top && Elems->count(S))) return;
    if (isa<LambdaExpr>(S)) return; // analysed separately
    for (Stmt *C : S->children()) walk(C, false);
    visit(S);
  }

  void visit(Stmt *S) {
    if (auto *C = dyn_cast<CXXMemberCallExpr>(S)) visitMemberCall(C);
    else if (auto *C = dyn_cast<CXXOperatorCallExpr>(S)) visitOperatorCall(C);
    else if (auto *C = dyn_cast<CallExpr>(S)) visitCall(C);
    else if (auto *C = dyn_cast<ImplicitCastExpr>(S)) {
      if (C->getCastKind() == CK_LValueToRValue) plain(C, C->getSubExpr(), "read", "read");
    } else if (auto *B = dyn_cast<BinaryOperator>(S)) {
      if (B->isAssignmentOp()) plain(B, B->getLHS(), "write", B->getOpcodeStr());
    } else if (auto *U = dyn_cast<UnaryOperator>(S)) {
      if (U->isIncrementDecrementOp()) plain(U, U->getSubExpr(), "write", U->getOpcodeStr(U->getOpcode()));
    } else if (auto *D = dyn_cast<DeclStmt>(S)) {
      for (Decl *X : D->decls())
        if (auto *V = dyn_cast<VarDecl>(X); V && V->getInit() && V->getType()->isReferenceType())
          Alias[V->getCanonicalDecl()] = key(V->getInit());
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
      if (!V || Alias.count(V->getCanonicalDecl())) return false;
      return V->hasGlobalStorage() || V->getType()->isReferenceType() || Mutated.count(V->getCanonicalDecl());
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

  // Identity of the object an lvalue (or, for pointers, a pointer value)
  // denotes. Equal keys mean the same object; unknown ones match nothing.
  std::string key(const Expr *E) {
    E = E->IgnoreParenImpCasts();
    if (auto *D = dyn_cast<DeclRefExpr>(E)) {
      const Decl *d = D->getDecl()->getCanonicalDecl();
      auto it = Alias.find(d);
      return it != Alias.end() ? it->second : "D" + ptr(d);
    }
    if (isa<CXXThisExpr>(E)) return "&" + ThisKey;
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
      Expr::EvalResult R;
      if (A->getIdx()->EvaluateAsInt(R, Ctx)) return b + "[" + std::to_string(R.Val.getInt().getExtValue()) + "]";
      return varies(A->getIdx()) ? unknown() : b + "[" + text(A->getIdx()->getSourceRange()) + "]";
    }
    return unknown();
  }

  // Key of what pointer P points to.
  std::string derefKey(const Expr *P) { return varies(P) ? unknown() : deref(key(P)); }

  // ---------------------------------------------------------------- operations

  // Plain accesses in a racy scope are modelled as relaxed atomics, as the
  // runtime does (and as P1478 atomic memcpy would make them).
  bool inRacy(const Expr *E) {
    SourceLocation L = SM.getExpansionLoc(E->getExprLoc());
    return RacyCalls || std::any_of(Racy.begin(), Racy.end(), [&](SourceRange R) {
             return !SM.isBeforeInTranslationUnit(L, R.getBegin()) && SM.isBeforeInTranslationUnit(L, R.getEnd());
           });
  }

  int push(Op o, Expr *E) {
    if (!o.atomic && inRacy(E)) {
      o.kind = o.kind == "read" ? "load" : "store";
      o.atomic = true;
      setOrder(o, "relaxed");
      o.what += ", racy scope";
    }
    return add(o);
  }

  std::string text(SourceRange R) {
    CharSourceRange CR = CharSourceRange::getTokenRange(SM.getExpansionRange(R).getAsRange());
    std::string s = Lexer::getSourceText(CR, SM, Ctx.getLangOpts()).str();
    for (char &c : s) if (c == '\n' || c == '\t') c = ' ';
    s.erase(std::unique(s.begin(), s.end(), [](char a, char b) { return a == ' ' && b == ' '; }), s.end());
    return s;
  }

  Op base(Expr *E, const char *kind) {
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
    if (o.kind == "load") o.rel = false;
    if (o.kind == "store") o.acq = false;
  }

  void site(Site s, Expr *Call) {
    if (!recordSites || Stack.size() != 1) return;
    SourceLocation L = SM.getExpansionLoc(Call->getExprLoc());
    s.callLine = SM.getExpansionLineNumber(L);
    s.callCol = SM.getExpansionColumnNumber(L);
    Sites.push_back(std::move(s));
  }

  // Order of one memory_order argument; records a weakening site.
  std::string orderArg(Expr *A, const std::string &kind, Expr *Call) {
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
    std::string order;
    auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts());
    if (D) order = orderFromName(D->getDecl()->getName());
    if (order.empty()) return constOrder(E); // not written as a name: not a weakening site
    SourceRange R = E->getSourceRange();
    if (!R.getBegin().isMacroID() && !R.getEnd().isMacroID()) {
      SourceLocation B = R.getBegin(), En = Lexer::getLocForEndOfToken(R.getEnd(), 0, SM, Ctx.getLangOpts());
      s.file = SM.getFilename(B).str();
      s.line = SM.getSpellingLineNumber(B);
      s.offset = SM.getFileOffset(B);
      s.length = SM.getFileOffset(En) - s.offset;
      s.order = order;
      s.text = text(Call->getSourceRange());
      site(s, Call);
    }
    return order;
  }

  // The order a non-literal argument evaluates to; relaxed if unknown, so
  // that no ordering is claimed from it.
  std::string constOrder(Expr *E) {
    static const char *names[] = {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"};
    if (auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts())) {
      auto it = Order.find(D->getDecl()->getCanonicalDecl());
      if (it != Order.end()) return it->second;
    }
    Expr::EvalResult R;
    if (!E->isValueDependent() && E->EvaluateAsRValue(R, Ctx) && R.Val.isInt()) {
      int64_t v = R.Val.getInt().getExtValue();
      if (v >= 0 && v < 6) return names[v];
    }
    return "relaxed";
  }

  // Returns the op index, or -1 if this is not a memory operation.
  int atomicOp(Expr *Call, Expr *Obj, StringRef name, ArrayRef<Expr *> args, bool isOperator) {
    std::string kind;
    if (name == "load" || name == "wait" || name.starts_with("operator ") || name == "test") kind = "load";
    else if (name == "store" || name == "operator=" || name == "clear") kind = "store";
    else if (name == "exchange" || name.starts_with("fetch_") || name == "test_and_set" ||
             name.starts_with("compare_exchange") || name.starts_with("operator")) kind = "rmw";
    else return -1; // notify_*, is_lock_free, ...
    Op o = base(Call, kind.c_str());
    o.atomic = true;
    o.what = name.str();
    bool ptr = Obj && Obj->getType()->isPointerType(); // p->store(...)
    o.loc = Obj ? (ptr ? "*" : "") + text(Obj->getSourceRange()) : "?";
    o.key = Obj ? (ptr ? derefKey(Obj) : key(Obj)) : unknown();
    std::vector<Expr *> orders;
    for (Expr *A : args)
      if (!isOperator && isMemoryOrder(A->getType())) orders.push_back(A);
    std::string order = "seq_cst", fail;
    o.implicitOrder = orders.empty();
    for (size_t i = 0; i < orders.size(); ++i) {
      bool casFailure = name.starts_with("compare_exchange") && i == 1;
      std::string ord = orderArg(orders[i], casFailure ? "load" : kind, Call);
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
      // A failed compare_exchange is a load with the failure order (by
      // default the success order without release), and stores nothing:
      // rules hold only if they hold for both outcomes.
      if (fail.empty() || isa<CXXDefaultArgExpr>(orders[1]->IgnoreImplicit()))
        fail = order == "acq_rel" ? "acquire" : order == "release" ? "relaxed" : order;
      Op f;
      f.kind = "load";
      setOrder(f, fail);
      o.acq = o.acq && f.acq;
      o.sc = o.sc && f.sc;
      o.rel = false;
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
    if (N == "atomic_thread_fence" && C->getNumArgs() == 1) {
      Op o = base(C, "fence");
      o.what = "atomic_thread_fence";
      setOrder(o, orderArg(C->getArg(0), "fence", C));
      add(o);
    } else if (N.starts_with("atomic_") && C->getNumArgs() >= 1 && C->getArg(0)->getType()->isPointerType() &&
               isAtomicType(C->getArg(0)->getType()->getPointeeType())) {
      StringRef M = N.drop_front(7);
      M.consume_back("_explicit");
      Expr *Obj = C->getArg(0)->IgnoreImpCasts();
      if (auto *U = dyn_cast<UnaryOperator>(Obj); U && U->getOpcode() == UO_AddrOf) Obj = U->getSubExpr();
      std::vector<Expr *> args(C->arg_begin() + 1, C->arg_end());
      atomicOp(C, Obj, M, args, false);
    } else if (isMemFn(N)) {
      if (C->getNumArgs() < 3) return;
      bool set = N.contains("memset");
      auto target = [&](Expr *P) {
        std::string s = text(P->getSourceRange());
        return s.size() > 1 && s[0] == '&' ? s.substr(1) : "*" + s;
      };
      auto shared = [&](Expr *P) { return pointee(P) != 0; };
      if (!set && shared(C->getArg(1))) {
        Op r = base(C, "read");
        r.what = N.str();
        r.loc = target(C->getArg(1));
        r.key = deref(key(C->getArg(1)));
        push(r, C);
      }
      if (!shared(C->getArg(0))) return;
      Op w = base(C, "write");
      w.what = N.str();
      w.loc = target(C->getArg(0));
      w.key = deref(key(C->getArg(0)));
      push(w, C);
    } else {
      inlineCall(C, D, nullptr, {C->getArgs(), C->getNumArgs()});
    }
  }

  // Splices the callee's flow graph in at the call. `Obj` is the object a
  // method is called on (null: this function's own object, or none).
  void inlineCall(CallExpr *C, FunctionDecl *D, Expr *Obj, ArrayRef<Expr *> args) {
    if (!D || !Opt.inlineCalls) return;
    const FunctionDecl *Def = nullptr;
    Stmt *Body = D->getBody(Def);
    if (!Body || !Def || SM.isInSystemHeader(SM.getExpansionLoc(Def->getLocation())) || Stack.size() >= 4 ||
        std::find(Stack.begin(), Stack.end(), Def) != Stack.end())
      return;
    auto savedAlias = Alias;
    auto savedShare = Share;
    auto savedOrder = Order;
    bool racy = inRacy(C);
    std::string savedThis = ThisKey, savedIn = InFunc;
    if (isa<CXXMethodDecl>(Def) && !cast<CXXMethodDecl>(Def)->isStatic() && Obj) {
      Expr *O = Obj->IgnoreParenImpCasts();
      ThisKey = isa<CXXThisExpr>(O) ? ThisKey : O->getType()->isPointerType() ? derefKey(O) : key(O);
    }
    for (unsigned i = 0; i < Def->getNumParams() && i < args.size(); ++i) {
      const ParmVarDecl *P = Def->getParamDecl(i);
      if (P->getType()->isReferenceType()) Share[P->getCanonicalDecl()] = sharedness(args[i]);
      if (P->getType()->isPointerType()) Share[P->getCanonicalDecl()] = pointee(args[i]);
      if (P->getType()->isPointerType() && varies(args[i])) Mutated.insert(P->getCanonicalDecl());
      else if (P->getType()->isReferenceType() || P->getType()->isPointerType()) Alias[P->getCanonicalDecl()] = key(args[i]);
      if (isMemoryOrder(P->getType())) Order[P->getCanonicalDecl()] = constOrder(args[i]);
    }
    InFunc = Def->getQualifiedNameAsString();
    Stack.push_back(Def);
    RacyCalls += racy;
    int from = cur;
    auto [in, out] = build(Def, Body);
    edge(from, in);
    cur = out;
    RacyCalls -= racy;
    Stack.pop_back();
    Alias = std::move(savedAlias);
    Share = std::move(savedShare);
    Order = std::move(savedOrder);
    ThisKey = savedThis;
    InFunc = savedIn;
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
      if (V->getType()->isReferenceType() && Share.count(C)) return Share[C];
      if (V->hasGlobalStorage()) return !V->getType().isConstQualified() && !V->getTLSKind() ? 2 : 0;
      if (Closure && D->refersToEnclosingVariableOrCapture())
        for (const LambdaCapture &LC : Closure->captures())
          if (LC.capturesVariable() && LC.getCapturedVar()->getCanonicalDecl() == C) return LC.getCaptureKind() == LCK_ByRef ? 2 : 0;
      return Escaped.count(C) || D->refersToEnclosingVariableOrCapture() ? 2 : 0;
    }
    if (auto *M = dyn_cast<MemberExpr>(E)) {
      Expr *B = M->getBase()->IgnoreParenImpCasts();
      if (isa<CXXThisExpr>(B)) return ThisKey == "this" ? 1 : 2;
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
      auto it = Share.find(D->getDecl()->getCanonicalDecl());
      if (it != Share.end() && D->getType()->isPointerType()) return it->second;
    }
    return 2;
  }

  int plain(Expr *Whole, Expr *LV, const char *kind, StringRef what) {
    int s = sharedness(LV);
    if (s == 0 || (s == 1 && !Opt.allPlain)) return -1;
    Op o = base(Whole, kind);
    o.what = what.str();
    o.loc = text(LV->getSourceRange());
    o.key = key(LV);
    return push(o, Whole);
  }
};

class Visitor : public RecursiveASTVisitor<Visitor> {
public:
  ASTContext &Ctx;
  explicit Visitor(ASTContext &C) : Ctx(C) {}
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
    Collector C(Ctx, F);
    C.recordSites = true;
    C.run(FD, Body);
    // Functions whose atomics all come from callees only when asked for by name.
    if (std::any_of(F.ops.begin(), F.ops.end(), [](const Op &o) { return (o.atomic || o.fence()) && (o.in.empty() || !Opt.func.empty()); }))
      Funcs.push_back(std::move(F));
  }

  bool VisitFunctionDecl(FunctionDecl *FD) {
    if (!FD->hasBody() || !FD->doesThisDeclarationHaveABody() || FD->isDependentContext()) return true;
    if (auto *M = dyn_cast<CXXMethodDecl>(FD); M && M->getParent()->isLambda()) return true;
    analyze(FD, FD->getBody(), FD->getQualifiedNameAsString());
    return true;
  }

  bool VisitLambdaExpr(LambdaExpr *L) {
    CXXMethodDecl *M = L->getCallOperator();
    if (!M || !M->getBody() || M->isDependentContext()) return true;
    SourceManager &SM = Ctx.getSourceManager();
    unsigned line = SM.getExpansionLineNumber(SM.getExpansionLoc(L->getBeginLoc()));
    analyze(M, M->getBody(), "lambda at line " + std::to_string(line));
    return true;
  }
};

struct Consumer : ASTConsumer {
  void HandleTranslationUnit(ASTContext &C) override { Visitor(C).TraverseDecl(C.getTranslationUnitDecl()); }
};

struct Action : ASTFrontendAction {
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &, StringRef) override {
    return std::make_unique<Consumer>();
  }
};

// ---------------------------------------------------------------- ordering analysis

struct Rel {
  bool reach = false;   // some path runs from x to y
  bool fixed = false;   // on every such path, y stays after x
  int via = -1;         // op before y on the constraint chain (x itself: direct)
  std::string why;      // rule between `via` and y
  std::vector<bool> on; // ops on every path from x to y
};
using Analysis = std::vector<std::vector<Rel>>;

// What holds on every path from a source op x to a program point.
struct State {
  bool top = true;          // not reached (yet)
  std::vector<bool> K;      // ops ordered after x (x included)
  std::vector<bool> on;     // ops passed
  int every = -1, everyF = -1; // acquire op (or atomic load + acquire fence): orders everything after
  int relF = -1;            // release fence: orders later atomic stores
  int scVia = -1, scF = -1; // atomic op + seq_cst fence: orders later atomic ops
};

void meet(State &a, const State &b) {
  if (b.top) return;
  if (a.top) { a = b; return; }
  for (size_t i = 0; i < a.K.size(); ++i) {
    a.K[i] = a.K[i] && b.K[i];
    a.on[i] = a.on[i] && b.on[i];
  }
  if (b.every < 0) a.every = -1;
  if (b.relF < 0) a.relF = -1;
  if (b.scVia < 0) a.scVia = -1;
}

bool same(const State &a, const State &b) {
  return a.top == b.top && a.K == b.K && a.on == b.on && (a.every < 0) == (b.every < 0) &&
         (a.relF < 0) == (b.relF < 0) && (a.scVia < 0) == (b.scVia < 0);
}

std::string L(const Op &o) { return "line " + std::to_string(o.line); }

// Is y ordered after x, given the facts `s` at y? Sets via and why.
bool ordered(const Func &F, int x, int y, const State &s, Rel &r) {
  const Op &Y = F.ops[y];
  if (s.every >= 0) {
    const Op &C = F.ops[s.every];
    r.via = s.every;
    r.why = s.everyF < 0 ? L(C) + " is an " + C.order + " " + C.kind + ": later operations cannot move above it"
                         : F.ops[s.everyF].order + " fence at " + L(F.ops[s.everyF]) + ": earlier atomic loads stay before later operations";
    return true;
  }
  if (Y.atomic && Y.rel) {
    r.via = x;
    r.why = L(Y) + " is a " + Y.order + " " + Y.kind + ": earlier operations cannot move below it";
    return true;
  }
  if (s.relF >= 0 && Y.atomic && Y.stores()) {
    r.via = x;
    r.why = F.ops[s.relF].order + " fence at " + L(F.ops[s.relF]) + ": earlier operations stay before later atomic stores";
    return true;
  }
  if (s.scVia >= 0 && Y.atomic) {
    r.via = s.scVia;
    r.why = "seq_cst fence at " + L(F.ops[s.scF]) + " keeps atomic operations on their side";
    return true;
  }
  auto direct = [&](int c) {
    const Op &C = F.ops[c];
    if (!C.key.empty() && C.key == Y.key && (C.atomic || C.stores() || Y.stores())) r.why = "same location " + C.loc;
    else if (C.sc && Y.sc && C.atomic && Y.atomic) r.why = "both are seq_cst";
    if (r.why.empty()) return false;
    r.via = c;
    return true;
  };
  if (direct(x)) return true;
  for (int c = F.ops.size() - 1; c >= 0; --c)
    if (c != x && s.K[c] && direct(c)) return true;
  return false;
}

// Passes node `v` with x's facts `s`.
void transfer(const Func &F, int x, int v, State &s) {
  int y = F.nodeOp[v];
  if (y < 0) return;
  const Op &Y = F.ops[y];
  s.on[y] = true;
  if (Y.fence()) {
    if (Y.rel && s.relF < 0) s.relF = y;
    for (size_t c = 0; c < F.ops.size(); ++c) {
      if (!s.K[c] || !F.ops[c].atomic) continue;
      if (Y.acq && F.ops[c].loads() && s.every < 0) { s.every = c; s.everyF = y; }
      if (Y.sc && s.scVia < 0) { s.scVia = c; s.scF = y; }
    }
    return;
  }
  Rel r;
  if (y == x || ordered(F, x, y, s, r)) {
    // A load may read a same-location store of this thread before others
    // see that store, so it orders nothing else after the store.
    const Op &V = F.ops[r.via < 0 ? x : r.via];
    if (y != x && r.why.starts_with("same location") && V.stores() && !V.loads() && Y.loads() && !Y.stores()) return;
    s.K[y] = true;
    if (Y.atomic && Y.acq && s.every < 0) { s.every = y; s.everyF = -1; }
  }
}

// For each op x, a forward data flow over the graph: facts meet (and)
// where paths join, and loops run until nothing changes.
Analysis analyze(const Func &F) {
  size_t n = F.ops.size(), N = F.nodeOp.size();
  Analysis R(n, std::vector<Rel>(n));
  std::vector<int> nodeOf(n);
  for (size_t v = 0; v < N; ++v)
    if (F.nodeOp[v] >= 0) nodeOf[F.nodeOp[v]] = v;
  for (size_t x = 0; x < n; ++x) {
    if (F.ops[x].fence()) continue;
    State start;
    start.top = false;
    start.K.assign(n, false);
    start.on.assign(n, false);
    start.K[x] = true;
    if (F.ops[x].atomic && F.ops[x].acq) start.every = x;
    std::vector<State> in(N);
    std::vector<int> work;
    auto send = [&](int v, const State &s) {
      State m = in[v];
      meet(m, s);
      if (!same(m, in[v])) { in[v] = std::move(m); work.push_back(v); }
    };
    for (int v : F.succ[nodeOf[x]]) send(v, start);
    while (!work.empty()) {
      int v = work.back();
      work.pop_back();
      State s = in[v];
      transfer(F, x, v, s);
      for (int w : F.succ[v]) send(w, s);
    }
    for (size_t y = 0; y < n; ++y) { // y == x: x in the next loop iteration
      const State &s = in[nodeOf[y]];
      if (F.ops[y].fence() || s.top) continue;
      Rel &r = R[x][y];
      r.reach = true;
      r.on = s.on;
      if (!(r.fixed = ordered(F, x, y, s, r))) { r.via = -1; r.why.clear(); }
    }
  }
  return R;
}

// Fixed through an op on every path between them.
bool implied(const Analysis &A, int x, int y) {
  for (size_t c = 0; c < A.size(); ++c)
    if ((int)c != x && (int)c != y && A[x][y].on[c] && A[x][c].fixed && A[c][y].fixed) return true;
  return false;
}

std::string opLabel(const Op &o) {
  std::string s = o.kind;
  if (o.atomic || o.fence()) s += " " + o.order;
  if (!o.what.empty() && o.what != o.kind && o.what != "read") s += " (" + o.what + ")";
  if (!o.loc.empty()) s += "  " + o.loc;
  if (o.implicitOrder) s += "  [implicit seq_cst]";
  if (!o.in.empty()) s += "  [in " + o.in + "]";
  return s;
}

std::string baseName(const std::string &f) { auto p = f.rfind('/'); return p == std::string::npos ? f : f.substr(p + 1); }

// Pitfalls worth pointing out: a plain/relaxed operation crossing a
// release/acquire operation in the direction those orders do not prevent.
std::vector<std::string> notes(const Func &F, const Analysis &A) {
  std::vector<std::string> out;
  for (size_t a = 0; a < A.size(); ++a)
    for (size_t b = 0; b < A.size(); ++b) {
      if (a == b || !A[a][b].reach || A[a][b].fixed) continue;
      const Op &x = F.ops[a], &y = F.ops[b];
      std::string lx = L(x), ly = L(y);
      if (x.atomic && x.rel && !x.acq && y.stores())
        out.push_back(ly + " (" + y.kind + " " + y.loc + ") can become visible before the " + x.order + " store on " + lx +
                      " (" + x.loc + "). A release store only keeps EARLIER operations before it; use a release fence "
                      "before " + ly + " if readers must see " + lx + " first.");
      else if (y.atomic && y.acq && !y.rel && x.loads())
        out.push_back(lx + " (" + x.kind + " " + x.loc + ") can be satisfied after the " + y.order + " load on " + ly +
                      " (" + y.loc + "). An acquire load only keeps LATER operations after it; use an acquire fence "
                      "before " + ly + " if it must validate what " + lx + " read.");
      else if (x.atomic && y.atomic && x.stores() && y.loads() && !y.stores() && x.key != y.key)
        out.push_back(lx + " (" + x.order + " store " + x.loc + ") and " + ly + " (" + y.order + " load " + y.loc +
                      ") can be reordered (store buffering); only seq_cst on both, or a seq_cst fence between, prevents it.");
    }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

void chain(const Func &F, const Analysis &A, int x, int y, int depth, llvm::raw_ostream &os) {
  const Rel &r = A[x][y];
  if (r.via != x && depth < (int)A.size() && A[x][r.via].fixed) chain(F, A, x, r.via, depth + 1, os);
  os << "      line " << F.ops[r.via].line << " -> line " << F.ops[y].line << ": " << r.why << "\n";
}

void explain(const Func &F, const Analysis &A, int la, int lb, llvm::raw_ostream &os) {
  int a = -1, b = -1;
  for (size_t i = 0; i < F.ops.size(); ++i) {
    if (F.ops[i].fence()) continue;
    if (F.ops[i].line == la && a < 0) a = i;
    else if (F.ops[i].line == lb && b < 0) b = i;
  }
  if (la == lb && b < 0) b = a; // the operation against itself in a later iteration
  if (a < 0 || b < 0) {
    os << "  query: no memory operation on line " << (a < 0 ? la : lb) << "\n";
    return;
  }
  if (!A[a][b].reach) std::swap(a, b);
  const Op &x = F.ops[a], &y = F.ops[b];
  os << "  query: line " << x.line << " (" << opLabel(x) << ") vs line " << y.line << " (" << opLabel(y) << ")\n";
  if (!A[a][b].reach) os << "    never both executed in one pass (different branches).\n";
  else if (!A[a][b].fixed) os << "    CAN be reordered: no rule orders them, directly or through other operations.\n";
  else {
    os << "    always in program order, because:\n";
    chain(F, A, a, b, 0, os);
  }
}

void printText(llvm::raw_ostream &os) {
  for (const Func &F : Funcs) {
    Analysis A = analyze(F);
    os << F.name << "  (" << baseName(F.file) << ":" << F.line0 << "-" << F.line1 << ")\n";
    os << "    #  line  operation" << std::string(52, ' ') << "can move past\n";
    for (size_t i = 0; i < F.ops.size(); ++i) {
      const Op &o = F.ops[i];
      std::string label = opLabel(o);
      if (label.size() > 60) label = label.substr(0, 57) + "...";
      std::string moves;
      if (o.fence()) moves = "(fence)";
      else {
        for (size_t j = 0; j < F.ops.size(); ++j) {
          if (j == i || F.ops[j].fence()) continue;
          if (A[j][i].reach && !A[j][i].fixed) moves += " ^" + std::to_string(j + 1);
          if (A[i][j].reach && !A[i][j].fixed) moves += " v" + std::to_string(j + 1);
        }
        moves = moves.empty() ? "-" : moves.substr(1);
      }
      os << llvm::format("  %3d  %4d  %-60s %s\n", (int)i + 1, o.line, label.c_str(), moves.c_str());
    }
    for (const std::string &n : notes(F, A)) os << "  note: " << n << "\n";
    for (auto [la, lb] : Opt.queries) explain(F, A, la, lb, os);
    os << "\n";
  }
  if (!Funcs.empty())
    os << "^N / vN: the operation can be reordered above / below operation N (in a loop, also N of the\n"
          "previous / next iteration). Operations in different branches are not compared.\n";
}

llvm::json::Value toJson() {
  llvm::json::Array funcs;
  for (const Func &F : Funcs) {
    Analysis A = analyze(F);
    llvm::json::Array ops, edges, swaps, ns;
    for (size_t k = 0; k < F.ops.size(); ++k) {
      const Op &o = F.ops[k];
      llvm::json::Object j{{"id", (int)k}, {"line", o.line}, {"col", o.col}, {"kind", o.kind},
                           {"order", o.order}, {"loc", o.loc}, {"what", o.what}, {"text", o.text},
                           {"atomic", o.atomic}, {"implicit_order", o.implicitOrder}, {"label", opLabel(o)}};
      if (!o.in.empty()) j["inlined_from"] = o.in;
      ops.push_back(std::move(j));
    }
    for (size_t a = 0; a < F.ops.size(); ++a)
      for (size_t b = 0; b < F.ops.size(); ++b) {
        const Rel &r = A[a][b];
        if (!r.reach || a == b) continue;
        if (!r.fixed) swaps.push_back(llvm::json::Array{(int)a, (int)b});
        else if (!implied(A, a, b)) edges.push_back(llvm::json::Object{{"from", (int)a}, {"to", (int)b}, {"reason", r.via == (int)a ? r.why : "through line " + std::to_string(F.ops[r.via].line) + ": " + r.why}});
      }
    for (auto &n : notes(F, A)) ns.push_back(n);
    funcs.push_back(llvm::json::Object{{"name", F.name}, {"file", F.file}, {"line_start", F.line0},
                                       {"line_end", F.line1}, {"ops", std::move(ops)},
                                       {"must_precede", std::move(edges)}, {"may_swap", std::move(swaps)},
                                       {"notes", std::move(ns)}});
  }
  return llvm::json::Object{{"tool", "atomicdbg"}, {"kind", "reorder"}, {"version", 1}, {"functions", std::move(funcs)}};
}

llvm::json::Value sitesJson() {
  llvm::json::Array a;
  for (const Site &s : Sites)
    a.push_back(llvm::json::Object{{"file", s.file}, {"line", s.line}, {"offset", (int64_t)s.offset},
                                   {"length", (int64_t)s.length}, {"kind", s.kind}, {"order", s.order},
                                   {"implicit", s.implicit}, {"text", s.text},
                                   {"call_line", s.callLine}, {"call_col", s.callCol}});
  return llvm::json::Object{{"sites", std::move(a)}};
}

} // namespace

int main(int argc, const char **argv) {
  std::vector<std::string> clangArgs;
  int i = 1;
  for (; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--") { ++i; break; }
    if (a == "--json") Opt.json = true;
    else if (a == "--sites") Opt.sites = true;
    else if (a == "--all-plain") Opt.allPlain = true;
    else if (a == "--no-inline") Opt.inlineCalls = false;
    else if (a == "--func" && i + 1 < argc) Opt.func = argv[++i];
    else if (a == "--json-out" && i + 1 < argc) Opt.jsonOut = argv[++i];
    else if (a == "--query" && i + 1 < argc) {
      int x = 0, y = 0;
      if (sscanf(argv[++i], "%d,%d", &x, &y) == 2) Opt.queries.push_back({x, y});
    } else if (Opt.file.empty() && a[0] != '-') Opt.file = a;
    else { llvm::errs() << "usage: adbg-reorder [--json|--sites] [--func NAME] [--query A,B] [--no-inline] FILE -- CLANG_ARGS\n"; return 2; }
  }
  for (; i < argc; ++i) clangArgs.push_back(argv[i]);
  if (Opt.file.empty()) { llvm::errs() << "no input file\n"; return 2; }
  StringRef ext = llvm::StringRef(Opt.file).rsplit('.').second;
  if (ext == "h" || ext == "hpp" || ext == "hh") clangArgs.insert(clangArgs.begin(), {"-x", "c++"});
  tooling::FixedCompilationDatabase DB(".", clangArgs);
  tooling::ClangTool Tool(DB, {Opt.file});
  Tool.setDiagnosticConsumer(new IgnoringDiagConsumer());
  if (int r = Tool.run(tooling::newFrontendActionFactory<Action>().get())) {
    llvm::errs() << "adbg-reorder: failed to parse " << Opt.file << "\n";
    return r;
  }
  std::sort(Funcs.begin(), Funcs.end(), [](const Func &a, const Func &b) {
    return a.file != b.file ? a.file < b.file : a.line0 < b.line0;
  });
  if (Opt.sites) llvm::outs() << sitesJson() << "\n";
  else if (Opt.json) llvm::outs() << toJson() << "\n";
  else printText(llvm::outs());
  if (!Opt.jsonOut.empty()) {
    std::error_code ec;
    llvm::raw_fd_ostream f(Opt.jsonOut, ec);
    f << toJson() << "\n";
  }
  return 0;
}
