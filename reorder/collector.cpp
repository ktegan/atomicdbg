#include "collector.h"

#include "locations.h"

#include "clang/AST/ParentMapContext.h"
#include "clang/Analysis/CFG.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Lex/Lexer.h"

#include <algorithm>
#include <functional>
#include <tuple>
#include <utility>

using namespace clang;

namespace {

// The most functions on Collector::Stack: calls are inlined three levels deep.
constexpr size_t kMaxStack = 4;

const char *const OrderNames[] = {"relaxed", "consume", "acquire", "release", "acq_rel", "seq_cst"}; // by memory_order

std::string orderFromName(StringRef n) {
  n.consume_front("memory_order_");
  for (const char *o : OrderNames)
    if (n == o) return o;
  return "";
}

bool isMemoryOrder(QualType T) {
  if (const auto *E = T->getAs<EnumType>())
    return E->getDecl()->getName() == "memory_order";
  return T.getAsString().find("memory_order") != std::string::npos;
}

// The blocks from the entry and from the exception handlers. Forward edges go
// to later blocks, then-branches come first.
std::vector<const CFGBlock *> reversePostOrder(const CFG &G) {
  std::vector<const CFGBlock *> order;
  std::set<const CFGBlock *> seen;
  std::function<void(const CFGBlock *)> dfs = [&](const CFGBlock *B) {
    if (!B || !seen.insert(B).second) return;
    for (auto it = B->succ_rbegin(); it != B->succ_rend(); ++it) dfs(it->getReachableBlock());
    order.push_back(B);
  };
  for (const CFGBlock *B : G)
    if (isa_and_nonnull<CXXTryStmt>(B->getTerminatorStmt())) dfs(B);
  dfs(&G.getEntry());
  std::reverse(order.begin(), order.end());
  return order;
}

// The blocks that can run again after themselves.
std::set<const CFGBlock *> loopBlocks(const CFG &G) {
  std::set<const CFGBlock *> loops;
  for (const CFGBlock *B : G) {
    std::set<const CFGBlock *> seen;
    std::vector<const CFGBlock *> work{B};
    while (!work.empty() && !seen.count(B)) {
      const CFGBlock *C = work.back();
      work.pop_back();
      for (const CFGBlock *S : C->succs())
        if (S && seen.insert(S).second) work.push_back(S);
    }
    if (seen.count(B)) loops.insert(B);
  }
  return loops;
}

// Collects one function's operations and flow graph, inlining calls.
class Collector {
  ASTContext &Ctx;
  SourceManager &SM;
  const CollectOptions &Opt;
  Func &F;
  std::vector<Site> &Sites;
  BodyFacts Facts;
  std::set<const Stmt *> Scanned;              // bodies that Facts covers
  Locations Where;
  int cur = -1;                                // last node of the chain being built
  std::vector<const FunctionDecl *> Stack;     // the function analysed, and those being inlined
  struct Frame {
    std::string inlined;                       // its name if inlined
    bool racy = false;                         // called inside a racy scope
    std::set<const Stmt *> elems;              // statements its CFG lists itself
    std::map<const Decl *, std::string> order; // memory_order parameters -> constant order
    bool loop = false;                         // called in a loop
    bool catches = false;                      // an exception that leaves it reaches a handler
    std::vector<std::pair<int, int>> operands; // around the call: see Op::operands
    std::map<const Stmt *, int> expressions;   // the numbers in Op::operands
  } Cur;                                       // the function being built
  bool inLoop = false;                         // the block being built can run again
  Context At;                                  // of the statement being walked
  int Expressions = 0;                         // numbers in Op::operands
  int Inlined = 0;                             // calls inlined so far
  std::map<const FunctionDecl *, std::unique_ptr<CFG>> Cfgs;
  // Where an exception may leave the function being built, and what it finds
  // there. Each is resolved when its function has been built.
  struct Throw { int node; Context at; };
  std::vector<Throw> Throws;
  std::map<const VarDecl *, std::pair<int, int>> Destroyed; // variable -> first and last node of its destructor

public:
  Collector(ASTContext &C, const FunctionDecl *FD, const CollectOptions &Opt, Func &F, std::vector<Site> &Sites)
      : Ctx(C), SM(C.getSourceManager()), Opt(Opt), F(F), Sites(Sites), Where(C, Facts, FD), Stack{FD} {
    // What else changes the variables that a lambda captures by reference.
    const Decl *Outer = FD;
    while (auto *C = Outer->getParentFunctionOrMethod()) Outer = cast<Decl>(C);
    if (auto *F = dyn_cast<FunctionDecl>(Outer); F && F != FD && F->getBody()) scanMutations(F->getBody(), Facts);
  }

  // Builds the graph of the body of the function on top of Stack: returns
  // (entry node, exit node).
  std::pair<int, int> build(const FunctionDecl *FD, Stmt *Body) {
    if (Scanned.insert(Body).second) scanBody(Body, Ctx, Facts);
    Cur.elems.clear();
    CFG::BuildOptions BO;
    BO.AddInitializers = BO.AddImplicitDtors = BO.AddTemporaryDtors = true;
    auto &G = Cfgs[FD];
    if (!G) G = CFG::buildCFG(FD, Body, &Ctx, BO);
    int in = node(-1);
    cur = in;
    const size_t firstThrow = Throws.size();
    Destroyed.clear();
    if (!G) { // no CFG: straight-line code
      walk(Body, true);
      return {in, cur};
    }
    for (const CFGBlock *B : *G)
      for (const CFGElement &E : *B)
        if (auto S = E.getAs<CFGStmt>()) Cur.elems.insert(S->getStmt());
    std::map<const CXXTryStmt *, const CFGBlock *> handlers; // only the edges for Throws below reach them
    for (const CFGBlock *B : *G)
      if (auto *T = dyn_cast_or_null<CXXTryStmt>(B->getTerminatorStmt())) handlers[T] = B;
    const std::vector<const CFGBlock *> order = reversePostOrder(*G);
    const std::set<const CFGBlock *> loops = loopBlocks(*G);
    std::map<const CFGBlock *, std::pair<int, int>> bn;
    for (const CFGBlock *B : order) {
      int b = B == &G->getEntry() ? in : node(-1);
      cur = b;
      inLoop = Cur.loop || loops.count(B);
      for (const CFGElement &E : *B)
        element(E);
      bn[B] = {b, cur};
    }
    for (const CFGBlock *B : order)
      for (const CFGBlock::AdjacentBlock &S : B->succs())
        if (S.getReachableBlock() && bn.count(S.getReachableBlock())) edge(bn[B].second, bn[S.getReachableBlock()].first);
    unwind(firstThrow, [&](const CXXTryStmt *T) {
      auto it = handlers.find(T);
      return it == handlers.end() ? -1 : bn[it->second].first;
    });
    int out = bn.count(&G->getExit()) ? bn[&G->getExit()].second : node(-1);
    return {in, out};
  }

private:
  int node(int op) {
    F.nodeOp.push_back(op);
    F.succ.emplace_back();
    return F.nodeOp.size() - 1;
  }
  void edge(int a, int b) { F.succ[a].push_back(b); }
  // Continues the chain with node `n`.
  int then(int n) {
    edge(cur, n);
    return cur = n;
  }

  void addOp(Op o) {
    o.inlinedFrom = Cur.inlined;
    o.operands = operands();
    F.ops.push_back(std::move(o));
    then(node(F.ops.size() - 1));
  }

  // The operands around the statement being walked, in all its callers too.
  std::vector<std::pair<int, int>> operands() {
    std::vector<std::pair<int, int>> own, all = Cur.operands;
    for (int o = At.operand; o >= 0; o = Facts.operands[o].outer) {
      const BodyFacts::Operand &O = Facts.operands[o];
      auto [it, isNew] = Cur.expressions.try_emplace(O.expr, Expressions);
      Expressions += isNew;
      own.push_back({it->second, O.index});
    }
    all.insert(all.end(), own.rbegin(), own.rend());
    return all;
  }

  void element(const CFGElement &E) {
    if (auto S = E.getAs<CFGStmt>()) return walk(const_cast<Stmt *>(S->getStmt()), true);
    if (auto I = E.getAs<CFGInitializer>()) return walk(I->getInitializer()->getInit(), true);
    auto D = E.getAs<CFGImplicitDtor>();
    if (!D) return;
    auto *Dtor = const_cast<CXXDestructorDecl *>(D->getDestructorDecl(Ctx));
    // The object: a variable, or *this for the destructors of members and bases.
    Callee c{Dtor, Where.unknown(), Sharing::Local};
    if (auto A = E.getAs<CFGAutomaticObjDtor>()) {
      const VarDecl *V = A->getVarDecl()->getCanonicalDecl();
      c = {Dtor, Where.variableKey(V), Where.sharing(V)};
      int begin = cur = then(node(-1));
      inlineBody(c, {}, Cur.racy);
      Destroyed[V] = {begin, cur};
      return;
    } else if (E.getAs<CFGBaseDtor>()) c = {Dtor, Where.names.self, Where.names.selfSharing};
    else if (auto M = E.getAs<CFGMemberDtor>())
      c = {Dtor, Locations::memberKey(Where.names.self, M->getFieldDecl()->getCanonicalDecl()), Where.names.selfSharing};
    else if (E.getAs<CFGDeleteDtor>()) c.selfSharing = Sharing::Shared;
    inlineBody(c, {}, Cur.racy);
  }

  // Leads each exception from Throws[first] on through the destructors of the
  // variables in scope to its handler. One that leaves the function stays in
  // Throws, for its caller.
  template <class HandlerOf> void unwind(size_t first, HandlerOf handlerOf) {
    std::vector<Throw> open(Throws.begin() + first, Throws.end());
    Throws.resize(first);
    std::map<std::pair<const CXXTryStmt *, int>, int> entries; // exceptions that take the same way share it
    for (const Throw &t : open) {
      auto [it, isNew] = entries.try_emplace({t.at.tryBlock, t.at.scope}, 0);
      if (isNew) {
        int from = it->second = node(-1), until = t.at.tryBlock ? Facts.contexts[t.at.tryBlock].scope : -1;
        for (int s = t.at.scope; s >= 0 && s != until; s = Facts.scopes[s].outer)
          if (auto d = Destroyed.find(Facts.scopes[s].var); d != Destroyed.end()) from = copyAfter(from, d->second.first, d->second.second);
        if (t.at.tryBlock) edge(from, handlerOf(t.at.tryBlock));
        else Throws.push_back({from, {}});
      }
      edge(t.node, it->second);
    }
  }

  // Copies the nodes from `begin` to `end`, to run after `from`. Returns the last one.
  int copyAfter(int from, int begin, int end) {
    int shift = (int)F.nodeOp.size() - begin;
    for (int v = begin; v <= end; ++v) {
      int copy = node(F.nodeOp[v]);
      for (int w : std::vector<int>(F.succ[v]))
        if (w >= begin && w <= end) edge(copy, w + shift);
    }
    edge(from, begin + shift);
    return end + shift;
  }

  // Post-order walk of a statement; sub-statements the CFG lists separately
  // are visited at their own place.
  void walk(Stmt *S, bool top) {
    if (!S || (!top && Cur.elems.count(S))) return;
    if (auto *L = dyn_cast<LambdaExpr>(S)) { // its body is analysed separately
      Where.names.closures[L->getLambdaClass()] = {Where.names.self, Where.names.selfSharing};
      return;
    }
    const Context outer = At;
    // A default argument or initializer belongs to the statement that uses it.
    if (auto it = Facts.contexts.find(S); it != Facts.contexts.end()) At = it->second;
    if (auto *D = dyn_cast<CXXDefaultArgExpr>(S)) walk(D->getExpr(), false);
    if (auto *D = dyn_cast<CXXDefaultInitExpr>(S)) walk(D->getExpr(), false);
    for (Stmt *C : S->children()) walk(C, false);
    const int before = cur, inlined = Inlined;
    visit(S);
    // A callee that is not inlined may throw before or after its operations.
    if ((At.tryBlock || Cur.catches) && Inlined == inlined && mayThrow(S)) {
      Throws.push_back({before, At});
      if (cur != before) Throws.push_back({cur, At});
    }
    At = outer;
  }

  static bool mayThrow(const Stmt *S) {
    const FunctionDecl *D = nullptr;
    if (auto *C = dyn_cast<CallExpr>(S)) D = C->getDirectCallee();
    else if (auto *C = dyn_cast<CXXConstructExpr>(S)) D = C->getConstructor();
    else if (auto *C = dyn_cast<CXXDynamicCastExpr>(S)) return C->getType()->isRecordType(); // to a reference
    else return isa<CXXNewExpr, CXXThrowExpr>(S);
    return mayThrow(D);
  }
  static bool mayThrow(const FunctionDecl *D) {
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
      if (C->getCastKind() == CK_LValueToRValue) plainAccess(C, C->getSubExpr(), Kind::Read, "read");
    } else if (auto *B = dyn_cast<BinaryOperator>(S)) {
      if (B->isAssignmentOp()) plainAccess(B, B->getLHS(), Kind::Write, B->getOpcodeStr());
    } else if (auto *U = dyn_cast<UnaryOperator>(S)) {
      if (U->isIncrementDecrementOp()) plainAccess(U, U->getSubExpr(), Kind::Write, U->getOpcodeStr(U->getOpcode()));
    } else if (auto *D = dyn_cast<DeclStmt>(S)) {
      for (Decl *X : D->decls())
        if (auto *V = dyn_cast<VarDecl>(X)) declare(V);
    }
  }

  void declare(const VarDecl *V) {
    const Decl *D = V->getCanonicalDecl();
    bool isRef = V->getType()->isReferenceType();
    if (isRef && V->getInit()) Where.names.alias[D] = Where.key(V->getInit());
    // Initialized again each time, or a reference to what varies.
    if (inLoop || (isRef && V->getInit() && Where.varies(V->getInit()))) Where.names.varying.insert(D);
  }

  // ---------------------------------------------------------------- operations

  // Plain accesses in a racy scope are modelled as relaxed atomics, as the
  // runtime does (and as P1478 atomic memcpy would make them).
  bool inRacy(const Expr *E) {
    SourceLocation L = SM.getExpansionLoc(E->getExprLoc());
    return Cur.racy || std::any_of(Facts.racy.begin(), Facts.racy.end(), [&](SourceRange R) {
             return !SM.isBeforeInTranslationUnit(L, R.getBegin()) && SM.isBeforeInTranslationUnit(L, R.getEnd());
           });
  }

  void addAccess(Op o, const Expr *E) {
    if (!o.atomic && inRacy(E)) {
      o.kind = o.kind == Kind::Read ? Kind::Load : Kind::Store;
      o.atomic = true;
      setOrder(o, "relaxed");
      o.what += ", racy scope";
    }
    addOp(o);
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

  Op makeOp(Expr *E, Kind kind) {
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

  // The offset of a place in the file that the site is in, or -1.
  int offsetIn(const Site &s, SourceLocation L) {
    return L.isFileID() && SM.getFilename(L) == s.file ? (int)SM.getFileOffset(L) : -1;
  }

  // Whether S runs calls or atomic operations outside of the operation Op.
  static bool runsMore(const Stmt *S, const Expr *Op) {
    if (!S || S == Op) return false;
    if (isa<CallExpr, AtomicExpr>(S)) return true;
    if (auto *New = dyn_cast<CXXConstructExpr>(S); New && !New->getConstructor()->isTrivial()) return true;
    return llvm::any_of(S->children(), [&](const Stmt *C) { return runsMore(C, Op); });
  }

  // Sets where the operation is, and where statements can go around it.
  void setPlace(Site &s, const Expr *Call) {
    auto past = [&](SourceLocation L) { return L.isFileID() ? Lexer::getLocForEndOfToken(L, 0, SM, Ctx.getLangOpts()) : L; };
    s.begin = offsetIn(s, Call->getBeginLoc());
    s.end = offsetIn(s, past(Call->getEndLoc()));
    if (s.begin < 0 || s.end < 0) s.begin = s.end = -1;
    s.hasValue = !Call->getType()->isVoidType();
    // Up to the statement in a block. It must run the operation exactly once, and nothing that the new statement
    // would have to go between.
    const Stmt *Condition = nullptr;
    DynTypedNode N = DynTypedNode::create(*static_cast<const Stmt *>(Call));
    while (s.begin >= 0) {
      auto Parents = Ctx.getParents(N);
      if (Parents.size() != 1) return;
      const DynTypedNode P = Parents[0];
      const Stmt *Child = N.get<Stmt>();
      if (P.get<CompoundStmt>()) {
        if (!Child || runsMore(Condition ? Condition : Child, Call)) return;
        s.before = offsetIn(s, Child->getBeginLoc());
        if (isa<Expr>(Child))
          s.after = offsetIn(s, Lexer::findLocationAfterToken(Child->getEndLoc(), tok::semi, SM, Ctx.getLangOpts(), false));
        else if (isa<DeclStmt>(Child)) s.after = offsetIn(s, past(Child->getEndLoc()));
        return;
      }
      if (auto *If = P.get<IfStmt>()) {
        if (If->getCond() != Child || If->isConstexpr() || If->hasInitStorage()) return;
        Condition = Child;
      } else if (auto *B = P.get<BinaryOperator>()) {
        if (B->isCommaOp() || (B->isLogicalOp() && B->getLHS() != Child)) return;
      } else if (auto *St = P.get<Stmt>()) {
        if (isa<AbstractConditionalOperator, LambdaExpr>(St) || !(isa<Expr>(St) || isa<DeclStmt>(St) || isa<ReturnStmt>(St))) return;
      } else if (!P.get<VarDecl>()) return;
      N = P;
    }
  }

  // Sites in inlined bodies are recorded when that function itself is analysed.
  void recordSite(Site s, const Expr *Call) {
    if (Stack.size() != 1) return;
    SourceLocation L = SM.getExpansionLoc(Call->getExprLoc());
    s.callLine = SM.getExpansionLineNumber(L);
    s.callCol = SM.getExpansionColumnNumber(L);
    setPlace(s, Call);
    Sites.push_back(std::move(s));
  }

  // Records a site where no order is written.
  void implicitSite(const Expr *Call, Kind kind) {
    Site s;
    SourceLocation L = SM.getExpansionLoc(Call->getBeginLoc());
    s.file = SM.getFilename(L).str();
    s.line = SM.getExpansionLineNumber(L);
    s.kind = kind;
    s.order = "seq_cst";
    s.implicit = true;
    s.text = text(Call->getSourceRange());
    recordSite(s, Call);
  }

  // Order of one memory_order argument; records a weakening site.
  std::string orderArg(Expr *A, Kind kind, Expr *Call) {
    Expr *E = A->IgnoreImplicit();
    if (isa<CXXDefaultArgExpr>(E)) {
      implicitSite(Call, kind);
      return "seq_cst";
    }
    Site s;
    s.kind = kind;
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
    recordSite(s, Call);
    return order.empty() ? "relaxed" : order; // so that no ordering is claimed from it
  }

  // The order a non-literal argument evaluates to; "" if unknown.
  std::string constOrder(Expr *E) {
    if (auto *D = dyn_cast<DeclRefExpr>(E->IgnoreParenImpCasts())) {
      const Decl *P = D->getDecl()->getCanonicalDecl();
      if (auto it = Cur.order.find(P); it != Cur.order.end()) return Facts.mutated.count(P) ? "" : it->second;
    }
    Expr::EvalResult R;
    if (!E->isValueDependent() && E->EvaluateAsRValue(R, Ctx) && R.Val.isInt()) {
      int64_t v = R.Val.getInt().getExtValue();
      if (v >= 0 && v < (int)std::size(OrderNames)) return OrderNames[v];
    }
    return "";
  }

  void atomicOp(Expr *Call, Expr *Obj, StringRef name, ArrayRef<Expr *> args, bool isOperator) {
    Kind kind;
    if (name == "load" || name == "wait" || name.starts_with("operator ") || name == "test") kind = Kind::Load;
    else if (name == "store" || name == "operator=" || name == "clear") kind = Kind::Store;
    else if (name == "exchange" || name.starts_with("fetch_") || name == "test_and_set" ||
             name.starts_with("compare_exchange") || name.starts_with("operator")) kind = Kind::Rmw;
    else return; // notify_*, is_lock_free, ...
    Op o = makeOp(Call, kind);
    o.atomic = true;
    o.what = name.str();
    bool ptr = Obj && Obj->getType()->isPointerType(); // p->store(...)
    o.loc = Obj ? pointeeText(Obj, ptr) : "?";
    o.object = Obj ? Where.object(ptr ? Where.derefKey(Obj) : Where.key(Obj)) : -1;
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
    if (isOperator) implicitSite(Call, kind);
    setOrder(o, order);
    if (name.starts_with("compare_exchange")) {
      // The load has the failure order if the compare_exchange fails. That
      // defaults to the success order without release. So a rule about the load
      // holds only if it holds for both outcomes.
      if (fail.empty() || isa<CXXDefaultArgExpr>(orders[1]->IgnoreImplicit()))
        fail = order == "acq_rel" ? "acquire" : order == "release" ? "relaxed" : order;
      Op f;
      f.kind = Kind::Load;
      setOrder(f, fail);
      o.acq = o.acq && f.acq;
      o.sc = o.sc && f.sc;
      if (fail != order) o.order = order + "/" + fail;
    }
    addAccess(o, Call);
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
      Op o = makeOp(C, Kind::Fence);
      o.what = "atomic_thread_fence";
      setOrder(o, orderArg(C->getArg(0), Kind::Fence, C));
      addOp(o);
    } else if (N == "_mm_mfence" || N == "__builtin_ia32_mfence" || N == "__sync_synchronize") {
      Op o = makeOp(C, Kind::Fence);
      o.what = N.str();
      setOrder(o, "seq_cst");
      addOp(o);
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
      auto shared = [&](Expr *P) { return Where.pointeeSharing(P) != Sharing::Local; };
      if (!set && shared(C->getArg(1))) {
        Op r = makeOp(C, Kind::Read);
        r.what = N.str();
        r.loc = pointeeText(C->getArg(1), true);
        r.object = Where.object(Where.derefKey(C->getArg(1)));
        addAccess(r, C);
      }
      if (!shared(C->getArg(0))) return;
      Op w = makeOp(C, Kind::Write);
      w.what = N.str();
      w.loc = pointeeText(C->getArg(0), true);
      w.object = Where.object(Where.derefKey(C->getArg(0)));
      addAccess(w, C);
    } else {
      inlineCall(C, D, nullptr, {C->getArgs(), C->getNumArgs()});
    }
  }

  // GCC's older builtins, such as __sync_fetch_and_add. All are seq_cst but
  // the two for a lock.
  void visitSync(CallExpr *C, StringRef N) {
    bool release = N.starts_with("__sync_lock_release");
    Op o = makeOp(C, release ? Kind::Store : Kind::Rmw);
    o.atomic = true;
    o.what = N.str();
    Expr *P = C->getArg(0)->IgnoreParenImpCasts();
    o.loc = pointeeText(P, true);
    o.object = Where.object(Where.derefKey(P));
    setOrder(o, release ? "release" : N.starts_with("__sync_lock_test_and_set") ? "acquire" : "seq_cst");
    addAccess(o, C);
  }

  // A function to inline, and the object it is called on: its key, and the
  // sharing of its members.
  struct Callee {
    FunctionDecl *D;
    std::string self;
    Sharing selfSharing;
  };

  // `Obj` is the object a method is called on, null for a function.
  void inlineCall(CallExpr *C, FunctionDecl *D, Expr *Obj, ArrayRef<Expr *> args) {
    if (!D) return;
    Callee c{D, Where.names.self, Where.names.selfSharing};
    auto *M = dyn_cast<CXXMethodDecl>(D);
    if (M && M->getParent()->isLambda()) { // `this` is the one where it was created
      auto it = Where.names.closures.find(M->getParent());
      std::tie(c.self, c.selfSharing) = it != Where.names.closures.end() ? it->second : std::pair(Where.unknown(), Sharing::Shared);
    } else if (M && !M->isStatic() && Obj && !isa<CXXThisExpr>(Obj->IgnoreParenImpCasts())) {
      Expr *O = Obj->IgnoreParenImpCasts();
      c.self = O->getType()->isPointerType() ? Where.derefKey(O) : Where.key(O);
      c.selfSharing = Sharing::Shared;
    }
    inlineBody(c, args, inRacy(C));
  }

  // Splices the callee's flow graph in at `cur`: its operations then count as
  // the caller's, in the caller's names. Does nothing for a callee without a
  // known body, one in a system header, a recursive call, or one that is
  // nested too deep.
  void inlineBody(const Callee &c, ArrayRef<Expr *> args, bool racy) {
    if (!c.D || !Opt.inlineCalls) return;
    const FunctionDecl *Def = nullptr;
    Stmt *Body = c.D->getBody(Def);
    if (!Body || !Def || SM.isInSystemHeader(SM.getExpansionLoc(Def->getLocation())) || Stack.size() >= kMaxStack ||
        std::find(Stack.begin(), Stack.end(), Def) != Stack.end())
      return;
    // What it is called with, in the caller's names.
    Frame callee{.inlined = Def->getQualifiedNameAsString(), .racy = racy, .elems = {}, .order = Cur.order, .loop = inLoop,
                 .catches = (At.tryBlock || Cur.catches) && mayThrow(Def), .operands = operands(), .expressions = {}};
    for (unsigned i = 0; i < Def->getNumParams() && i < args.size(); ++i)
      if (const ParmVarDecl *P = Def->getParamDecl(i); isMemoryOrder(P->getType()))
        if (std::string o = constOrder(args[i]); !o.empty()) callee.order[P->getCanonicalDecl()] = o;
    Names callerNames = std::exchange(Where.names, Where.namesIn(Def, args, c.self, c.selfSharing));
    Frame caller = std::exchange(Cur, std::move(callee));
    auto callerDestroyed = std::exchange(Destroyed, {});
    const Context call = std::exchange(At, {});
    const bool callerLoop = inLoop;
    const size_t firstThrow = Throws.size();
    Stack.push_back(Def);
    ++Inlined;
    int from = cur;
    auto [in, out] = build(Def, Body);
    edge(from, in);
    cur = out;
    Stack.pop_back();
    Cur = std::move(caller);
    Where.names = std::move(callerNames);
    Destroyed = std::move(callerDestroyed);
    inLoop = callerLoop;
    At = call;
    for (size_t i = firstThrow; i < Throws.size(); ++i) Throws[i].at = call;
  }

  void visitConstruct(CXXConstructExpr *C) {
    if (isAtomicType(C->getType())) return;
    Callee c{C->getConstructor(), Where.unknown(), Sharing::Local};
    if (auto it = Facts.variables.find(C); it != Facts.variables.end())
      c = {C->getConstructor(), Where.variableKey(it->second), Where.sharing(it->second)};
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

  void plainAccess(Expr *Whole, Expr *LV, Kind kind, StringRef what) {
    if (LV->getType()->isAtomicType()) { // C: x, x = 1, x += 1
      StringRef op = kind == Kind::Read ? "operator T" : what == "=" ? "operator=" : "operator+=";
      return atomicOp(Whole, LV, op, {}, true);
    }
    Sharing s = Where.sharing(LV);
    if (s == Sharing::Local || (s == Sharing::Member && !Opt.allPlain)) return;
    Op o = makeOp(Whole, kind);
    o.what = what.str();
    o.loc = text(LV->getSourceRange());
    o.object = Where.object(Where.key(LV));
    addAccess(o, Whole);
  }
};

} // namespace

void collectFunction(ASTContext &Ctx, const FunctionDecl *FD, Stmt *Body, const CollectOptions &Opt, Func &F, std::vector<Site> &Sites) {
  Collector(Ctx, FD, Opt, F, Sites).build(FD, Body);
}
