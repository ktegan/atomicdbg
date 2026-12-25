#include "locations.h"

using namespace clang;

bool isAtomicType(QualType T) {
  T = T.getNonReferenceType();
  if (T->isPointerType()) T = T->getPointeeType();
  const CXXRecordDecl *R = T->getAsCXXRecordDecl();
  if (!R) return false;
  std::string N = R->getQualifiedNameAsString();
  return StringRef(N).starts_with("std::") && StringRef(N).contains("atomic");
}

static const CXXRecordDecl *closureOf(const FunctionDecl *FD) {
  auto *MD = dyn_cast<CXXMethodDecl>(FD);
  return MD && MD->getParent()->isLambda() ? MD->getParent() : nullptr;
}

static std::string addressText(const void *p) { char b[32]; snprintf(b, sizeof b, "%p", p); return b; }
static std::string deref(const std::string &k) { return !k.empty() && k[0] == '&' ? k.substr(1) : "*" + k; }

std::string Locations::declKey(const Decl *D) { return "D" + addressText(D); }
std::string Locations::memberKey(const std::string &object, const Decl *member) { return object + "." + addressText(member); }

Locations::Locations(ASTContext &Ctx, const BodyFacts &Facts, const FunctionDecl *FD) : Ctx(Ctx), Facts(Facts) {
  names.closure = closureOf(FD);
}

Names Locations::namesIn(const FunctionDecl *Def, ArrayRef<Expr *> args, const std::string &self, Sharing selfSharing) {
  Names callee = names;
  callee.self = self;
  callee.selfSharing = selfSharing;
  callee.closure = closureOf(Def);
  for (unsigned i = 0; i < Def->getNumParams() && i < args.size(); ++i) {
    const ParmVarDecl *P = Def->getParamDecl(i);
    const Decl *D = P->getCanonicalDecl();
    bool isRef = P->getType()->isReferenceType(), isPtr = P->getType()->isPointerType();
    if (isRef || isPtr) callee.sharing[D] = isPtr ? pointeeSharing(args[i]) : sharing(args[i]);
    callee.varying.erase(D);
    bool changes = varies(args[i]);
    if (changes) callee.varying.insert(D);
    if (isRef) callee.alias[D] = key(args[i]);
    else if (!changes) callee.alias[D] = isPtr ? key(args[i]) : valueKey(args[i]);
  }
  return callee;
}

bool Locations::varies(const Expr *E) {
  E = E->IgnoreParenImpCasts();
  if (auto *D = dyn_cast<DeclRefExpr>(E)) {
    auto *V = dyn_cast<VarDecl>(D->getDecl());
    if (!V) return false;
    const Decl *C = V->getCanonicalDecl();
    if (Facts.mutated.count(C) || names.varying.count(C)) return true;
    return !names.alias.count(C) && !constant(E) && (V->hasGlobalStorage() || V->getType()->isReferenceType());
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

std::optional<int64_t> Locations::constant(const Expr *E) {
  Expr::EvalResult R;
  if (E->isValueDependent() || !E->getType()->isIntegralOrEnumerationType() || !E->EvaluateAsInt(R, Ctx)) return {};
  return R.Val.getInt().getExtValue();
}

std::string Locations::valueKey(const Expr *E) {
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

std::string Locations::key(const Expr *E) {
  E = E->IgnoreParenImpCasts();
  if (auto *D = dyn_cast<DeclRefExpr>(E)) {
    const Decl *d = D->getDecl()->getCanonicalDecl();
    auto it = names.alias.find(d);
    return it != names.alias.end() ? it->second : declKey(d);
  }
  if (isa<CXXThisExpr>(E)) return "&" + names.self;
  if (auto *M = dyn_cast<MemberExpr>(E)) {
    std::string b = M->isArrow() ? derefKey(M->getBase()) : key(M->getBase());
    return memberKey(b, M->getMemberDecl()->getCanonicalDecl());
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

std::string Locations::derefKey(const Expr *P) { return varies(P) ? unknown() : deref(key(P)); }

int Locations::object(const std::string &k) {
  if (k.find('?') != std::string::npos) return -1;
  return Objects.try_emplace(k, Objects.size()).first->second;
}

Sharing Locations::sharing(const Expr *E) {
  E = E->IgnoreParenImpCasts();
  if (isAtomicType(E->getType())) return Sharing::Local;
  if (auto *D = dyn_cast<DeclRefExpr>(E)) {
    auto *V = dyn_cast<VarDecl>(D->getDecl());
    if (!V) return Sharing::Local;
    const Decl *C = V->getCanonicalDecl();
    if (V->getType()->isReferenceType() && names.sharing.count(C)) return names.sharing[C];
    if (V->hasGlobalStorage()) return !V->getType().isConstQualified() && !V->getTLSKind() ? Sharing::Shared : Sharing::Local;
    if (names.closure && D->refersToEnclosingVariableOrCapture())
      for (const LambdaCapture &LC : names.closure->captures())
        if (LC.capturesVariable() && LC.getCapturedVar()->getCanonicalDecl() == C) return LC.getCaptureKind() == LCK_ByRef ? Sharing::Shared : Sharing::Local;
    return Facts.escaped.count(C) || D->refersToEnclosingVariableOrCapture() ? Sharing::Shared : Sharing::Local;
  }
  if (auto *M = dyn_cast<MemberExpr>(E)) {
    const Expr *B = M->getBase()->IgnoreParenImpCasts();
    if (isa<CXXThisExpr>(B)) return names.selfSharing;
    if (M->isArrow()) return pointeeSharing(B);
    return sharing(B);
  }
  if (auto *A = dyn_cast<ArraySubscriptExpr>(E)) {
    const Expr *B = A->getBase()->IgnoreParenImpCasts();
    if (B->getType()->isPointerType()) return pointeeSharing(B);
    return sharing(B) == Sharing::Local ? Sharing::Local : Sharing::Shared; // element of a member or global array
  }
  if (auto *U = dyn_cast<UnaryOperator>(E); U && U->getOpcode() == UO_Deref) return pointeeSharing(U->getSubExpr());
  return Sharing::Local;
}

Sharing Locations::pointeeSharing(const Expr *P) {
  P = P->IgnoreParenImpCasts();
  if (auto *U = dyn_cast<UnaryOperator>(P); U && U->getOpcode() == UO_AddrOf) return sharing(U->getSubExpr());
  if (auto *D = dyn_cast<DeclRefExpr>(P)) {
    auto it = names.sharing.find(D->getDecl()->getCanonicalDecl());
    if (it != names.sharing.end() && D->getType()->isPointerType()) return it->second;
  }
  return Sharing::Shared;
}
