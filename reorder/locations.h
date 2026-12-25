// Which object an expression denotes, and whether other threads may access it.
#pragma once
#include "scan.h"

#include "clang/AST/ASTContext.h"

#include <optional>
#include <string>

// Whether other threads may access an object.
enum class Sharing {
  Local,  // no. Also atomics: their operations are collected separately
  Member, // a member of *this: reported only with --all-plain
  Shared, // maybe: a global, an array element, or reached through a pointer
};

// A std::atomic type, or a pointer or reference to one.
bool isAtomicType(clang::QualType T);

// What names mean in one function. An inlined function starts with its
// caller's names: a lambda body uses them.
struct Names {
  std::string self = "this";                         // key of *this
  Sharing selfSharing = Sharing::Member;             // of its members
  const clang::CXXRecordDecl *closure = nullptr;     // its lambda
  std::map<const clang::Decl *, std::string> alias;  // references and parameters -> key
  std::set<const clang::Decl *> varying;             // variables that vary between evaluations (see varies)
  std::map<const clang::Decl *, Sharing> sharing;    // parameters: of the object referred or pointed to
  // The functions whose variables have a value here -> the number of the call.
  std::map<const clang::DeclContext *, int> calls;
  // Lambdas created so far -> *this there, and the sharing of its members.
  std::map<const clang::CXXRecordDecl *, std::pair<std::string, Sharing>> closures;
};

// Identifies objects by keys. Equal keys mean the same object. A key is built
// from these parts:
//   D<decl>#<call>  a variable, in that call of its function
//   <key>.<decl>  its member    <key>[<value>]  its element
//   this      the object of the function analysed
//   &<key>    a pointer to it   *<key>        what the pointer <key> points to
//   ?<n>      not known: matches nothing
class Locations {
  clang::ASTContext &Ctx;
  const BodyFacts &Facts;
  int UnknownCount = 0, CallCount = 0;
  const clang::CXXRecordDecl *RootClosure; // the lambda analysed, null if it is not one
  std::map<std::string, int> Objects; // key -> number

  std::optional<int64_t> constant(const clang::Expr *E);
  // Identity of the value of an integer expression: its digits if it is known.
  std::string valueKey(const clang::Expr *E);

public:
  Names names; // in the function whose body is being read

  Locations(clang::ASTContext &Ctx, const BodyFacts &Facts, const clang::FunctionDecl *FD);
  // The names in Def when it is called with args on the object `self`.
  Names namesIn(const clang::FunctionDecl *Def, llvm::ArrayRef<clang::Expr *> args, const std::string &self, Sharing selfSharing);

  std::string unknown() { return "?" + std::to_string(UnknownCount++); }
  // Whether a pointer or index value may differ between two evaluations. Only
  // constants, `this`, addresses and locals that are never reassigned are stable.
  bool varies(const clang::Expr *E);
  std::string variableKey(const clang::ValueDecl *V);
  static std::string memberKey(const std::string &object, const clang::Decl *member);
  // The object that an lvalue denotes. For a pointer, the pointer's value.
  std::string key(const clang::Expr *E);
  // What pointer P points to.
  std::string derefKey(const clang::Expr *P);
  // The number of the object with this key, or -1 if it is not known.
  int object(const std::string &key);

  Sharing sharing(const clang::VarDecl *Local) const { return Facts.escaped.count(Local) ? Sharing::Shared : Sharing::Local; }
  Sharing sharing(const clang::Expr *Lvalue);
  // Of what pointer P points to.
  Sharing pointeeSharing(const clang::Expr *P);
};
