// What the body of a function says about its variables and statements, found
// before its operations are collected.
#pragma once
#include "clang/AST/ASTContext.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/StmtCXX.h"

#include <map>
#include <set>
#include <vector>

// Where a statement is in its function. The ints are entries of
// BodyFacts::scopes and BodyFacts::operands, -1 if there is none.
struct Context {
  const clang::CXXTryStmt *tryBlock = nullptr; // the innermost around it
  int scope = -1;                              // the last variable declared before it that is destroyed after it
  int operand = -1;                            // the innermost operand around it whose order is left open
};

// Adds up over all bodies scanned.
struct BodyFacts {
  struct Scope { const clang::VarDecl *var; int outer; };
  struct Operand { const clang::Stmt *expr; int index, outer; };
  std::vector<clang::SourceRange> racy;    // from an adbg::RacyScope to the end of its block
  std::set<const clang::Decl *> escaped;   // locals that other threads may reach
  std::set<const clang::Decl *> mutated;   // variables whose value may change after their initialization
  std::vector<Scope> scopes;
  std::vector<Operand> operands;
  std::map<const clang::Stmt *, Context> contexts;
  std::map<const clang::Expr *, const clang::VarDecl *> variables; // a constructor call -> the variable it initializes
};
void scanBody(clang::Stmt *Body, clang::ASTContext &Ctx, BodyFacts &Facts);
// Finds only what the body mutates.
void scanMutations(clang::Stmt *Body, BodyFacts &Facts);

// memcpy, memmove, memset and their builtins.
bool isMemFn(llvm::StringRef Name);
