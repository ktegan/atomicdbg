// What the body of a function says about its variables and statements, found
// before its operations are collected.
#pragma once
#include "clang/AST/DeclCXX.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/StmtCXX.h"

#include <map>
#include <set>
#include <vector>

// Adds up over all bodies scanned.
struct BodyFacts {
  std::vector<clang::SourceRange> racy;    // from an adbg::RacyScope to the end of its block
  std::set<const clang::Decl *> escaped;   // locals that other threads may reach
  std::set<const clang::Decl *> mutated;   // variables whose value may change after their initialization
  std::map<const clang::Stmt *, const clang::CXXTryStmt *> tries; // a statement in try blocks -> the innermost
  std::map<const clang::Expr *, const clang::VarDecl *> variables; // a constructor call -> the variable it initializes
};
void scanBody(clang::Stmt *Body, clang::SourceManager &SM, BodyFacts &Facts);

// memcpy, memmove, memset and their builtins.
bool isMemFn(llvm::StringRef Name);
