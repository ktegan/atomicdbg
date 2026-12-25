// Collects the operations of one function, and its flow graph.
#pragma once
#include "collect.h"

#include "clang/AST/ASTContext.h"

// Fills F.ops, F.nodeOp and F.succ from FD, whose body is Body. Adds the
// places where FD itself gives operations their orders to Sites.
void collectFunction(clang::ASTContext &Ctx, const clang::FunctionDecl *FD, clang::Stmt *Body, const CollectOptions &Opt, Func &F,
                     std::vector<Site> &Sites);
