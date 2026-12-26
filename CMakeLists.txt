cmake_minimum_required(VERSION 3.20)
project(atomicdbg CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(LLVM 21.1 REQUIRED CONFIG HINTS /usr/lib/llvm-21/lib/cmake/llvm)
message(STATUS "LLVM ${LLVM_PACKAGE_VERSION} at ${LLVM_DIR}")

# Instrumentation pass, loaded into clang with -fpass-plugin.
add_library(AtomicDbgPass MODULE
  pass/AtomicDbgPass.cpp pass/External.cpp pass/Instrumenter.cpp pass/PointsTo.cpp pass/PromiseAnalysis.cpp pass/Sharing.cpp
  pass/SourceNames.cpp pass/VectorAccess.cpp)
target_include_directories(AtomicDbgPass SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(AtomicDbgPass PRIVATE ${LLVM_DEFINITIONS})
target_compile_options(AtomicDbgPass PRIVATE -fno-rtti -Wall -Wextra -Wno-unused-parameter)

# Runtime linked into instrumented test binaries.
add_library(adbg_rt STATIC
  runtime/access.cpp runtime/alloc.cpp runtime/analysis.cpp runtime/atomics.cpp runtime/c11.cpp runtime/certify.cpp runtime/checkpoint.cpp
  runtime/choice.cpp runtime/commute.cpp runtime/entry.cpp runtime/execution.cpp runtime/explore.cpp runtime/futex.cpp runtime/graph.cpp
  runtime/hb.cpp runtime/heap.cpp runtime/main.cpp
  runtime/memory.cpp runtime/offers.cpp runtime/options.cpp runtime/order.cpp runtime/pages.cpp runtime/parallel.cpp runtime/promise.cpp
  runtime/raw.cpp runtime/report.cpp runtime/run.cpp runtime/sched.cpp runtime/search.cpp runtime/snapshot.cpp
  runtime/switch.cpp runtime/symbols.cpp runtime/sync.cpp runtime/tables.cpp
  runtime/threads.cpp runtime/time.cpp runtime/work.cpp)
target_include_directories(adbg_rt PRIVATE include)
target_compile_options(adbg_rt PRIVATE -Wall -Wextra -Wno-unused-parameter)
# No code of libstdc++.so for strings, as it would use the test's heap.
target_compile_definitions(adbg_rt PRIVATE _GLIBCXX_EXTERN_TEMPLATE=0)
add_custom_command(TARGET adbg_rt POST_BUILD VERBATIM
  COMMAND ${CMAKE_SOURCE_DIR}/runtime/hide.sh $<TARGET_FILE:adbg_rt> ${CMAKE_CXX_COMPILER} ${CMAKE_AR} ${CMAKE_NM} ${CMAKE_OBJCOPY})

# Static reorder analyzer (clang tool).
add_executable(adbg-reorder reorder/main.cpp reorder/collect.cpp reorder/collector.cpp reorder/locations.cpp reorder/order.cpp
  reorder/print.cpp reorder/scan.cpp)
target_include_directories(adbg-reorder SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(adbg-reorder PRIVATE ${LLVM_DEFINITIONS})
target_compile_options(adbg-reorder PRIVATE -fno-rtti -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(adbg-reorder PRIVATE ${LLVM_LIBRARY_DIR}/libclang-cpp.so.21.1 LLVM)
