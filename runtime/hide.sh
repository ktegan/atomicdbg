#!/bin/sh
# hide.sh LIB CXX AR NM OBJCOPY: separates the runtime from the test that it is linked with.
# - It gets its own copies of the C++ library's inline functions. Otherwise the linker merges them with
#   those of the test, which are instrumented, and the runtime calls these.
# - It gets its own way to the heap: malloc and operator new become adbg_rt_malloc and so on, defined in alloc.cpp.
#   The adbg_x_ functions there become the malloc and free that all others call.
set -e
lib=$1 cxx=$2 ar=$3 nm=$4 objcopy=$5
trap 'rm -f "$lib.o" "$lib.local" "$lib.renamed"' EXIT
"$cxx" -r -nostdlib -Wl,--force-group-allocation -Wl,--whole-archive "$lib" -Wl,--no-whole-archive -o "$lib.o"
"$nm" --defined-only "$lib.o" | sed -nE 's/^[0-9a-f]+ [WVu] (_ZZ?(St|N[KO]?(St|9__gnu_cxx)).*)/\1/p' > "$lib.local"
{
  "$nm" "$lib.o" | sed -nE 's/^.* U (malloc|calloc|realloc|free|_Zn[wa].*|_Zd[la].*)$/\1 adbg_rt_\1/p'
  "$nm" "$lib.o" | sed -nE 's/^.* adbg_x_(.*)$/adbg_x_\1 \1/p'
} | sort -u > "$lib.renamed"
"$objcopy" --localize-symbols="$lib.local" --redefine-syms="$lib.renamed" "$lib.o"
rm "$lib"
"$ar" qcs "$lib" "$lib.o"
