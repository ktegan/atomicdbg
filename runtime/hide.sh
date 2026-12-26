#!/bin/sh
# hide.sh LIB CXX AR NM OBJCOPY: makes the runtime's copies of the C++ library's inline functions local.
# Otherwise the linker merges them with those of the test, which are instrumented, and the runtime calls these.
set -e
lib=$1 cxx=$2 ar=$3 nm=$4 objcopy=$5
trap 'rm -f "$lib.o" "$lib.names"' EXIT
"$cxx" -r -nostdlib -Wl,--force-group-allocation -Wl,--whole-archive "$lib" -Wl,--no-whole-archive -o "$lib.o"
"$nm" --defined-only "$lib.o" | sed -nE 's/^[0-9a-f]+ [WVu] (_ZZ?(St|N[KO]?(St|9__gnu_cxx)).*)/\1/p' > "$lib.names"
"$objcopy" --localize-symbols="$lib.names" "$lib.o"
rm "$lib"
"$ar" qcs "$lib" "$lib.o"
