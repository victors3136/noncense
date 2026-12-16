#!/usr/bin/env bash

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

c_compiler="${c_compiler:-gcc}"
cuda_compiler="${cuda_compiler:-nvcc}"
cuda_architecture="${cuda_architecture:-native}"

output_dir=build
objects_dir="$output_dir/obj"
includes=(-Ilib/sha1 -Isrc/common)

compile_flags=(-std=gnu11 -Wall -Wextra -O3 -march=native -g -DNDEBUG "${includes[@]}")

run() {
    echo "+ $*"
    "$@"
}

mkdir -p "$objects_dir"

common_objects=()
for src in src/common/*.c; do
    obj="$objects_dir/$(basename "$src" .c).o"
    run "$c_compiler" "${compile_flags[@]}" -c "$src" -o "$obj"
    common_objects+=("$obj")
done

run "$c_compiler" "${compile_flags[@]}" src/seq/seq.c lib/sha1/sha1.c "${common_objects[@]}" -o "$output_dir/seq"
run "$c_compiler" "${compile_flags[@]}" -pthread src/mt/mt.c lib/sha1/sha1.c "${common_objects[@]}" -o "$output_dir/mt"

if command -v "$cuda_compiler" >/dev/null 2>&1; then
    run "$cuda_compiler" -std=c++17 -arch="$cuda_architecture" -O3 -lineinfo -DNDEBUG -Xcompiler -Wall,-Wextra \
        "${includes[@]}" src/cuda/cuda.cu "${common_objects[@]}" -o "$output_dir/cuda"
else
    echo "skip cuda: $cuda_compiler not found (module load cuda?)"
fi

chmod +x "$output_dir"/seq "$output_dir"/mt
if [[ -f "$output_dir/cuda" ]]; then
    chmod +x "$output_dir/cuda"
fi
echo "binaries in $output_dir"
