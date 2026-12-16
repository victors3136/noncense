#!/usr/bin/env bash
# Builds every target whose sources exist into build/<mode>/.
#
# Usage: scripts/build.sh [release|debug] [target...]
#   targets: test_sha1 pow_seq pow_mt pow_cuda (default: all available)
# Env overrides: CC, CXX, NVCC, CUDA_ARCH (default "native"),
#                EXTRA_CFLAGS, EXTRA_NVCCFLAGS

set -euo pipefail

# inherit_errexit: a compiler failure inside $(compile ...) must abort the build.
shopt -s nullglob inherit_errexit

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="release"
if [[ $# -gt 0 && ( "$1" == "release" || "$1" == "debug" ) ]]; then
    MODE="$1"
    shift
fi
REQUESTED=("$@")

CC="${CC:-gcc}"
CXX="${CXX:-g++}"
NVCC="${NVCC:-nvcc}"
CUDA_ARCH="${CUDA_ARCH:-native}"

COMMON_FLAGS=(-Wall -Wextra -I"$ROOT/lib/sha1" -I"$ROOT/src/common")
case "$MODE" in
    release)
        # -g keeps symbols for perf; it does not change codegen.
        OPT_FLAGS=(-O3 -march=native -g -DNDEBUG)
        NVCC_OPT_FLAGS=(-O3 -lineinfo -DNDEBUG)
        ;;
    debug)
        OPT_FLAGS=(-O0 -g)
        NVCC_OPT_FLAGS=(-O0 -g -G)
        ;;
esac
read -r -a EXTRA_C <<< "${EXTRA_CFLAGS:-}"
read -r -a EXTRA_NV <<< "${EXTRA_NVCCFLAGS:-}"

CFLAGS=(-std=gnu11 "${COMMON_FLAGS[@]}" "${OPT_FLAGS[@]}" "${EXTRA_C[@]}")
CXXFLAGS=(-std=gnu++17 "${COMMON_FLAGS[@]}" "${OPT_FLAGS[@]}" "${EXTRA_C[@]}")
NVCCFLAGS=(-std=c++17 -arch="$CUDA_ARCH" -I"$ROOT/lib/sha1" -I"$ROOT/src/common"
           "${NVCC_OPT_FLAGS[@]}" -Xcompiler -Wall "${EXTRA_NV[@]}")

OUT="$ROOT/build/$MODE"
OBJ="$OUT/obj"
mkdir -p "$OBJ"

# wanted <target>: true if <target> was requested, or if no targets were named.
wanted() {
    [[ ${#REQUESTED[@]} -eq 0 ]] && return 0
    local t
    for t in "${REQUESTED[@]}"; do [[ "$t" == "$1" ]] && return 0; done
    return 1
}

# run <cmd...>: echoes the command, then executes it.
run() {
    echo "+ $*"
    "$@"
}

# compile <src> [flags...]: compiles one source with the compiler matching its
# extension and prints the object path on stdout (all other output on stderr).
compile() {
    local src="$1"; shift
    local obj="$OBJ/${src//\//_}.o"
    case "$src" in
        *.c)   run "$CC"   "${CFLAGS[@]}"    "$@" -c "$src" -o "$obj" >&2 ;;
        *.cpp) run "$CXX"  "${CXXFLAGS[@]}"  "$@" -c "$src" -o "$obj" >&2 ;;
        *.cu)  run "$NVCC" "${NVCCFLAGS[@]}" "$@" -c "$src" -o "$obj" >&2 ;;
    esac
    echo "$obj"
}

# SHA-1 and src/common are linked into every target.
HOST_OBJS=()
for src in lib/sha1/sha1.c src/common/*.c; do
    HOST_OBJS+=("$(compile "$src")")
done

# build_cpu <target> <dir> [flags...]: compiles all .c/.cpp files in <dir> and
# links them with HOST_OBJS into build/<mode>/<target>.
build_cpu() {
    local target="$1" dir="$2"; shift 2
    wanted "$target" || return 0
    local srcs=("$dir"/*.c "$dir"/*.cpp)
    if [[ ${#srcs[@]} -eq 0 ]]; then
        echo "skip $target: no sources in $dir"
        return 0
    fi
    local objs=() linker="$CC" s
    for s in "${srcs[@]}"; do
        objs+=("$(compile "$s" "$@")")
        [[ "$s" == *.cpp ]] && linker="$CXX"
    done
    run "$linker" "${OPT_FLAGS[@]}" "${objs[@]}" "${HOST_OBJS[@]}" "$@" -o "$OUT/$target"
}

# build_cuda: builds pow_cuda from src/cuda; skipped when nvcc is unavailable.
build_cuda() {
    wanted pow_cuda || return 0
    local cu=(src/cuda/*.cu)
    if [[ ${#cu[@]} -eq 0 ]]; then
        echo "skip pow_cuda: no sources in src/cuda"
        return 0
    fi
    if ! command -v "$NVCC" >/dev/null 2>&1; then
        echo "skip pow_cuda: $NVCC not found (module load cuda?)"
        return 0
    fi
    local objs=() s
    for s in src/cuda/*.cu src/cuda/*.c src/cuda/*.cpp; do
        objs+=("$(compile "$s")")
    done
    run "$NVCC" "${NVCCFLAGS[@]}" "${objs[@]}" "${HOST_OBJS[@]}" -o "$OUT/pow_cuda"
}

if wanted test_sha1 && [[ -f tests/test_sha1.c ]]; then
    run "$CC" "${CFLAGS[@]}" tests/test_sha1.c "${HOST_OBJS[@]}" -o "$OUT/test_sha1"
fi
build_cpu pow_seq src/seq
build_cpu pow_mt  src/mt -pthread
build_cuda

echo "binaries in $OUT"
