# noncense

Brute-force search for a nonce such that the SHA-1 hex checksum of a given text ends with a given hex suffix.
The project has three implementations of the same search: sequential, multithreaded, and gpu-based.

All three always report the same nonce representing the lowest matching index.

## Project layout

```
lib/
    sha1/       public-domain SHA-1 (Steve Reid), compiles for host and device
scripts/        build and run scripts
src/
    common/     nonce encoding, command-line parsing, result reporting
    seq/        sequential implementation
    mt/         multithreaded implementation
    cuda/       GPU implementation
```

## Problem statement

### Input

The following items are given as arguments when running the program:
- **Text**: a string, given with `-s <text>`.
- **Suffix**: 1 to 40 lowercase hex digits, given with `-x <suffix>`.

### Output

The smallest `i` whose `sha1(<text> || nonce(i))` hex checksum ends with `<suffix>`.
The nonce is `i` written in base 64 on 10 digits, using the alphabet `A-Z a-z 0-9 - _`.

For a uniform hash this takes about `16^k` attempts, where `k` is the length of the suffix.

## Building

```sh
scripts/build.sh
```

This builds `seq`, `mt` and `cuda` into `build/` and marks them executable.
The `cuda` target is skipped automatically when `nvcc` is not on the `PATH`.

The script reads the following variables from the environment:
- `c_compiler` (default `gcc`)
- `cuda_compiler` (default `nvcc`)
- `cuda_architecture` (default `native`)

## Running

```sh
build/seq  -s <text> -x <suffix> [-m <max>]
build/mt   -s <text> -x <suffix> [-m <max>] [-t <threads>] [-c <chunk>]
build/cuda -s <text> -x <suffix> [-m <max>] [-d <device>] [-b <blocks>] [-t <threads>] [-n <nonces>]
```

All binaries accept:
- `-s <text>`: the text the nonce is appended to
- `-x <suffix>`: the hex suffix the checksum must end with
- `-m <max>`: stop after this many nonces (default: all of them)

`mt` also accepts:
- `-t <threads>`: worker threads (default: number of CPUs)
- `-c <chunk>`: nonces claimed by a worker at a time (default: 4096)

`cuda` also accepts:
- `-d <device>`: CUDA device index (default: 0)
- `-b <blocks>`: blocks per launch (default: enough to fill the GPU)
- `-t <threads>`: threads per block (default: 256)
- `-n <nonces>`: nonces per thread per launch (default: 256)

Exit codes: `0` = found, `1` = not found, `2` = usage or runtime error.

[scripts/run.sh](scripts/run.sh) runs every binary that has been built on the same input, so their `nonce`/`sha1` lines and `rate` can be compared.

## How each version works

### `seq`: sequential

For `i = 0, 1, 2, …`: hash `text || nonce(i)` and check whether the checksum ends with the suffix.
The first match is the answer.
The work that is the same for every nonce is done only once:
- The full 64-byte blocks of the text are hashed once, so each nonce only hashes the last one or two blocks.
- Nonces are handled in groups of 64 that differ only in the last character, so the rest of the nonce is encoded once per group.
- The suffix is compared against the raw checksum words with a bit mask, so nothing is converted to hex.

### `mt`: multithreaded

Each worker does the same work per nonce as `seq`.
Workers claim chunks of consecutive indices (4096 by default) from a shared counter.
A worker that finds a match stores its index in `best_index` with an atomic minimum.
Workers stop once the next chunk would start past `best_index`, so every index below the match is still checked and the lowest match wins.

### `cuda`: GPU

Each thread does the same work per nonce as `seq`, with the SHA-1 computation kept in registers.
The host launches batches of consecutive indices in order and stops after the first batch that contains a match.
A thread that finds a match stores its index with `atomicMin`, so the lowest match wins.
The host re-hashes the match with the regular `sha1()` to double-check the GPU result.
