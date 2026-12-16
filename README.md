# noncense

Brute-force search for a nonce such that the SHA-1 hex digest of a given text ends with a given hex suffix.
The project has three implementations of the same search: sequential, multithreaded, and gpu-based.

All three always report the same nonce representing the lowest matching index.

## Project layout

```
lib                   external dependencies 
    /sha1           public-domain SHA-1 (Steve Reid), compiles for host and device

scripts              helpful scripts for the project

src                   project source code
    /common     nonce encoding, clarg parsing
    /seq              sequential implementation
    /mt               multithreaded implementation
    /cuda            gpu implementation
```
## Problem statement

### Input

The following items are given as arguments when running the program:
- **Text** : a string, given with `-s <text>`.
- **Suffix** : 1 to 40 lowercase hex digits.

### Output

the smallest `i` whose `sha1(<text> || nonce(i))` hex checksum ends with `<suffix>`. The nonce is `i`'s base-64 representation on 10 digits.

For a uniform hash this takes about `16^k` attempts.

## Building

```sh
scripts/build.sh
```

This builds `seq`, `mt` and `cuda` into `build/` and marks them executable. The `cuda` target is skipped automatically when `nvcc` is not on the `PATH`.

The script reads the following variables from the environment: 
- `c_compiler` (default `gcc`)
- `cuda_compiler` (default `nvcc`)
- `cuda_architecture` (default `native`).

## Running

```sh
build/seq  -s <text> -x <suffix>
build/mt   -s <text> -x <suffix> [-t <threads>] [-c <chunk>]
build/cuda -s <text> -x <suffix> [-d <device>] [-b <blocks>] [-t <threads>] [-n <nonces>]
```

Once built, all the binaries can be invoked with the following arguments:

- `-s <text>`
- `-x <suffix>`
- `-m N` max number of nonces to check before stopping. If unspecified, defaults to all of them

Exit codes: `0` = found, `1` = not found, `2` = usage or runtime error.

[scripts/run.sh](scripts/run.sh) runs every binary that has been built on the same input, so their `nonce`/`sha1` lines and `rate` can be compared.

## How each version works

### `seq`: baseline

For `i = 0, 1, 2, …`: encode the nonce, hash the whole of `text || nonce(i)`, convert the digest to hex and compare the last characters with the suffix.
The first match is the answer.

### `mt`: multi-threaded

Each worker does exactly the same work per nonce as `seq`.
Each worker thread gets to claim a chunk of fixed size (`0x1000` by default).
An atomic variable `best_index` is set to communicate when one of the workers found a match.
If a worker thread's work is complete and it wants to claim a new chunk but that chunk starts at an index larger than `best_index` the worker stops.

### `cuda`: GPU

The host launches batches of consecutive indices in order and stops after the first batch that contains a match.
A matching thread records its index with `atomicMin`, so the lowest match wins.
Unlike the other two versions, the kernel skips the work that is the same for every nonce:
- The host hashes the full 64-byte blocks of the text once, so the GPU only hashes the last one or two blocks.
- Each thread handles 64 consecutive indices, which differ only in the last nonce character.
- The suffix is compared against the raw checksum words with a bit mask, so nothing is converted to hex.

The host re-hashes the match with the regular `sha1()` to double-check the GPU result.
