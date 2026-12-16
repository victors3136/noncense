#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <cuda_runtime.h>

#include "../../lib/sha1/sha1.c"
#include "../common/handler.h"
#include "../common/nonce.h"

#define DEFAULT_THREADS_PER_BLOCK 256
#define DEFAULT_NONCES_PER_THREAD 256
#define NO_MATCH ((unsigned long long)UINT64_MAX)
#define TAIL_WORDS (2 * SHA1_BLOCK_BYTES / 4)

#define CUDA_CHECK(call)                                                       \
  do {                                                                         \
    cudaError_t err = (call);                                                  \
    if (err != cudaSuccess) {                                                  \
      fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #call,            \
              cudaGetErrorString(err));                                        \
      exit(EXIT_USAGE);                                                        \
    }                                                                          \
  } while (0)

static_assert(NONCE_LENGTH == 10,
              "the kernel packs nonces into two 64-bit words");

typedef struct {
  int device;
  unsigned int blocks;
  unsigned int threads_per_block;
  unsigned int nonces_per_thread;
} launch_config;

typedef struct {
  unsigned int midstate[SHA1_STATE_WORDS];
  unsigned int tail[TAIL_WORDS];
  unsigned int mask[SHA1_STATE_WORDS];
  unsigned int target[SHA1_STATE_WORDS];
  unsigned int nonce_word;
  unsigned int nonce_shift;
  unsigned int last_word;
  unsigned int last_shift;
} search_params;

typedef void (*kernel_fn)(search_params, uint64_t, uint64_t,
                          unsigned long long *);

__constant__ char c_alphabet[64];

static __device__ __forceinline__ unsigned int rotl(unsigned int x, int n) {
  return __funnelshift_l(x, x, n);
}

static __device__ __forceinline__ void
sha1_compress(unsigned int state[5], const unsigned int in[16]) {
  unsigned int w[16];
#pragma unroll
  for (int i = 0; i < 16; i++) {
    w[i] = in[i];
  }

  unsigned int a = state[0], b = state[1], c = state[2], d = state[3],
               e = state[4];
#pragma unroll
  for (int i = 0; i < 80; i++) {
    if (i >= 16) {
      w[i & 15] = rotl(w[(i + 13) & 15] ^ w[(i + 8) & 15] ^
                           w[(i + 2) & 15] ^ w[i & 15],
                       1);
    }
    unsigned int f, k;
    if (i < 20) {
      f = (b & (c ^ d)) ^ d;
      k = 0x5A827999;
    } else if (i < 40) {
      f = b ^ c ^ d;
      k = 0x6ED9EBA1;
    } else if (i < 60) {
      f = (b & c) | (d & (b | c));
      k = 0x8F1BBCDC;
    } else {
      f = b ^ c ^ d;
      k = 0xCA62C1D6;
    }
    const unsigned int t = rotl(a, 5) + f + e + k + w[i & 15];
    e = d;
    d = c;
    c = rotl(b, 30);
    b = a;
    a = t;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
}

/*
 * Each thread takes groups of 64 consecutive indices, which share their first
 * 9 nonce characters, so only the last character changes per nonce.
 */
template <int BLOCKS>
__global__ void search_kernel(const search_params params, uint64_t base,
                              uint64_t count, unsigned long long *best) {
  constexpr int WORDS = 16 * BLOCKS;
  const uint64_t end = base + count;
  const uint64_t last_group = (end - 1) >> 6;
  const uint64_t stride = (uint64_t)gridDim.x * blockDim.x;

  for (uint64_t group =
           (base >> 6) + (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
       group <= last_group; group += stride) {
    const uint64_t start = group << 6;
    const unsigned int lo = start < base ? (unsigned int)(base - start) : 0;
    const unsigned int hi = end - start < 64 ? (unsigned int)(end - start) : 64;

    uint64_t prefix_hi = 0;
#pragma unroll
    for (int pos = 0; pos < 8; pos++) {
      prefix_hi |=
          (uint64_t)(unsigned char)c_alphabet[(group >> (6 * (8 - pos))) & 0b00111111]
          << (56 - 8 * pos);
    }
    const uint64_t prefix_lo = (uint64_t)(unsigned char)c_alphabet[group & 0b00111111]
                               << 56;

    /* << (63 - s) << 1 instead of << (64 - s), which is undefined for s = 0. */
    const unsigned int s = params.nonce_shift;
    const uint64_t n01 = prefix_hi >> s;
    const uint64_t n23 = (prefix_lo >> s) | ((prefix_hi << (63 - s)) << 1);
    const unsigned int n[4] = {(unsigned int)(n01 >> 32), (unsigned int)n01,
                               (unsigned int)(n23 >> 32), (unsigned int)n23};

    unsigned int group_words[WORDS];
#pragma unroll
    for (int i = 0; i < WORDS; i++) {
      const unsigned int rel = (unsigned int)i - params.nonce_word;
      group_words[i] = params.tail[i] | (rel == 0 ? n[0] : 0) |
                       (rel == 1 ? n[1] : 0) | (rel == 2 ? n[2] : 0) |
                       (rel == 3 ? n[3] : 0);
    }

    for (unsigned int c = lo; c < hi; c++) {
      const unsigned int last = (unsigned int)(unsigned char)c_alphabet[c]
                                << params.last_shift;
      unsigned int words[WORDS];
#pragma unroll
      for (int i = 0; i < WORDS; i++) {
        words[i] = group_words[i] |
                   ((unsigned int)i == params.last_word ? last : 0);
      }

      unsigned int state[5] = {params.midstate[0], params.midstate[1],
                               params.midstate[2], params.midstate[3],
                               params.midstate[4]};
      sha1_compress(state, words);
      if (BLOCKS == 2) {
        sha1_compress(state, words + 16);
      }

      unsigned int diff = 0;
#pragma unroll
      for (int i = 0; i < 5; i++) {
        diff |= (state[i] ^ params.target[i]) & params.mask[i];
      }
      if (diff == 0) {
        atomicMin(best, (unsigned long long)(start + c));
        return;
      }
    }
  }
}

/* The nonce, 0x80 and the 8-byte length must fit after the last full block. */
static int tail_blocks(unsigned int input_len) {
  const unsigned int needed =
      input_len % SHA1_BLOCK_BYTES + NONCE_LENGTH + 1 + 8;
  return needed <= SHA1_BLOCK_BYTES ? 1 : 2;
}

static kernel_fn kernel_for(unsigned int input_len) {
  return tail_blocks(input_len) == 1 ? &search_kernel<1> : &search_kernel<2>;
}

static void prepare_params(const char *input, unsigned int input_len,
                           const search_options *opts, search_params *params) {
  memset(params, 0, sizeof(*params));

  sha1_context ctx;
  sha1_init(&ctx);
  const unsigned int full_blocks = input_len / SHA1_BLOCK_BYTES;
  for (unsigned int i = 0; i < full_blocks; i++) {
    sha1_transform(ctx.state, input + i * SHA1_BLOCK_BYTES);
  }
  memcpy(params->midstate, ctx.state, sizeof(params->midstate));

  const unsigned int rest = input_len % SHA1_BLOCK_BYTES;
  const int blocks = tail_blocks(input_len);
  unsigned char tail[2 * SHA1_BLOCK_BYTES] = {0};
  memcpy(tail, input + full_blocks * SHA1_BLOCK_BYTES, rest);
  tail[rest + NONCE_LENGTH] = 0x80;
  const uint64_t bits = ((uint64_t)input_len + NONCE_LENGTH) * 8;
  for (int i = 0; i < 8; i++) {
    tail[blocks * SHA1_BLOCK_BYTES - 1 - i] = (unsigned char)(bits >> (8 * i));
  }
  for (int i = 0; i < TAIL_WORDS; i++) {
    params->tail[i] = ((unsigned int)tail[4 * i] << 24) |
                      ((unsigned int)tail[4 * i + 1] << 16) |
                      ((unsigned int)tail[4 * i + 2] << 8) |
                      (unsigned int)tail[4 * i + 3];
  }

  params->nonce_word = rest / 4;
  params->nonce_shift = 8 * (rest % 4);
  params->last_word = (rest + NONCE_LENGTH - 1) / 4;
  params->last_shift = 24 - 8 * ((rest + NONCE_LENGTH - 1) % 4);

  /* Suffix digit j is nibble k-1-j counted from the end of the checksum. */
  const unsigned int k = opts->suffix_len;
  for (unsigned int j = 0; j < k; j++) {
    const char digit = opts->suffix[j];
    const unsigned int value = digit <= '9' ? (unsigned int)(digit - '0')
                                            : (unsigned int)(digit - 'a' + 10);
    const unsigned int nibble = k - 1 - j;
    const unsigned int shift = 4 * (nibble % 8);
    params->mask[4 - nibble / 8] |= 0xFu << shift;
    params->target[4 - nibble / 8] |= value << shift;
  }
}

static void setup_device(launch_config *cfg, kernel_fn kernel) {
  CUDA_CHECK(cudaSetDevice(cfg->device));
  /* Creates the context now, so it is not counted in the search time. */
  CUDA_CHECK(cudaFree(0));

  cudaDeviceProp prop;
  CUDA_CHECK(cudaGetDeviceProperties(&prop, cfg->device));

  int blocks_per_sm = 0;
  CUDA_CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(
      &blocks_per_sm, kernel, (int)cfg->threads_per_block, 0));
  if (blocks_per_sm == 0) {
    fprintf(stderr, "kernel cannot run with %u threads per block\n",
            cfg->threads_per_block);
    exit(EXIT_USAGE);
  }
  if (cfg->blocks == 0) {
    cfg->blocks = (unsigned int)(prop.multiProcessorCount * blocks_per_sm);
  }

  printf("gpu     : %s (sm_%d%d, %d SMs, %d resident blocks/SM)\n", prop.name,
         prop.major, prop.minor, prop.multiProcessorCount, blocks_per_sm);
  printf("launch  : %u blocks x %u threads x %u nonces = %llu per batch\n",
         cfg->blocks, cfg->threads_per_block, cfg->nonces_per_thread,
         (unsigned long long)cfg->blocks * cfg->threads_per_block *
             cfg->nonces_per_thread);
}

static int search(char *message, unsigned int input_len,
                  const search_options *opts, const launch_config *cfg,
                  kernel_fn kernel, search_result *result) {
  const unsigned int suffix_len = opts->suffix_len;
  memset(result, 0, sizeof(*result));

  unsigned long long *d_best;
  unsigned long long best = NO_MATCH;
  CUDA_CHECK(cudaMalloc(&d_best, sizeof(best)));
  CUDA_CHECK(cudaMemcpy(d_best, &best, sizeof(best), cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpyToSymbol(c_alphabet, NONCE_ALPHABET, 64));

  const uint64_t batch = (uint64_t)cfg->blocks * cfg->threads_per_block *
                         cfg->nonces_per_thread;
  double start = nonce_time_now();

  search_params params;
  prepare_params(message, input_len, opts, &params);

  for (uint64_t base = 0; base < opts->max_attempts && best == NO_MATCH;
       base += batch) {
    uint64_t count = opts->max_attempts - base;
    if (count > batch) {
      count = batch;
    }

    kernel<<<cfg->blocks, cfg->threads_per_block>>>(params, base, count,
                                                    d_best);
    CUDA_CHECK(cudaGetLastError());
    /* Blocking copy, so it also waits for the kernel. */
    CUDA_CHECK(
        cudaMemcpy(&best, d_best, sizeof(best), cudaMemcpyDeviceToHost));
    result->attempts += count;
  }

  result->seconds_ellapsed = nonce_time_now() - start;
  CUDA_CHECK(cudaFree(d_best));

  if (best == NO_MATCH) {
    return 0;
  }

  /* Re-hash the match on the host to catch any GPU mismatch. */
  char checksum[CHECKSUM_BYTE_LENGTH];
  nonce_encode(best, message + input_len);
  sha1(checksum, message, input_len + NONCE_LENGTH);
  checksum_to_hex(checksum, result->checksum_hex);
  if (memcmp(result->checksum_hex + CHECKSUM_HEX_LENGTH - suffix_len,
             opts->suffix, suffix_len) != 0) {
    fprintf(stderr, "GPU reported nonce index %llu, but its checksum %s "
                    "does not end in %s\n",
            best, result->checksum_hex, opts->suffix);
    return -1;
  }
  memcpy(result->nonce, message + input_len, NONCE_LENGTH);
  result->found = 1;
  return 0;
}

/* Parses an integer in [min, max] into *out. Returns 0 or -1. */
static int parse_range(const char *arg, char flag, unsigned long long min,
                       unsigned long long max, unsigned int *out) {
  char *end;
  unsigned long long value = strtoull(arg, &end, 0);
  if (*arg == '\0' || *end != '\0' || value < min || value > max) {
    fprintf(stderr, "invalid -%c value: %s (%llu..%llu)\n", flag, arg, min,
            max);
    return -1;
  }
  *out = (unsigned int)value;
  return 0;
}

int main(int argc, char **argv) {
  static const char extra_synopsis[] =
      " [-d DEVICE] [-b BLOCKS] [-t THREADS] [-n NONCES]";
  static const char extra_help[] =
      "  -d N       CUDA device index (default: 0)\n"
      "  -b N       blocks per launch (default: fill every SM)\n"
      "  -t N       threads per block (default: 256)\n"
      "  -n N       nonces per thread per launch (default: 256)\n";

  search_options opts;
  search_options_init(&opts);
  launch_config cfg = {0, 0, DEFAULT_THREADS_PER_BLOCK,
                       DEFAULT_NONCES_PER_THREAD};
  unsigned int device = 0;

  int opt;
  while ((opt = getopt(argc, argv, SEARCH_OPTSTRING "d:b:t:n:h")) != -1) {
    int handled = search_parse_option(opt, optarg, &opts);
    if (handled < 0) {
      return EXIT_USAGE;
    }
    if (handled) {
      continue;
    }

    int invalid;
    switch (opt) {
    case 'd':
      invalid = parse_range(optarg, 'd', 0, 1023, &device);
      break;
    case 'b':
      invalid = parse_range(optarg, 'b', 1, 1u << 30, &cfg.blocks);
      break;
    case 't':
      invalid = parse_range(optarg, 't', 1, 1024, &cfg.threads_per_block);
      break;
    case 'n':
      invalid = parse_range(optarg, 'n', 1, 1u << 20, &cfg.nonces_per_thread);
      break;
    default:
      search_print_usage(argv[0], extra_synopsis, extra_help);
      return EXIT_USAGE;
    }
    if (invalid) {
      return EXIT_USAGE;
    }
  }

  if (search_validate_options(&opts) != 0) {
    return EXIT_USAGE;
  }
  cfg.device = (int)device;

  unsigned int input_len;
  char *message = search_load_message(&opts, &input_len);
  if (!message) {
    return EXIT_USAGE;
  }

  search_print_header(input_len, &opts);
  const kernel_fn kernel = kernel_for(input_len);
  double init_start = nonce_time_now();
  setup_device(&cfg, kernel);
  printf("init    : %.3f s\n", nonce_time_now() - init_start);

  search_result result;
  int failed = search(message, input_len, &opts, &cfg, kernel, &result);
  free(message);
  if (failed) {
    return EXIT_USAGE;
  }

  search_print_result(&result);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
