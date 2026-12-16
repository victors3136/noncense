/*
 * CUDA nonce search.
 *
 * A straight port of the sequential baseline: every GPU thread does the same
 * per-nonce work (encode, init/update(B)/update(n)/final, hex, compare) for
 * the nonce indices it is assigned. The host launches fixed-size batches of
 * consecutive indices in order; a matching thread records its index with
 * atomicMin, and the host stops after the first batch with a match. The
 * reported nonce is therefore the lowest matching index, the same one the
 * CPU versions find.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <cuda_runtime.h>

#include "../common/nonce.h"
#include "../common/search.h"
#include "../../lib/sha1/sha1.c"

#define NO_MATCH ((unsigned long long)UINT64_MAX)

#define DEFAULT_THREADS_PER_BLOCK 256
#define DEFAULT_NONCES_PER_THREAD 256

/* Aborts with a message naming the failing CUDA call. */
#define CUDA_CHECK(call)                                                       \
  do {                                                                         \
    cudaError_t err_ = (call);                                                 \
    if (err_ != cudaSuccess) {                                                 \
      fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #call,            \
              cudaGetErrorString(err_));                                       \
      exit(EXIT_USAGE);                                                        \
    }                                                                          \
  } while (0)

/* Kernel launch geometry. */
typedef struct {
  int device;
  unsigned blocks;            /* 0 = fill the GPU (SMs x resident blocks/SM) */
  unsigned threads_per_block;
  unsigned nonces_per_thread; /* per batch; batch = blocks x threads x this */
} launch_config;

__constant__ char c_alphabet[64];
__constant__ char c_suffix[DIGEST_HEX_CHARS];

/* Device copy of nonce_encode(); must produce the same bytes. */
static __device__ void device_nonce_encode(uint64_t index,
                                           uint8_t out[NONCE_LENGTH]) {
  for (int pos = NONCE_LENGTH - 1; pos >= 0; pos--) {
    out[pos] = (uint8_t)c_alphabet[index & 63];
    index >>= 6;
  }
}

/* Device copy of digest_to_hex(), without the NUL terminator. */
static __device__ void device_digest_to_hex(const uint8_t digest[DIGEST_BYTES],
                                            char out[DIGEST_HEX_CHARS]) {
  const char hex[] = "0123456789abcdef";
  for (int i = 0; i < DIGEST_BYTES; i++) {
    out[2 * i] = hex[digest[i] >> 4];
    out[2 * i + 1] = hex[digest[i] & 0xf];
  }
}

/*
 * Tests nonce indices base .. base+count-1 with a grid-stride loop and lowers
 * *best to the smallest matching index.
 */
__global__ void search_kernel(const uint8_t *__restrict__ input,
                              uint32_t input_len, uint64_t base,
                              uint64_t count, uint32_t suffix_len,
                              unsigned long long *best) {
  const uint64_t stride = (uint64_t)gridDim.x * blockDim.x;

  for (uint64_t offset = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
       offset < count; offset += stride) {
    const uint64_t index = base + offset;

    uint8_t nonce[NONCE_LENGTH];
    device_nonce_encode(index, nonce);

    sha1_context ctx;
    uint8_t digest[DIGEST_BYTES];
    sha1_init(&ctx);
    sha1_update(&ctx, input, input_len);
    sha1_update(&ctx, nonce, NONCE_LENGTH);
    sha1_final(digest, &ctx);

    char hex[DIGEST_HEX_CHARS];
    device_digest_to_hex(digest, hex);

    bool match = true;
    for (uint32_t j = 0; j < suffix_len; j++) {
      if (hex[DIGEST_HEX_CHARS - suffix_len + j] != c_suffix[j]) {
        match = false;
        break;
      }
    }
    if (match) {
      atomicMin(best, (unsigned long long)index);
      break; /* this thread's later offsets are all larger */
    }
  }
}

/*
 * Selects the device, creates the context and resolves blocks == 0 to one
 * full wave of resident blocks. Prints the device and launch geometry.
 */
static void setup_device(launch_config *cfg) {
  CUDA_CHECK(cudaSetDevice(cfg->device));
  CUDA_CHECK(cudaFree(0)); /* force context creation outside the timed search */

  cudaDeviceProp prop;
  CUDA_CHECK(cudaGetDeviceProperties(&prop, cfg->device));

  int blocks_per_sm = 0;
  CUDA_CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(
      &blocks_per_sm, search_kernel, (int)cfg->threads_per_block, 0));
  if (blocks_per_sm == 0) {
    fprintf(stderr, "kernel cannot run with %u threads per block\n",
            cfg->threads_per_block);
    exit(EXIT_USAGE);
  }
  if (cfg->blocks == 0)
    cfg->blocks = (unsigned)(prop.multiProcessorCount * blocks_per_sm);

  printf("gpu     : %s (sm_%d%d, %d SMs, %d resident blocks/SM)\n", prop.name,
         prop.major, prop.minor, prop.multiProcessorCount, blocks_per_sm);
  printf("launch  : %u blocks x %u threads x %u nonces = %llu per batch\n",
         cfg->blocks, cfg->threads_per_block, cfg->nonces_per_thread,
         (unsigned long long)cfg->blocks * cfg->threads_per_block *
             cfg->nonces_per_thread);
}

/*
 * Searches nonce indices 0 .. max_attempts-1 on the GPU in batches and
 * verifies any match on the host. `message` is B followed by NONCE_LENGTH
 * spare bytes. Returns 0, or -1 if the host disagrees with the GPU.
 */
static int search(uint8_t *message, size_t input_len,
                  const search_options *opts, const launch_config *cfg,
                  search_result *result) {
  const size_t k = opts->suffix_len;
  memset(result, 0, sizeof(*result));

  uint8_t *d_input;
  unsigned long long *d_best;
  unsigned long long best = NO_MATCH;
  CUDA_CHECK(cudaMalloc(&d_input, input_len > 0 ? input_len : 1));
  CUDA_CHECK(cudaMalloc(&d_best, sizeof(best)));
  CUDA_CHECK(cudaMemcpy(d_input, message, input_len, cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpy(d_best, &best, sizeof(best), cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpyToSymbol(c_alphabet, NONCE_ALPHABET, 64));
  CUDA_CHECK(cudaMemcpyToSymbol(c_suffix, opts->suffix, k));

  const uint64_t batch = (uint64_t)cfg->blocks * cfg->threads_per_block *
                         cfg->nonces_per_thread;
  double start = nonce_time_now();

  for (uint64_t base = 0; base < opts->max_attempts && best == NO_MATCH;
       base += batch) {
    uint64_t count = opts->max_attempts - base;
    if (count > batch)
      count = batch;

    search_kernel<<<cfg->blocks, cfg->threads_per_block>>>(
        d_input, (uint32_t)input_len, base, count, (uint32_t)k, d_best);
    CUDA_CHECK(cudaGetLastError());
    /* Blocking copy: also waits for the kernel to finish. */
    CUDA_CHECK(
        cudaMemcpy(&best, d_best, sizeof(best), cudaMemcpyDeviceToHost));
    result->attempts += count;
  }

  result->seconds = nonce_time_now() - start;
  CUDA_CHECK(cudaFree(d_input));
  CUDA_CHECK(cudaFree(d_best));

  if (best == NO_MATCH)
    return 0;

  /* Re-hash the winner with the host SHA-1 to catch any device mismatch. */
  uint8_t digest[DIGEST_BYTES];
  nonce_encode((uint64_t)best, message + input_len);
  sha1(digest, message, (uint32_t)(input_len + NONCE_LENGTH));
  digest_to_hex(digest, result->digest_hex);
  if (memcmp(result->digest_hex + DIGEST_HEX_CHARS - k, opts->suffix, k) != 0) {
    fprintf(stderr, "GPU reported nonce index %llu, but host digest %s does "
                    "not end in %s\n",
            best, result->digest_hex, opts->suffix);
    return -1;
  }
  memcpy(result->nonce, message + input_len, NONCE_LENGTH);
  result->found = 1;
  return 0;
}

/* Parses an integer in [min, max] into *out. Returns 0 or -1. */
static int parse_range(const char *arg, char flag, unsigned long long min,
                       unsigned long long max, unsigned *out) {
  char *end;
  unsigned long long value = strtoull(arg, &end, 0);
  if (*arg == '\0' || *end != '\0' || value < min || value > max) {
    fprintf(stderr, "invalid -%c value: %s (%llu..%llu)\n", flag, arg, min,
            max);
    return -1;
  }
  *out = (unsigned)value;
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
  unsigned device = 0;

  int opt;
  while ((opt = getopt(argc, argv, SEARCH_OPTSTRING "d:b:t:n:h")) != -1) {
    int handled = search_parse_option(opt, optarg, &opts);
    if (handled < 0)
      return EXIT_USAGE;
    if (handled)
      continue;

    int bad;
    switch (opt) {
    case 'd':
      bad = parse_range(optarg, 'd', 0, 1023, &device);
      break;
    case 'b':
      bad = parse_range(optarg, 'b', 1, 1u << 30, &cfg.blocks);
      break;
    case 't':
      bad = parse_range(optarg, 't', 1, 1024, &cfg.threads_per_block);
      break;
    case 'n':
      bad = parse_range(optarg, 'n', 1, 1u << 20, &cfg.nonces_per_thread);
      break;
    default:
      search_print_usage(argv[0], extra_synopsis, extra_help);
      return EXIT_USAGE;
    }
    if (bad)
      return EXIT_USAGE;
  }
  if (search_validate_options(&opts) != 0)
    return EXIT_USAGE;
  cfg.device = (int)device;

  size_t input_len;
  uint8_t *message = search_load_message(&opts, &input_len);
  if (!message)
    return EXIT_USAGE;

  search_print_header(input_len, &opts);
  double init_start = nonce_time_now();
  setup_device(&cfg);
  printf("init    : %.3f s\n", nonce_time_now() - init_start);

  search_result result;
  int failed = search(message, input_len, &opts, &cfg, &result);
  free(message);
  if (failed)
    return EXIT_USAGE;

  search_print_result(&result);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
