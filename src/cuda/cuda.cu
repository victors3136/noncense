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
#define NONCES_PER_GROUP NONCE_BASE
#define BLOCK_WORDS (SHA1_BLOCK_BYTES / 4)

#define CUDA_CHECK(call)                                                       \
  do {                                                                         \
    cudaError_t err = (call);                                                  \
    if (err != cudaSuccess) {                                                  \
      fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #call,            \
              cudaGetErrorString(err));                                        \
      exit(EXIT_USAGE);                                                        \
    }                                                                          \
  } while (0)

typedef struct {
  int device;
  unsigned int blocks;
  unsigned int threads_per_block;
  unsigned int nonces_per_thread;
} launch_config;

/* Read-only after setup: the parts of the hash shared by every nonce. */
typedef struct {
  unsigned int midstate[SHA1_STATE_WORDS];
  char tail[2 * SHA1_BLOCK_BYTES];
  unsigned int nonce_offset;
  unsigned int mask[CHECKSUM_WORD_LENGTH];
  unsigned int target[CHECKSUM_WORD_LENGTH];
} shared_state;

typedef void (*search_kernel_fn)(shared_state, uint64_t, uint64_t,
                                 unsigned long long *);

__constant__ char device_alphabet[NONCE_BASE];

static __device__ __forceinline__ unsigned int rotate_left(unsigned int value,
                                                           int bits) {
  return __funnelshift_l(value, value, bits);
}

/* Same as the loads at the top of sha1_transform(). */
static __device__ __forceinline__ unsigned int
load_big_endian(const char bytes[4]) {
  return (unsigned int)(unsigned char)bytes[0] << 24 |
         (unsigned int)(unsigned char)bytes[1] << 16 |
         (unsigned int)(unsigned char)bytes[2] << 8 |
         (unsigned int)(unsigned char)bytes[3];
}

/* Device copy of nonce_encode(). */
static __device__ void device_nonce_encode(uint64_t index,
                                           char out[NONCE_LENGTH]) {
  for (int pos = NONCE_LENGTH - 1; pos >= 0; pos--) {
    out[pos] = device_alphabet[index % NONCE_BASE];
    index /= NONCE_BASE;
  }
}

/* sha1_transform() on 16 big-endian words, kept in registers. */
static __device__ __forceinline__ void
sha1_compress(unsigned int state[SHA1_STATE_WORDS],
              const unsigned int block[BLOCK_WORDS]) {
  /* w[t % 16] holds the message schedule word W[t]. */
  unsigned int w[16];
#pragma unroll
  for (int t = 0; t < 16; t++) {
    w[t] = block[t];
  }

  unsigned int a = state[0], b = state[1], c = state[2], d = state[3],
               e = state[4];
#pragma unroll
  for (int t = 0; t < 80; t++) {
    if (t >= 16) {
      w[t % 16] = rotate_left(w[(t - 3) % 16] ^ w[(t - 8) % 16] ^
                                  w[(t - 14) % 16] ^ w[(t - 16) % 16],
                              1);
    }
    unsigned int f, k;
    if (t < 20) {
      f = (b & c) | (~b & d);
      k = 0x5A827999;
    } else if (t < 40) {
      f = b ^ c ^ d;
      k = 0x6ED9EBA1;
    } else if (t < 60) {
      f = (b & c) | (b & d) | (c & d);
      k = 0x8F1BBCDC;
    } else {
      f = b ^ c ^ d;
      k = 0xCA62C1D6;
    }
    const unsigned int temp = rotate_left(a, 5) + f + e + k + w[t % 16];
    e = d;
    d = c;
    c = rotate_left(b, 30);
    b = a;
    a = temp;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
}

template <int TAIL_BLOCKS>
__global__ void search_kernel(const shared_state global_state,
                              uint64_t batch_start, uint64_t batch_size,
                              unsigned long long *best_index) {
  constexpr int WORDS = TAIL_BLOCKS * BLOCK_WORDS;
  const uint64_t batch_end = batch_start + batch_size;
  const uint64_t thread_index =
      (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
  const uint64_t stride =
      (uint64_t)gridDim.x * blockDim.x * NONCES_PER_GROUP;

  char tail[2 * SHA1_BLOCK_BYTES];
  memcpy(tail, global_state.tail, sizeof(tail));
  char *nonce = tail + global_state.nonce_offset;

  /* Where the last nonce character sits: byte 0 is the top byte of a word. */
  const unsigned int last_byte = global_state.nonce_offset + NONCE_LENGTH - 1;
  const unsigned int last_word = last_byte / 4;
  const unsigned int last_shift = 8 * (3 - last_byte % 4);

  /* Indices in a group differ only in the last nonce character. */
  for (uint64_t group_start =
           (batch_start / NONCES_PER_GROUP + thread_index) * NONCES_PER_GROUP;
       group_start < batch_end; group_start += stride) {
    const unsigned int first =
        group_start < batch_start ? (unsigned int)(batch_start - group_start)
                                  : 0;
    const uint64_t remaining = batch_end - group_start;
    const unsigned int count =
        (remaining < NONCES_PER_GROUP ? (unsigned int)remaining
                                      : NONCES_PER_GROUP) -
        first;

    /* The last character is added per nonce, so leave its byte zero here. */
    device_nonce_encode(group_start, nonce);
    nonce[NONCE_LENGTH - 1] = 0;
    unsigned int group_tail[WORDS];
#pragma unroll
    for (int i = 0; i < WORDS; i++) {
      group_tail[i] = load_big_endian(tail + 4 * i);
    }

    for (unsigned int c = first; c < first + count; c++) {
      const unsigned int last_char =
          (unsigned int)(unsigned char)device_alphabet[c] << last_shift;
      unsigned int words[WORDS];
#pragma unroll
      for (int i = 0; i < WORDS; i++) {
        words[i] =
            group_tail[i] | ((unsigned int)i == last_word ? last_char : 0);
      }

      unsigned int state[SHA1_STATE_WORDS];
#pragma unroll
      for (int i = 0; i < SHA1_STATE_WORDS; i++) {
        state[i] = global_state.midstate[i];
      }
      sha1_compress(state, words);
      if (TAIL_BLOCKS == 2) {
        sha1_compress(state, words + BLOCK_WORDS);
      }

      int matches = 1;
#pragma unroll
      for (int i = 0; i < CHECKSUM_WORD_LENGTH; i++) {
        if ((state[i] & global_state.mask[i]) != global_state.target[i]) {
          matches = 0;
        }
      }
      if (matches) {
        atomicMin(best_index, (unsigned long long)(group_start + c));
        return;
      }
    }
  }
}

static void setup_device(launch_config *config, search_kernel_fn kernel) {
  CUDA_CHECK(cudaSetDevice(config->device));
  /* Creates the context now, so it is not counted in the search time. */
  CUDA_CHECK(cudaFree(0));

  cudaDeviceProp properties;
  CUDA_CHECK(cudaGetDeviceProperties(&properties, config->device));

  int blocks_per_sm = 0;
  CUDA_CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(
      &blocks_per_sm, kernel, (int)config->threads_per_block, 0));
  if (blocks_per_sm == 0) {
    fprintf(stderr, "kernel cannot run with %u threads per block\n",
            config->threads_per_block);
    exit(EXIT_USAGE);
  }
  if (config->blocks == 0) {
    config->blocks =
        (unsigned int)(properties.multiProcessorCount * blocks_per_sm);
  }

  printf("gpu     : %s (sm_%d%d, %d SMs, %d resident blocks/SM)\n",
         properties.name, properties.major, properties.minor,
         properties.multiProcessorCount, blocks_per_sm);
  printf("launch  : %u blocks x %u threads x %u nonces = %llu per batch\n",
         config->blocks, config->threads_per_block, config->nonces_per_thread,
         (unsigned long long)config->blocks * config->threads_per_block *
             config->nonces_per_thread);
}

static int search(char *input, unsigned int input_len,
                  const search_options *opts, const launch_config *config,
                  search_kernel_fn kernel, search_result *result) {
  unsigned long long *device_best_index;
  unsigned long long best_index = NO_MATCH;
  CUDA_CHECK(cudaMalloc(&device_best_index, sizeof(best_index)));
  CUDA_CHECK(cudaMemcpy(device_best_index, &best_index, sizeof(best_index),
                        cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpyToSymbol(device_alphabet, NONCE_ALPHABET, NONCE_BASE));

  *result = search_result{};
  double start = nonce_time_now();

  shared_state shared = {};

  /* The text's full blocks are the same for every nonce, so hash them once. */
  sha1_context ctx;
  sha1_init(&ctx);
  const unsigned int full_blocks = input_len / SHA1_BLOCK_BYTES;
  for (unsigned int i = 0; i < full_blocks; i++) {
    sha1_transform(ctx.state, input + i * SHA1_BLOCK_BYTES);
  }
  memcpy(shared.midstate, ctx.state, sizeof(shared.midstate));

  nonce_build_tail(input, input_len, shared.tail, &shared.nonce_offset);
  checksum_suffix_mask(opts->suffix, opts->suffix_len, shared.mask,
                       shared.target);

  const uint64_t batch_size = (uint64_t)config->blocks *
                              config->threads_per_block *
                              config->nonces_per_thread;
  for (uint64_t batch_start = 0;
       batch_start < opts->max_attempts && best_index == NO_MATCH;
       batch_start += batch_size) {
    uint64_t count = opts->max_attempts - batch_start;
    if (count > batch_size) {
      count = batch_size;
    }

    kernel<<<config->blocks, config->threads_per_block>>>(
        shared, batch_start, count, device_best_index);
    CUDA_CHECK(cudaGetLastError());
    /* Blocking copy, so it also waits for the kernel. */
    CUDA_CHECK(cudaMemcpy(&best_index, device_best_index, sizeof(best_index),
                          cudaMemcpyDeviceToHost));
    result->attempts += count;
  }

  result->seconds_ellapsed = nonce_time_now() - start;
  CUDA_CHECK(cudaFree(device_best_index));

  if (best_index == NO_MATCH) {
    return 0;
  }

  /* Re-hash the match on the host to catch any GPU mismatch. */
  const unsigned int suffix_len = opts->suffix_len;
  char checksum[CHECKSUM_BYTE_LENGTH];
  nonce_encode(best_index, input + input_len);
  sha1(checksum, input, input_len + NONCE_LENGTH);
  checksum_to_hex(checksum, result->checksum_hex);
  if (memcmp(result->checksum_hex + CHECKSUM_HEX_LENGTH - suffix_len,
             opts->suffix, suffix_len) != 0) {
    fprintf(stderr, "GPU reported nonce index %llu, but its checksum %s "
                    "does not end in %s\n",
            best_index, result->checksum_hex, opts->suffix);
    return -1;
  }
  memcpy(result->nonce, input + input_len, NONCE_LENGTH);
  result->found = 1;
  return 0;
}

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
  launch_config config = {0, 0, DEFAULT_THREADS_PER_BLOCK,
                          DEFAULT_NONCES_PER_THREAD};
  unsigned int device = 0;

  int option;
  while ((option = getopt(argc, argv, SEARCH_OPTSTRING "d:b:t:n:h")) != -1) {
    int handled = search_parse_option(option, optarg, &opts);
    if (handled < 0) {
      return EXIT_USAGE;
    }
    if (handled) {
      continue;
    }

    int invalid;
    switch (option) {
    case 'd':
      invalid = parse_range(optarg, 'd', 0, 1023, &device);
      break;
    case 'b':
      invalid = parse_range(optarg, 'b', 1, 1u << 30, &config.blocks);
      break;
    case 't':
      invalid = parse_range(optarg, 't', 1, 1024, &config.threads_per_block);
      break;
    case 'n':
      invalid =
          parse_range(optarg, 'n', 1, 1u << 20, &config.nonces_per_thread);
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
  config.device = (int)device;

  unsigned int input_len;
  char *message = search_load_message(&opts, &input_len);
  if (!message) {
    return EXIT_USAGE;
  }

  search_print_header(input_len, &opts);
  const search_kernel_fn kernel = nonce_tail_blocks(input_len) == 1
                                      ? &search_kernel<1>
                                      : &search_kernel<2>;
  double init_start = nonce_time_now();
  setup_device(&config, kernel);
  printf("init    : %.3f s\n", nonce_time_now() - init_start);

  search_result result;
  int failed = search(message, input_len, &opts, &config, kernel, &result);
  free(message);
  if (failed) {
    return EXIT_USAGE;
  }

  search_print_result(&result);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
