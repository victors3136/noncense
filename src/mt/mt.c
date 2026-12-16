/*
 * Multi-threaded nonce search (pthreads).
 *
 * Each worker does exactly the same per-nonce work as the sequential
 * baseline; only the distribution differs. Workers claim fixed-size chunks of
 * nonce indices from a shared atomic counter (dynamic scheduling, so faster
 * cores simply claim more chunks) and publish matches into a shared atomic
 * minimum. A worker stops once the next chunk lies beyond the best match, and
 * every chunk below it is always searched completely, so the reported nonce
 * is the lowest matching index: the same one the sequential version finds.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/nonce.h"
#include "../common/search.h"

#define DEFAULT_CHUNK_SIZE 4096
#define NO_MATCH UINT64_MAX

/* State shared by all workers. */
typedef struct {
  const uint8_t *input; /* B, read-only */
  size_t input_len;
  const search_options *opts;
  uint64_t chunk_size; /* nonce indices claimed per atomic operation */

  /* Separate cache lines: next_index is written on every claim. */
  _Alignas(64) _Atomic uint64_t next_index; /* first unclaimed index */
  _Alignas(64) _Atomic uint64_t best_index; /* lowest match, or NO_MATCH */
  _Atomic uint64_t attempts;                /* total nonces hashed */
} shared_state;

/* Lowers *best to `candidate` if it is smaller. */
static void atomic_store_min(_Atomic uint64_t *best, uint64_t candidate) {
  uint64_t current = atomic_load_explicit(best, memory_order_relaxed);
  while (candidate < current &&
         !atomic_compare_exchange_weak_explicit(best, &current, candidate,
                                                memory_order_relaxed,
                                                memory_order_relaxed)) {
  }
}

/*
 * Worker thread: hashes B||nonce_encode(i) for every index i of each chunk it
 * claims, until the indices run out or pass the best match.
 */
static void *search_worker(void *arg) {
  shared_state *shared = arg;
  const search_options *opts = shared->opts;
  const size_t k = opts->suffix_len;
  const uint32_t message_len = (uint32_t)(shared->input_len + NONCE_LENGTH);

  /* Private copy of B||n so workers never write to shared memory per nonce. */
  uint8_t *message = malloc(message_len);
  if (!message) {
    perror("malloc");
    return NULL;
  }
  memcpy(message, shared->input, shared->input_len);
  uint8_t *nonce = message + shared->input_len;

  uint8_t digest[DIGEST_BYTES];
  char hex[DIGEST_HEX_CHARS + 1];
  uint64_t attempts = 0;

  for (;;) {
    uint64_t start = atomic_fetch_add_explicit(
        &shared->next_index, shared->chunk_size, memory_order_relaxed);
    if (start >= opts->max_attempts ||
        start >=
            atomic_load_explicit(&shared->best_index, memory_order_relaxed))
      break;

    uint64_t end = start + shared->chunk_size;
    if (end > opts->max_attempts)
      end = opts->max_attempts;

    for (uint64_t i = start; i < end; i++) {
      nonce_encode(i, nonce);
      sha1(digest, message, message_len);
      digest_to_hex(digest, hex);
      attempts++;
      if (memcmp(hex + DIGEST_HEX_CHARS - k, opts->suffix, k) == 0) {
        atomic_store_min(&shared->best_index, i);
        break; /* the rest of this chunk can only hold larger indices */
      }
    }
  }

  atomic_fetch_add_explicit(&shared->attempts, attempts, memory_order_relaxed);
  free(message);
  return NULL;
}

/*
 * Runs `num_threads` workers over nonce indices 0 .. max_attempts-1 and
 * reports the lowest matching index. Returns 0, or -1 if threads could not
 * be started.
 */
static int search(const uint8_t *input, size_t input_len,
                  const search_options *opts, unsigned num_threads,
                  uint64_t chunk_size, search_result *result) {
  shared_state shared = {
      .input = input,
      .input_len = input_len,
      .opts = opts,
      .chunk_size = chunk_size,
  };
  atomic_init(&shared.next_index, 0);
  atomic_init(&shared.best_index, NO_MATCH);
  atomic_init(&shared.attempts, 0);

  pthread_t *threads = malloc(num_threads * sizeof(*threads));
  if (!threads) {
    perror("malloc");
    return -1;
  }

  *result = (search_result){0};
  double start = nonce_time_now();

  unsigned started = 0;
  for (; started < num_threads; started++) {
    if (pthread_create(&threads[started], NULL, search_worker, &shared) != 0) {
      perror("pthread_create");
      /* Make the running workers stop at their next claim. */
      atomic_store(&shared.best_index, 0);
      break;
    }
  }
  for (unsigned t = 0; t < started; t++)
    pthread_join(threads[t], NULL);

  result->seconds = nonce_time_now() - start;
  free(threads);
  if (started < num_threads)
    return -1;

  result->attempts = atomic_load(&shared.attempts);
  uint64_t best = atomic_load(&shared.best_index);
  if (best != NO_MATCH) {
    /* Recompute the winning digest for the report. */
    uint8_t *message = malloc(input_len + NONCE_LENGTH);
    if (!message) {
      perror("malloc");
      return -1;
    }
    uint8_t digest[DIGEST_BYTES];
    memcpy(message, input, input_len);
    nonce_encode(best, message + input_len);
    sha1(digest, message, (uint32_t)(input_len + NONCE_LENGTH));
    digest_to_hex(digest, result->digest_hex);
    memcpy(result->nonce, message + input_len, NONCE_LENGTH);
    result->found = 1;
    free(message);
  }
  return 0;
}

/* Parses a positive integer option value into *out. Returns 0 or -1. */
static int parse_positive(const char *arg, char flag, uint64_t *out) {
  char *end;
  unsigned long long value = strtoull(arg, &end, 0);
  if (*end != '\0' || value == 0) {
    fprintf(stderr, "invalid -%c value: %s\n", flag, arg);
    return -1;
  }
  *out = value;
  return 0;
}

int main(int argc, char **argv) {
  static const char extra_synopsis[] = " [-t THREADS] [-c CHUNK]";
  static const char extra_help[] =
      "  -t N       worker threads (default: online CPUs)\n"
      "  -c N       nonces claimed per scheduling step (default: 4096)\n";

  search_options opts;
  search_options_init(&opts);
  long online_cpus = sysconf(_SC_NPROCESSORS_ONLN);
  uint64_t num_threads = online_cpus > 0 ? (uint64_t)online_cpus : 1;
  uint64_t chunk_size = DEFAULT_CHUNK_SIZE;

  int opt;
  while ((opt = getopt(argc, argv, SEARCH_OPTSTRING "t:c:h")) != -1) {
    int handled = search_parse_option(opt, optarg, &opts);
    if (handled < 0)
      return EXIT_USAGE;
    if (handled)
      continue;

    if (opt == 't') {
      if (parse_positive(optarg, 't', &num_threads) != 0)
        return EXIT_USAGE;
    } else if (opt == 'c') {
      if (parse_positive(optarg, 'c', &chunk_size) != 0)
        return EXIT_USAGE;
    } else {
      search_print_usage(argv[0], extra_synopsis, extra_help);
      return EXIT_USAGE;
    }
  }
  if (search_validate_options(&opts) != 0)
    return EXIT_USAGE;
  if (num_threads > 4096) {
    fprintf(stderr, "too many threads: %llu\n",
            (unsigned long long)num_threads);
    return EXIT_USAGE;
  }
  /* Bounded so next_index cannot overflow when every thread overshoots. */
  if (chunk_size > (UINT64_C(1) << 32)) {
    fprintf(stderr, "chunk too large: %llu\n", (unsigned long long)chunk_size);
    return EXIT_USAGE;
  }

  size_t input_len;
  uint8_t *message = search_load_message(&opts, &input_len);
  if (!message)
    return EXIT_USAGE;

  search_result result;
  search_print_header(input_len, &opts);
  printf("threads : %llu (chunk %llu)\n", (unsigned long long)num_threads,
         (unsigned long long)chunk_size);
  int failed = search(message, input_len, &opts, (unsigned)num_threads,
                      chunk_size, &result);
  free(message);
  if (failed)
    return EXIT_USAGE;

  search_print_result(&result);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
