#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/handler.h"
#include "../common/nonce.h"

#define DEFAULT_CHUNK_SIZE 4096
#define NO_MATCH UINT64_MAX

typedef struct {
  const char *input;
  unsigned int input_len;
  const search_options *opts;
  uint64_t chunk_size;

  _Alignas(64) _Atomic uint64_t next_index;
  _Alignas(64) _Atomic uint64_t best_index;
  _Atomic uint64_t attempts;
} shared_state;

static void atomic_store_min(_Atomic uint64_t *best, uint64_t candidate) {
  uint64_t current = atomic_load_explicit(best, memory_order_relaxed);
  while (candidate < current &&
         !atomic_compare_exchange_weak_explicit(best, &current, candidate,
                                                memory_order_relaxed,
                                                memory_order_relaxed)) {
  }
}

static void *search_worker(void *arg) {
  shared_state *global_state = arg;
  const search_options *opts = global_state->opts;
  const unsigned int suffix_len = opts->suffix_len;
  const unsigned int message_len = global_state->input_len + NONCE_LENGTH;

  char *message = malloc(message_len);
  if (!message) {
    perror("malloc");
    return NULL;
  }
  memcpy(message, global_state->input, global_state->input_len);
  uint64_t attempts = 0;

  while (1) {
    const uint64_t start = atomic_fetch_add_explicit(&global_state->next_index,
                                                     global_state->chunk_size,
                                                     memory_order_relaxed);
    if (start >= opts->max_attempts ||
        start >= atomic_load_explicit(&global_state->best_index,
                                      memory_order_relaxed)) {
      break;
    }

    uint64_t end = start + global_state->chunk_size;
    if (end > opts->max_attempts) {
      end = opts->max_attempts;
    }

    for (uint64_t i = start; i < end; i++) {
      char *nonce = message + global_state->input_len;
      char checksum[CHECKSUM_BYTE_LENGTH];
      nonce_encode(i, nonce);
      sha1(checksum, message, message_len);

      char hex[CHECKSUM_HEX_LENGTH + 1];
      checksum_to_hex(checksum, hex);
      attempts++;
      if (memcmp(hex + CHECKSUM_HEX_LENGTH - suffix_len, opts->suffix,
                 suffix_len) == 0) {
        atomic_store_min(&global_state->best_index, i);
        break;
      }
    }
  }

  atomic_fetch_add_explicit(&global_state->attempts, attempts,
                            memory_order_relaxed);
  free(message);
  return NULL;
}

static int search(const char *input, unsigned int input_len,
                  const search_options *opts, unsigned int num_threads,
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

  unsigned int started = 0;
  for (; started < num_threads; started++) {
    if (pthread_create(&threads[started], NULL, search_worker, &shared) != 0) {
      perror("pthread_create");
      atomic_store(&shared.best_index, 0);
      break;
    }
  }
  for (unsigned int t = 0; t < started; t++) {
    pthread_join(threads[t], NULL);
  }

  result->seconds_ellapsed = nonce_time_now() - start;
  free(threads);
  if (started < num_threads) {
    return -1;
  }

  result->attempts = atomic_load(&shared.attempts);
  uint64_t best = atomic_load(&shared.best_index);
  if (best != NO_MATCH) {
    char *message = malloc(input_len + NONCE_LENGTH);
    if (!message) {
      perror("malloc");
      return -1;
    }
    char checksum[CHECKSUM_BYTE_LENGTH];
    memcpy(message, input, input_len);
    nonce_encode(best, message + input_len);
    sha1(checksum, message, input_len + NONCE_LENGTH);
    checksum_to_hex(checksum, result->checksum_hex);
    memcpy(result->nonce, message + input_len, NONCE_LENGTH);
    result->found = 1;
    free(message);
  }
  return 0;
}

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

  int option;
  while ((option = getopt(argc, argv, SEARCH_OPTSTRING "t:c:h")) != -1) {
    int handled = search_parse_option(option, optarg, &opts);
    if (handled < 0)
      return EXIT_USAGE;
    if (handled)
      continue;

    if (option == 't') {
      if (parse_positive(optarg, 't', &num_threads) != 0)
        return EXIT_USAGE;
    } else if (option == 'c') {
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

  unsigned int input_len;
  char *message = search_load_message(&opts, &input_len);
  if (!message)
    return EXIT_USAGE;

  search_result result;
  search_print_header(input_len, &opts);
  printf("threads : %llu (chunk %llu)\n", (unsigned long long)num_threads,
         (unsigned long long)chunk_size);
  int failed = search(message, input_len, &opts, (unsigned int)num_threads,
                      chunk_size, &result);
  free(message);
  if (failed)
    return EXIT_USAGE;

  search_print_result(&result);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
