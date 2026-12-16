/*
 * Sequential baseline nonce search.
 *
 * For every nonce index i = 0, 1, 2, ...: append nonce_encode(i) to the input
 * B, hash B||n from scratch, convert the digest to hex and compare its last k
 * characters with the suffix. Deliberately unoptimised so that later
 * versions have a reference point.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/nonce.h"

/* Process exit codes, also relied on by scripts. */
enum { EXIT_FOUND = 0, EXIT_NOT_FOUND = 1, EXIT_USAGE = 2 };

/* Command-line configuration. */
typedef struct {
  const char *text;      /* -s: input B given as a string, or NULL */
  const char *file;      /* -f: input B read from this file, or NULL */
  const char *suffix;    /* -x: hex suffix the digest must end with */
  size_t suffix_len;     /* k, number of hex digits in suffix */
  uint64_t max_attempts; /* -m: give up after this many nonces */
} search_options;

/* Outcome of one search. */
typedef struct {
  int found;
  uint64_t attempts; /* nonces hashed, including the winning one */
  uint8_t nonce[NONCE_LENGTH];
  char digest_hex[DIGEST_HEX_CHARS + 1];
  double seconds; /* wall-clock time of the search loop only */
} search_result;

static void print_usage(const char *program_name) {
  fprintf(
      stderr,
      "usage: %s (-s TEXT | -f FILE) -x SUFFIX [-m MAX_ATTEMPTS]\n"
      "  -s TEXT    input buffer B given as a string\n"
      "  -f FILE    input buffer B read from a file (raw bytes)\n"
      "  -x SUFFIX  lowercase hex suffix the SHA-1 hex digest must end with\n"
      "  -m N       stop after N nonces (default: whole %d-char nonce space)\n",
      program_name, NONCE_LENGTH);
}

/*
 * Fills `opts` from argv. Returns 0 on success; on invalid input prints a
 * message and returns -1.
 */
static int parse_options(int argc, char **argv, search_options *opts) {
  *opts = (search_options){.max_attempts = NONCE_DOMAIN};
  int opt;

  while ((opt = getopt(argc, argv, "s:f:x:m:h")) != -1) {
    switch (opt) {
    case 's':
      opts->text = optarg;
      break;
    case 'f':
      opts->file = optarg;
      break;
    case 'x':
      opts->suffix = optarg;
      break;
    case 'm': {
      char *end;
      opts->max_attempts = strtoull(optarg, &end, 0);
      if (*end != '\0' || opts->max_attempts == 0) {
        fprintf(stderr, "invalid -m value: %s\n", optarg);
        return -1;
      }
      break;
    }
    default:
      print_usage(argv[0]);
      return -1;
    }
  }

  /* Exactly one of -s / -f, and -x is mandatory. */
  if ((opts->text == NULL) == (opts->file == NULL) || opts->suffix == NULL) {
    print_usage(argv[0]);
    return -1;
  }
  opts->suffix_len = nonce_suffix_length(opts->suffix);
  if (opts->suffix_len == 0) {
    fprintf(stderr, "suffix must be 1..40 lowercase hex digits\n");
    return -1;
  }
  if (opts->max_attempts > NONCE_DOMAIN)
    opts->max_attempts = NONCE_DOMAIN;
  return 0;
}

/*
 * Returns a malloc'd buffer holding B followed by NONCE_LENGTH spare bytes
 * for the nonce, and stores len(B) in *input_len. Returns NULL on error.
 */
static uint8_t *load_message(const search_options *opts, size_t *input_len) {
  size_t len;
  uint8_t *input;

  if (opts->file) {
    input = nonce_read_file(opts->file, &len);
  } else {
    len = strlen(opts->text);
    input = malloc(len + NONCE_LENGTH);
    if (input)
      memcpy(input, opts->text, len);
  }
  if (!input) {
    if (!opts->file)
      perror("malloc");
    return NULL;
  }

  /* sha1() takes a 32-bit length. */
  if (len > UINT32_MAX - NONCE_LENGTH) {
    fprintf(stderr, "input too large\n");
    free(input);
    return NULL;
  }

  uint8_t *message = realloc(input, len + NONCE_LENGTH);
  if (!message) {
    perror("realloc");
    free(input);
    return NULL;
  }
  *input_len = len;
  return message;
}

/*
 * Tries nonce indices 0 .. max_attempts-1 in order and stops at the first
 * whose SHA-1 hex digest ends in the suffix. `message` must have
 * NONCE_LENGTH writable bytes after the input_len bytes of B.
 */
static void search(uint8_t *message, size_t input_len,
                   const search_options *opts, search_result *result) {
  const size_t k = opts->suffix_len;
  const uint32_t message_len = (uint32_t)(input_len + NONCE_LENGTH);
  uint8_t *nonce = message + input_len;
  uint8_t digest[DIGEST_BYTES];

  *result = (search_result){0};
  double start = nonce_time_now();

  for (uint64_t i = 0; i < opts->max_attempts; i++) {
    nonce_encode(i, nonce);
    sha1(digest, message, message_len);
    digest_to_hex(digest, result->digest_hex);
    result->attempts++;
    if (memcmp(result->digest_hex + DIGEST_HEX_CHARS - k, opts->suffix, k) ==
        0) {
      result->found = 1;
      memcpy(result->nonce, nonce, NONCE_LENGTH);
      break;
    }
  }

  result->seconds = nonce_time_now() - start;
}

/*
 * Prints the search parameters before the run; 16^k is the expected number
 * of attempts for a uniformly random hash.
 */
static void print_header(size_t input_len, const search_options *opts) {
  double expected_attempts = 1.0;
  for (size_t i = 0; i < opts->suffix_len; i++)
    expected_attempts *= 16.0;

  printf("input   : %zu bytes\n", input_len);
  printf("suffix  : %s (k=%zu, expected ~%.3g attempts)\n", opts->suffix,
         opts->suffix_len, expected_attempts);
}

/* Prints the result; scripts parse the "nonce   : " line. */
static void print_result(const search_result *result) {
  if (result->found) {
    printf("nonce   : %.*s\n", NONCE_LENGTH, (const char *)result->nonce);
    printf("sha1    : %s\n", result->digest_hex);
  } else {
    printf("nonce   : not found\n");
  }

  printf("attempts: %" PRIu64 "\n", result->attempts);
  printf("time    : %.3f s\n", result->seconds);
  printf("rate    : %.3f MH/s\n",
         result->seconds > 0 ? (double)result->attempts / result->seconds * 1e-6
                             : 0.0);
}

int main(int argc, char **argv) {
  search_options opts;
  if (parse_options(argc, argv, &opts) != 0)
    return EXIT_USAGE;

  size_t input_len;
  uint8_t *message = load_message(&opts, &input_len);
  if (!message)
    return EXIT_USAGE;

  search_result result;
  print_header(input_len, &opts);
  search(message, input_len, &opts, &result);
  print_result(&result);

  free(message);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
