#include "search.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

void search_options_init(search_options *opts) {
  *opts = (search_options){.max_attempts = NONCE_DOMAIN};
}

int search_parse_option(int opt, const char *arg, search_options *opts) {
  switch (opt) {
  case 's':
    opts->text = arg;
    return 1;
  case 'f':
    opts->file = arg;
    return 1;
  case 'x':
    opts->suffix = arg;
    return 1;
  case 'm': {
    char *end;
    opts->max_attempts = strtoull(arg, &end, 0);
    if (*end != '\0' || opts->max_attempts == 0) {
      fprintf(stderr, "invalid -m value: %s\n", arg);
      return -1;
    }
    return 1;
  }
  default:
    return 0;
  }
}

int search_validate_options(search_options *opts) {
  if ((opts->text == NULL) == (opts->file == NULL)) {
    fprintf(stderr, "exactly one of -s TEXT or -f FILE is required\n");
    return -1;
  }
  if (opts->suffix == NULL) {
    fprintf(stderr, "-x SUFFIX is required\n");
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

void search_print_usage(const char *program_name, const char *extra_synopsis,
                        const char *extra_help) {
  fprintf(
      stderr,
      "usage: %s (-s TEXT | -f FILE) -x SUFFIX [-m MAX_ATTEMPTS]%s\n"
      "  -s TEXT    input buffer B given as a string\n"
      "  -f FILE    input buffer B read from a file (raw bytes)\n"
      "  -x SUFFIX  lowercase hex suffix the SHA-1 hex digest must end with\n"
      "  -m N       stop after N nonces (default: whole %d-char nonce space)\n"
      "%s",
      program_name, extra_synopsis, NONCE_LENGTH, extra_help);
}

uint8_t *search_load_message(const search_options *opts, size_t *input_len) {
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

void search_print_header(size_t input_len, const search_options *opts) {
  /* 16^k is the expected number of attempts for a uniformly random hash. */
  double expected_attempts = 1.0;
  for (size_t i = 0; i < opts->suffix_len; i++)
    expected_attempts *= 16.0;

  printf("input   : %zu bytes\n", input_len);
  printf("suffix  : %s (k=%zu, expected ~%.3g attempts)\n", opts->suffix,
         opts->suffix_len, expected_attempts);
}

void search_print_result(const search_result *result) {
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
