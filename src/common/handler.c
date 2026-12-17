#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "handler.h"

enum SEARCH_OPTIONS { TEXT = 's', SUFFIX = 'x', MAX_ATTEMPTS = 'm' };

void search_options_init(search_options *opts) {
  *opts = (search_options){.max_attempts = NONCE_DOMAIN};
}

int search_parse_option(int option, const char *arg, search_options *opts) {
  switch (option) {
  case TEXT:
    opts->input_text = arg;
    return 1;
  case SUFFIX:
    opts->suffix = arg;
    return 1;
  case MAX_ATTEMPTS: {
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
  if (opts->input_text == NULL) {
    fprintf(stderr, "-s <text> is required\n");
    return -1;
  }
  if (opts->suffix == NULL) {
    fprintf(stderr, "-x <suffix> is required\n");
    return -1;
  }
  opts->suffix_len = nonce_suffix_length(opts->suffix);
  if (opts->suffix_len == 0) {
    fprintf(stderr, "suffix must be 1..%d lowercase hex digits\n",
            CHECKSUM_HEX_LENGTH);
    return -1;
  }
  if (opts->max_attempts > NONCE_DOMAIN)
    opts->max_attempts = NONCE_DOMAIN;
  return 0;
}

void search_print_usage(const char *program_name, const char *extra_synopsis,
                        const char *extra_help) {
  fprintf(stderr,
          "usage: %s -s <text> -x <suffix> [-m <max_attempts>]%s\n"
          "  -s <text>              input buffer B given as a string\n"
          "  -x <suffix>            lowercase hex suffix the SHA-1 hex "
          "checksums must end "
          "with\n"
          "  -m <max_attempts>      stop after <max_attempts> nonces\n"
          "%s",
          program_name, extra_synopsis, extra_help);
}

char *search_load_message(const search_options *opts, unsigned int *input_len) {
  const size_t len = strlen(opts->input_text);

  if (len > UINT_MAX - NONCE_LENGTH) {
    fprintf(stderr, "input too large\n");
    return NULL;
  }

  char *message = malloc(len + NONCE_LENGTH);
  if (!message) {
    perror("malloc");
    return NULL;
  }
  memcpy(message, opts->input_text, len);
  *input_len = (unsigned int)len;
  return message;
}

void search_print_header(unsigned int input_len, const search_options *opts) {
  double expected_attempts = 1.0;
  for (unsigned int i = 0; i < opts->suffix_len; i++)
    expected_attempts *= 16.0;

  printf("input   : %u bytes\n", input_len);
  printf("suffix  : %s (k=%u, expected ~%.3g attempts)\n", opts->suffix,
         opts->suffix_len, expected_attempts);
}

void search_print_result(const search_result *result) {
  if (result->found) {
    printf("nonce   : %.*s\n", NONCE_LENGTH, (const char *)result->nonce);
    printf("sha1    : %s\n", result->checksum_hex);
  } else {
    printf("nonce   : not found\n");
  }

  printf("attempts: %llu\n", result->attempts);
  printf("time    : %.3f s\n", result->seconds_ellapsed);
  printf("rate    : %.3f attempts/s\n",
         result->seconds_ellapsed > 0
             ? (double)result->attempts / result->seconds_ellapsed
             : 0.0);
}
