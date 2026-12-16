#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "nonce.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Process exit codes, also relied on by scripts. */
enum { EXIT_FOUND = 0, EXIT_NOT_FOUND = 1, EXIT_USAGE = 2 };

/* getopt() letters handled by search_parse_option(). */
#define SEARCH_OPTSTRING "s:x:m:"

/* Options common to all solvers. */
typedef struct {
  const char *input_text;  /* -s: the text the nonce is appended to */
  const char *suffix;      /* -x: hex suffix the checksum must end with */
  unsigned int suffix_len; /* number of hex digits in suffix */
  uint64_t max_attempts;   /* -m: only try nonce indices below this */
} search_options;

/* Outcome of one search. */
typedef struct {
  int found;
  uint64_t attempts; /* nonces hashed in total, across all workers */
  char nonce[NONCE_LENGTH];
  char checksum_hex[CHECKSUM_HEX_LENGTH + 1];
  double seconds_ellapsed; /* wall-clock time of the search only */
} search_result;

/* Resets `opts` to defaults: no input, no suffix, whole nonce domain. */
void search_options_init(search_options *opts);

/*
 * Applies one getopt() result. Returns 1 if `option` was a common option,
 * 0 if it is not one, and -1 (after printing why) if its value is invalid.
 */
int search_parse_option(int option, const char *arg, search_options *opts);

/*
 * Checks the options once parsing is done and fills in suffix_len.
 * Returns 0 if they are usable, otherwise prints why and returns -1.
 */
int search_validate_options(search_options *opts);

/*
 * Prints the usage text. `extra_synopsis` and `extra_help` describe the
 * solver's own options and may be empty strings.
 */
void search_print_usage(const char *program_name, const char *extra_synopsis,
                        const char *extra_help);

/*
 * Returns a malloc'd buffer holding the input text followed by NONCE_LENGTH
 * spare bytes for the nonce, and stores the text length in *input_len.
 * Returns NULL on error.
 */
char *search_load_message(const search_options *opts, unsigned int *input_len);

/* Prints the search parameters before the run. */
void search_print_header(unsigned int input_len, const search_options *opts);

/*
 * Prints the result; scripts parse the "nonce   : " line.
 */
void search_print_result(const search_result *result);

#ifdef __cplusplus
}
#endif
