#ifndef SEARCH_H
#define SEARCH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "nonce.h"

/*
 * Command-line handling, input loading and reporting shared by every solver,
 * so that all implementations take the same options and print the same report.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Process exit codes, also relied on by scripts. */
enum { EXIT_FOUND = 0, EXIT_NOT_FOUND = 1, EXIT_USAGE = 2 };

/* getopt() letters handled by search_parse_option(). */
#define SEARCH_OPTSTRING "s:f:x:m:"

/* Options common to all solvers. */
typedef struct {
  const char *text;      /* -s: input B given as a string, or NULL */
  const char *file;      /* -f: input B read from this file, or NULL */
  const char *suffix;    /* -x: hex suffix the digest must end with */
  size_t suffix_len;     /* k, number of hex digits in suffix */
  uint64_t max_attempts; /* -m: only try nonce indices below this */
} search_options;

/* Outcome of one search. */
typedef struct {
  int found;
  uint64_t attempts; /* nonces hashed in total, across all workers */
  uint8_t nonce[NONCE_LENGTH];
  char digest_hex[DIGEST_HEX_CHARS + 1];
  double seconds; /* wall-clock time of the search only */
} search_result;

/* Resets `opts` to defaults: no input, no suffix, whole nonce domain. */
void search_options_init(search_options *opts);

/*
 * Applies one getopt() result. Returns 1 if `opt` was a common option,
 * 0 if it is not one, and -1 (after printing why) if its value is invalid.
 */
int search_parse_option(int opt, const char *arg, search_options *opts);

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
 * Returns a malloc'd buffer holding B followed by NONCE_LENGTH spare bytes
 * for the nonce, and stores len(B) in *input_len. Returns NULL on error.
 */
uint8_t *search_load_message(const search_options *opts, size_t *input_len);

/* Prints the search parameters before the run. */
void search_print_header(size_t input_len, const search_options *opts);

/* Prints the result; scripts parse the "nonce   : " line. */
void search_print_result(const search_result *result);

#ifdef __cplusplus
}
#endif

#endif /* SEARCH_H */
