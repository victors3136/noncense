/*
 * Sequential baseline nonce search.
 *
 * For every nonce index i = 0, 1, 2, ...: append nonce_encode(i) to the input
 * B, hash B||n from scratch, convert the digest to hex and compare its last k
 * characters with the suffix. Deliberately unoptimised so that later
 * versions have a reference point.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/nonce.h"
#include "../common/search.h"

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

int main(int argc, char **argv) {
  search_options opts;
  search_options_init(&opts);

  int opt;
  while ((opt = getopt(argc, argv, SEARCH_OPTSTRING "h")) != -1) {
    if (search_parse_option(opt, optarg, &opts) != 1) {
      search_print_usage(argv[0], "", "");
      return EXIT_USAGE;
    }
  }
  if (search_validate_options(&opts) != 0)
    return EXIT_USAGE;

  size_t input_len;
  uint8_t *message = search_load_message(&opts, &input_len);
  if (!message)
    return EXIT_USAGE;

  search_result result;
  search_print_header(input_len, &opts);
  search(message, input_len, &opts, &result);
  search_print_result(&result);

  free(message);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
