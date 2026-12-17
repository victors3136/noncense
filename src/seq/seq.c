#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/handler.h"
#include "../common/nonce.h"

#define NONCES_PER_GROUP NONCE_BASE

static void search(char *input, unsigned int input_len,
                   const search_options *options, search_result *out_result) {
  *out_result = (search_result){0};
  double start = nonce_time_now();

  /* The text's full blocks are the same for every nonce, so hash them once. */
  sha1_context ctx;
  sha1_init(&ctx);
  const unsigned int full_blocks = input_len / SHA1_BLOCK_BYTES;
  for (unsigned int i = 0; i < full_blocks; i++) {
    sha1_transform(ctx.state, input + i * SHA1_BLOCK_BYTES);
  }

  char tail[2 * SHA1_BLOCK_BYTES];
  unsigned int nonce_offset;
  const unsigned int tail_blocks =
      nonce_build_tail(input, input_len, tail, &nonce_offset);
  char *nonce = tail + nonce_offset;

  unsigned int mask[CHECKSUM_WORD_LENGTH], target[CHECKSUM_WORD_LENGTH];
  checksum_suffix_mask(options->suffix, options->suffix_len, mask, target);

  /* Indices in a group differ only in the last nonce character. */
  for (uint64_t group_start = 0;
       group_start < options->max_attempts && !out_result->found;
       group_start += NONCES_PER_GROUP) {
    nonce_encode(group_start, nonce);
    const uint64_t remaining = options->max_attempts - group_start;
    const unsigned int count = remaining < NONCES_PER_GROUP
                                   ? (unsigned int)remaining
                                   : NONCES_PER_GROUP;

    for (unsigned int c = 0; c < count; c++) {
      nonce[NONCE_LENGTH - 1] = NONCE_ALPHABET[c];

      unsigned int state[SHA1_STATE_WORDS];
      memcpy(state, ctx.state, sizeof(state));
      sha1_transform(state, tail);
      if (tail_blocks == 2) {
        sha1_transform(state, tail + SHA1_BLOCK_BYTES);
      }
      out_result->attempts++;

      int matches = 1;
      for (int i = 0; i < CHECKSUM_WORD_LENGTH; i++) {
        if ((state[i] & mask[i]) != target[i]) {
          matches = 0;
        }
      }
      if (matches) {
        out_result->found = 1;
        memcpy(out_result->nonce, nonce, NONCE_LENGTH);
        break;
      }
    }
  }

  out_result->seconds_ellapsed = nonce_time_now() - start;

  if (out_result->found) {
    char checksum[CHECKSUM_BYTE_LENGTH];
    memcpy(input + input_len, out_result->nonce, NONCE_LENGTH);
    sha1(checksum, input, input_len + NONCE_LENGTH);
    checksum_to_hex(checksum, out_result->checksum_hex);
  }
}

int main(int argc, char **argv) {
  search_options opts;
  search_options_init(&opts);

  int option;
  while ((option = getopt(argc, argv, SEARCH_OPTSTRING "h")) != -1) {
    if (search_parse_option(option, optarg, &opts) != 1) {
      search_print_usage(argv[0], "", "");
      return EXIT_USAGE;
    }
  }

  if (search_validate_options(&opts) != 0) {
    return EXIT_USAGE;
  }

  unsigned int input_len;
  char *message = search_load_message(&opts, &input_len);
  if (!message) {
    return EXIT_USAGE;
  }
  search_result result;
  search_print_header(input_len, &opts);
  search(message, input_len, &opts, &result);
  search_print_result(&result);

  free(message);
  return result.found ? EXIT_FOUND : EXIT_NOT_FOUND;
}
