#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/handler.h"
#include "../common/nonce.h"

static void search(char *message, unsigned int input_len,
                   const search_options *options, search_result *out_result) {
  const unsigned int suffix_len = options->suffix_len;
  const unsigned int message_len = input_len + NONCE_LENGTH;
  char *nonce = message + input_len;
  char digest[CHECKSUM_BYTE_LENGTH];

  *out_result = (search_result){0};
  double start = nonce_time_now();

  for (uint64_t i = 0; i < options->max_attempts; i++) {
    nonce_encode(i, nonce);
    sha1(digest, message, message_len);
    checksum_to_hex(digest, out_result->checksum_hex);
    out_result->attempts++;
    if (memcmp(out_result->checksum_hex + CHECKSUM_HEX_LENGTH - suffix_len,
               options->suffix, suffix_len) == 0) {
      out_result->found = 1;
      memcpy(out_result->nonce, nonce, NONCE_LENGTH);
      break;
    }
  }

  out_result->seconds_ellapsed = nonce_time_now() - start;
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
