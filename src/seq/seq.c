#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../lib/sha1/sha1.h"
#include "../common/nonce.h"

static void usage(const char *program_name) {
  fprintf(
      stderr,
      "usage: %s (-s TEXT | -f FILE) -x SUFFIX [-m MAX_ATTEMPTS]\n"
      "  -s TEXT    input buffer B given as a string\n"
      "  -f FILE    input buffer B read from a file (raw bytes)\n"
      "  -x SUFFIX  lowercase hex suffix the SHA-1 hex digest must end with\n"
      "  -m N       stop after N nonces (default: whole %d-char nonce space)\n",
      program_name, NONCE_LENGTH);
}

int main(int argc, char **argv) {
  const char *text = NULL, *file = NULL, *suffix = NULL;
  uint64_t max_attempts = NONCE_DOMAIN;
  int opt;

  while ((opt = getopt(argc, argv, "s:f:x:m:h")) != -1) {
    switch (opt) {
    case 's':
      text = optarg;
      break;
    case 'f':
      file = optarg;
      break;
    case 'x':
      suffix = optarg;
      break;
    case 'm': {
      char *end;
      max_attempts = strtoull(optarg, &end, 0);
      if (*end != '\0' || max_attempts == 0) {
        fprintf(stderr, "invalid -m value: %s\n", optarg);
        return 2;
      }
      break;
    }
    default: {
      usage(argv[0]);
      return 2;
    }
    }
  }
  if ((text == NULL) == (file == NULL) || suffix == NULL) {
    usage(argv[0]);
    return 2;
  }
  size_t k = nonce_suffix_length(suffix);
  if (k == 0) {
    fprintf(stderr, "suffix must be 1..40 lowercase hex digits\n");
    return 2;
  }
  if (max_attempts > NONCE_DOMAIN) {
    max_attempts = NONCE_DOMAIN;
  }
  size_t len;
  unsigned char *input;
  if (file) {
    input = nonce_read_file(file, &len);
    if (!input)
      return 2;
  } else {
    len = strlen(text);
    input = (unsigned char *)strdup(text);
  }
  if (len > UINT32_MAX - NONCE_LENGTH) {
    fprintf(stderr, "input too large\n");
    return 2;
  }

  size_t msg_len = len + NONCE_LENGTH;
  unsigned char *msg = malloc(msg_len);
  if (!input || !msg) {
    perror("malloc");
    return 2;
  }
  memcpy(msg, input, len);

  double expected = 1.0;
  for (size_t i = 0; i < k; i++)
    expected *= 16.0;
  printf("input   : %zu bytes\n", len);
  printf("suffix  : %s (k=%zu, expected ~%.3g attempts)\n", suffix, k,
         expected);

  unsigned char digest[20];
  char hex[41];
  uint64_t attempts = 0;
  int found = 0;

  double start = nonce_time_now();
  for (uint64_t i = 0; i < max_attempts; i++) {
    nonce_encode(i, msg + len);
    sha1(digest, msg, (uint32_t)msg_len);
    nonce_to_hex(digest, hex);
    attempts++;
    if (memcmp(hex + 40 - k, suffix, k) == 0) {
      found = 1;
      break;
    }
  }
  double elapsed = nonce_time_now() - start;

  if (found) {
    printf("nonce   : %.*s\n", NONCE_LENGTH, (const char *)(msg + len));
    printf("sha1    : %s\n", hex);
  } else {
    printf("nonce   : not found\n");
  }

  printf("attempts: %llu\n", attempts);
  printf("time    : %.3f s\n", elapsed);
  printf("rate    : %.3f MH/s\n",
         elapsed > 0 ? (double)attempts / elapsed * 1e-6 : 0.0);

  free(msg);
  free(input);
  return found ? 0 : 1;
}
