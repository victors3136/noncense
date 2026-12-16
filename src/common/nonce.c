#include <stdio.h>
#include <string.h>
#include <time.h>

#include "nonce.h"

#define upper_nibble(val) (((val)&0xf0) >> 4)
#define lower_nibble(val) (((val)&0x0f) >> 0)
#define is_hex_digit(val)                                                      \
  (((val) >= '0' && (val) <= '9') || ((val) >= 'a' && (val) <= 'f'))

const char NONCE_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void nonce_encode(uint64_t index, char out[NONCE_LENGTH]) {
  for (int pos = NONCE_LENGTH - 1; pos >= 0; pos--) {
    out[pos] = NONCE_ALPHABET[index & 63];
    index >>= 6;
  }
}

void checksum_to_hex(const char checksum[CHECKSUM_BYTE_LENGTH],
                     char out[CHECKSUM_HEX_LENGTH + 1]) {
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < CHECKSUM_BYTE_LENGTH; i++) {
    out[2 * i] = hex[upper_nibble(checksum[i])];
    out[2 * i + 1] = hex[lower_nibble(checksum[i])];
  }

  out[CHECKSUM_HEX_LENGTH] = 0;
}

unsigned int nonce_suffix_length(const char *suffix) {
  const size_t suffix_length = strlen(suffix);
  if (!suffix_length || suffix_length > CHECKSUM_HEX_LENGTH) {
    return 0;
  }

  for (const char *current_it = suffix; *current_it; ++current_it) {
    char current = *current_it;
    if (!is_hex_digit(current)) {
      fprintf(stderr, "suffix contains invalid character: %c\n", current);
      return 0;
    }
  }
  return (unsigned int)suffix_length;
}

double nonce_time_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
