#include <stdio.h>
#include <string.h>
#include <time.h>

#include "nonce.h"

#define HEX_DIGITS_PER_WORD 8
#define BITS_PER_HEX_DIGIT 4
/* SHA-1 padding: a 0x80 byte, zeros, then the bit length as 8 bytes. */
#define PADDING_MARKER 0x80
#define LENGTH_BYTES 8

#define is_hex_digit(val)                                                      \
  (((val) >= '0' && (val) <= '9') || ((val) >= 'a' && (val) <= 'f'))

const char NONCE_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void nonce_encode(uint64_t index, char out[NONCE_LENGTH]) {
  for (int pos = NONCE_LENGTH - 1; pos >= 0; pos--) {
    out[pos] = NONCE_ALPHABET[index % NONCE_BASE];
    index /= NONCE_BASE;
  }
}

void checksum_to_hex(const char checksum[CHECKSUM_BYTE_LENGTH],
                     char out[CHECKSUM_HEX_LENGTH + 1]) {
  static const char hex[] = "0123456789abcdef";

  for (int i = 0; i < CHECKSUM_BYTE_LENGTH; i++) {
    const unsigned char byte = (unsigned char)checksum[i];
    out[2 * i] = hex[byte / 16];
    out[2 * i + 1] = hex[byte % 16];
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

void checksum_suffix_mask(const char *suffix, unsigned int suffix_len,
                          unsigned int mask[CHECKSUM_WORD_LENGTH],
                          unsigned int target[CHECKSUM_WORD_LENGTH]) {
  memset(mask, 0, CHECKSUM_WORD_LENGTH * sizeof(*mask));
  memset(target, 0, CHECKSUM_WORD_LENGTH * sizeof(*target));

  /* A word prints as 8 hex digits, so the last 8 digits are the last word. */
  for (unsigned int from_end = 0; from_end < suffix_len; from_end++) {
    const char digit = suffix[suffix_len - 1 - from_end];
    const unsigned int value = digit <= '9' ? (unsigned int)(digit - '0')
                                            : (unsigned int)(digit - 'a' + 10);
    const unsigned int word =
        CHECKSUM_WORD_LENGTH - 1 - from_end / HEX_DIGITS_PER_WORD;
    const unsigned int shift =
        BITS_PER_HEX_DIGIT * (from_end % HEX_DIGITS_PER_WORD);
    mask[word] |= 0xFu << shift;
    target[word] |= value << shift;
  }
}

unsigned int nonce_tail_blocks(unsigned int input_len) {
  const unsigned int rest = input_len % SHA1_BLOCK_BYTES;
  const unsigned int needed = rest + NONCE_LENGTH + 1 + LENGTH_BYTES;
  return needed <= SHA1_BLOCK_BYTES ? 1 : 2;
}

unsigned int nonce_build_tail(const char *input, unsigned int input_len,
                              char tail[2 * SHA1_BLOCK_BYTES],
                              unsigned int *nonce_offset) {
  const unsigned int full_blocks = input_len / SHA1_BLOCK_BYTES;
  const unsigned int rest = input_len % SHA1_BLOCK_BYTES;
  const unsigned int tail_blocks = nonce_tail_blocks(input_len);

  memset(tail, 0, 2 * SHA1_BLOCK_BYTES);
  memcpy(tail, input + full_blocks * SHA1_BLOCK_BYTES, rest);
  *nonce_offset = rest;
  tail[rest + NONCE_LENGTH] = (char)PADDING_MARKER;

  /* The message length in bits, most significant byte first. */
  const uint64_t bit_length = ((uint64_t)input_len + NONCE_LENGTH) * 8;
  char *length = tail + tail_blocks * SHA1_BLOCK_BYTES - LENGTH_BYTES;
  for (int i = 0; i < LENGTH_BYTES; i++) {
    length[i] = (char)(bit_length >> (8 * (LENGTH_BYTES - 1 - i)));
  }
  return tail_blocks;
}

double nonce_time_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
