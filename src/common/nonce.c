#include "nonce.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const char NONCE_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void nonce_encode(uint64_t index, uint8_t out[NONCE_LENGTH]) {
  for (int pos = NONCE_LENGTH - 1; pos >= 0; pos--) {
    out[pos] = (uint8_t)NONCE_ALPHABET[index & 63];
    index >>= 6;
  }
}

void digest_to_hex(const uint8_t digest[DIGEST_BYTES],
                   char out[DIGEST_HEX_CHARS + 1]) {
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < DIGEST_BYTES; i++) {
    out[2 * i] = hex[digest[i] >> 4];
    out[2 * i + 1] = hex[digest[i] & 0xf];
  }
  out[DIGEST_HEX_CHARS] = '\0';
}

size_t nonce_suffix_length(const char *suffix) {
  size_t k = strlen(suffix);
  if (k == 0 || k > DIGEST_HEX_CHARS)
    return 0;
  for (size_t i = 0; i < k; i++) {
    char c = suffix[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return 0;
  }
  return k;
}

uint8_t *nonce_read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    return NULL;
  }

  /* Grow geometrically so pipes and files of unknown size work too. */
  size_t capacity = 4096, size = 0;
  uint8_t *buf = malloc(capacity);
  while (buf) {
    size += fread(buf + size, 1, capacity - size, f);
    if (size < capacity)
      break;
    capacity *= 2;
    uint8_t *grown = realloc(buf, capacity);
    if (!grown) {
      free(buf);
      buf = NULL;
    } else {
      buf = grown;
    }
  }

  if (!buf || ferror(f)) {
    fprintf(stderr, "%s: read failed\n", path);
    free(buf);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len = size;
  return buf;
}

double nonce_time_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
