#include "nonce.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const char NONCE_ALPHABET[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void nonce_encode(uint64_t index, unsigned char out[NONCE_LENGTH]) {
  for (int j = NONCE_LENGTH - 1; j >= 0; j--) {
    out[j] = (unsigned char)NONCE_ALPHABET[index & 63];
    index >>= 6;
  }
}

void digest_to_hex(const unsigned char digest[20], char out[41]) {
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < 20; i++) {
    out[2 * i] = hex[digest[i] >> 4];
    out[2 * i + 1] = hex[digest[i] & 0xf];
  }
  out[40] = '\0';
}

size_t nonce_suffix_length(const char *suffix) {
  size_t k = strlen(suffix);
  if (k == 0 || k > 40)
    return 0;
  for (size_t i = 0; i < k; i++) {
    char c = suffix[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return 0;
  }
  return k;
}

unsigned char *nonce_read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    return NULL;
  }

  size_t cap = 4096, n = 0;
  unsigned char *buf = malloc(cap);
  while (buf) {
    n += fread(buf + n, 1, cap - n, f);
    if (n < cap)
      break;
    cap *= 2;
    unsigned char *grown = realloc(buf, cap);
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
  *len = n;
  return buf;
}

double nonce_time_now() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
