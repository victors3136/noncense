#ifndef NONCE_H
#define NONCE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Nonce format shared by all implementations: NONCE_LENGTH characters from a
 * 64-symbol alphabet, so nonce index i (0 <= i < 2^60) maps to a unique,
 * printable, fixed-length buffer.
 * The last character changes fastest.
 * Fixed length keeps len(B||n), and therefore the SHA-1 padding, constant.
 */
#define NONCE_LENGTH 10
#define NONCE_DOMAIN (UINT64_C(1) << (6 * NONCE_LENGTH))

extern const char NONCE_ALPHABET[64];

/*
 * Encodes a nonce index into a fixed-length buffer.
 */
void nonce_encode(uint64_t index, unsigned char out[NONCE_LENGTH]);

/*
 * Writes 40 lowercase hex digits plus a terminating NULL.
 */
void nonce_to_hex(const unsigned char digest[20], char out[41]);

/*
 * Returns the suffix length k, or 0 if s is not 1..40 lowercase hex digits.
 */
size_t nonce_suffix_length(const char *s);

/*
 * Reads a whole file into a malloc'd buffer.
 * Return NULL on error.
 */
uint8_t *nonce_read_file(const char *path, size_t *len);

/*
 * Gets the time in seconds.
 */
double nonce_time_now();

#endif /* NONCE_H */
