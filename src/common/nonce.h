#ifndef NONCE_H
#define NONCE_H

#include <stddef.h>
#include <stdint.h>

/* The CUDA solver includes this header from C++. */
#ifdef __cplusplus
extern "C" {
#endif

/*
 * Nonce format shared by all implementations: NONCE_LENGTH characters from a
 * 64-symbol alphabet, so nonce index i (0 <= i < 2^60) maps to a unique,
 * printable, fixed-length buffer.
 * The last character changes fastest.
 * Fixed length keeps len(B||n), and therefore the SHA-1 padding, constant.
 */
#define NONCE_LENGTH 10
/* Number of distinct nonces: 64^NONCE_LENGTH. */
#define NONCE_DOMAIN (UINT64_C(1) << (6 * NONCE_LENGTH))

#define DIGEST_BYTES 20
#define DIGEST_HEX_CHARS (2 * DIGEST_BYTES)

/* base64url symbols; NONCE_ALPHABET[d] encodes the 6-bit digit d. */
extern const char NONCE_ALPHABET[];

/*
 * Writes nonce number `index` into `out` as NONCE_LENGTH base-64 digits,
 * most significant first. `out` is not NUL-terminated.
 */
void nonce_encode(uint64_t index, uint8_t out[NONCE_LENGTH]);

/*
 * Writes `digest` as 40 lowercase hex digits plus a terminating NUL.
 */
void digest_to_hex(const uint8_t digest[DIGEST_BYTES],
                   char out[DIGEST_HEX_CHARS + 1]);

/*
 * Returns the suffix length k, or 0 if `suffix` is not 1..40 lowercase hex
 * digits.
 */
size_t nonce_suffix_length(const char *suffix);

/*
 * Reads a whole file into a malloc'd buffer and stores its size in *len.
 * Returns NULL (after printing the reason) on error. The caller frees it.
 */
uint8_t *nonce_read_file(const char *path, size_t *len);

/*
 * Monotonic wall-clock time in seconds, for measuring elapsed intervals.
 */
double nonce_time_now(void);

#ifdef __cplusplus
}
#endif

#endif /* NONCE_H */
