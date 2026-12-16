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

/* SHA-1 checksum size in bytes. */
#define CHECKSUM_BYTE_LENGTH 20
/* Two lowercase hex digits per checksum byte. */
#define CHECKSUM_HEX_LENGTH (2 * CHECKSUM_BYTE_LENGTH)

/* The 64 nonce symbols; NONCE_ALPHABET[d] encodes the base-64 digit d. */
extern const char NONCE_ALPHABET[];

/*
 * Writes nonce number `index` into `out` as NONCE_LENGTH base-64 digits,
 * most significant first. `out` is not NUL-terminated.
 */
void nonce_encode(uint64_t index, char out[NONCE_LENGTH]);

/*
 * Writes `checksum` as `CHECKSUM_HEX_LENGTH` lowercase hex digits plus a
 * terminating NUL.
 */
void checksum_to_hex(const char checksum[CHECKSUM_BYTE_LENGTH],
                     char out[CHECKSUM_HEX_LENGTH + 1]);

/*
 * Returns the suffix length k, or 0 if `suffix` is not 1..CHECKSUM_HEX_LENGTH
 * lowercase hex digits.
 */
unsigned int nonce_suffix_length(const char *suffix);

/*
 * Time in seconds, for measuring elapsed intervals.
 */
double nonce_time_now(void);

#ifdef __cplusplus
}
#endif

#endif /* NONCE_H */
