#ifndef NONCE_H
#define NONCE_H

#include <stddef.h>
#include <stdint.h>

#include "../../lib/sha1/sha1.h"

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

/*
 * Each nonce character is one base-64 digit of the nonce index.
 */
#define NONCE_BASE 64

/*
 * Number of distinct nonces: 64^NONCE_LENGTH, i.e. 2^(6 * NONCE_LENGTH).
 */
#define NONCE_DOMAIN (UINT64_C(1) << (6 * NONCE_LENGTH))

/*
 * SHA-1 checksum size in bytes.
 */
#define CHECKSUM_BYTE_LENGTH 20

/*
 * The checksum as 32-bit words, i.e. the 5 words of the final SHA-1 state.
 */
#define CHECKSUM_WORD_LENGTH (CHECKSUM_BYTE_LENGTH / 4)

/*
 * Two lowercase hex digits per checksum byte.
 */
#define CHECKSUM_HEX_LENGTH (2 * CHECKSUM_BYTE_LENGTH)

/*
 * The 64 nonce symbols; NONCE_ALPHABET[d] encodes the base-64 digit d.
 */
extern const char NONCE_ALPHABET[];

/*
 * Writes nonce number `index` into `out` as `NONCE_LENGTH` base-64 digits,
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
 * Fills `mask` and `target` so that a checksum, given as its big-endian words,
 * ends with `suffix` exactly when (word[i] & mask[i]) == target[i] for all i.
 */
void checksum_suffix_mask(const char *suffix, unsigned int suffix_len,
                          unsigned int mask[CHECKSUM_WORD_LENGTH],
                          unsigned int target[CHECKSUM_WORD_LENGTH]);

/*
 * Number of SHA-1 blocks after the text's full blocks: 1, or 2 when the rest
 * of the text, the nonce and the padding do not fit in one.
 */
unsigned int nonce_tail_blocks(unsigned int input_len);

/*
 * Writes those last blocks into `tail`: the rest of the text, zeros where the
 * nonce goes (at `tail + *nonce_offset`), then the SHA-1 padding.
 * Returns the number of blocks written.
 */
unsigned int nonce_build_tail(const char *input, unsigned int input_len,
                              char tail[2 * SHA1_BLOCK_BYTES],
                              unsigned int *nonce_offset);

/*
 * Time in seconds, for measuring elapsed intervals.
 */
double nonce_time_now(void);

#ifdef __cplusplus
}
#endif

#endif /* NONCE_H */
