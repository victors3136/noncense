#ifndef SHA1_H
#define SHA1_H

/*
   SHA-1 in C
   By Steve Reid <steve@edmweb.com>
   100% Public Domain
 */

#include <stdint.h>

/* Under nvcc the same code compiles for both CPU and GPU. */
#ifdef __CUDACC__
#define SHA1_HD __host__ __device__
#else
#define SHA1_HD
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Macros rather than const variables: C needs constant expressions for array
 * sizes. */
#define SHA1_STATE_WORDS 5
#define SHA1_BLOCK_BYTES 64
#define SHA1_DIGEST_BYTES 20

/* Streaming hash state. Initialise with sha1_init() before use. */
typedef struct {
  uint32_t state[SHA1_STATE_WORDS]; /* running hash value h0..h4 */
  uint32_t count[2]; /* message length in bits, {low, high} word */
  uint8_t buffer[SHA1_BLOCK_BYTES]; /* bytes not yet consumed by a full block */
} sha1_context;

/*
 * Compression function: folds one 64-byte block into state.
 * This is the hot path of every nonce search.
 */
SHA1_HD void sha1_transform(uint32_t state[SHA1_STATE_WORDS],
                            const uint8_t block[SHA1_BLOCK_BYTES]);

/* Resets context to the SHA-1 initial hash value and zero length. */
SHA1_HD void sha1_init(sha1_context *context);

/* Appends len bytes of data to the message; may be called any number of times.
 */
SHA1_HD void sha1_update(sha1_context *context, const uint8_t *data,
                         uint32_t len);

/* Pads the message and writes the 20-byte digest. */
SHA1_HD void sha1_final(uint8_t digest[SHA1_DIGEST_BYTES],
                        sha1_context *context);

/* One-shot hash of data[0..len) into the raw 20-byte digest. */
SHA1_HD void sha1(uint8_t digest[SHA1_DIGEST_BYTES], const uint8_t *data,
                  uint32_t len);

#ifdef __cplusplus
}
#endif

#endif /* SHA1_H */
