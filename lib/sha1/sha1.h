#ifndef SHA1_H
#define SHA1_H

/*
   SHA-1 in C
   By Steve Reid <steve@edmweb.com>
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

static const unsigned sha1_context_state_sz = 5;
static const unsigned sha1_context_count_sz = 2;
static const unsigned sha1_context_buffer_sz = 64;

typedef struct {
  uint32_t state[sha1_context_state_sz];
  uint32_t count[sha1_context_count_sz];
  uint8_t buffer[sha1_context_buffer_sz];
} sha1_context;

void sha1_transform(uint32_t state[sha1_context_state_sz],
                    const uint8_t buffer[sha1_context_buffer_sz]);

void sha1_init(sha1_context *context);

void sha1_update(sha1_context *context, const uint8_t *data, uint32_t len);

void sha1_final(uint8_t digest[20], sha1_context *context);

/* One-shot convenience: digest is the 20-byte raw hash. */
void sha1(uint8_t hash[20], const uint8_t *data, uint32_t len);

#ifdef __cplusplus
}
#endif

#endif /* SHA1_H */
