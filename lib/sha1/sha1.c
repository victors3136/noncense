// Adapted from:
/*
SHA-1 in C
By Steve Reid <steve@edmweb.com>
100% Public Domain

Source: https://github.com/clibs/sha1
Local changes:
  - snake_case API (sha1_init/update/final/transform), sha1() one-shot helper
  - char buffers and SHA1_* size constants from sha1.h
  - CUDA-ready: SHA1_HD (__host__ __device__ under nvcc), no memcpy/memset,
    and the block is read as explicit big-endian words instead of a union +
    byte-order-dependent swap; context/variable wiping was dropped

Test Vectors (from FIPS PUB 180-1)
"abc"
  A9993E36 4706816A BA3E2571 7850C26C 9CD0D89D
"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
  84983E44 1C3BD26E BAAE4AA1 F95129E5 E54670F1
A million repetitions of "a"
  34AA973C D4C4DAA4 F61EEB2B DBAD2731 6534016F
*/

#include <stdint.h>

#include "sha1.h"

/* 32-bit rotate left. */
#define rol(value, bits) (((value) << (bits)) | ((value) >> (32 - (bits))))

/*
 * Message schedule, computed in place in a 16-word ring buffer:
 * blk0(i) reads W[i] (i < 16), blk(i) derives
 * W[i] = rol(W[i-3] ^ W[i-8] ^ W[i-14] ^ W[i-16], 1) for i >= 16.
 */
/* I got the idea of expanding during the round function from SSLeay */
#define blk0(i) block[i]
#define blk(i)                                                                 \
  (block[(i) % 16] = rol(block[((i)-3) % 16] ^ block[((i)-8) % 16] ^           \
                             block[((i)-14) % 16] ^ block[((i)-16) % 16],      \
                         1))

/*
 * One SHA-1 step each. R0/R1: steps 0-19 (Ch), R2: 20-39 (Parity),
 * R3: 40-59 (Maj), R4: 60-79 (Parity). Callers rotate the variable order
 * instead of shuffling a..e between steps.
 */
#define R0(v, w, x, y, z, i)                                                   \
  z += ((w & (x ^ y)) ^ y) + blk0(i) + 0x5A827999 + rol(v, 5);                 \
  w = rol(w, 30);
#define R1(v, w, x, y, z, i)                                                   \
  z += ((w & (x ^ y)) ^ y) + blk(i) + 0x5A827999 + rol(v, 5);                  \
  w = rol(w, 30);
#define R2(v, w, x, y, z, i)                                                   \
  z += (w ^ x ^ y) + blk(i) + 0x6ED9EBA1 + rol(v, 5);                          \
  w = rol(w, 30);
#define R3(v, w, x, y, z, i)                                                   \
  z += (((w | x) & y) | (w & x)) + blk(i) + 0x8F1BBCDC + rol(v, 5);            \
  w = rol(w, 30);
#define R4(v, w, x, y, z, i)                                                   \
  z += (w ^ x ^ y) + blk(i) + 0xCA62C1D6 + rol(v, 5);                          \
  w = rol(w, 30);

/* Hash a single 512-bit block. This is the core of the algorithm. */
SHA1_HD void sha1_transform(unsigned int state[SHA1_STATE_WORDS],
                            const char buffer[SHA1_BLOCK_BYTES]) {
  unsigned int a, b, c, d, e;
  unsigned int block[16];

  /* Big-endian loads: correct on any host byte order and on the GPU. */
  /* The unsigned char casts stop signed chars from sign-extending. */
  for (int i = 0; i < 16; i++) {
    block[i] = ((unsigned int)(unsigned char)buffer[4 * i] << 24) |
               ((unsigned int)(unsigned char)buffer[4 * i + 1] << 16) |
               ((unsigned int)(unsigned char)buffer[4 * i + 2] << 8) |
               (unsigned int)(unsigned char)buffer[4 * i + 3];
  }

  /* Copy context->state[] to working vars */
  a = state[0];
  b = state[1];
  c = state[2];
  d = state[3];
  e = state[4];
  /* 4 rounds of 20 operations each. Loop unrolled. */
  R0(a, b, c, d, e, 0);
  R0(e, a, b, c, d, 1);
  R0(d, e, a, b, c, 2);
  R0(c, d, e, a, b, 3);
  R0(b, c, d, e, a, 4);
  R0(a, b, c, d, e, 5);
  R0(e, a, b, c, d, 6);
  R0(d, e, a, b, c, 7);
  R0(c, d, e, a, b, 8);
  R0(b, c, d, e, a, 9);
  R0(a, b, c, d, e, 10);
  R0(e, a, b, c, d, 11);
  R0(d, e, a, b, c, 12);
  R0(c, d, e, a, b, 13);
  R0(b, c, d, e, a, 14);
  R0(a, b, c, d, e, 15);
  R1(e, a, b, c, d, 16);
  R1(d, e, a, b, c, 17);
  R1(c, d, e, a, b, 18);
  R1(b, c, d, e, a, 19);
  R2(a, b, c, d, e, 20);
  R2(e, a, b, c, d, 21);
  R2(d, e, a, b, c, 22);
  R2(c, d, e, a, b, 23);
  R2(b, c, d, e, a, 24);
  R2(a, b, c, d, e, 25);
  R2(e, a, b, c, d, 26);
  R2(d, e, a, b, c, 27);
  R2(c, d, e, a, b, 28);
  R2(b, c, d, e, a, 29);
  R2(a, b, c, d, e, 30);
  R2(e, a, b, c, d, 31);
  R2(d, e, a, b, c, 32);
  R2(c, d, e, a, b, 33);
  R2(b, c, d, e, a, 34);
  R2(a, b, c, d, e, 35);
  R2(e, a, b, c, d, 36);
  R2(d, e, a, b, c, 37);
  R2(c, d, e, a, b, 38);
  R2(b, c, d, e, a, 39);
  R3(a, b, c, d, e, 40);
  R3(e, a, b, c, d, 41);
  R3(d, e, a, b, c, 42);
  R3(c, d, e, a, b, 43);
  R3(b, c, d, e, a, 44);
  R3(a, b, c, d, e, 45);
  R3(e, a, b, c, d, 46);
  R3(d, e, a, b, c, 47);
  R3(c, d, e, a, b, 48);
  R3(b, c, d, e, a, 49);
  R3(a, b, c, d, e, 50);
  R3(e, a, b, c, d, 51);
  R3(d, e, a, b, c, 52);
  R3(c, d, e, a, b, 53);
  R3(b, c, d, e, a, 54);
  R3(a, b, c, d, e, 55);
  R3(e, a, b, c, d, 56);
  R3(d, e, a, b, c, 57);
  R3(c, d, e, a, b, 58);
  R3(b, c, d, e, a, 59);
  R4(a, b, c, d, e, 60);
  R4(e, a, b, c, d, 61);
  R4(d, e, a, b, c, 62);
  R4(c, d, e, a, b, 63);
  R4(b, c, d, e, a, 64);
  R4(a, b, c, d, e, 65);
  R4(e, a, b, c, d, 66);
  R4(d, e, a, b, c, 67);
  R4(c, d, e, a, b, 68);
  R4(b, c, d, e, a, 69);
  R4(a, b, c, d, e, 70);
  R4(e, a, b, c, d, 71);
  R4(d, e, a, b, c, 72);
  R4(c, d, e, a, b, 73);
  R4(b, c, d, e, a, 74);
  R4(a, b, c, d, e, 75);
  R4(e, a, b, c, d, 76);
  R4(d, e, a, b, c, 77);
  R4(c, d, e, a, b, 78);
  R4(b, c, d, e, a, 79);
  /* Add the working vars back into context.state[] */
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
}

/* Reset context to the FIPS 180 initial hash value and zero length. */
SHA1_HD void sha1_init(sha1_context *context) {
  /* SHA1 initialization constants */
  context->state[0] = 0x67452301;
  context->state[1] = 0xEFCDAB89;
  context->state[2] = 0x98BADCFE;
  context->state[3] = 0x10325476;
  context->state[4] = 0xC3D2E1F0;
  context->count[0] = context->count[1] = 0;
}

/* Byte-wise replacement for memcpy, usable in device code. */
static SHA1_HD void sha1_copy(char *dst, const char *src, unsigned int len) {
  for (unsigned int i = 0; i < len; i++)
    dst[i] = src[i];
}

/*
 * Append data to the message: top up the partial block in context->buffer,
 * hash every complete 64-byte block, and keep the remainder for later.
 */
SHA1_HD void sha1_update(sha1_context *context, const char *data,
                         unsigned int len) {
  unsigned int i; /* bytes of data consumed so far */
  unsigned int j; /* bytes already waiting in context->buffer */

  /* count is the message length in bits, as a 64-bit {low, high} pair. */
  j = context->count[0];
  if ((context->count[0] += len * 8) < j)
    context->count[1]++;
  context->count[1] += len >> 29; /* the bits of len * 8 above 32 */
  j = (j / 8) % SHA1_BLOCK_BYTES;
  if (j + len >= SHA1_BLOCK_BYTES) {
    sha1_copy(&context->buffer[j], data, (i = SHA1_BLOCK_BYTES - j));
    sha1_transform(context->state, context->buffer);
    for (; i + SHA1_BLOCK_BYTES <= len; i += SHA1_BLOCK_BYTES) {
      sha1_transform(context->state, &data[i]);
    }
    j = 0;
  } else
    i = 0;
  sha1_copy(&context->buffer[j], &data[i], len - i);
}

/*
 * Pad with 0x80, zeros up to 56 mod 64, then the 64-bit big-endian bit length,
 * and write the big-endian digest.
 */
SHA1_HD void sha1_final(char digest[SHA1_DIGEST_BYTES], sha1_context *context) {
  char finalcount[8]; /* message bit length, big-endian */
  char c;

  /* High word first, each word most significant byte first. */
  for (unsigned i = 0; i < 8; i++) {
    const unsigned int word = context->count[i < 4 ? 1 : 0];
    finalcount[i] = (char)((word >> (8 * (3 - i % 4))) & 0xFF);
  }
  c = (char)0x80;
  sha1_update(context, &c, 1);
  /* Zero-pad until 8 bytes are left in the block for the length. */
  while ((context->count[0] / 8) % SHA1_BLOCK_BYTES != SHA1_BLOCK_BYTES - 8) {
    c = 0;
    sha1_update(context, &c, 1);
  }
  sha1_update(context, finalcount, 8); /* Should cause a SHA1Transform() */
  for (unsigned i = 0; i < SHA1_DIGEST_BYTES; i++) {
    digest[i] = (char)((context->state[i / 4] >> (8 * (3 - i % 4))) & 0xFF);
  }
}

/* One-shot hash: init, a single update, final. */
SHA1_HD void sha1(char digest[SHA1_DIGEST_BYTES], const char *data,
                  unsigned int len) {
  sha1_context ctx;

  sha1_init(&ctx);
  sha1_update(&ctx, data, len);
  sha1_final(digest, &ctx);
}
