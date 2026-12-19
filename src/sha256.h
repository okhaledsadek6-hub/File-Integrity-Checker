/* sha256.h - self-contained SHA-256 (FIPS 180-4). */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];     /* running hash state            */
    uint64_t total;    /* total bytes processed so far  */
    uint8_t  buf[64];  /* pending partial block         */
    size_t   blen;     /* bytes currently in buf        */
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
/* Convert a 32-byte digest to 64 lowercase hex chars + NUL. */
void sha256_to_hex(const uint8_t digest[32], char out[65]);
/* One-shot helper. */
void sha256_buf_hex(const void *data, size_t len, char out[65]);

#endif
