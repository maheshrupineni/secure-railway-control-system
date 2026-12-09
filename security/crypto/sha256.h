#ifndef SRCS_SHA256_H
#define SRCS_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRCS_SHA256_DIGEST_SIZE 32U
#define SRCS_SHA256_BLOCK_SIZE  64U

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} srcs_sha256_ctx_t;

void srcs_sha256_init(srcs_sha256_ctx_t *ctx);
void srcs_sha256_update(srcs_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void srcs_sha256_final(srcs_sha256_ctx_t *ctx, uint8_t hash[SRCS_SHA256_DIGEST_SIZE]);
void srcs_sha256(const uint8_t *data, size_t len, uint8_t hash[SRCS_SHA256_DIGEST_SIZE]);

void srcs_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t mac[SRCS_SHA256_DIGEST_SIZE]);

void srcs_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *okm, size_t okm_len);

/* Constant-time byte comparison to prevent timing side-channels (CWE-208). */
int srcs_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_SHA256_H */
