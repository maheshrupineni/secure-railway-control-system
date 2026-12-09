#include "sha256.h"

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32U - (n))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)       (ROTR32(x, 2U) ^ ROTR32(x, 13U) ^ ROTR32(x, 22U))
#define EP1(x)       (ROTR32(x, 6U) ^ ROTR32(x, 11U) ^ ROTR32(x, 25U))
#define SIG0(x)      (ROTR32(x, 7U) ^ ROTR32(x, 18U) ^ ((x) >> 3U))
#define SIG1(x)      (ROTR32(x, 17U) ^ ROTR32(x, 19U) ^ ((x) >> 10U))

static const uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static void sha256_memzero(void *ptr, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (n--) {
        *p++ = 0;
    }
}

static void sha256_transform(srcs_sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    uint32_t a, b, c, d, e, f, g, h, t1, t2;

    for (size_t i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | (uint32_t)data[j + 3];
    }
    for (size_t i = 16; i < 64; ++i) {
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (size_t i = 0; i < 64; ++i) {
        t1 = h + EP1(e) + CH(e, f, g) + K256[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void srcs_sha256_init(srcs_sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
}

void srcs_sha256_update(srcs_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64U) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0;
        }
    }
}

void srcs_sha256_final(srcs_sha256_ctx_t *ctx, uint8_t hash[SRCS_SHA256_DIGEST_SIZE]) {
    size_t i = ctx->datalen;

    if (ctx->datalen < 56U) {
        ctx->data[i++] = 0x80U;
        while (i < 56U) {
            ctx->data[i++] = 0x00U;
        }
    } else {
        ctx->data[i++] = 0x80U;
        while (i < 64U) {
            ctx->data[i++] = 0x00U;
        }
        sha256_transform(ctx, ctx->data);
        for (i = 0; i < 56U; ++i) {
            ctx->data[i] = 0x00U;
        }
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 8U; ++i) {
        hash[i * 4U + 0U] = (uint8_t)(ctx->state[i] >> 24);
        hash[i * 4U + 1U] = (uint8_t)(ctx->state[i] >> 16);
        hash[i * 4U + 2U] = (uint8_t)(ctx->state[i] >> 8);
        hash[i * 4U + 3U] = (uint8_t)(ctx->state[i]);
    }
    sha256_memzero(ctx, sizeof(*ctx));
}

void srcs_sha256(const uint8_t *data, size_t len, uint8_t hash[SRCS_SHA256_DIGEST_SIZE]) {
    srcs_sha256_ctx_t ctx;
    srcs_sha256_init(&ctx);
    if (data && len > 0U) {
        srcs_sha256_update(&ctx, data, len);
    }
    srcs_sha256_final(&ctx, hash);
}

void srcs_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t mac[SRCS_SHA256_DIGEST_SIZE]) {
    uint8_t k_pad[SRCS_SHA256_BLOCK_SIZE];
    uint8_t i_key_pad[SRCS_SHA256_BLOCK_SIZE];
    uint8_t o_key_pad[SRCS_SHA256_BLOCK_SIZE];
    uint8_t inner_hash[SRCS_SHA256_DIGEST_SIZE];
    srcs_sha256_ctx_t ctx;

    for (size_t i = 0; i < SRCS_SHA256_BLOCK_SIZE; ++i) {
        k_pad[i] = 0;
    }

    if (key && key_len > SRCS_SHA256_BLOCK_SIZE) {
        srcs_sha256(key, key_len, k_pad);
    } else if (key && key_len > 0U) {
        for (size_t i = 0; i < key_len; ++i) {
            k_pad[i] = key[i];
        }
    }

    for (size_t i = 0; i < SRCS_SHA256_BLOCK_SIZE; ++i) {
        i_key_pad[i] = k_pad[i] ^ 0x36U;
        o_key_pad[i] = k_pad[i] ^ 0x5cU;
    }

    srcs_sha256_init(&ctx);
    srcs_sha256_update(&ctx, i_key_pad, SRCS_SHA256_BLOCK_SIZE);
    if (msg && msg_len > 0U) {
        srcs_sha256_update(&ctx, msg, msg_len);
    }
    srcs_sha256_final(&ctx, inner_hash);

    srcs_sha256_init(&ctx);
    srcs_sha256_update(&ctx, o_key_pad, SRCS_SHA256_BLOCK_SIZE);
    srcs_sha256_update(&ctx, inner_hash, SRCS_SHA256_DIGEST_SIZE);
    srcs_sha256_final(&ctx, mac);

    sha256_memzero(k_pad, sizeof(k_pad));
    sha256_memzero(i_key_pad, sizeof(i_key_pad));
    sha256_memzero(o_key_pad, sizeof(o_key_pad));
    sha256_memzero(inner_hash, sizeof(inner_hash));
}

void srcs_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *okm, size_t okm_len) {
    uint8_t zero_salt[SRCS_SHA256_DIGEST_SIZE] = {0};
    uint8_t prk[SRCS_SHA256_DIGEST_SIZE];
    uint8_t t[SRCS_SHA256_DIGEST_SIZE];
    uint8_t block_in[SRCS_SHA256_DIGEST_SIZE + 128U + 1U];
    size_t pos = 0U;
    uint8_t counter = 1U;
    size_t t_len = 0U;

    if (!okm || okm_len == 0U) {
        return;
    }
    if (!salt || salt_len == 0U) {
        salt = zero_salt;
        salt_len = SRCS_SHA256_DIGEST_SIZE;
    }

    srcs_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

    if (info_len > 128U) {
        info_len = 128U;
    }

    while (pos < okm_len) {
        size_t in_len = 0U;
        for (size_t i = 0; i < t_len; ++i) {
            block_in[in_len++] = t[i];
        }
        if (info && info_len > 0U) {
            for (size_t i = 0; i < info_len; ++i) {
                block_in[in_len++] = info[i];
            }
        }
        block_in[in_len++] = counter++;
        srcs_hmac_sha256(prk, sizeof(prk), block_in, in_len, t);
        t_len = SRCS_SHA256_DIGEST_SIZE;
        for (size_t i = 0; i < SRCS_SHA256_DIGEST_SIZE && pos < okm_len; ++i) {
            okm[pos++] = t[i];
        }
    }

    sha256_memzero(prk, sizeof(prk));
    sha256_memzero(t, sizeof(t));
    sha256_memzero(block_in, sizeof(block_in));
}

int srcs_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U ? 0 : 1;
}
