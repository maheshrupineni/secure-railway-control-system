#ifndef SRCS_ED25519_H
#define SRCS_ED25519_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRCS_ED25519_SEED_SIZE   32U
#define SRCS_ED25519_PUBKEY_SIZE 32U
#define SRCS_ED25519_SIG_SIZE    64U

/* Derive Ed25519 public key from 32-byte RFC 8032 private seed. */
void srcs_ed25519_public_key(const uint8_t seed[SRCS_ED25519_SEED_SIZE],
                             uint8_t pk[SRCS_ED25519_PUBKEY_SIZE]);

/* Sign message using 32-byte private seed and 32-byte public key. */
void srcs_ed25519_sign(const uint8_t *msg, size_t msg_len,
                       const uint8_t seed[SRCS_ED25519_SEED_SIZE],
                       const uint8_t pk[SRCS_ED25519_PUBKEY_SIZE],
                       uint8_t sig[SRCS_ED25519_SIG_SIZE]);

/* Verify RFC 8032 Ed25519 signature. Returns 0 if valid, -1 if invalid. */
int srcs_ed25519_verify(const uint8_t *msg, size_t msg_len,
                        const uint8_t pk[SRCS_ED25519_PUBKEY_SIZE],
                        const uint8_t sig[SRCS_ED25519_SIG_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_ED25519_H */
