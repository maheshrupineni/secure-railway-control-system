#ifndef SRCS_RBAC_H
#define SRCS_RBAC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SRCS_ROLE_NONE       = 0,
    SRCS_ROLE_AUDITOR    = 1, /* Read telemetry & logs */
    SRCS_ROLE_OPERATOR   = 2, /* Traction, braking, door commands */
    SRCS_ROLE_MAINTAINER = 3  /* OTA updates, fault clear, key rotation */
} srcs_role_t;

typedef enum {
    SRCS_PERM_READ_TELEMETRY = (1U << 0),
    SRCS_PERM_TRAIN_CONTROL  = (1U << 1),
    SRCS_PERM_EMERGENCY_STOP = (1U << 2),
    SRCS_PERM_OTA_UPDATE     = (1U << 3),
    SRCS_PERM_CLEAR_FAULTS   = (1U << 4)
} srcs_perm_t;

typedef struct {
    char        subject[32];
    srcs_role_t role;
    uint32_t    issued_at;
    uint32_t    expires_at;
    uint8_t     mac[32];
} srcs_auth_token_t;

void srcs_rbac_issue_token(const uint8_t auth_key[32],
                           const char *subject,
                           srcs_role_t role,
                           uint32_t now_sec,
                           uint32_t ttl_sec,
                           srcs_auth_token_t *out_token);

int srcs_rbac_authorize(const uint8_t auth_key[32],
                        const srcs_auth_token_t *token,
                        uint32_t now_sec,
                        uint32_t required_perm);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_RBAC_H */
