#include "rbac.h"
#include "../crypto/sha256.h"

static uint32_t role_permissions(srcs_role_t role) {
    switch (role) {
    case SRCS_ROLE_AUDITOR:
        return SRCS_PERM_READ_TELEMETRY;
    case SRCS_ROLE_OPERATOR:
        return SRCS_PERM_READ_TELEMETRY | SRCS_PERM_TRAIN_CONTROL | SRCS_PERM_EMERGENCY_STOP;
    case SRCS_ROLE_MAINTAINER:
        return SRCS_PERM_READ_TELEMETRY | SRCS_PERM_EMERGENCY_STOP |
               SRCS_PERM_OTA_UPDATE | SRCS_PERM_CLEAR_FAULTS;
    default:
        return 0U;
    }
}

static void compute_token_mac(const uint8_t auth_key[32],
                              const srcs_auth_token_t *tok,
                              uint8_t out_mac[32]) {
    uint8_t msg[32 + 1 + 4 + 4];
    size_t i;
    for (i = 0; i < 32U; ++i) {
        msg[i] = (uint8_t)tok->subject[i];
    }
    msg[32] = (uint8_t)tok->role;
    msg[33] = (uint8_t)(tok->issued_at >> 24);
    msg[34] = (uint8_t)(tok->issued_at >> 16);
    msg[35] = (uint8_t)(tok->issued_at >> 8);
    msg[36] = (uint8_t)(tok->issued_at);
    msg[37] = (uint8_t)(tok->expires_at >> 24);
    msg[38] = (uint8_t)(tok->expires_at >> 16);
    msg[39] = (uint8_t)(tok->expires_at >> 8);
    msg[40] = (uint8_t)(tok->expires_at);
    srcs_hmac_sha256(auth_key, 32U, msg, sizeof(msg), out_mac);
}

void srcs_rbac_issue_token(const uint8_t auth_key[32],
                           const char *subject,
                           srcs_role_t role,
                           uint32_t now_sec,
                           uint32_t ttl_sec,
                           srcs_auth_token_t *out_token) {
    size_t i = 0U;
    if (!auth_key || !subject || !out_token) {
        return;
    }
    for (i = 0; i < sizeof(out_token->subject); ++i) {
        out_token->subject[i] = '\0';
    }
    for (i = 0; i < sizeof(out_token->subject) - 1U && subject[i] != '\0'; ++i) {
        out_token->subject[i] = subject[i];
    }
    out_token->role = role;
    out_token->issued_at = now_sec;
    out_token->expires_at = now_sec + ttl_sec;
    compute_token_mac(auth_key, out_token, out_token->mac);
}

int srcs_rbac_authorize(const uint8_t auth_key[32],
                        const srcs_auth_token_t *token,
                        uint32_t now_sec,
                        uint32_t required_perm) {
    uint8_t expected[32];
    uint32_t perms;

    if (!auth_key || !token) {
        return -1;
    }
    if (token->role < SRCS_ROLE_AUDITOR || token->role > SRCS_ROLE_MAINTAINER) {
        return -1;
    }
    compute_token_mac(auth_key, token, expected);
    if (srcs_ct_memcmp(expected, token->mac, 32U) != 0) {
        return -2; /* Forged token */
    }
    if (now_sec < token->issued_at || now_sec > token->expires_at) {
        return -3; /* Expired or not yet valid */
    }
    perms = role_permissions(token->role);
    if ((perms & required_perm) != required_perm) {
        return -4; /* Insufficient privileges */
    }
    return 0;
}
