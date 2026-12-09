#ifndef SRCS_OTA_MANAGER_H
#define SRCS_OTA_MANAGER_H

#include "../bootloader/secure_boot.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SRCS_OTA_IDLE = 0,
    SRCS_OTA_STAGED,
    SRCS_OTA_VERIFIED,
    SRCS_OTA_COMMITTED,
    SRCS_OTA_ROLLED_BACK,
    SRCS_OTA_REJECTED
} srcs_ota_state_t;

typedef struct {
    uint32_t         ecu_id;
    uint32_t         active_slot;       /* 0 = Slot A, 1 = Slot B */
    uint32_t         active_version;
    uint32_t         staged_version;
    srcs_ota_state_t state;
    srcs_boot_status_t last_error;
    uint8_t          root_pubkey[32];
} srcs_ota_mgr_t;

void srcs_ota_init(srcs_ota_mgr_t *mgr,
                   uint32_t ecu_id,
                   uint32_t initial_version,
                   const uint8_t root_pubkey[32]);

/* Stage & cryptographically verify candidate firmware image in inactive slot. */
int srcs_ota_stage_and_verify(srcs_ota_mgr_t *mgr,
                              const uint8_t *candidate_image,
                              size_t candidate_len);

/* Commit verified inactive slot as active (updates anti-rollback version). */
int srcs_ota_commit(srcs_ota_mgr_t *mgr);

/* Roll back to previous slot if health-check fails after reboot. */
void srcs_ota_rollback(srcs_ota_mgr_t *mgr);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_OTA_MANAGER_H */
