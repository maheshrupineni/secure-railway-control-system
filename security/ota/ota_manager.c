#include "ota_manager.h"

void srcs_ota_init(srcs_ota_mgr_t *mgr,
                   uint32_t ecu_id,
                   uint32_t initial_version,
                   const uint8_t root_pubkey[32]) {
    if (!mgr || !root_pubkey) {
        return;
    }
    mgr->ecu_id = ecu_id;
    mgr->active_slot = 0U;
    mgr->active_version = initial_version;
    mgr->staged_version = 0U;
    mgr->state = SRCS_OTA_IDLE;
    mgr->last_error = SRCS_BOOT_OK;
    for (size_t i = 0; i < 32U; ++i) {
        mgr->root_pubkey[i] = root_pubkey[i];
    }
}

int srcs_ota_stage_and_verify(srcs_ota_mgr_t *mgr,
                              const uint8_t *candidate_image,
                              size_t candidate_len) {
    srcs_boot_status_t st;
    const srcs_fw_header_t *hdr;

    if (!mgr || !candidate_image || candidate_len < SRCS_FW_HEADER_SIZE) {
        if (mgr) {
            mgr->state = SRCS_OTA_REJECTED;
            mgr->last_error = SRCS_BOOT_ERR_NULL;
        }
        return -1;
    }

    /* Require strictly newer version for OTA (active_version + 1) to prevent downgrade. */
    st = srcs_secure_boot_verify(candidate_image,
                                 candidate_len,
                                 mgr->ecu_id,
                                 mgr->active_version + 1U,
                                 mgr->root_pubkey);
    mgr->last_error = st;
    if (st != SRCS_BOOT_OK) {
        mgr->state = SRCS_OTA_REJECTED;
        return -1;
    }

    hdr = (const srcs_fw_header_t *)candidate_image;
    mgr->staged_version = hdr->fw_version;
    mgr->state = SRCS_OTA_VERIFIED;
    return 0;
}

int srcs_ota_commit(srcs_ota_mgr_t *mgr) {
    if (!mgr || mgr->state != SRCS_OTA_VERIFIED) {
        return -1;
    }
    mgr->active_slot ^= 1U;
    mgr->active_version = mgr->staged_version;
    mgr->staged_version = 0U;
    mgr->state = SRCS_OTA_COMMITTED;
    return 0;
}

void srcs_ota_rollback(srcs_ota_mgr_t *mgr) {
    if (!mgr) {
        return;
    }
    mgr->active_slot ^= 1U;
    mgr->staged_version = 0U;
    mgr->state = SRCS_OTA_ROLLED_BACK;
}
