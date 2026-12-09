#include "secure_boot.h"
#include "../crypto/ed25519.h"
#include "../crypto/sha256.h"

srcs_boot_status_t srcs_secure_boot_verify(const uint8_t *image_base,
                                           size_t available_region_bytes,
                                           uint32_t expected_ecu_id,
                                           uint32_t min_fw_version,
                                           const uint8_t root_pubkey[32]) {
    const srcs_fw_header_t *hdr;
    uint8_t computed_hash[SRCS_SHA256_DIGEST_SIZE];
    const uint8_t *payload;

    if (!image_base || !root_pubkey || available_region_bytes < SRCS_FW_HEADER_SIZE) {
        return SRCS_BOOT_ERR_NULL;
    }

    hdr = (const srcs_fw_header_t *)image_base;

    if (hdr->magic != SRCS_FW_MAGIC || hdr->header_version != SRCS_FW_HEADER_VER) {
        return SRCS_BOOT_ERR_MAGIC;
    }
    if (expected_ecu_id != 0U && hdr->ecu_id != 0U && hdr->ecu_id != expected_ecu_id) {
        return SRCS_BOOT_ERR_ECU_MISMATCH;
    }
    if (hdr->fw_version < min_fw_version) {
        return SRCS_BOOT_ERR_ROLLBACK;
    }
    if (hdr->image_size == 0U || hdr->image_size > SRCS_FW_MAX_SIZE ||
        hdr->entry_offset != SRCS_FW_HEADER_SIZE ||
        (size_t)hdr->image_size > (available_region_bytes - SRCS_FW_HEADER_SIZE)) {
        return SRCS_BOOT_ERR_SIZE;
    }

    payload = image_base + SRCS_FW_HEADER_SIZE;
    srcs_sha256(payload, hdr->image_size, computed_hash);
    if (srcs_ct_memcmp(computed_hash, hdr->sha256, SRCS_SHA256_DIGEST_SIZE) != 0) {
        return SRCS_BOOT_ERR_HASH;
    }

    /* Ed25519 signature covers the 56-byte metadata+sha256 prefix (bytes 0..55). */
    if (srcs_ed25519_verify(image_base, 56U, root_pubkey, hdr->signature) != 0) {
        return SRCS_BOOT_ERR_SIGNATURE;
    }

    return SRCS_BOOT_OK;
}

const char *srcs_boot_status_str(srcs_boot_status_t status) {
    switch (status) {
    case SRCS_BOOT_OK: return "BOOT_VERIFIED_OK";
    case SRCS_BOOT_ERR_NULL: return "ERR_INVALID_REGION";
    case SRCS_BOOT_ERR_MAGIC: return "ERR_BAD_MAGIC_OR_HEADER";
    case SRCS_BOOT_ERR_ECU_MISMATCH: return "ERR_ECU_TARGET_MISMATCH";
    case SRCS_BOOT_ERR_ROLLBACK: return "ERR_ANTI_ROLLBACK_VIOLATION";
    case SRCS_BOOT_ERR_SIZE: return "ERR_IMAGE_SIZE_BOUNDS";
    case SRCS_BOOT_ERR_HASH: return "ERR_SHA256_TAMPER_DETECTED";
    case SRCS_BOOT_ERR_SIGNATURE: return "ERR_ED25519_SIG_INVALID";
    default: return "ERR_UNKNOWN";
    }
}
