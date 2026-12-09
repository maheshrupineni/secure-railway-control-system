#ifndef SRCS_SECURE_BOOT_H
#define SRCS_SECURE_BOOT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRCS_FW_MAGIC         0x53524353U /* "SRCS" */
#define SRCS_FW_HEADER_VER    1U
#define SRCS_FW_HEADER_SIZE   256U        /* Padded 256-byte header before vector table */
#define SRCS_FW_MAX_SIZE      (512U * 1024U)

typedef struct __attribute__((packed)) {
    uint32_t magic;            /* 0x53524353 */
    uint32_t header_version;   /* 1 */
    uint32_t ecu_id;           /* Expected ECU target (0 = any) */
    uint32_t fw_version;       /* Monotonic anti-rollback counter */
    uint32_t image_size;       /* Payload byte length immediately after 256B header */
    uint32_t entry_offset;     /* Vector table offset relative to header start (256) */
    uint8_t  sha256[32];       /* SHA-256 of payload [header+256 .. header+256+image_size) */
    uint8_t  signature[64];    /* Ed25519 signature over first 56 bytes of header */
    uint8_t  reserved[136];    /* Zero-padded to 256 bytes */
} srcs_fw_header_t;

typedef enum {
    SRCS_BOOT_OK = 0,
    SRCS_BOOT_ERR_NULL = -1,
    SRCS_BOOT_ERR_MAGIC = -2,
    SRCS_BOOT_ERR_ECU_MISMATCH = -3,
    SRCS_BOOT_ERR_ROLLBACK = -4,
    SRCS_BOOT_ERR_SIZE = -5,
    SRCS_BOOT_ERR_HASH = -6,
    SRCS_BOOT_ERR_SIGNATURE = -7
} srcs_boot_status_t;

/* Verify firmware image header + SHA-256 + Ed25519 signature + anti-rollback version. */
srcs_boot_status_t srcs_secure_boot_verify(const uint8_t *image_base,
                                           size_t available_region_bytes,
                                           uint32_t expected_ecu_id,
                                           uint32_t min_fw_version,
                                           const uint8_t root_pubkey[32]);

const char *srcs_boot_status_str(srcs_boot_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_SECURE_BOOT_H */
