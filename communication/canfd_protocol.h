#ifndef SRCS_CANFD_PROTOCOL_H
#define SRCS_CANFD_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRCS_CANFD_MAX_PAYLOAD 64U
#define SRCS_CANFD_HEADER_SIZE 8U   /* version(1) + msg_type(1) + sender(1) + app_len(1) + seq(4) */
#define SRCS_CANFD_MAC_SIZE    16U  /* 128-bit HMAC-SHA256 tag */
#define SRCS_CANFD_MAX_APP_DATA (SRCS_CANFD_MAX_PAYLOAD - SRCS_CANFD_HEADER_SIZE - SRCS_CANFD_MAC_SIZE) /* 40B */

#define SRCS_CANFD_ID_DIAG_TELEMETRY 0x210U
#define SRCS_CANFD_ID_OTA_MANIFEST   0x220U
#define SRCS_CANFD_ID_OTA_CHUNK      0x221U
#define SRCS_CANFD_ID_SEC_AUDIT      0x230U

typedef struct {
    uint32_t id;
    uint8_t  dlc_code; /* 0..15 per ISO 11898-1 CAN FD */
    uint8_t  len;      /* Decoded length: 0..8, 12, 16, 20, 24, 32, 48, 64 */
    uint8_t  fdf;      /* Flexible Data-rate Flag (1) */
    uint8_t  brs;      /* Bit Rate Switch (1) */
    uint8_t  data[SRCS_CANFD_MAX_PAYLOAD];
} srcs_canfd_frame_t;

typedef struct {
    uint8_t  fd_key[32];
    uint32_t tx_seq;
    uint32_t last_rx_seq[16];
    uint8_t  slot_init[16];
} srcs_canfd_sec_ctx_t;

uint8_t srcs_canfd_len_to_dlc(size_t len);
uint8_t srcs_canfd_dlc_to_len(uint8_t dlc);

void srcs_canfd_sec_init(srcs_canfd_sec_ctx_t *ctx, const uint8_t master_ikm[32]);

int srcs_canfd_encode_auth(srcs_canfd_sec_ctx_t *ctx,
                           uint32_t can_id,
                           uint8_t msg_type,
                           uint8_t sender_id,
                           const uint8_t *app_data,
                           size_t app_len,
                           srcs_canfd_frame_t *out_frame);

int srcs_canfd_verify_auth(srcs_canfd_sec_ctx_t *ctx,
                           const srcs_canfd_frame_t *frame,
                           uint8_t *out_msg_type,
                           uint8_t *out_sender_id,
                           uint8_t *out_app_data,
                           size_t max_app_len,
                           size_t *out_app_len);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_CANFD_PROTOCOL_H */
