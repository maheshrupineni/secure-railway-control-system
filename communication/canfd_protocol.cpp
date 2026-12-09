#include "canfd_protocol.h"
#include "../security/crypto/sha256.h"

#include <cstring>

static const uint8_t CANFD_DLC_LEN_TABLE[16] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64
};

uint8_t srcs_canfd_dlc_to_len(uint8_t dlc) {
    if (dlc > 15U) {
        return 64U;
    }
    return CANFD_DLC_LEN_TABLE[dlc];
}

uint8_t srcs_canfd_len_to_dlc(size_t len) {
    if (len <= 8U) {
        return static_cast<uint8_t>(len);
    }
    for (uint8_t dlc = 9U; dlc <= 15U; ++dlc) {
        if (len <= CANFD_DLC_LEN_TABLE[dlc]) {
            return dlc;
        }
    }
    return 15U;
}

static void compute_canfd_mac128(const uint8_t key[32],
                                 uint32_t can_id,
                                 uint8_t frame_len,
                                 const uint8_t *body,
                                 size_t body_len,
                                 uint8_t mac16[SRCS_CANFD_MAC_SIZE]) {
    uint8_t buf[4 + 1 + 48];
    uint8_t full_mac[SRCS_SHA256_DIGEST_SIZE];
    if (body_len > 48U) {
        body_len = 48U;
    }
    buf[0] = static_cast<uint8_t>((can_id >> 24) & 0xFFU);
    buf[1] = static_cast<uint8_t>((can_id >> 16) & 0xFFU);
    buf[2] = static_cast<uint8_t>((can_id >> 8) & 0xFFU);
    buf[3] = static_cast<uint8_t>(can_id & 0xFFU);
    buf[4] = frame_len;
    if (body_len > 0U) {
        std::memcpy(buf + 5, body, body_len);
    }
    srcs_hmac_sha256(key, 32U, buf, 5U + body_len, full_mac);
    std::memcpy(mac16, full_mac, SRCS_CANFD_MAC_SIZE);
}

void srcs_canfd_sec_init(srcs_canfd_sec_ctx_t *ctx, const uint8_t master_ikm[32]) {
    static const uint8_t salt[] = {'S', 'R', 'C', 'S', '-', 'C', 'A', 'N', 'F', 'D'};
    static const uint8_t info[] = {'c', 'a', 'n', 'f', 'd', '-', 'm', 'a', 'c', '1', '2', '8'};
    if (!ctx || !master_ikm) {
        return;
    }
    srcs_hkdf_sha256(salt, sizeof(salt), master_ikm, 32U, info, sizeof(info), ctx->fd_key, 32U);
    ctx->tx_seq = 1U;
    std::memset(ctx->last_rx_seq, 0, sizeof(ctx->last_rx_seq));
    std::memset(ctx->slot_init, 0, sizeof(ctx->slot_init));
}

int srcs_canfd_encode_auth(srcs_canfd_sec_ctx_t *ctx,
                           uint32_t can_id,
                           uint8_t msg_type,
                           uint8_t sender_id,
                           const uint8_t *app_data,
                           size_t app_len,
                           srcs_canfd_frame_t *out_frame) {
    if (!ctx || !out_frame || can_id > 0x7FFU) {
        return -1;
    }
    if (app_len > SRCS_CANFD_MAX_APP_DATA || (app_len > 0U && !app_data)) {
        return -1;
    }

    size_t raw_len = SRCS_CANFD_HEADER_SIZE + app_len + SRCS_CANFD_MAC_SIZE;
    uint8_t dlc = srcs_canfd_len_to_dlc(raw_len);
    uint8_t padded_len = srcs_canfd_dlc_to_len(dlc);
    if (padded_len < raw_len || padded_len > SRCS_CANFD_MAX_PAYLOAD) {
        return -1;
    }

    std::memset(out_frame, 0, sizeof(*out_frame));
    out_frame->id = can_id;
    out_frame->dlc_code = dlc;
    out_frame->len = padded_len;
    out_frame->fdf = 1U;
    out_frame->brs = 1U;

    uint32_t seq = ctx->tx_seq++;
    out_frame->data[0] = 0x01U; /* Protocol version 1 */
    out_frame->data[1] = msg_type;
    out_frame->data[2] = sender_id;
    out_frame->data[3] = static_cast<uint8_t>(app_len);
    out_frame->data[4] = static_cast<uint8_t>((seq >> 24) & 0xFFU);
    out_frame->data[5] = static_cast<uint8_t>((seq >> 16) & 0xFFU);
    out_frame->data[6] = static_cast<uint8_t>((seq >> 8) & 0xFFU);
    out_frame->data[7] = static_cast<uint8_t>(seq & 0xFFU);

    if (app_len > 0U) {
        std::memcpy(out_frame->data + SRCS_CANFD_HEADER_SIZE, app_data, app_len);
    }

    size_t body_len = static_cast<size_t>(padded_len) - SRCS_CANFD_MAC_SIZE;
    compute_canfd_mac128(ctx->fd_key,
                         can_id,
                         padded_len,
                         out_frame->data,
                         body_len,
                         out_frame->data + body_len);
    return 0;
}

int srcs_canfd_verify_auth(srcs_canfd_sec_ctx_t *ctx,
                           const srcs_canfd_frame_t *frame,
                           uint8_t *out_msg_type,
                           uint8_t *out_sender_id,
                           uint8_t *out_app_data,
                           size_t max_app_len,
                           size_t *out_app_len) {
    if (!ctx || !frame || frame->id > 0x7FFU || frame->fdf != 1U) {
        return -3;
    }
    if (frame->dlc_code > 15U) {
        return -3;
    }
    uint8_t expected_len = srcs_canfd_dlc_to_len(frame->dlc_code);
    if (frame->len != expected_len || frame->len < SRCS_CANFD_HEADER_SIZE + SRCS_CANFD_MAC_SIZE ||
        frame->len > SRCS_CANFD_MAX_PAYLOAD) {
        return -3;
    }
    if (frame->data[0] != 0x01U) {
        return -3;
    }

    uint8_t app_len = frame->data[3];
    size_t body_len = static_cast<size_t>(frame->len) - SRCS_CANFD_MAC_SIZE;
    if (SRCS_CANFD_HEADER_SIZE + static_cast<size_t>(app_len) > body_len) {
        return -3;
    }

    uint8_t expected_mac[SRCS_CANFD_MAC_SIZE];
    compute_canfd_mac128(ctx->fd_key, frame->id, frame->len, frame->data, body_len, expected_mac);
    if (srcs_ct_memcmp(expected_mac, frame->data + body_len, SRCS_CANFD_MAC_SIZE) != 0) {
        return -1;
    }

    uint8_t sender = frame->data[2];
    if (sender >= 16U) {
        return -3;
    }
    uint32_t seq = (static_cast<uint32_t>(frame->data[4]) << 24) |
                   (static_cast<uint32_t>(frame->data[5]) << 16) |
                   (static_cast<uint32_t>(frame->data[6]) << 8) |
                   static_cast<uint32_t>(frame->data[7]);

    if (ctx->slot_init[sender] && seq <= ctx->last_rx_seq[sender]) {
        return -2;
    }
    ctx->slot_init[sender] = 1U;
    ctx->last_rx_seq[sender] = seq;

    if (out_msg_type) {
        *out_msg_type = frame->data[1];
    }
    if (out_sender_id) {
        *out_sender_id = sender;
    }
    if (out_app_len) {
        *out_app_len = app_len;
    }
    if (app_len > 0U) {
        if (!out_app_data || app_len > max_app_len) {
            return -3;
        }
        std::memcpy(out_app_data, frame->data + SRCS_CANFD_HEADER_SIZE, app_len);
    }
    return 0;
}
