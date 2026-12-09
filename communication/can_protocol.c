#include "can_protocol.h"
#include "../security/crypto/sha256.h"

static void compute_frame_mac24(const uint8_t key[32],
                                uint32_t can_id,
                                uint8_t dlc,
                                uint8_t msg_flags,
                                uint8_t seq,
                                const uint8_t payload3[3],
                                uint8_t mac3[3]) {
    uint8_t input[10];
    uint8_t full_mac[SRCS_SHA256_DIGEST_SIZE];

    input[0] = (uint8_t)((can_id >> 8) & 0xFFU);
    input[1] = (uint8_t)(can_id & 0xFFU);
    input[2] = dlc;
    input[3] = msg_flags;
    input[4] = seq;
    input[5] = payload3[0];
    input[6] = payload3[1];
    input[7] = payload3[2];
    input[8] = 0x52U; /* 'R' domain separator */
    input[9] = 0x43U; /* 'C' domain separator */

    srcs_hmac_sha256(key, 32U, input, sizeof(input), full_mac);
    mac3[0] = full_mac[0];
    mac3[1] = full_mac[1];
    mac3[2] = full_mac[2];
}

void srcs_can_sec_init(srcs_can_sec_ctx_t *ctx, const uint8_t master_ikm[32]) {
    static const uint8_t salt[] = {'S', 'R', 'C', 'S', '-', 'C', 'A', 'N', '-', 'V', '1'};
    static const uint8_t info[] = {'c', 'a', 'n', '-', 'b', 'u', 's', '-', 'm', 'a', 'c'};

    if (!ctx || !master_ikm) {
        return;
    }
    srcs_hkdf_sha256(salt, sizeof(salt), master_ikm, 32U, info, sizeof(info), ctx->bus_key, 32U);
    ctx->tx_seq = 1U;
    ctx->rx_valid_count = 0U;
    ctx->rx_mac_fail_count = 0U;
    ctx->rx_replay_fail_count = 0U;
    for (size_t i = 0; i < 16U; ++i) {
        ctx->last_rx_seq[i] = 0U;
        ctx->slot_init[i] = 0U;
    }
}

int srcs_can_encode_auth(srcs_can_sec_ctx_t *ctx,
                         uint32_t can_id,
                         uint8_t msg_flags,
                         const uint8_t payload3[3],
                         srcs_can_frame_t *out_frame) {
    uint8_t seq8;
    uint8_t mac3[3];

    if (!ctx || !payload3 || !out_frame || can_id > 0x7FFU) {
        return -1;
    }
    seq8 = (uint8_t)(ctx->tx_seq & 0xFFU);
    ctx->tx_seq++;
    if ((ctx->tx_seq & 0xFFU) == 0U) {
        ctx->tx_seq++; /* Avoid 0 wrap ambiguity */
    }

    compute_frame_mac24(ctx->bus_key, can_id, 8U, msg_flags, seq8, payload3, mac3);

    out_frame->id = can_id;
    out_frame->dlc = 8U;
    out_frame->data[0] = msg_flags;
    out_frame->data[1] = seq8;
    out_frame->data[2] = payload3[0];
    out_frame->data[3] = payload3[1];
    out_frame->data[4] = payload3[2];
    out_frame->data[5] = mac3[0];
    out_frame->data[6] = mac3[1];
    out_frame->data[7] = mac3[2];
    return 0;
}

int srcs_can_verify_auth(srcs_can_sec_ctx_t *ctx,
                         uint8_t sender_slot,
                         const srcs_can_frame_t *frame,
                         uint8_t *out_flags,
                         uint8_t out_payload3[3]) {
    uint8_t expected_mac[3];
    uint8_t rx_seq;
    uint8_t delta;

    if (!ctx || !frame || sender_slot >= 16U || frame->dlc != 8U || frame->id > 0x7FFU) {
        return -3;
    }

    compute_frame_mac24(ctx->bus_key,
                        frame->id,
                        frame->dlc,
                        frame->data[0],
                        frame->data[1],
                        &frame->data[2],
                        expected_mac);

    if (srcs_ct_memcmp(expected_mac, &frame->data[5], 3U) != 0) {
        ctx->rx_mac_fail_count++;
        return -1;
    }

    rx_seq = frame->data[1];
    if (ctx->slot_init[sender_slot]) {
        delta = (uint8_t)(rx_seq - (uint8_t)(ctx->last_rx_seq[sender_slot] & 0xFFU));
        /* Accept forward progression (1..127), reject duplicate (0) or stale (>=128). */
        if (delta == 0U || delta >= 128U) {
            ctx->rx_replay_fail_count++;
            return -2;
        }
    }
    ctx->slot_init[sender_slot] = 1U;
    ctx->last_rx_seq[sender_slot] = rx_seq;
    ctx->rx_valid_count++;

    if (out_flags) {
        *out_flags = frame->data[0];
    }
    if (out_payload3) {
        out_payload3[0] = frame->data[2];
        out_payload3[1] = frame->data[3];
        out_payload3[2] = frame->data[4];
    }
    return 0;
}
