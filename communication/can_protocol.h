#ifndef SRCS_CAN_PROTOCOL_H
#define SRCS_CAN_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standard 11-bit Railway CAN IDs (lowest ID = highest bus arbitration priority). */
#define SRCS_CAN_ID_EMERGENCY_CMD    0x080U
#define SRCS_CAN_ID_BRAKE_CMD        0x110U
#define SRCS_CAN_ID_BRAKE_STATUS     0x111U
#define SRCS_CAN_ID_DOOR_CMD         0x120U
#define SRCS_CAN_ID_DOOR_STATUS      0x121U
#define SRCS_CAN_ID_TRACTION_CMD     0x130U
#define SRCS_CAN_ID_TRACTION_STATUS  0x131U
#define SRCS_CAN_ID_TRACTION_SENSORS 0x132U
#define SRCS_CAN_ID_SENSOR_STIMULUS  0x133U
#define SRCS_CAN_ID_HEARTBEAT        0x150U
#define SRCS_CAN_ID_DIAG_ALERT       0x180U

/* ECU logical identifiers (used as authenticated sender slot 1..5 in data[0]). */
typedef enum {
    SRCS_ECU_CTCU     = 0x01,
    SRCS_ECU_TRACTION = 0x02,
    SRCS_ECU_BRAKING  = 0x03,
    SRCS_ECU_DOOR     = 0x04,
    SRCS_ECU_DIAG     = 0x05
} srcs_ecu_id_t;

/* Virtual sensor stimulus targets carried in SRCS_CAN_ID_SENSOR_STIMULUS */
typedef enum {
    SRCS_STIM_CLEAR_ALL      = 0,
    SRCS_STIM_TEMP_C         = 1,
    SRCS_STIM_CURRENT_PCT    = 2,
    SRCS_STIM_VIBRATION_DMM  = 3,
    SRCS_STIM_SPEED_KMH      = 4,
    SRCS_STIM_SENSOR_INVALID = 5,
    SRCS_STIM_RESTORE_SENSOR = 6
} srcs_sensor_stim_t;

/* Classic CAN 2.0A frame (8-byte payload with 24-bit SecOC-style HMAC-SHA256 + 8-bit seq) */
typedef struct {
    uint32_t id;      /* 11-bit standard CAN ID */
    uint8_t  dlc;     /* Always 8 for authenticated control frames */
    uint8_t  data[8]; /* [0]: sender/flags, [1]: seq, [2..4]: 3B payload, [5..7]: 24-bit MAC */
} srcs_can_frame_t;

typedef struct {
    uint8_t  bus_key[32];
    uint32_t tx_seq;
    uint32_t last_rx_seq[16]; /* Per-sender freshness tracking */
    uint8_t  slot_init[16];
    uint32_t rx_valid_count;
    uint32_t rx_mac_fail_count;
    uint32_t rx_replay_fail_count;
} srcs_can_sec_ctx_t;

/* Derive CAN bus HMAC key via HKDF-SHA256 from master IKM and context info. */
void srcs_can_sec_init(srcs_can_sec_ctx_t *ctx, const uint8_t master_ikm[32]);

/* Encode & sign an authenticated 8-byte CAN frame. Returns 0 on success, -1 on error. */
int srcs_can_encode_auth(srcs_can_sec_ctx_t *ctx,
                         uint32_t can_id,
                         uint8_t msg_flags,
                         const uint8_t payload3[3],
                         srcs_can_frame_t *out_frame);

/* Verify MAC and anti-replay freshness counter. Returns 0 if authentic & fresh, -1 MAC fail, -2 replay, -3 invalid. */
int srcs_can_verify_auth(srcs_can_sec_ctx_t *ctx,
                         uint8_t sender_slot,
                         const srcs_can_frame_t *frame,
                         uint8_t *out_flags,
                         uint8_t out_payload3[3]);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_CAN_PROTOCOL_H */
