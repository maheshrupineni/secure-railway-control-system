#ifndef SRCS_DIAG_LOGIC_H
#define SRCS_DIAG_LOGIC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t total_can_rx;
    uint32_t mac_failures;
    uint32_t replay_rejections;
    uint32_t security_alerts;
    uint16_t last_speed_kmh;
    uint8_t  last_brake_pct;
    uint8_t  last_bp_dbar;
    uint8_t  last_bc_dbar;
    uint8_t  last_door_locked;
    uint8_t  eth_link_up;
} srcs_diag_state_t;

void srcs_diag_init(srcs_diag_state_t *st);
void srcs_diag_record_can_result(srcs_diag_state_t *st, int verify_rc);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_DIAG_LOGIC_H */
