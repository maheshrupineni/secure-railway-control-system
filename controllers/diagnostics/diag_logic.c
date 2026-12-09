#include "diag_logic.h"

void srcs_diag_init(srcs_diag_state_t *st) {
    if (!st) return;
    st->total_can_rx = 0U;
    st->mac_failures = 0U;
    st->replay_rejections = 0U;
    st->security_alerts = 0U;
    st->last_speed_kmh = 0U;
    st->last_brake_pct = 100U;
    st->last_bp_dbar = 0U;
    st->last_bc_dbar = 36U;
    st->last_door_locked = 1U;
    st->eth_link_up = 0U;
}

void srcs_diag_record_can_result(srcs_diag_state_t *st, int verify_rc) {
    if (!st) return;
    st->total_can_rx++;
    if (verify_rc == -1) {
        st->mac_failures++;
        st->security_alerts++;
    } else if (verify_rc == -2) {
        st->replay_rejections++;
        st->security_alerts++;
    }
}
