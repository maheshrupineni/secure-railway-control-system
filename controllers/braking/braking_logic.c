#include "braking_logic.h"

static void update_brake_pressures(srcs_braking_state_t *st) {
    if (st->eb_latched) {
        st->mode = SRCS_BRAKE_EMERGENCY;
        st->cylinder_pressure_pct = 100U;
        st->brake_pipe_dbar = 0U;                        /* 0.0 bar (vented) */
        st->brake_cyl_dbar = st->cfg.bc_emergency_dbar;  /* 3.6 bar (3.5-3.8 bar) */
    } else if (st->service_cmd_pct > 0U) {
        uint8_t bp_drop = (uint8_t)((st->service_cmd_pct *
            (st->cfg.bp_nominal_dbar - st->cfg.bp_service_min_dbar) + 50U) / 100U);
        uint8_t bc_rise = (uint8_t)((st->service_cmd_pct *
            st->cfg.bc_service_max_dbar + 50U) / 100U);
        st->mode = SRCS_BRAKE_SERVICE;
        st->cylinder_pressure_pct = st->service_cmd_pct;
        st->brake_pipe_dbar = (uint8_t)(st->cfg.bp_nominal_dbar - bp_drop);
        st->brake_cyl_dbar = bc_rise;
    } else {
        st->mode = SRCS_BRAKE_RELEASED;
        st->cylinder_pressure_pct = 0U;
        st->brake_pipe_dbar = st->cfg.bp_nominal_dbar; /* 5.0 bar */
        st->brake_cyl_dbar = 0U;                       /* 0.0 bar */
    }
}

void srcs_braking_init(srcs_braking_state_t *st) {
    if (!st) return;
    srcs_sensor_config_default(&st->cfg);
    st->mode = SRCS_BRAKE_EMERGENCY;
    st->service_cmd_pct = 0U;
    st->cylinder_pressure_pct = 100U;
    st->brake_pipe_dbar = 0U;
    st->brake_cyl_dbar = st->cfg.bc_emergency_dbar;
    st->eb_latched = true;
    st->hw_eb_input = false;
    st->watchdog_fault = false;
    st->last_cmd_tick_ms = 0U;
}

void srcs_braking_set_command(srcs_braking_state_t *st, uint8_t service_pct,
                              bool trigger_eb, bool clear_eb, uint16_t speed_kmh, uint32_t now_ms) {
    if (!st) return;
    st->service_cmd_pct = service_pct > 100U ? 100U : service_pct;
    st->last_cmd_tick_ms = now_ms;
    st->watchdog_fault = false;

    if (trigger_eb) {
        st->eb_latched = true;
    } else if (clear_eb && speed_kmh == 0U && !st->hw_eb_input) {
        st->eb_latched = false;
    }

    update_brake_pressures(st);
}

void srcs_braking_step(srcs_braking_state_t *st, bool hw_eb_pin,
                       uint32_t now_ms, uint32_t watchdog_timeout_ms) {
    if (!st) return;
    st->hw_eb_input = hw_eb_pin;

    if (hw_eb_pin) {
        st->eb_latched = true;
    }
    if (watchdog_timeout_ms > 0U && (now_ms - st->last_cmd_tick_ms) > watchdog_timeout_ms) {
        st->watchdog_fault = true;
        st->eb_latched = true;
    }

    update_brake_pressures(st);
}
