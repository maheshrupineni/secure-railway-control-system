#include "traction_logic.h"

srcs_speed_zone_t srcs_traction_classify_speed(uint16_t speed_kmh) {
    if (speed_kmh > SRCS_SPEED_WARNING_MAX_KMH) {
        return SRCS_SPEED_EMERGENCY;
    }
    if (speed_kmh > SRCS_SPEED_NORMAL_MAX_KMH) {
        return SRCS_SPEED_WARNING;
    }
    return SRCS_SPEED_NORMAL;
}

static void refresh_sensor_flags(srcs_traction_state_t *st) {
    srcs_sensor_level_t sp_lvl = srcs_eval_speed_level(&st->cfg, st->speed_kmh, st->speed_sensor_valid);
    srcs_sensor_level_t tm_lvl = srcs_eval_temp_level(&st->cfg, st->bearing_temp_c, st->temp_sensor_valid);
    srcs_sensor_level_t cu_lvl = srcs_eval_current_level(&st->cfg, st->motor_current_pct,
                                                         st->overload_fault, st->current_sensor_valid);
    srcs_sensor_level_t vb_lvl = srcs_eval_vibration_level(&st->cfg, st->vibration_dmm, st->vib_sensor_valid);

    st->overspeed_warning = (sp_lvl == SRCS_LEVEL_WARNING || sp_lvl == SRCS_LEVEL_CRITICAL);
    if (sp_lvl == SRCS_LEVEL_CRITICAL) {
        st->overspeed_fault = true;
    }
    st->speed_zone = st->overspeed_fault
        ? SRCS_SPEED_EMERGENCY
        : (st->overspeed_warning ? SRCS_SPEED_WARNING : SRCS_SPEED_NORMAL);

    st->overheat_warning = (tm_lvl == SRCS_LEVEL_WARNING || tm_lvl == SRCS_LEVEL_CRITICAL);
    st->overheat_critical = (tm_lvl == SRCS_LEVEL_CRITICAL);

    st->overcurrent_warning = (cu_lvl == SRCS_LEVEL_WARNING || cu_lvl == SRCS_LEVEL_CRITICAL);

    st->vibration_warning = (vb_lvl == SRCS_LEVEL_WARNING || vb_lvl == SRCS_LEVEL_CRITICAL);
    st->vibration_critical = (vb_lvl == SRCS_LEVEL_CRITICAL);

    st->sensor_fault = (sp_lvl == SRCS_LEVEL_FAULT) ||
                       (tm_lvl == SRCS_LEVEL_FAULT) ||
                       (cu_lvl == SRCS_LEVEL_FAULT) ||
                       (vb_lvl == SRCS_LEVEL_FAULT);
}

void srcs_traction_init(srcs_traction_state_t *st) {
    if (!st) return;
    srcs_sensor_config_default(&st->cfg);

    st->speed_kmh = SRCS_INITIAL_SPEED_KMH;
    st->throttle_cmd_pct = SRCS_INITIAL_THROTTLE_PCT;
    st->applied_torque_pct = SRCS_INITIAL_THROTTLE_PCT;
    st->service_brake_pct = 0U;
    st->brake_cyl_dbar = 36U;
    st->doors_closed_locked = true;
    st->emergency_brake_active = true;
    st->traction_inhibited = true;

    st->speed_sensor_valid = true;
    st->overspeed_warning = false;
    st->overspeed_fault = false;
    st->speed_zone = SRCS_SPEED_NORMAL;

    st->bearing_temp_deci_c = 250; /* 25.0 C ambient at standstill */
    st->bearing_temp_c = 25;
    st->temp_sensor_valid = true;
    st->temp_override_active = false;
    st->temp_override_c = 25;
    st->overheat_warning = false;
    st->overheat_critical = false;

    st->motor_current_pct = 0U;
    st->current_sensor_valid = true;
    st->current_override_active = false;
    st->current_override_pct = 0U;
    st->overload_dwell_count = 0U;
    st->overcurrent_warning = false;
    st->overload_fault = false;

    st->vibration_dmm = st->cfg.vib_baseline_dmm; /* 1.2 mm/s */
    st->vib_sensor_valid = true;
    st->vib_override_active = false;
    st->vib_override_dmm = st->cfg.vib_baseline_dmm;
    st->vibration_warning = false;
    st->vibration_critical = false;

    st->sensor_fault = false;
    st->last_cmd_tick_ms = 0U;
    st->watchdog_tripped = false;
}

void srcs_traction_set_command(srcs_traction_state_t *st, uint8_t throttle_pct,
                               bool doors_closed_locked, bool eb_active, uint32_t now_ms) {
    if (!st) return;
    st->throttle_cmd_pct = throttle_pct > 100U ? 100U : throttle_pct;
    st->doors_closed_locked = doors_closed_locked;
    st->emergency_brake_active = eb_active;
    st->last_cmd_tick_ms = now_ms;
    st->watchdog_tripped = false;
}

void srcs_traction_set_brake_state(srcs_traction_state_t *st, uint8_t service_brake_pct, uint8_t brake_cyl_dbar) {
    if (!st) return;
    st->service_brake_pct = service_brake_pct > 100U ? 100U : service_brake_pct;
    st->brake_cyl_dbar = brake_cyl_dbar;
}

void srcs_traction_set_brake_pct(srcs_traction_state_t *st, uint8_t service_brake_pct) {
    if (!st) return;
    uint8_t clamped = service_brake_pct > 100U ? 100U : service_brake_pct;
    st->service_brake_pct = clamped;
    st->brake_cyl_dbar = (uint8_t)((clamped * st->cfg.bc_service_max_dbar + 50U) / 100U);
}

void srcs_traction_inject_temp(srcs_traction_state_t *st, int16_t temp_c) {
    if (!st) return;
    st->temp_override_active = true;
    st->temp_override_c = temp_c;
    st->bearing_temp_c = temp_c;
    st->bearing_temp_deci_c = (int16_t)(temp_c * 10);
    st->temp_sensor_valid = (temp_c >= st->cfg.temp_valid_min_c && temp_c <= st->cfg.temp_valid_max_c);
    refresh_sensor_flags(st);
}

void srcs_traction_inject_current(srcs_traction_state_t *st, uint8_t current_pct) {
    if (!st) return;
    st->current_override_active = true;
    st->current_override_pct = current_pct;
    st->motor_current_pct = current_pct;
    st->current_sensor_valid = true;
    if (current_pct > st->cfg.current_overload_pct) {
        st->overload_dwell_count = st->cfg.overload_dwell_samples;
        st->overload_fault = true;
    } else {
        st->overload_dwell_count = 0U;
        st->overload_fault = false;
    }
    refresh_sensor_flags(st);
}

void srcs_traction_inject_vibration(srcs_traction_state_t *st, uint8_t vib_dmm) {
    if (!st) return;
    st->vib_override_active = true;
    st->vib_override_dmm = vib_dmm;
    st->vibration_dmm = vib_dmm;
    st->vib_sensor_valid = (vib_dmm != 255U);
    refresh_sensor_flags(st);
}

void srcs_traction_inject_speed(srcs_traction_state_t *st, uint16_t speed_kmh) {
    if (!st) return;
    st->speed_kmh = speed_kmh > SRCS_MAX_PHYSICS_SPEED_KMH ? SRCS_MAX_PHYSICS_SPEED_KMH : speed_kmh;
    st->speed_sensor_valid = true;
    refresh_sensor_flags(st);
    if (st->overspeed_fault) {
        st->traction_inhibited = true;
        st->applied_torque_pct = 0U;
        st->throttle_cmd_pct = 0U;
    }
}

void srcs_traction_inject_sensor_fault(srcs_traction_state_t *st, bool fault_active) {
    if (!st) return;
    if (fault_active) {
        st->temp_sensor_valid = false;
        st->vib_sensor_valid = false;
        st->bearing_temp_c = 255;
        st->vibration_dmm = 255U;
    } else {
        st->temp_sensor_valid = true;
        st->vib_sensor_valid = true;
        st->speed_sensor_valid = true;
        st->current_sensor_valid = true;
        st->bearing_temp_c = (int16_t)(st->bearing_temp_deci_c / 10);
        st->vibration_dmm = st->cfg.vib_baseline_dmm;
    }
    refresh_sensor_flags(st);
}

void srcs_traction_clear_sensor_overrides(srcs_traction_state_t *st) {
    if (!st) return;
    st->temp_override_active = false;
    st->current_override_active = false;
    st->vib_override_active = false;
    st->speed_sensor_valid = true;
    st->temp_sensor_valid = true;
    st->current_sensor_valid = true;
    st->vib_sensor_valid = true;
    st->bearing_temp_deci_c = (int16_t)(st->cfg.temp_ambient_c * 10);
    st->bearing_temp_c = st->cfg.temp_ambient_c;
    st->vibration_dmm = st->cfg.vib_baseline_dmm;
    st->overload_dwell_count = 0U;
    st->overload_fault = false;
    st->overheat_warning = false;
    st->overheat_critical = false;
    st->overcurrent_warning = false;
    st->vibration_warning = false;
    st->vibration_critical = false;
    st->sensor_fault = false;
}

void srcs_traction_step(srcs_traction_state_t *st, uint32_t now_ms, uint32_t watchdog_timeout_ms) {
    if (!st) return;

    if (watchdog_timeout_ms > 0U && (now_ms - st->last_cmd_tick_ms) > watchdog_timeout_ms) {
        st->watchdog_tripped = true;
    }

    refresh_sensor_flags(st);

    /* Interlock & protection decision */
    if (st->emergency_brake_active || st->service_brake_pct > 0U ||
        !st->doors_closed_locked || st->watchdog_tripped ||
        st->overspeed_fault || st->overheat_critical ||
        st->overload_fault || st->vibration_critical || st->sensor_fault) {
        st->traction_inhibited = true;
        st->applied_torque_pct = 0U;
        if (st->emergency_brake_active || st->overspeed_fault) {
            st->throttle_cmd_pct = 0U;
        }
    } else {
        st->traction_inhibited = false;
        st->applied_torque_pct = st->throttle_cmd_pct;
    }

    /* Sensor 1: Speed kinematics (50% cruise -> 130 km/h, 70% -> 182 km/h, 100% -> 210 km/h) */
    uint16_t target_spd = (uint16_t)((st->applied_torque_pct * 260U) / 100U);
    if (target_spd > SRCS_MAX_PHYSICS_SPEED_KMH) {
        target_spd = SRCS_MAX_PHYSICS_SPEED_KMH;
    }

    if (st->emergency_brake_active) {
        uint8_t eb_dbar = st->brake_cyl_dbar >= 30U ? st->brake_cyl_dbar : st->cfg.bc_emergency_dbar;
        uint16_t decel = (uint16_t)(eb_dbar / 4U + 1U); /* ~10 km/h per tick at 3.6 bar */
        st->speed_kmh = st->speed_kmh > decel ? (uint16_t)(st->speed_kmh - decel) : 0U;
    } else if (st->service_brake_pct > 0U) {
        uint8_t bc = st->brake_cyl_dbar > 0U
            ? st->brake_cyl_dbar
            : (uint8_t)((st->service_brake_pct * st->cfg.bc_service_max_dbar + 50U) / 100U);
        uint16_t decel = (uint16_t)(bc / 4U + 1U); /* 25%->3, 50%->5, 100%->9 km/h/tick */
        st->speed_kmh = st->speed_kmh > decel ? (uint16_t)(st->speed_kmh - decel) : 0U;
    } else if (st->applied_torque_pct > 0U) {
        if (st->speed_kmh < target_spd) {
            uint16_t accel = (uint16_t)(st->applied_torque_pct / 25U + 1U);
            uint16_t next_spd = (uint16_t)(st->speed_kmh + accel);
            st->speed_kmh = next_spd > target_spd ? target_spd : next_spd;
        } else if (st->speed_kmh > target_spd) {
            st->speed_kmh = (uint16_t)(st->speed_kmh - 1U);
        }
    } else if (st->speed_kmh > 0U) {
        st->speed_kmh = st->speed_kmh > 1U ? (uint16_t)(st->speed_kmh - 1U) : 0U;
    }

    /* Sensor 4: Motor current (% rated) responds to traction demand & acceleration load */
    if (!st->current_override_active) {
        if (st->applied_torque_pct == 0U) {
            st->motor_current_pct = 0U;
        } else {
            uint16_t load_boost = (st->speed_kmh < target_spd)
                ? (uint16_t)((target_spd - st->speed_kmh) / 6U)
                : 0U;
            if (load_boost > 18U) load_boost = 18U;
            uint16_t cur = (uint16_t)st->applied_torque_pct + load_boost;
            if (cur > 150U) cur = 150U;
            st->motor_current_pct = (uint8_t)cur;
        }
    }

    /* Brief-peak filtering for motor current overload (> 100% rated for >= dwell samples) */
    if (st->motor_current_pct > st->cfg.current_overload_pct) {
        if (st->overload_dwell_count < 250U) {
            st->overload_dwell_count++;
        }
        if (st->overload_dwell_count >= st->cfg.overload_dwell_samples) {
            st->overload_fault = true;
        }
    } else {
        st->overload_dwell_count = 0U;
    }

    /* Sensor 3: Motor bearing temperature responds to motor current^2 and operating duration */
    if (!st->temp_override_active && st->temp_sensor_valid) {
        int32_t eq_deci = (int32_t)st->cfg.temp_ambient_c * 10 +
                          ((int32_t)st->motor_current_pct * (int32_t)st->motor_current_pct) / 25;
        int32_t diff = eq_deci - (int32_t)st->bearing_temp_deci_c;
        int32_t delta = 0;
        if (diff > 0) {
            delta = (diff + 14) / 15;
            if (delta < 1 && diff >= 3) delta = 1;
        } else if (diff < 0) {
            delta = (diff - 19) / 20;
            if (delta > -1 && diff <= -3) delta = -1;
        }
        st->bearing_temp_deci_c = (int16_t)(st->bearing_temp_deci_c + delta);
        st->bearing_temp_c = (int16_t)((st->bearing_temp_deci_c + 5) / 10);
    }

    /* Sensor 5: Vibration baseline responds slightly to speed unless overridden/faulted */
    if (!st->vib_override_active && st->vib_sensor_valid) {
        uint16_t dyn_vib = (uint16_t)(st->cfg.vib_baseline_dmm + (st->speed_kmh / 16U)); /* 0->0.8, 130->1.6 mm/s */
        if (dyn_vib > 22U) dyn_vib = 22U;
        st->vibration_dmm = (uint8_t)dyn_vib;
    }

    refresh_sensor_flags(st);
    if (st->overspeed_fault || st->overheat_critical || st->overload_fault ||
        st->vibration_critical || st->sensor_fault) {
        st->traction_inhibited = true;
        st->applied_torque_pct = 0U;
        if (st->overspeed_fault) {
            st->throttle_cmd_pct = 0U;
        }
    }
}
