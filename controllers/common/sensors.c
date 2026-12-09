#include "sensors.h"

void srcs_sensor_config_default(srcs_sensor_config_t *cfg) {
    if (!cfg) return;
    cfg->speed_normal_max_kmh = 160U;
    cfg->speed_warning_max_kmh = 180U;

    cfg->bp_nominal_dbar = 50U;      /* 5.0 bar */
    cfg->bp_service_min_dbar = 34U;  /* 3.4 bar */
    cfg->bc_service_max_dbar = 34U;  /* 3.4 bar */
    cfg->bc_emergency_dbar = 36U;    /* 3.6 bar */

    cfg->temp_ambient_c = 25;
    cfg->temp_warn_c = 65;
    cfg->temp_crit_c = 75;
    cfg->temp_valid_min_c = -40;
    cfg->temp_valid_max_c = 200;

    cfg->rated_current_a = 400U;
    cfg->current_warn_pct = 80U;
    cfg->current_overload_pct = 100U;
    cfg->overload_dwell_samples = 3U;

    cfg->vib_baseline_dmm = 8U;      /* 0.8 mm/s RMS baseline at standstill */
    cfg->vib_warn_dmm = 45U;         /* 4.5 mm/s RMS (ISO 20816-3 Group 2 Flexible Zone B/C) */
    cfg->vib_crit_dmm = 71U;         /* 7.1 mm/s RMS (ISO 20816-3 Group 2 Flexible Zone C/D) */
}

srcs_sensor_level_t srcs_eval_speed_level(const srcs_sensor_config_t *cfg, uint16_t speed_kmh, bool valid) {
    if (!cfg || !valid) return SRCS_LEVEL_FAULT;
    if (speed_kmh > cfg->speed_warning_max_kmh) return SRCS_LEVEL_CRITICAL;
    if (speed_kmh > cfg->speed_normal_max_kmh) return SRCS_LEVEL_WARNING;
    return SRCS_LEVEL_NORMAL;
}

srcs_sensor_level_t srcs_eval_temp_level(const srcs_sensor_config_t *cfg, int16_t temp_c, bool valid) {
    if (!cfg || !valid || temp_c < cfg->temp_valid_min_c || temp_c > cfg->temp_valid_max_c) {
        return SRCS_LEVEL_FAULT;
    }
    if (temp_c > cfg->temp_crit_c) return SRCS_LEVEL_CRITICAL;
    if (temp_c >= cfg->temp_warn_c) return SRCS_LEVEL_WARNING;
    return SRCS_LEVEL_NORMAL;
}

srcs_sensor_level_t srcs_eval_current_level(const srcs_sensor_config_t *cfg, uint8_t current_pct,
                                            bool overload_latched, bool valid) {
    if (!cfg || !valid) return SRCS_LEVEL_FAULT;
    if (overload_latched || current_pct > cfg->current_overload_pct) return SRCS_LEVEL_CRITICAL;
    if (current_pct > cfg->current_warn_pct) return SRCS_LEVEL_WARNING;
    return SRCS_LEVEL_NORMAL;
}

srcs_sensor_level_t srcs_eval_vibration_level(const srcs_sensor_config_t *cfg, uint8_t vib_dmm, bool valid) {
    if (!cfg || !valid || vib_dmm == 255U) return SRCS_LEVEL_FAULT;
    if (vib_dmm >= cfg->vib_crit_dmm) return SRCS_LEVEL_CRITICAL;
    if (vib_dmm >= cfg->vib_warn_dmm) return SRCS_LEVEL_WARNING;
    return SRCS_LEVEL_NORMAL;
}

const char *srcs_level_str(srcs_sensor_level_t lvl) {
    switch (lvl) {
    case SRCS_LEVEL_NORMAL: return "NORMAL";
    case SRCS_LEVEL_WARNING: return "WARNING";
    case SRCS_LEVEL_CRITICAL: return "CRITICAL";
    case SRCS_LEVEL_FAULT: return "SENSOR_FAULT";
    default: return "UNKNOWN";
    }
}

uint8_t srcs_vib_pct_to_dmm(const srcs_sensor_config_t *cfg, uint8_t pct) {
    uint8_t base = cfg ? cfg->vib_baseline_dmm : 8U;
    uint8_t clamped = pct > 100U ? 100U : pct;
    uint16_t dmm = (uint16_t)base + (uint16_t)clamped; /* 0% -> 0.8, 50% -> 5.8, 100% -> 10.8 mm/s RMS */
    if (dmm > 250U) dmm = 250U;
    return (uint8_t)dmm;
}
