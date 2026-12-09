#ifndef SRCS_SENSORS_H
#define SRCS_SENSORS_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SRCS_LEVEL_NORMAL   = 0,
    SRCS_LEVEL_WARNING  = 1,
    SRCS_LEVEL_CRITICAL = 2,
    SRCS_LEVEL_FAULT    = 3
} srcs_sensor_level_t;

typedef struct {
    /* Sensor 1: Speed limits (km/h) */
    uint16_t speed_normal_max_kmh;   /* 160 */
    uint16_t speed_warning_max_kmh;  /* 180 */

    /* Sensor 2: Air-brake reference model (0.1 bar = deci-bar) */
    uint8_t  bp_nominal_dbar;        /* 50 (5.0 bar) */
    uint8_t  bp_service_min_dbar;    /* 34 (3.4 bar) */
    uint8_t  bc_service_max_dbar;    /* 34 (3.4 bar) */
    uint8_t  bc_emergency_dbar;      /* 36 (3.6 bar, within 3.5-3.8 bar) */

    /* Sensor 3: Motor bearing temperature provisional thresholds (deg C) */
    int16_t  temp_ambient_c;         /* 25 C */
    int16_t  temp_warn_c;            /* 65 C (<65 NORMAL, 65..75 WARNING) */
    int16_t  temp_crit_c;            /* 75 C (>75 CRITICAL) */
    int16_t  temp_valid_min_c;       /* -40 C */
    int16_t  temp_valid_max_c;       /* 200 C */

    /* Sensor 4: Motor current (% of configurable rated current) */
    uint16_t rated_current_a;        /* 400 A configurable */
    uint8_t  current_warn_pct;       /* 80% */
    uint8_t  current_overload_pct;   /* 100% */
    uint8_t  overload_dwell_samples; /* 3 consecutive samples to filter brief peaks */

    /* Sensor 5: Vibration relative to configurable baseline (0.1 mm/s RMS)
     * Illustrative ISO 20816-3 Group 2 (15-300 kW flexible support) zones:
     *   Zone A/B (Normal): <= 4.5 mm/s RMS (baseline 0.8 mm/s RMS at standstill)
     *   Zone C (Warning):  >= 4.5 mm/s RMS
     *   Zone D (Critical): >= 7.1 mm/s RMS
     */
    uint8_t  vib_baseline_dmm;       /* 8  (0.8 mm/s RMS) */
    uint8_t  vib_warn_dmm;           /* 45 (4.5 mm/s RMS) */
    uint8_t  vib_crit_dmm;           /* 71 (7.1 mm/s RMS) */
} srcs_sensor_config_t;

void srcs_sensor_config_default(srcs_sensor_config_t *cfg);

srcs_sensor_level_t srcs_eval_speed_level(const srcs_sensor_config_t *cfg, uint16_t speed_kmh, bool valid);
srcs_sensor_level_t srcs_eval_temp_level(const srcs_sensor_config_t *cfg, int16_t temp_c, bool valid);
srcs_sensor_level_t srcs_eval_current_level(const srcs_sensor_config_t *cfg, uint8_t current_pct,
                                            bool overload_latched, bool valid);
srcs_sensor_level_t srcs_eval_vibration_level(const srcs_sensor_config_t *cfg, uint8_t vib_dmm, bool valid);

const char *srcs_level_str(srcs_sensor_level_t lvl);
uint8_t srcs_vib_pct_to_dmm(const srcs_sensor_config_t *cfg, uint8_t pct);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_SENSORS_H */
