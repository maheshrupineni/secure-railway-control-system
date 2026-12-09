#ifndef SRCS_TRACTION_LOGIC_H
#define SRCS_TRACTION_LOGIC_H

#include "../common/sensors.h"
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Overspeed protection thresholds:
 * NORMAL:    0..160 km/h
 * WARNING:   >160..180 km/h
 * EMERGENCY: >180 km/h
 */
#define SRCS_INITIAL_SPEED_KMH     0U
#define SRCS_INITIAL_THROTTLE_PCT  0U
#define SRCS_SPEED_NORMAL_MAX_KMH  160U
#define SRCS_SPEED_WARNING_MAX_KMH 180U
#define SRCS_OVERSPEED_TRIP_KMH    181U
#define SRCS_MAX_PHYSICS_SPEED_KMH 210U

typedef enum {
    SRCS_SPEED_NORMAL    = 0,
    SRCS_SPEED_WARNING   = 1,
    SRCS_SPEED_EMERGENCY = 2
} srcs_speed_zone_t;

typedef struct {
    srcs_sensor_config_t cfg;

    /* Kinematics & traction */
    uint16_t          speed_kmh;
    uint8_t           throttle_cmd_pct;
    uint8_t           applied_torque_pct;
    uint8_t           service_brake_pct;
    uint8_t           brake_cyl_dbar;
    bool              doors_closed_locked;
    bool              emergency_brake_active;
    bool              traction_inhibited;

    /* Sensor 1: Speed */
    bool              speed_sensor_valid;
    bool              overspeed_warning;
    bool              overspeed_fault;
    srcs_speed_zone_t speed_zone;

    /* Sensor 3: Motor Bearing Temperature */
    int16_t           bearing_temp_deci_c; /* 350 = 35.0 C */
    int16_t           bearing_temp_c;
    bool              temp_sensor_valid;
    bool              temp_override_active;
    int16_t           temp_override_c;
    bool              overheat_warning;
    bool              overheat_critical;

    /* Sensor 4: Motor Current (% of configurable rated current) */
    uint8_t           motor_current_pct;
    bool              current_sensor_valid;
    bool              current_override_active;
    uint8_t           current_override_pct;
    uint8_t           overload_dwell_count;
    bool              overcurrent_warning;
    bool              overload_fault;

    /* Sensor 5: Bogie/Motor Vibration (0.1 mm/s) */
    uint8_t           vibration_dmm;
    bool              vib_sensor_valid;
    bool              vib_override_active;
    uint8_t           vib_override_dmm;
    bool              vibration_warning;
    bool              vibration_critical;

    /* Aggregate sensor fault & watchdog */
    bool              sensor_fault;
    uint32_t          last_cmd_tick_ms;
    bool              watchdog_tripped;
} srcs_traction_state_t;

void srcs_traction_init(srcs_traction_state_t *st);
void srcs_traction_set_command(srcs_traction_state_t *st, uint8_t throttle_pct,
                               bool doors_closed_locked, bool eb_active, uint32_t now_ms);
void srcs_traction_set_brake_state(srcs_traction_state_t *st, uint8_t service_brake_pct, uint8_t brake_cyl_dbar);
void srcs_traction_set_brake_pct(srcs_traction_state_t *st, uint8_t service_brake_pct);
void srcs_traction_step(srcs_traction_state_t *st, uint32_t now_ms, uint32_t watchdog_timeout_ms);
srcs_speed_zone_t srcs_traction_classify_speed(uint16_t speed_kmh);

/* External virtual sensor stimulus / fault injection (processed inside firmware) */
void srcs_traction_inject_temp(srcs_traction_state_t *st, int16_t temp_c);
void srcs_traction_inject_current(srcs_traction_state_t *st, uint8_t current_pct);
void srcs_traction_inject_vibration(srcs_traction_state_t *st, uint8_t vib_dmm);
void srcs_traction_inject_speed(srcs_traction_state_t *st, uint16_t speed_kmh);
void srcs_traction_inject_sensor_fault(srcs_traction_state_t *st, bool fault_active);
void srcs_traction_clear_sensor_overrides(srcs_traction_state_t *st);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_TRACTION_LOGIC_H */
