#ifndef SRCS_BRAKING_LOGIC_H
#define SRCS_BRAKING_LOGIC_H

#include "../common/sensors.h"
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SRCS_BRAKE_RELEASED  = 0,
    SRCS_BRAKE_SERVICE   = 1,
    SRCS_BRAKE_EMERGENCY = 2
} srcs_brake_mode_t;

typedef struct {
    srcs_sensor_config_t cfg;
    srcs_brake_mode_t    mode;
    uint8_t              service_cmd_pct;
    uint8_t              cylinder_pressure_pct;  /* 0..100 % demand/force indicator */
    uint8_t              brake_pipe_dbar;        /* 0.1 bar: 50 = 5.0 bar nominal, 0 = EB vented */
    uint8_t              brake_cyl_dbar;         /* 0.1 bar: 0 = 0.0 bar released, 36 = 3.6 bar EB */
    bool                 eb_latched;
    bool                 hw_eb_input;
    bool                 watchdog_fault;
    uint32_t             last_cmd_tick_ms;
} srcs_braking_state_t;

void srcs_braking_init(srcs_braking_state_t *st);
void srcs_braking_set_command(srcs_braking_state_t *st, uint8_t service_pct,
                              bool trigger_eb, bool clear_eb, uint16_t speed_kmh, uint32_t now_ms);
void srcs_braking_step(srcs_braking_state_t *st, bool hw_eb_pin,
                       uint32_t now_ms, uint32_t watchdog_timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_BRAKING_LOGIC_H */
