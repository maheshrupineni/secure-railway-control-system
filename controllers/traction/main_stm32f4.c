#include "../common/rtos_kernel.h"
#include "../common/stm32f4_hal.h"
#include "../../communication/can_protocol.h"
#include "../../security/crypto/crypto_keys.h"
#include "traction_logic.h"

static srcs_traction_state_t g_trac;
static srcs_can_sec_ctx_t g_can_sec;
static bool g_door_locked = true;
static bool g_eb_active = true;
static uint8_t g_service_brake_pct = 0U;
static uint8_t g_brake_cyl_dbar = 36U;
static uint8_t g_cmd_throttle = SRCS_INITIAL_THROTTLE_PCT;
static bool g_overspeed_eb_sent = false;

static void publish_traction_can(void) {
    srcs_can_frame_t tx;
    uint8_t tflags = (uint8_t)(
        (g_trac.traction_inhibited ? 0x01U : 0U) |
        (g_trac.overspeed_fault ? 0x02U : 0U) |
        (g_trac.overspeed_warning ? 0x04U : 0U) |
        (g_trac.watchdog_tripped ? 0x08U : 0U) |
        (g_trac.overcurrent_warning ? 0x10U : 0U) |
        (g_trac.overload_fault ? 0x20U : 0U) |
        (g_trac.overheat_warning ? 0x40U : 0U) |
        (g_trac.overheat_critical ? 0x80U : 0U)
    );
    uint8_t p[3] = {
        (uint8_t)(g_trac.speed_kmh & 0xFFU),
        g_trac.applied_torque_pct,
        tflags
    };
    if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_STATUS, SRCS_ECU_TRACTION, p, &tx) == 0) {
        (void)hal_can_send(&tx);
    }

    uint8_t temp_byte = g_trac.temp_sensor_valid ? (uint8_t)g_trac.bearing_temp_c : 255U;
    uint8_t vib_byte = g_trac.vib_sensor_valid ? g_trac.vibration_dmm : 255U;
    if (g_trac.sensor_fault) {
        if (!g_trac.temp_sensor_valid) temp_byte = 255U;
        if (!g_trac.vib_sensor_valid) vib_byte = 255U;
    }
    uint8_t sp[3] = {
        g_trac.motor_current_pct,
        temp_byte,
        vib_byte
    };
    if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_SENSORS, SRCS_ECU_TRACTION, sp, &tx) == 0) {
        (void)hal_can_send(&tx);
    }
}

static void task_can_rx(void *arg) {
    (void)arg;
    srcs_can_frame_t rx;
    while (hal_can_recv(&rx) > 0) {
        uint8_t flags = 0U;
        uint8_t payload[3] = {0};
        uint8_t slot = (uint8_t)(rx.data[0] & 0x0FU);
        int rc = srcs_can_verify_auth(&g_can_sec, slot, &rx, &flags, payload);
        if (rc != 0) {
            srcs_can_frame_t alert_tx;
            uint8_t ap[3] = {(uint8_t)(-rc), (uint8_t)(rx.id & 0xFFU), SRCS_ECU_TRACTION};
            if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DIAG_ALERT, SRCS_ECU_TRACTION, ap, &alert_tx) == 0) {
                (void)hal_can_send(&alert_tx);
            }
            hal_uart_puts("[TRACTION][SEC_ALERT] CAN_AUTH_FAIL rc=");
            hal_uart_put_dec((uint32_t)(-rc));
            hal_uart_puts("\r\n");
            continue;
        }
        uint32_t now = xTaskGetTickCount();
        if (rx.id == SRCS_CAN_ID_TRACTION_CMD) {
            if (payload[2] == 2U) {
                /* Full reset to initial safe standstill state (0 km/h, 0% throttle, EB applied) */
                srcs_traction_init(&g_trac);
                g_trac.last_cmd_tick_ms = now;
                g_cmd_throttle = SRCS_INITIAL_THROTTLE_PCT;
                g_door_locked = true;
                g_eb_active = true;
                g_service_brake_pct = 0U;
                g_brake_cyl_dbar = 36U;
                g_overspeed_eb_sent = false;
                publish_traction_can();
                continue;
            }
            if (payload[1] == 1U) {
                if (g_trac.speed_kmh == 0U) {
                    g_trac.overspeed_fault = false;
                    g_trac.overspeed_warning = false;
                    g_trac.speed_zone = SRCS_SPEED_NORMAL;
                    g_trac.overload_fault = false;
                    g_trac.overload_dwell_count = 0U;
                    g_trac.overcurrent_warning = false;
                    g_trac.watchdog_tripped = false;
                    g_overspeed_eb_sent = false;
                    g_cmd_throttle = 0U;
                }
            }
            if (payload[2] == 1U) {
                srcs_traction_inject_speed(&g_trac, 185U);
                g_cmd_throttle = 0U;
            } else if (payload[1] == 0U) {
                g_cmd_throttle = payload[0];
            }
            srcs_traction_set_command(&g_trac, g_cmd_throttle, g_door_locked, g_eb_active, now);
            publish_traction_can();
        } else if (rx.id == SRCS_CAN_ID_SENSOR_STIMULUS) {
            uint8_t stim = payload[0];
            uint16_t val = (uint16_t)payload[1] | ((uint16_t)payload[2] << 8);
            if (stim == SRCS_STIM_TEMP_C) {
                srcs_traction_inject_temp(&g_trac, (int16_t)val);
            } else if (stim == SRCS_STIM_CURRENT_PCT) {
                srcs_traction_inject_current(&g_trac, (uint8_t)val);
            } else if (stim == SRCS_STIM_VIBRATION_DMM) {
                srcs_traction_inject_vibration(&g_trac, (uint8_t)val);
            } else if (stim == SRCS_STIM_SPEED_KMH) {
                srcs_traction_inject_speed(&g_trac, val);
                if (g_trac.overspeed_fault) g_cmd_throttle = 0U;
            } else if (stim == SRCS_STIM_SENSOR_INVALID) {
                srcs_traction_inject_sensor_fault(&g_trac, true);
            } else if (stim == SRCS_STIM_RESTORE_SENSOR || stim == SRCS_STIM_CLEAR_ALL) {
                srcs_traction_clear_sensor_overrides(&g_trac);
            }
            publish_traction_can();
        } else if (rx.id == SRCS_CAN_ID_EMERGENCY_CMD) {
            g_eb_active = (payload[0] != 0U);
            if (g_eb_active) {
                g_cmd_throttle = 0U;
            }
            srcs_traction_set_command(&g_trac, g_cmd_throttle, g_door_locked, g_eb_active, now);
        } else if (rx.id == SRCS_CAN_ID_DOOR_STATUS) {
            g_door_locked = ((payload[1] & 0x01U) != 0U);
            if (!g_door_locked) {
                g_cmd_throttle = 0U;
            }
            srcs_traction_set_command(&g_trac, g_cmd_throttle, g_door_locked, g_eb_active, now);
        } else if (rx.id == SRCS_CAN_ID_BRAKE_STATUS) {
            uint8_t bmode = (uint8_t)(payload[2] & 0x03U);
            g_brake_cyl_dbar = payload[0];
            g_eb_active = ((payload[2] & 0x04U) != 0U) || (bmode == 2U);
            if (bmode == 1U) {
                g_service_brake_pct = (uint8_t)((g_brake_cyl_dbar * 100U + 17U) / 34U);
                if (g_service_brake_pct == 0U && g_brake_cyl_dbar > 0U) g_service_brake_pct = 1U;
            } else {
                g_service_brake_pct = 0U;
            }
            if (g_eb_active || g_service_brake_pct > 0U) {
                g_cmd_throttle = 0U;
            }
            srcs_traction_set_brake_state(&g_trac, g_service_brake_pct, g_brake_cyl_dbar);
            srcs_traction_set_command(&g_trac, g_cmd_throttle, g_door_locked, g_eb_active, now);
        } else if (rx.id == SRCS_CAN_ID_HEARTBEAT) {
            g_trac.last_cmd_tick_ms = now;
            g_trac.watchdog_tripped = false;
        }
    }
}

static void task_traction_ctrl(void *arg) {
    (void)arg;
    uint32_t now = xTaskGetTickCount();
    srcs_traction_step(&g_trac, now, 5000U);
    if (g_trac.traction_inhibited) {
        g_cmd_throttle = 0U;
    }
    hal_led_set(!g_trac.traction_inhibited && g_trac.applied_torque_pct > 0U);

    if (g_trac.overspeed_fault && !g_overspeed_eb_sent) {
        srcs_can_frame_t eb_tx;
        uint8_t ebp[3] = {1U, SRCS_ECU_TRACTION, 0U};
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_EMERGENCY_CMD, SRCS_ECU_TRACTION, ebp, &eb_tx) == 0) {
            (void)hal_can_send(&eb_tx);
            g_overspeed_eb_sent = true;
        }
    }

    publish_traction_can();

    hal_uart_puts("[TRACTION] spd=");
    hal_uart_put_dec(g_trac.speed_kmh);
    hal_uart_puts(" cur=");
    hal_uart_put_dec(g_trac.motor_current_pct);
    hal_uart_puts("% temp=");
    hal_uart_put_dec((uint32_t)(g_trac.bearing_temp_c > 0 ? g_trac.bearing_temp_c : 0));
    hal_uart_puts("C\r\n");
}

int main(void) {
    hal_init_clocks_and_uart();
    hal_uart_puts("[TRACTION] STM32F4 ECU Booted (RTOS + STMCAN + Sensors)\r\n");

    if (hal_can_init() != 0) {
        hal_uart_puts("[TRACTION] ERR CAN init failed\r\n");
        while (1) {}
    }

    srcs_can_sec_init(&g_can_sec, SRCS_DEMO_BUS_IKM);
    srcs_traction_init(&g_trac);
    srcs_rtos_init();

    (void)xTaskCreate(task_can_rx, "can_rx", 256U, NULL, 3U, NULL, 5U);
    (void)xTaskCreate(task_traction_ctrl, "trac_ctrl", 256U, NULL, 2U, NULL, 100U);

    vTaskStartScheduler();
    return 0;
}
