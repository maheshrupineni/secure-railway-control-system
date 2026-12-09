#include "../common/rtos_kernel.h"
#include "../common/stm32f4_hal.h"
#include "../../communication/can_protocol.h"
#include "../../security/crypto/crypto_keys.h"
#include "braking_logic.h"

static srcs_braking_state_t g_brk;
static srcs_can_sec_ctx_t g_can_sec;
static uint16_t g_train_speed_kmh = 0U;
static bool g_doors_locked = true;
static bool g_overspeed_fault = false;
static bool g_trac_fault = false;

static void publish_brake_can(void) {
    srcs_can_frame_t tx;
    uint8_t mode_and_flags = (uint8_t)(
        ((uint8_t)g_brk.mode & 0x03U) |
        (g_brk.eb_latched ? 0x04U : 0U) |
        (g_brk.watchdog_fault ? 0x08U : 0U)
    );
    uint8_t p[3] = {
        g_brk.brake_cyl_dbar,
        g_brk.brake_pipe_dbar,
        mode_and_flags
    };
    if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_BRAKE_STATUS, SRCS_ECU_BRAKING, p, &tx) == 0) {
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
            uint8_t ap[3] = {(uint8_t)(-rc), (uint8_t)(rx.id & 0xFFU), SRCS_ECU_BRAKING};
            if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DIAG_ALERT, SRCS_ECU_BRAKING, ap, &alert_tx) == 0) {
                (void)hal_can_send(&alert_tx);
            }
            hal_uart_puts("[BRAKING][SEC_ALERT] CAN_AUTH_FAIL rc=");
            hal_uart_put_dec((uint32_t)(-rc));
            hal_uart_puts("\r\n");
            continue;
        }
        uint32_t now = xTaskGetTickCount();
        if (rx.id == SRCS_CAN_ID_BRAKE_CMD) {
            bool clear_ok = (payload[2] != 0U) && g_doors_locked && !g_overspeed_fault && !g_trac_fault;
            srcs_braking_set_command(&g_brk, payload[0], payload[1] != 0U, clear_ok,
                                     g_train_speed_kmh, now);
            publish_brake_can();
        } else if (rx.id == SRCS_CAN_ID_EMERGENCY_CMD) {
            if (payload[0] != 0U) {
                srcs_braking_set_command(&g_brk, 100U, true, false, g_train_speed_kmh, now);
            } else if (g_train_speed_kmh == 0U && g_doors_locked && !g_overspeed_fault &&
                       !g_trac_fault && !g_brk.watchdog_fault) {
                srcs_braking_set_command(&g_brk, 0U, false, true, g_train_speed_kmh, now);
            }
            publish_brake_can();
        } else if (rx.id == SRCS_CAN_ID_TRACTION_STATUS) {
            g_train_speed_kmh = payload[0];
            g_overspeed_fault = ((payload[2] & 0x02U) != 0U);
            g_trac_fault = ((payload[2] & (0x02U | 0x08U | 0x20U | 0x80U)) != 0U);
            if (g_overspeed_fault) {
                srcs_braking_set_command(&g_brk, 100U, true, false, g_train_speed_kmh, now);
                publish_brake_can();
            }
        } else if (rx.id == SRCS_CAN_ID_DOOR_STATUS) {
            g_doors_locked = ((payload[1] & 0x01U) != 0U);
            bool breach = ((payload[1] & 0x02U) != 0U);
            if (breach) {
                srcs_braking_set_command(&g_brk, 100U, true, false, g_train_speed_kmh, now);
                publish_brake_can();
            }
        } else if (rx.id == SRCS_CAN_ID_HEARTBEAT) {
            g_brk.last_cmd_tick_ms = now;
            g_brk.watchdog_fault = false;
        }
    }
}

static void task_braking_ctrl(void *arg) {
    (void)arg;
    uint32_t now = xTaskGetTickCount();
    bool hw_btn = hal_button_pressed();
    srcs_braking_step(&g_brk, hw_btn, now, 5000U);
    hal_led_set(g_brk.mode == SRCS_BRAKE_EMERGENCY);
    publish_brake_can();

    hal_uart_puts("[BRAKING] mode=");
    hal_uart_put_dec((uint32_t)g_brk.mode);
    hal_uart_puts(" bp_db=");
    hal_uart_put_dec(g_brk.brake_pipe_dbar);
    hal_uart_puts(" bc_db=");
    hal_uart_put_dec(g_brk.brake_cyl_dbar);
    hal_uart_puts("\r\n");
}

int main(void) {
    hal_init_clocks_and_uart();
    hal_uart_puts("[BRAKING] STM32F4 ECU Booted (RTOS + STMCAN + AirBrake)\r\n");

    if (hal_can_init() != 0) {
        hal_uart_puts("[BRAKING] ERR CAN init failed\r\n");
        while (1) {}
    }

    srcs_can_sec_init(&g_can_sec, SRCS_DEMO_BUS_IKM);
    srcs_braking_init(&g_brk);
    srcs_rtos_init();

    (void)xTaskCreate(task_can_rx, "can_rx", 256U, NULL, 3U, NULL, 5U);
    (void)xTaskCreate(task_braking_ctrl, "brk_ctrl", 256U, NULL, 2U, NULL, 100U);

    vTaskStartScheduler();
    return 0;
}
