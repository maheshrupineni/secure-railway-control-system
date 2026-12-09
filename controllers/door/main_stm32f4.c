#include "../common/rtos_kernel.h"
#include "../common/stm32f4_hal.h"
#include "../../communication/can_protocol.h"
#include "../../security/crypto/crypto_keys.h"
#include "door_logic.h"

static srcs_door_state_t g_door;
static srcs_can_sec_ctx_t g_can_sec;
static uint16_t g_train_speed_kmh = 0U;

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
            uint8_t ap[3] = {(uint8_t)(-rc), (uint8_t)(rx.id & 0xFFU), SRCS_ECU_DOOR};
            if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DIAG_ALERT, SRCS_ECU_DOOR, ap, &alert_tx) == 0) {
                (void)hal_can_send(&alert_tx);
            }
            hal_uart_puts("[DOOR][SEC_ALERT] CAN_AUTH_FAIL rc=");
            hal_uart_put_dec((uint32_t)(-rc));
            hal_uart_puts("\r\n");
            continue;
        }
        if (rx.id == SRCS_CAN_ID_DOOR_CMD) {
            uint8_t mask = payload[0];
            srcs_door_cmd_t cmd = (srcs_door_cmd_t)payload[1];
            uint8_t fault_op = payload[2];
            if (fault_op == 1U) {
                g_door.car_doors[2] = SRCS_DOOR_FAULT;
                (void)srcs_door_check_safety(&g_door, g_train_speed_kmh);
            } else if (fault_op == 2U && g_train_speed_kmh == 0U) {
                srcs_door_init(&g_door);
            } else if (srcs_door_apply_action(&g_door, mask, cmd, g_train_speed_kmh) != 0) {
                hal_uart_puts("[DOOR][SAFETY] DOOR_CMD_REJECTED\r\n");
            }
            /* Immediately publish updated door status on CAN bus */
            (void)srcs_door_check_safety(&g_door, g_train_speed_kmh);
            uint8_t packed_cars = (uint8_t)(
                ((uint8_t)g_door.car_doors[0] & 0x3U) |
                (((uint8_t)g_door.car_doors[1] & 0x3U) << 2) |
                (((uint8_t)g_door.car_doors[2] & 0x3U) << 4) |
                (((uint8_t)g_door.car_doors[3] & 0x3U) << 6)
            );
            uint8_t dflags = (uint8_t)(
                (g_door.all_closed_locked ? 0x01U : 0U) |
                (g_door.interlock_breach ? 0x02U : 0U) |
                (g_door.all_closed ? 0x04U : 0U)
            );
            srcs_can_frame_t st_tx;
            uint8_t sp[3] = {
                packed_cars, dflags,
                (uint8_t)(g_door.rejected_open_count > 255U ? 255U : g_door.rejected_open_count)
            };
            if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DOOR_STATUS, SRCS_ECU_DOOR, sp, &st_tx) == 0) {
                (void)hal_can_send(&st_tx);
            }
        } else if (rx.id == SRCS_CAN_ID_TRACTION_STATUS) {
            g_train_speed_kmh = payload[0];
        }
    }
}

static void task_door_ctrl(void *arg) {
    (void)arg;
    bool need_eb = srcs_door_check_safety(&g_door, g_train_speed_kmh);
    hal_led_set(!g_door.all_closed_locked);

    uint8_t packed_cars = (uint8_t)(
        ((uint8_t)g_door.car_doors[0] & 0x3U) |
        (((uint8_t)g_door.car_doors[1] & 0x3U) << 2) |
        (((uint8_t)g_door.car_doors[2] & 0x3U) << 4) |
        (((uint8_t)g_door.car_doors[3] & 0x3U) << 6)
    );
    uint8_t dflags = (uint8_t)(
        (g_door.all_closed_locked ? 0x01U : 0U) |
        (g_door.interlock_breach ? 0x02U : 0U) |
        (g_door.all_closed ? 0x04U : 0U)
    );

    srcs_can_frame_t tx;
    uint8_t p[3] = {
        packed_cars,
        dflags,
        (uint8_t)(g_door.rejected_open_count > 255U ? 255U : g_door.rejected_open_count)
    };
    if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DOOR_STATUS, SRCS_ECU_DOOR, p, &tx) == 0) {
        (void)hal_can_send(&tx);
    }

    if (need_eb) {
        uint8_t eb_p[3] = {1U, SRCS_ECU_DOOR, 0U};
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_EMERGENCY_CMD, SRCS_ECU_DOOR, eb_p, &tx) == 0) {
            (void)hal_can_send(&tx);
        }
    }

    hal_uart_puts("[DOOR] locked=");
    hal_uart_put_dec(g_door.all_closed_locked ? 1U : 0U);
    hal_uart_puts(" breach=");
    hal_uart_put_dec(g_door.interlock_breach ? 1U : 0U);
    hal_uart_puts("\r\n");
}

int main(void) {
    hal_init_clocks_and_uart();
    hal_uart_puts("[DOOR] STM32F4 ECU Booted (RTOS + STMCAN)\r\n");

    if (hal_can_init() != 0) {
        hal_uart_puts("[DOOR] ERR CAN init failed\r\n");
        while (1) {}
    }

    srcs_can_sec_init(&g_can_sec, SRCS_DEMO_BUS_IKM);
    srcs_door_init(&g_door);
    srcs_rtos_init();

    (void)xTaskCreate(task_can_rx, "can_rx", 256U, NULL, 3U, NULL, 5U);
    (void)xTaskCreate(task_door_ctrl, "door_ctrl", 256U, NULL, 2U, NULL, 100U);

    vTaskStartScheduler();
    return 0;
}
