#include "../common/rtos_kernel.h"
#include "../common/sensors.h"
#include "../common/stm32f4_hal.h"
#include "../../communication/can_protocol.h"
#include "../../security/crypto/crypto_keys.h"
#include "diag_logic.h"

static srcs_diag_state_t g_diag;
static srcs_can_sec_ctx_t g_can_sec;
static srcs_can_frame_t g_last_valid_cmd;
static bool g_has_last_cmd = false;

static uint8_t g_trac_torque = 0U;
static uint8_t g_trac_flags = 1U;
static uint8_t g_cur_pct = 0U;
static uint8_t g_temp_c = 25U;
static uint8_t g_vib_dmm = 8U;
static uint8_t g_brk_mode = 2U;
static uint8_t g_brk_flags = 0U;
static uint8_t g_door_mask = 0U;
static uint8_t g_door_flags = 5U;
static uint8_t g_door_rej = 0U;
static uint8_t g_hb_seq = 0U;

#define DIAG_CAN_TX_Q_SIZE 16U
static srcs_can_frame_t g_can_tx_q[DIAG_CAN_TX_Q_SIZE];
static uint8_t g_can_tx_head = 0U;
static uint8_t g_can_tx_tail = 0U;
static uint32_t g_last_can_tx_ms = 0U;
static bool g_can_tx_init = false;

static void enqueue_can_tx(const srcs_can_frame_t *frame) {
    if (!frame) return;
    uint32_t now = hal_ticks_ms();
    if (!g_can_tx_init || (g_can_tx_head == g_can_tx_tail && (uint32_t)(now - g_last_can_tx_ms) >= 10U)) {
        (void)hal_can_send(frame);
        g_last_can_tx_ms = now;
        g_can_tx_init = true;
        return;
    }
    uint8_t next = (uint8_t)((g_can_tx_head + 1U) & (DIAG_CAN_TX_Q_SIZE - 1U));
    if (next != g_can_tx_tail) {
        g_can_tx_q[g_can_tx_head] = *frame;
        g_can_tx_head = next;
    }
}

static void flush_can_tx_queue(void) {
    if (g_can_tx_head == g_can_tx_tail) return;
    uint32_t now = hal_ticks_ms();
    if (!g_can_tx_init || (uint32_t)(now - g_last_can_tx_ms) >= 10U) {
        (void)hal_can_send(&g_can_tx_q[g_can_tx_tail]);
        g_can_tx_tail = (uint8_t)((g_can_tx_tail + 1U) & (DIAG_CAN_TX_Q_SIZE - 1U));
        g_last_can_tx_ms = now;
        g_can_tx_init = true;
    }
}

/* Per-ECU last-seen CAN ticks for live ECU health monitoring */
static uint32_t g_ecu_last_rx[6] = {0U, 0U, 0U, 0U, 0U, 0U};

static char g_cmd_buf[64];
static uint32_t g_cmd_len = 0U;

static int parse_int(const char *s) {
    int sign = 1;
    int val = 0;
    if (*s == '-') {
        sign = -1;
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        val = val * 10 + (*s - '0');
        s++;
    }
    return sign * val;
}

static bool starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return false;
    }
    return true;
}

static void send_sensor_stim(uint8_t stim_type, uint16_t val) {
    srcs_can_frame_t tx;
    uint8_t p[3] = {stim_type, (uint8_t)(val & 0xFFU), (uint8_t)((val >> 8) & 0xFFU)};
    if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_SENSOR_STIMULUS, SRCS_ECU_DIAG, p, &tx) == 0) {
        enqueue_can_tx(&tx);
    }
}

static void handle_uart_cmd(const char *cmd) {
    srcs_can_frame_t tx;
    uint8_t p[3] = {0, 0, 0};

    if (starts_with(cmd, "THROTTLE=")) {
        int val = parse_int(cmd + 9);
        if (val < 0) val = 0;
        p[0] = (uint8_t)(val > 100 ? 100 : val);
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
            g_last_valid_cmd = tx;
            g_has_last_cmd = true;
        }
    } else if (starts_with(cmd, "BRAKE=")) {
        int val = parse_int(cmd + 6);
        if (val < 0) val = 0;
        p[0] = (uint8_t)(val > 100 ? 100 : val);
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_BRAKE_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "EB=")) {
        p[0] = (uint8_t)(parse_int(cmd + 3) != 0 ? 1U : 0U);
        p[1] = SRCS_ECU_DIAG;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_EMERGENCY_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "DOOR=")) {
        p[0] = 0x0FU;
        p[1] = (uint8_t)parse_int(cmd + 5);
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DOOR_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "FAULT=DOOR_BREACH")) {
        p[0] = 0x0FU;
        p[2] = 1U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DOOR_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "FAULT=OVERSPEED")) {
        p[2] = 1U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "SENS:TEMP=")) {
        int v = parse_int(cmd + 10);
        if (v < 0 || v > 200) {
            send_sensor_stim(SRCS_STIM_SENSOR_INVALID, 0U);
        } else {
            send_sensor_stim(SRCS_STIM_TEMP_C, (uint16_t)v);
        }
    } else if (starts_with(cmd, "SENS:CURRENT=")) {
        int v = parse_int(cmd + 13);
        if (v < 0) v = 0;
        if (v > 200) v = 200;
        send_sensor_stim(SRCS_STIM_CURRENT_PCT, (uint16_t)v);
    } else if (starts_with(cmd, "SENS:VIB_PCT=")) {
        int v = parse_int(cmd + 13);
        if (v < 0) v = 0;
        if (v > 100) v = 100;
        send_sensor_stim(SRCS_STIM_VIBRATION_DMM, (uint16_t)srcs_vib_pct_to_dmm(NULL, (uint8_t)v));
    } else if (starts_with(cmd, "SENS:VIB=")) {
        int v = parse_int(cmd + 9);
        if (v < 0) v = 0;
        if (v > 250) v = 250;
        send_sensor_stim(SRCS_STIM_VIBRATION_DMM, (uint16_t)v);
    } else if (starts_with(cmd, "SENS:SPEED=")) {
        int v = parse_int(cmd + 11);
        if (v < 0) v = 0;
        if (v > 210) v = 210;
        send_sensor_stim(SRCS_STIM_SPEED_KMH, (uint16_t)v);
    } else if (starts_with(cmd, "SENS:INVALID=1")) {
        send_sensor_stim(SRCS_STIM_SENSOR_INVALID, 0U);
    } else if (starts_with(cmd, "SENS:CLEAR")) {
        send_sensor_stim(SRCS_STIM_RESTORE_SENSOR, 0U);
    } else if (starts_with(cmd, "RESET_SIM")) {
        /* Safe standstill reset: 0 km/h, 0% throttle, doors locked, EB APPLIED */
        p[0] = 1U; p[1] = SRCS_ECU_DIAG; p[2] = 0U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_EMERGENCY_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
        p[0] = 0U; p[1] = 0U; p[2] = 2U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
        p[0] = 0x0FU; p[1] = 0U; p[2] = 2U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DOOR_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "CLEAR_FAULTS")) {
        /* Clear latched traction and door faults at standstill without force-releasing EB */
        p[0] = 0U; p[1] = 1U; p[2] = 0U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
        p[0] = 0x0FU; p[1] = 0U; p[2] = 2U;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_DOOR_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "PING")) {
        p[0] = SRCS_ECU_DIAG;
        p[1] = 0xAAU;
        p[2] = g_hb_seq++;
        if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_HEARTBEAT, SRCS_ECU_DIAG, p, &tx) == 0) {
            enqueue_can_tx(&tx);
        }
    } else if (starts_with(cmd, "SPOOF=1")) {
        tx.id = SRCS_CAN_ID_TRACTION_CMD;
        tx.dlc = 8U;
        tx.data[0] = SRCS_ECU_DIAG;
        tx.data[1] = 0x55U;
        tx.data[2] = 99U;
        tx.data[3] = 0U;
        tx.data[4] = 0U;
        tx.data[5] = 0xDEU;
        tx.data[6] = 0xADU;
        tx.data[7] = 0xFFU;
        enqueue_can_tx(&tx);
        hal_uart_puts("[DIAG] INJECTED_SPOOF_FRAME\r\n");
    } else if (starts_with(cmd, "REPLAY=1")) {
        if (!g_has_last_cmd) {
            p[0] = 50U;
            if (srcs_can_encode_auth(&g_can_sec, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_DIAG, p, &tx) == 0) {
                enqueue_can_tx(&tx);
                g_last_valid_cmd = tx;
                g_has_last_cmd = true;
            }
        }
        if (g_has_last_cmd) {
            enqueue_can_tx(&g_last_valid_cmd);
            hal_uart_puts("[DIAG] INJECTED_REPLAY_FRAME\r\n");
        }
    }
}

static void task_uart_rx(void *arg) {
    (void)arg;
    flush_can_tx_queue();
    char c;
    while (hal_uart_try_getc(&c)) {
        if (c == '\n' || c == '\r') {
            if (g_cmd_len > 0U) {
                g_cmd_buf[g_cmd_len] = '\0';
                handle_uart_cmd(g_cmd_buf);
                g_cmd_len = 0U;
            }
        } else if (g_cmd_len + 1U < sizeof(g_cmd_buf)) {
            g_cmd_buf[g_cmd_len++] = c;
        }
    }
}

static void task_can_rx(void *arg) {
    (void)arg;
    srcs_can_frame_t rx;
    uint32_t now = hal_ticks_ms();
    while (hal_can_recv(&rx) > 0) {
        uint8_t flags = 0U;
        uint8_t payload[3] = {0};
        uint8_t slot = (uint8_t)(rx.data[0] & 0x0FU);
        int rc = srcs_can_verify_auth(&g_can_sec, slot, &rx, &flags, payload);
        srcs_diag_record_can_result(&g_diag, rc);
        if (rc != 0) {
            continue;
        }
        if (slot < 6U) {
            g_ecu_last_rx[slot] = now + 1U;
        }
        if (rx.id == SRCS_CAN_ID_TRACTION_STATUS) {
            g_diag.last_speed_kmh = payload[0];
            g_trac_torque = payload[1];
            g_trac_flags = payload[2];
        } else if (rx.id == SRCS_CAN_ID_TRACTION_SENSORS) {
            g_cur_pct = payload[0];
            g_temp_c = payload[1];
            g_vib_dmm = payload[2];
        } else if (rx.id == SRCS_CAN_ID_BRAKE_STATUS) {
            g_diag.last_bc_dbar = payload[0];
            g_diag.last_bp_dbar = payload[1];
            g_brk_mode = (uint8_t)(payload[2] & 0x03U);
            g_brk_flags = (uint8_t)(
                ((payload[2] & 0x04U) ? 0x01U : 0U) |
                ((payload[2] & 0x08U) ? 0x02U : 0U)
            );
            if (g_brk_mode == 2U) {
                g_diag.last_brake_pct = 100U;
            } else if (g_brk_mode == 0U) {
                g_diag.last_brake_pct = 0U;
            } else {
                uint16_t pct = (uint16_t)((g_diag.last_bc_dbar * 100U + 17U) / 34U);
                if (pct > 100U) pct = 100U;
                g_diag.last_brake_pct = (uint8_t)pct;
            }
        } else if (rx.id == SRCS_CAN_ID_DOOR_STATUS) {
            g_door_mask = payload[0];
            g_door_flags = payload[1];
            g_door_rej = payload[2];
            g_diag.last_door_locked = (payload[1] & 0x01U) ? 1U : 0U;
        } else if (rx.id == SRCS_CAN_ID_DIAG_ALERT) {
            if (payload[0] == 1U) {
                g_diag.mac_failures++;
            } else if (payload[0] == 2U) {
                g_diag.replay_rejections++;
            }
            g_diag.security_alerts++;
        }
    }
}

static void task_diag_report(void *arg) {
    (void)arg;
    uint32_t now = hal_ticks_ms();
    uint16_t bmsr = hal_eth_phy_read(0U, 1U);
    g_diag.eth_link_up = (bmsr != 0xFFFFU && (bmsr & (1U << 2)) != 0U) ? 1U : 0U;
    hal_led_toggle();

    uint8_t ecu_mask = 0x08U; /* bit3 = DIAG always online */
    if (g_ecu_last_rx[SRCS_ECU_TRACTION] != 0U && (now + 1U - g_ecu_last_rx[SRCS_ECU_TRACTION]) < 1500U) {
        ecu_mask |= 0x01U;
    }
    if (g_ecu_last_rx[SRCS_ECU_BRAKING] != 0U && (now + 1U - g_ecu_last_rx[SRCS_ECU_BRAKING]) < 1500U) {
        ecu_mask |= 0x02U;
    }
    if (g_ecu_last_rx[SRCS_ECU_DOOR] != 0U && (now + 1U - g_ecu_last_rx[SRCS_ECU_DOOR]) < 1500U) {
        ecu_mask |= 0x04U;
    }

    hal_uart_puts("DIAG|spd=");
    hal_uart_put_dec(g_diag.last_speed_kmh);
    hal_uart_puts("|trq=");
    hal_uart_put_dec(g_trac_torque);
    hal_uart_puts("|tflg=");
    hal_uart_put_dec(g_trac_flags);
    hal_uart_puts("|cur=");
    hal_uart_put_dec(g_cur_pct);
    hal_uart_puts("|temp=");
    hal_uart_put_dec(g_temp_c);
    hal_uart_puts("|vib=");
    hal_uart_put_dec(g_vib_dmm);
    hal_uart_puts("|brk=");
    hal_uart_put_dec(g_diag.last_brake_pct);
    hal_uart_puts("|bp=");
    hal_uart_put_dec(g_diag.last_bp_dbar);
    hal_uart_puts("|bc=");
    hal_uart_put_dec(g_diag.last_bc_dbar);
    hal_uart_puts("|bmode=");
    hal_uart_put_dec(g_brk_mode);
    hal_uart_puts("|bflg=");
    hal_uart_put_dec(g_brk_flags);
    hal_uart_puts("|door=");
    hal_uart_put_dec(g_diag.last_door_locked);
    hal_uart_puts("|dmask=");
    hal_uart_put_dec(g_door_mask);
    hal_uart_puts("|dflg=");
    hal_uart_put_dec(g_door_flags);
    hal_uart_puts("|drej=");
    hal_uart_put_dec(g_door_rej);
    hal_uart_puts("|ecus=");
    hal_uart_put_dec(ecu_mask);
    hal_uart_puts("|can_rx=");
    hal_uart_put_dec(g_diag.total_can_rx);
    hal_uart_puts("|mac_err=");
    hal_uart_put_dec(g_diag.mac_failures);
    hal_uart_puts("|replay=");
    hal_uart_put_dec(g_diag.replay_rejections);
    hal_uart_puts("|phy=");
    hal_uart_put_hex32(bmsr);
    hal_uart_puts("\r\n");
}

int main(void) {
    hal_init_clocks_and_uart();
    hal_uart_puts("[DIAG] STM32F4 Gateway Booted (STMCAN + SynopsysETH)\r\n");

    if (hal_can_init() != 0) {
        hal_uart_puts("[DIAG] ERR CAN init failed\r\n");
        while (1) {}
    }

    srcs_can_sec_init(&g_can_sec, SRCS_DEMO_BUS_IKM);
    srcs_diag_init(&g_diag);
    srcs_rtos_init();

    (void)xTaskCreate(task_uart_rx, "uart_rx", 256U, NULL, 4U, NULL, 5U);
    (void)xTaskCreate(task_can_rx, "can_rx", 256U, NULL, 3U, NULL, 5U);
    (void)xTaskCreate(task_diag_report, "diag_rpt", 256U, NULL, 1U, NULL, 100U);

    vTaskStartScheduler();
    return 0;
}
