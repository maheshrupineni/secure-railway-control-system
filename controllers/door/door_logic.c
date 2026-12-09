#include "door_logic.h"

void srcs_door_init(srcs_door_state_t *st) {
    if (!st) return;
    for (int i = 0; i < 4; ++i) {
        st->car_doors[i] = SRCS_DOOR_CLOSED_LOCKED;
    }
    st->all_closed = true;
    st->all_closed_locked = true;
    st->interlock_breach = false;
    st->rejected_open_count = 0U;
}

int srcs_door_apply_action(srcs_door_state_t *st, uint8_t door_mask,
                           srcs_door_cmd_t cmd, uint16_t train_speed_kmh) {
    if (!st) return -1;

    if (cmd == SRCS_DOOR_CMD_OPEN && train_speed_kmh > 0U) {
        st->rejected_open_count++;
        return -1; /* Speed-lock interlock prohibits opening doors while moving */
    }

    if (cmd == SRCS_DOOR_CMD_LOCK) {
        for (int i = 0; i < 4; ++i) {
            if ((door_mask & (uint8_t)(1U << i)) &&
                (st->car_doors[i] == SRCS_DOOR_OPEN || st->car_doors[i] == SRCS_DOOR_FAULT)) {
                return -2; /* Cannot lock open or faulted doors */
            }
        }
        for (int i = 0; i < 4; ++i) {
            if ((door_mask & (uint8_t)(1U << i)) && st->car_doors[i] == SRCS_DOOR_CLOSED_UNLOCKED) {
                st->car_doors[i] = SRCS_DOOR_CLOSED_LOCKED;
            }
        }
    } else {
        for (int i = 0; i < 4; ++i) {
            if (door_mask & (uint8_t)(1U << i)) {
                if (st->car_doors[i] == SRCS_DOOR_FAULT && cmd != SRCS_DOOR_CMD_CLOSE_LOCK) {
                    continue;
                }
                if (cmd == SRCS_DOOR_CMD_OPEN) {
                    st->car_doors[i] = SRCS_DOOR_OPEN;
                } else if (cmd == SRCS_DOOR_CMD_CLOSE) {
                    st->car_doors[i] = SRCS_DOOR_CLOSED_UNLOCKED;
                } else {
                    st->car_doors[i] = SRCS_DOOR_CLOSED_LOCKED;
                }
            }
        }
    }

    (void)srcs_door_check_safety(st, train_speed_kmh);
    return 0;
}

int srcs_door_apply_command(srcs_door_state_t *st, uint8_t door_mask,
                            bool open_req, uint16_t train_speed_kmh) {
    return srcs_door_apply_action(
        st,
        door_mask,
        open_req ? SRCS_DOOR_CMD_OPEN : SRCS_DOOR_CMD_CLOSE_LOCK,
        train_speed_kmh);
}

bool srcs_door_check_safety(srcs_door_state_t *st, uint16_t train_speed_kmh) {
    bool all_closed = true;
    bool all_locked = true;
    if (!st) return true;

    for (int i = 0; i < 4; ++i) {
        if (st->car_doors[i] != SRCS_DOOR_CLOSED_LOCKED) {
            all_locked = false;
        }
        if (st->car_doors[i] != SRCS_DOOR_CLOSED_LOCKED &&
            st->car_doors[i] != SRCS_DOOR_CLOSED_UNLOCKED) {
            all_closed = false;
        }
    }
    st->all_closed = all_closed;
    st->all_closed_locked = all_locked;

    if (!all_locked && train_speed_kmh > 0U) {
        st->interlock_breach = true;
        return true; /* Trigger emergency brake */
    }
    if (all_locked) {
        st->interlock_breach = false;
    }
    return false;
}
