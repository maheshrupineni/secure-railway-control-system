#ifndef SRCS_DOOR_LOGIC_H
#define SRCS_DOOR_LOGIC_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SRCS_DOOR_CLOSED_LOCKED   = 0,
    SRCS_DOOR_CLOSED_UNLOCKED = 1,
    SRCS_DOOR_OPEN            = 2,
    SRCS_DOOR_FAULT           = 3
} srcs_door_pos_t;

typedef enum {
    SRCS_DOOR_CMD_CLOSE_LOCK = 0,
    SRCS_DOOR_CMD_OPEN       = 1,
    SRCS_DOOR_CMD_CLOSE      = 2,
    SRCS_DOOR_CMD_LOCK       = 3
} srcs_door_cmd_t;

typedef struct {
    srcs_door_pos_t car_doors[4];
    bool            all_closed;
    bool            all_closed_locked;
    bool            interlock_breach;
    uint32_t        rejected_open_count;
} srcs_door_state_t;

void srcs_door_init(srcs_door_state_t *st);

/*
 * Apply door command (close+lock, open, close-only, lock-only).
 * Returns 0 if executed, -1 if rejected due to speed-lock interlock (speed > 0),
 * or -2 if lock requested while a door is open or faulted.
 */
int srcs_door_apply_action(srcs_door_state_t *st, uint8_t door_mask,
                           srcs_door_cmd_t cmd, uint16_t train_speed_kmh);

/* Compatibility wrapper: open_req=true -> OPEN, open_req=false -> CLOSE_LOCK. */
int srcs_door_apply_command(srcs_door_state_t *st, uint8_t door_mask,
                            bool open_req, uint16_t train_speed_kmh);

/* Evaluate door state against current train speed. Returns true if emergency brake required. */
bool srcs_door_check_safety(srcs_door_state_t *st, uint16_t train_speed_kmh);

#ifdef __cplusplus
}
#endif

#endif /* SRCS_DOOR_LOGIC_H */
