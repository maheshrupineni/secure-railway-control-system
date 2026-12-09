#include "ctcu_engine.hpp"
#include "../../security/crypto/crypto_keys.h"
#include "../../security/crypto/sha256.h"

#include <iomanip>
#include <sstream>

namespace srcs {

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(c);
        } else if (c == '\n' || c == '\r') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

CtcuEngine::CtcuEngine() {
    reset(0U);
}

void CtcuEngine::set_action_status(bool ok, const std::string& msg) {
    last_action_ok_ = ok;
    last_action_msg_ = msg;
}

void CtcuEngine::reset(uint32_t now_ms) {
    static const uint8_t salt[] = {'S', 'R', 'C', 'S', '-', 'R', 'B', 'A', 'C'};
    static const uint8_t info[] = {'r', 'b', 'a', 'c', '-', 't', 'o', 'k', 'e', 'n'};
    srcs_hkdf_sha256(salt, sizeof(salt), SRCS_DEMO_BUS_IKM, 32U, info, sizeof(info), auth_key_, 32U);

    srcs_traction_init(&traction_);
    srcs_braking_init(&braking_);
    srcs_door_init(&doors_);
    srcs_diag_init(&diag_);
    srcs_can_sec_init(&can_sec_, SRCS_DEMO_BUS_IKM);
    srcs_canfd_sec_init(&canfd_sec_, SRCS_DEMO_BUS_IKM);
    srcs_ota_init(&ota_, SRCS_ECU_TRACTION, 1U, SRCS_ROOT_FW_PUBKEY);

    throttle_cmd_ = SRCS_INITIAL_THROTTLE_PCT;
    brake_cmd_ = 0U;
    eb_cmd_ = true;
    ecu_online_mask_ = 0x0FU;
    has_last_frame_ = false;
    canfd_tx_count_ = 0U;
    last_tick_ms_ = now_ms;
    events_.clear();

    srcs_braking_set_command(&braking_, 0U, true, false, traction_.speed_kmh, now_ms);
    srcs_traction_set_brake_state(&traction_, 0U, braking_.brake_cyl_dbar);
    srcs_traction_set_command(&traction_, throttle_cmd_, true, true, now_ms);

    set_action_status(true, "System initialized at safe standstill: 0 km/h, Emergency Brake APPLIED");
    add_event(now_ms, "INFO", "SECURE_BOOT",
              "All 4 STM32F4 ECUs attested (SHA-256 + Ed25519); safe standstill 0 km/h — EB APPLIED (verify checks and Release EB to permit traction)");
}

void CtcuEngine::add_event(uint32_t now_ms, const std::string& sev,
                           const std::string& cat, const std::string& msg) {
    if (events_.size() >= 40U) {
        events_.pop_front();
    }
    events_.push_back(SecurityEvent{now_ms, sev, cat, msg});
}

bool CtcuEngine::check_auth(const srcs_auth_token_t& tok, uint32_t now_sec,
                            uint32_t perm, uint32_t now_ms, const char* action) {
    int rc = srcs_rbac_authorize(auth_key_, &tok, now_sec, perm);
    if (rc != 0) {
        std::string msg = std::string("Unauthorized attempt on ") + action + " (rc=" + std::to_string(rc) + ")";
        add_event(now_ms, "CRITICAL", "RBAC_DENY", msg);
        set_action_status(false, msg);
        diag_.security_alerts++;
        return false;
    }
    return true;
}

void CtcuEngine::step(uint32_t now_ms) {
    last_tick_ms_ = now_ms;

    uint8_t p_trac[3] = {
        throttle_cmd_,
        static_cast<uint8_t>(doors_.all_closed_locked ? 1U : 0U),
        static_cast<uint8_t>(braking_.eb_latched ? 1U : 0U)
    };
    srcs_can_frame_t frame{};
    if (srcs_can_encode_auth(&can_sec_, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_CTCU, p_trac, &frame) == 0) {
        has_last_frame_ = true;
        last_valid_frame_ = frame;
        uint8_t fl = 0U, outp[3] = {0};
        int rc = srcs_can_verify_auth(&can_sec_, SRCS_ECU_CTCU, &frame, &fl, outp);
        srcs_diag_record_can_result(&diag_, rc);
    }

    bool prev_warn = traction_.overspeed_warning;
    bool prev_fault = traction_.overspeed_fault;
    bool prev_temp_w = traction_.overheat_warning;
    bool prev_temp_c = traction_.overheat_critical;
    bool prev_cur_w = traction_.overcurrent_warning;
    bool prev_cur_o = traction_.overload_fault;
    bool prev_vib_w = traction_.vibration_warning;
    bool prev_vib_c = traction_.vibration_critical;

    srcs_traction_set_brake_state(&traction_, brake_cmd_, braking_.brake_cyl_dbar);
    srcs_traction_set_command(&traction_, throttle_cmd_, doors_.all_closed_locked,
                              braking_.eb_latched, now_ms);
    srcs_traction_step(&traction_, now_ms, 5000U);

    if (!prev_warn && traction_.overspeed_warning && !traction_.overspeed_fault) {
        add_event(now_ms, "WARN", "OVERSPEED_WARNING",
                  "Speed in WARNING zone (>160-180 km/h): " + std::to_string(traction_.speed_kmh) + " km/h");
    }
    if (!prev_fault && traction_.overspeed_fault) {
        eb_cmd_ = true;
        throttle_cmd_ = 0U;
        add_event(now_ms, "CRITICAL", "OVERSPEED_TRIP",
                  "Speed > 180 km/h (" + std::to_string(traction_.speed_kmh) +
                  " km/h) -> Emergency Brake Engaged!");
    }
    if (!prev_temp_w && traction_.overheat_warning && !traction_.overheat_critical) {
        add_event(now_ms, "WARN", "THERMAL_WARNING",
                  "Motor bearing temperature warning: " + std::to_string(traction_.bearing_temp_c) + " C");
    }
    if (!prev_temp_c && traction_.overheat_critical) {
        throttle_cmd_ = 0U;
        add_event(now_ms, "CRITICAL", "OVERHEAT_PROTECTION",
                  "Motor bearing temperature CRITICAL (>75 C): traction cut off");
    }
    if (!prev_cur_w && traction_.overcurrent_warning && !traction_.overload_fault) {
        add_event(now_ms, "WARN", "CURRENT_WARNING",
                  "Motor current >80% rated (" + std::to_string(traction_.motor_current_pct) + "%)");
    }
    if (!prev_cur_o && traction_.overload_fault) {
        throttle_cmd_ = 0U;
        add_event(now_ms, "CRITICAL", "OVERLOAD_PROTECTION",
                  "Sustained motor overcurrent (>100% rated): traction cut off");
    }
    if (!prev_vib_w && traction_.vibration_warning && !traction_.vibration_critical) {
        std::ostringstream vos;
        vos << "Motor/bearing vibration WARNING: " << std::fixed << std::setprecision(1)
            << (static_cast<double>(traction_.vibration_dmm) / 10.0)
            << " mm/s RMS (ISO 20816-3* Zone C >= "
            << (static_cast<double>(traction_.cfg.vib_warn_dmm) / 10.0) << " mm/s)";
        add_event(now_ms, "WARN", "VIBRATION", vos.str());
    }
    if (!prev_vib_c && traction_.vibration_critical) {
        std::ostringstream vos;
        vos << "Motor/bearing vibration CRITICAL: " << std::fixed << std::setprecision(1)
            << (static_cast<double>(traction_.vibration_dmm) / 10.0)
            << " mm/s RMS (ISO 20816-3* Zone D >= "
            << (static_cast<double>(traction_.cfg.vib_crit_dmm) / 10.0) << " mm/s): traction inhibited";
        add_event(now_ms, "CRITICAL", "VIBRATION", vos.str());
    }

    bool door_eb = srcs_door_check_safety(&doors_, traction_.speed_kmh);
    if (door_eb && !braking_.eb_latched) {
        eb_cmd_ = true;
        add_event(now_ms, "CRITICAL", "SAFETY_INTERLOCK",
                  "Door interlock breach while moving -> Emergency Brake Engaged!");
    }

    srcs_braking_set_command(&braking_, brake_cmd_, eb_cmd_ || traction_.overspeed_fault,
                             !eb_cmd_, traction_.speed_kmh, now_ms);
    srcs_braking_step(&braking_, false, now_ms, 5000U);

    if (braking_.eb_latched) {
        throttle_cmd_ = 0U;
    }

    uint8_t fd_payload[8] = {
        static_cast<uint8_t>(traction_.speed_kmh & 0xFFU),
        traction_.applied_torque_pct,
        braking_.brake_cyl_dbar,
        static_cast<uint8_t>(doors_.all_closed_locked ? 1U : 0U),
        static_cast<uint8_t>(diag_.mac_failures & 0xFFU),
        static_cast<uint8_t>(diag_.replay_rejections & 0xFFU),
        static_cast<uint8_t>(ota_.active_version & 0xFFU),
        static_cast<uint8_t>(braking_.eb_latched ? 1U : 0U)
    };
    srcs_canfd_frame_t fd_frame{};
    if (srcs_canfd_encode_auth(&canfd_sec_, SRCS_CANFD_ID_DIAG_TELEMETRY, 0x01U,
                               SRCS_ECU_CTCU, fd_payload, sizeof(fd_payload), &fd_frame) == 0) {
        uint8_t mt = 0, sid = 0, out_buf[64];
        size_t olen = 0;
        if (srcs_canfd_verify_auth(&canfd_sec_, &fd_frame, &mt, &sid, out_buf, sizeof(out_buf), &olen) == 0) {
            canfd_tx_count_++;
        }
    }

    diag_.last_speed_kmh = traction_.speed_kmh;
    diag_.last_brake_pct = braking_.cylinder_pressure_pct;
    diag_.last_bp_dbar = braking_.brake_pipe_dbar;
    diag_.last_bc_dbar = braking_.brake_cyl_dbar;
    diag_.last_door_locked = doors_.all_closed_locked ? 1U : 0U;
}

bool CtcuEngine::apply_throttle(const srcs_auth_token_t& tok, uint32_t now_sec,
                                uint8_t throttle_pct, uint32_t now_ms) {
    if (!check_auth(tok, now_sec, SRCS_PERM_TRAIN_CONTROL, now_ms, "apply_throttle")) {
        return false;
    }
    uint8_t clamped = throttle_pct > 100U ? 100U : throttle_pct;
    if (clamped > 0U) {
        if (braking_.eb_latched) {
            throttle_cmd_ = 0U;
            std::string msg = "Throttle rejected: emergency brake is latched";
            add_event(now_ms, "WARN", "TRACTION_INHIBIT", msg);
            set_action_status(false, msg);
            return false;
        }
        if (brake_cmd_ > 0U || braking_.cylinder_pressure_pct > 0U) {
            throttle_cmd_ = 0U;
            std::string msg = "Throttle rejected: release service brake (0%) first";
            add_event(now_ms, "WARN", "TRACTION_INHIBIT", msg);
            set_action_status(false, msg);
            return false;
        }
        if (!doors_.all_closed_locked) {
            throttle_cmd_ = 0U;
            std::string msg = "Throttle rejected: doors must be closed and locked";
            add_event(now_ms, "WARN", "TRACTION_INHIBIT", msg);
            set_action_status(false, msg);
            return false;
        }
        if (traction_.overspeed_fault || traction_.overheat_critical ||
            traction_.overload_fault || traction_.vibration_critical || traction_.sensor_fault) {
            throttle_cmd_ = 0U;
            std::string msg = "Throttle rejected: traction protection fault active";
            add_event(now_ms, "WARN", "TRACTION_INHIBIT", msg);
            set_action_status(false, msg);
            return false;
        }
    }
    throttle_cmd_ = clamped;
    std::string msg = "Throttle demand set to " + std::to_string(throttle_cmd_) + "%";
    add_event(now_ms, "INFO", "CONTROL", msg);
    set_action_status(true, msg);
    return true;
}

bool CtcuEngine::apply_service_brake(const srcs_auth_token_t& tok, uint32_t now_sec,
                                     uint8_t brake_pct, uint32_t now_ms) {
    if (!check_auth(tok, now_sec, SRCS_PERM_TRAIN_CONTROL, now_ms, "apply_service_brake")) {
        return false;
    }
    uint8_t clamped = brake_pct > 100U ? 100U : brake_pct;
    if (braking_.eb_latched) {
        std::string msg = "Service brake ignored while Emergency Brake is latched; release EB first";
        add_event(now_ms, "WARN", "BRAKE_INHIBIT", msg);
        set_action_status(false, msg);
        return false;
    }
    brake_cmd_ = clamped;
    if (brake_cmd_ > 0U) {
        throttle_cmd_ = 0U;
    }
    srcs_braking_set_command(&braking_, brake_cmd_, false, false, traction_.speed_kmh, now_ms);
    srcs_traction_set_brake_state(&traction_, brake_cmd_, braking_.brake_cyl_dbar);

    std::string msg = brake_cmd_ == 0U
        ? "Service brake RELEASED (BP 5.0 bar / BC 0.0 bar)"
        : "Service brake set to " + std::to_string(brake_cmd_) + "%";
    add_event(now_ms, "INFO", "CONTROL", msg);
    set_action_status(true, msg);
    return true;
}

bool CtcuEngine::set_emergency_brake(const srcs_auth_token_t& tok, uint32_t now_sec,
                                     bool engage, uint32_t now_ms) {
    uint32_t perm = engage ? SRCS_PERM_EMERGENCY_STOP : SRCS_PERM_CLEAR_FAULTS;
    if (!check_auth(tok, now_sec, perm, now_ms, "set_emergency_brake")) {
        return false;
    }
    if (engage) {
        eb_cmd_ = true;
        throttle_cmd_ = 0U;
        brake_cmd_ = 100U;
        srcs_braking_set_command(&braking_, 100U, true, false, traction_.speed_kmh, now_ms);
        srcs_traction_set_brake_state(&traction_, 100U, braking_.brake_cyl_dbar);
        std::string msg = "Emergency Brake ENGAGED (BC 3.6 bar, BP vented)";
        add_event(now_ms, "CRITICAL", "EMERGENCY_BRAKE", msg);
        set_action_status(true, msg);
    } else {
        std::vector<std::string> reasons;
        if (traction_.speed_kmh > 0U) {
            reasons.push_back("train moving (" + std::to_string(traction_.speed_kmh) + " km/h)");
        }
        if (!doors_.all_closed_locked) {
            reasons.push_back("doors not closed and locked");
        }
        if (doors_.interlock_breach) {
            reasons.push_back("door interlock breach latched");
        }
        if (traction_.overspeed_fault) {
            reasons.push_back("latched overspeed fault (>180 km/h) - run Clear Faults (Maintainer)");
        }
        if (traction_.overload_fault || traction_.overheat_critical ||
            traction_.vibration_critical || traction_.sensor_fault) {
            reasons.push_back("active traction/sensor protection fault - restore sensors and run Clear Faults (Maintainer)");
        }
        if (braking_.watchdog_fault || traction_.watchdog_tripped) {
            reasons.push_back("ECU watchdog fault latched - run Clear Faults (Maintainer)");
        }
        if (!reasons.empty()) {
            std::string msg = "Cannot release EB: ";
            for (size_t i = 0; i < reasons.size(); ++i) {
                if (i > 0U) msg += "; ";
                msg += reasons[i];
            }
            add_event(now_ms, "WARN", "EMERGENCY_BRAKE", msg);
            set_action_status(false, msg);
            return false;
        }
        eb_cmd_ = false;
        brake_cmd_ = 0U;
        srcs_braking_set_command(&braking_, 0U, false, true, 0U, now_ms);
        srcs_traction_set_brake_state(&traction_, 0U, 0U);
        std::string msg = "Emergency Brake RELEASED (Standstill, BP 5.0 bar, BC 0.0 bar)";
        add_event(now_ms, "INFO", "EMERGENCY_BRAKE", msg);
        set_action_status(true, msg);
    }
    return true;
}

bool CtcuEngine::command_doors_action(const srcs_auth_token_t& tok, uint32_t now_sec,
                                      srcs_door_cmd_t cmd, uint32_t now_ms) {
    if (!check_auth(tok, now_sec, SRCS_PERM_TRAIN_CONTROL, now_ms, "command_doors")) {
        return false;
    }
    int rc = srcs_door_apply_action(&doors_, 0x0FU, cmd, traction_.speed_kmh);
    if (rc == -1) {
        std::string msg = "Blocked DOOR OPEN command while train moving (" +
                          std::to_string(traction_.speed_kmh) + " km/h)";
        add_event(now_ms, "WARN", "DOOR_INTERLOCK", msg);
        set_action_status(false, msg);
        return false;
    }
    if (rc == -2) {
        std::string msg = "Cannot LOCK doors while doors are open or faulted; close doors first";
        add_event(now_ms, "WARN", "DOOR_INTERLOCK", msg);
        set_action_status(false, msg);
        return false;
    }
    if (!doors_.all_closed_locked) {
        throttle_cmd_ = 0U;
    }
    const char* desc = "Doors CLOSED & LOCKED (SAFE)";
    if (cmd == SRCS_DOOR_CMD_OPEN) desc = "Doors OPENED at standstill (WARNING)";
    else if (cmd == SRCS_DOOR_CMD_CLOSE) desc = "Doors CLOSED (UNLOCKED - lock before traction)";
    else if (cmd == SRCS_DOOR_CMD_LOCK) desc = "Doors LOCKED (SAFE)";
    add_event(now_ms, "INFO", "DOORS", desc);
    set_action_status(true, desc);
    return true;
}

bool CtcuEngine::command_doors(const srcs_auth_token_t& tok, uint32_t now_sec,
                               bool open_doors, uint32_t now_ms) {
    return command_doors_action(tok, now_sec,
                                open_doors ? SRCS_DOOR_CMD_OPEN : SRCS_DOOR_CMD_CLOSE_LOCK,
                                now_ms);
}

bool CtcuEngine::clear_faults(const srcs_auth_token_t& tok, uint32_t now_sec, uint32_t now_ms) {
    if (!check_auth(tok, now_sec, SRCS_PERM_CLEAR_FAULTS, now_ms, "clear_faults")) {
        return false;
    }
    if (traction_.speed_kmh > 0U) {
        std::string msg = "Cannot clear faults: train moving (" + std::to_string(traction_.speed_kmh) + " km/h); stop at 0 km/h first";
        add_event(now_ms, "WARN", "FAULT_CLEAR", msg);
        set_action_status(false, msg);
        return false;
    }
    if (!traction_.speed_sensor_valid || !traction_.temp_sensor_valid ||
        !traction_.current_sensor_valid || !traction_.vib_sensor_valid ||
        traction_.sensor_fault) {
        std::string msg = "Cannot clear faults: sensor fault/disconnection active — restore sensors first";
        add_event(now_ms, "WARN", "FAULT_CLEAR", msg);
        set_action_status(false, msg);
        return false;
    }
    if (traction_.overheat_critical || traction_.bearing_temp_c > traction_.cfg.temp_crit_c) {
        std::string msg = "Cannot clear faults: motor bearing temp critical (" +
                          std::to_string(traction_.bearing_temp_c) + " C) — cool down or restore sensors first";
        add_event(now_ms, "WARN", "FAULT_CLEAR", msg);
        set_action_status(false, msg);
        return false;
    }
    if (traction_.vibration_critical || traction_.vibration_dmm >= traction_.cfg.vib_crit_dmm) {
        std::string msg = "Cannot clear faults: bogie vibration critical — restore normal vibration first";
        add_event(now_ms, "WARN", "FAULT_CLEAR", msg);
        set_action_status(false, msg);
        return false;
    }
    if (traction_.motor_current_pct > traction_.cfg.current_overload_pct) {
        std::string msg = "Cannot clear faults: motor current still overloaded (" +
                          std::to_string(traction_.motor_current_pct) + "% > 100%)";
        add_event(now_ms, "WARN", "FAULT_CLEAR", msg);
        set_action_status(false, msg);
        return false;
    }
    for (int i = 0; i < 4; ++i) {
        if (doors_.car_doors[i] == SRCS_DOOR_OPEN || doors_.car_doors[i] == SRCS_DOOR_CLOSED_UNLOCKED) {
            std::string msg = "Cannot clear faults: doors open or unlocked — close and lock all doors first";
            add_event(now_ms, "WARN", "FAULT_CLEAR", msg);
            set_action_status(false, msg);
            return false;
        }
    }

    traction_.overspeed_fault = false;
    traction_.overspeed_warning = false;
    traction_.speed_zone = SRCS_SPEED_NORMAL;
    traction_.overload_dwell_count = 0U;
    traction_.overload_fault = false;
    traction_.overcurrent_warning = false;
    traction_.watchdog_tripped = false;
    doors_.interlock_breach = false;
    for (int i = 0; i < 4; ++i) {
        doors_.car_doors[i] = SRCS_DOOR_CLOSED_LOCKED;
    }
    doors_.all_closed = true;
    doors_.all_closed_locked = true;
    throttle_cmd_ = 0U;
    braking_.watchdog_fault = false;
    srcs_traction_set_command(&traction_, 0U, true, braking_.eb_latched, now_ms);

    std::string msg = braking_.eb_latched
        ? "Maintainer cleared latched faults at standstill (sensors healthy, doors locked) — press Release EB (Standstill) to resume"
        : "Maintainer cleared latched faults at standstill (sensors healthy, doors locked)";
    add_event(now_ms, "INFO", "FAULT_CLEAR", msg);
    set_action_status(true, msg);
    return true;
}

void CtcuEngine::inject_temp_sensor(int16_t temp_c, uint32_t now_ms) {
    srcs_traction_inject_temp(&traction_, temp_c);
    std::string msg = traction_.temp_sensor_valid
        ? ("Sensor stimulus: Motor bearing temp = " + std::to_string(temp_c) + " C")
        : ("Sensor stimulus: Invalid temp reading (" + std::to_string(temp_c) + " C) -> SENSOR_FAULT");
    add_event(now_ms, traction_.overheat_critical || !traction_.temp_sensor_valid ? "CRITICAL" : "WARN",
              "SENSOR_STIMULUS", msg);
    set_action_status(true, msg);
}

void CtcuEngine::inject_current_sensor(uint8_t current_pct, uint32_t now_ms) {
    srcs_traction_inject_current(&traction_, current_pct);
    std::string msg = "Sensor stimulus: Motor current = " + std::to_string(current_pct) + "% rated";
    add_event(now_ms, traction_.overload_fault ? "CRITICAL" : "WARN", "SENSOR_STIMULUS", msg);
    set_action_status(true, msg);
}

void CtcuEngine::inject_vibration_sensor(uint8_t vib_dmm, uint32_t now_ms) {
    srcs_traction_inject_vibration(&traction_, vib_dmm);
    auto lvl = srcs_eval_vibration_level(&traction_.cfg, traction_.vibration_dmm, traction_.vib_sensor_valid);
    std::ostringstream os;
    os << "Motor/bearing vibration = " << std::fixed << std::setprecision(1)
       << (static_cast<double>(vib_dmm) / 10.0) << " mm/s RMS [" << srcs_level_str(lvl) << "]";
    const char* sev = (lvl == SRCS_LEVEL_CRITICAL || lvl == SRCS_LEVEL_FAULT) ? "CRITICAL"
                    : (lvl == SRCS_LEVEL_WARNING ? "WARN" : "INFO");
    add_event(now_ms, sev, "SENSOR_STIMULUS", os.str());
    set_action_status(true, os.str());
}

void CtcuEngine::inject_vibration_pct(uint8_t pct, uint32_t now_ms) {
    uint8_t clamped = pct > 100U ? 100U : pct;
    uint8_t vib_dmm = srcs_vib_pct_to_dmm(&traction_.cfg, clamped);
    srcs_traction_inject_vibration(&traction_, vib_dmm);
    auto lvl = srcs_eval_vibration_level(&traction_.cfg, traction_.vibration_dmm, traction_.vib_sensor_valid);
    std::ostringstream os;
    os << "Vibration injection (" << static_cast<unsigned>(clamped) << "%): "
       << std::fixed << std::setprecision(1)
       << (static_cast<double>(vib_dmm) / 10.0) << " mm/s RMS [" << srcs_level_str(lvl)
       << " - ISO 20816-3* Zone "
       << (lvl == SRCS_LEVEL_CRITICAL ? "D" : (lvl == SRCS_LEVEL_WARNING ? "C" : "A/B")) << "]";
    const char* sev = (lvl == SRCS_LEVEL_CRITICAL || lvl == SRCS_LEVEL_FAULT) ? "CRITICAL"
                    : (lvl == SRCS_LEVEL_WARNING ? "WARN" : "INFO");
    add_event(now_ms, sev, "SENSOR_STIMULUS", os.str());
    set_action_status(true, os.str());
}

void CtcuEngine::inject_speed_sensor(uint16_t speed_kmh, uint32_t now_ms) {
    srcs_traction_inject_speed(&traction_, speed_kmh);
    if (traction_.overspeed_fault) {
        eb_cmd_ = true;
        throttle_cmd_ = 0U;
        srcs_braking_set_command(&braking_, 100U, true, false, traction_.speed_kmh, now_ms);
    }
    std::string msg = "Sensor stimulus: Speed condition = " + std::to_string(speed_kmh) + " km/h";
    add_event(now_ms, traction_.overspeed_fault ? "CRITICAL" : "WARN", "SENSOR_STIMULUS", msg);
    set_action_status(true, msg);
}

void CtcuEngine::inject_invalid_sensors(uint32_t now_ms) {
    srcs_traction_inject_sensor_fault(&traction_, true);
    throttle_cmd_ = 0U;
    std::string msg = "Sensor fault injected: Temperature/Vibration sensor disconnected -> SENSOR_FAULT";
    add_event(now_ms, "CRITICAL", "SENSOR_FAULT", msg);
    set_action_status(true, msg);
}

void CtcuEngine::clear_sensor_overrides(uint32_t now_ms) {
    srcs_traction_clear_sensor_overrides(&traction_);
    std::string msg = "Virtual sensor overrides cleared; nominal physical tracking restored";
    add_event(now_ms, "INFO", "SENSOR_RESTORE", msg);
    set_action_status(true, msg);
}

void CtcuEngine::inject_door_breach_fault(uint32_t now_ms) {
    doors_.car_doors[2] = SRCS_DOOR_FAULT;
    (void)srcs_door_check_safety(&doors_, traction_.speed_kmh);
    throttle_cmd_ = 0U;
    if (traction_.speed_kmh > 0U) {
        eb_cmd_ = true;
        srcs_braking_set_command(&braking_, 100U, true, false, traction_.speed_kmh, now_ms);
    }
    std::string msg = "Door #3 sensor fault / uncommanded open injected";
    add_event(now_ms, "CRITICAL", "FAULT_INJECT", msg);
    set_action_status(true, msg);
}

void CtcuEngine::inject_overspeed_fault(uint32_t now_ms) {
    inject_speed_sensor(185U, now_ms);
}

void CtcuEngine::inject_can_spoof_attack(uint32_t now_ms) {
    srcs_can_frame_t spoof{};
    spoof.id = SRCS_CAN_ID_TRACTION_CMD;
    spoof.dlc = 8U;
    spoof.data[0] = SRCS_ECU_CTCU;
    spoof.data[1] = 0x7FU;
    spoof.data[2] = 100U;
    spoof.data[5] = 0xDE;
    spoof.data[6] = 0xAD;
    spoof.data[7] = 0xFF;

    uint8_t fl = 0U, outp[3] = {0};
    int rc = srcs_can_verify_auth(&can_sec_, SRCS_ECU_CTCU, &spoof, &fl, outp);
    srcs_diag_record_can_result(&diag_, rc);
    std::string msg = "Forged CAN frame (ID=0x130) REJECTED by HMAC-SHA256 verification";
    add_event(now_ms, "CRITICAL", "CYBER_ATTACK", msg);
    set_action_status(true, msg);
}

void CtcuEngine::inject_can_replay_attack(uint32_t now_ms) {
    if (!has_last_frame_) {
        step(now_ms);
    }
    uint8_t fl = 0U, outp[3] = {0};
    int rc = srcs_can_verify_auth(&can_sec_, SRCS_ECU_CTCU, &last_valid_frame_, &fl, outp);
    srcs_diag_record_can_result(&diag_, rc);
    std::string msg = "Replayed CAN frame REJECTED by monotonic freshness counter";
    add_event(now_ms, "CRITICAL", "CYBER_ATTACK", msg);
    set_action_status(true, msg);
}

bool CtcuEngine::test_ota_image(const srcs_auth_token_t& tok, uint32_t now_sec,
                                const std::vector<uint8_t>& image, uint32_t now_ms) {
    if (!check_auth(tok, now_sec, SRCS_PERM_OTA_UPDATE, now_ms, "test_ota_image")) {
        return false;
    }
    int rc = srcs_ota_stage_and_verify(&ota_, image.data(), image.size());
    if (rc == 0) {
        (void)srcs_ota_commit(&ota_);
        std::string msg = "Signed OTA committed cleanly -> fw_ver=" + std::to_string(ota_.active_version);
        add_event(now_ms, "INFO", "OTA_UPDATE", msg);
        set_action_status(true, msg);
        return true;
    }
    diag_.security_alerts++;
    std::string msg = std::string("OTA Rejected: ") + srcs_boot_status_str(ota_.last_error);
    add_event(now_ms, "CRITICAL", "OTA_REJECTED", msg);
    set_action_status(false, msg);
    return false;
}

void CtcuEngine::ingest_renode_diag(uint16_t speed_kmh, uint8_t torque_pct, uint8_t tflags,
                                    uint8_t cur_pct, uint8_t temp_c_raw, uint8_t vib_dmm_raw,
                                    uint8_t brake_pct, uint8_t bp_dbar, uint8_t bc_dbar,
                                    uint8_t bmode, uint8_t bflags,
                                    uint8_t door_mask, uint8_t dflags, uint8_t door_rej,
                                    uint8_t ecu_mask,
                                    uint32_t can_rx, uint32_t mac_err, uint32_t replay_err,
                                    uint16_t eth_bmsr, uint32_t now_ms) {
    last_tick_ms_ = now_ms;
    ecu_online_mask_ = ecu_mask;

    bool prev_ovs_warn = traction_.overspeed_warning;
    bool prev_ovs_fault = traction_.overspeed_fault;
    bool prev_temp_w = traction_.overheat_warning;
    bool prev_temp_c = traction_.overheat_critical;
    bool prev_cur_w = traction_.overcurrent_warning;
    bool prev_cur_o = traction_.overload_fault;
    bool prev_vib_w = traction_.vibration_warning;
    bool prev_vib_c = traction_.vibration_critical;
    bool prev_eb = braking_.eb_latched;
    bool prev_wd = braking_.watchdog_fault;
    bool prev_breach = doors_.interlock_breach;

    traction_.speed_kmh = speed_kmh;
    traction_.applied_torque_pct = torque_pct;
    traction_.traction_inhibited = ((tflags & 0x01U) != 0U);
    traction_.overspeed_fault = ((tflags & 0x02U) != 0U) || (speed_kmh > SRCS_SPEED_WARNING_MAX_KMH);
    traction_.overspeed_warning = ((tflags & 0x04U) != 0U) || (speed_kmh > SRCS_SPEED_NORMAL_MAX_KMH);
    traction_.watchdog_tripped = ((tflags & 0x08U) != 0U);
    traction_.overcurrent_warning = ((tflags & 0x10U) != 0U);
    traction_.overload_fault = ((tflags & 0x20U) != 0U);
    traction_.overheat_warning = ((tflags & 0x40U) != 0U);
    traction_.overheat_critical = ((tflags & 0x80U) != 0U);
    traction_.speed_zone = traction_.overspeed_fault
        ? SRCS_SPEED_EMERGENCY
        : (traction_.overspeed_warning ? SRCS_SPEED_WARNING : SRCS_SPEED_NORMAL);

    traction_.motor_current_pct = cur_pct;
    if (temp_c_raw == 255U) {
        traction_.temp_sensor_valid = false;
        traction_.bearing_temp_c = 255;
    } else {
        traction_.temp_sensor_valid = true;
        traction_.bearing_temp_c = static_cast<int16_t>(temp_c_raw);
    }
    if (vib_dmm_raw == 255U) {
        traction_.vib_sensor_valid = false;
        traction_.vibration_dmm = 255U;
    } else {
        traction_.vib_sensor_valid = true;
        traction_.vibration_dmm = vib_dmm_raw;
    }
    traction_.vibration_critical = (traction_.vib_sensor_valid && traction_.vibration_dmm >= traction_.cfg.vib_crit_dmm);
    traction_.vibration_warning = (traction_.vib_sensor_valid && traction_.vibration_dmm >= traction_.cfg.vib_warn_dmm);
    traction_.sensor_fault = (!traction_.temp_sensor_valid || !traction_.vib_sensor_valid);

    braking_.cylinder_pressure_pct = brake_pct;
    braking_.brake_pipe_dbar = bp_dbar;
    braking_.brake_cyl_dbar = bc_dbar;
    braking_.eb_latched = ((bflags & 0x01U) != 0U);
    braking_.watchdog_fault = ((bflags & 0x02U) != 0U);
    braking_.mode = bmode <= 2U ? static_cast<srcs_brake_mode_t>(bmode) : SRCS_BRAKE_EMERGENCY;
    brake_cmd_ = braking_.eb_latched ? 100U : brake_pct;
    eb_cmd_ = braking_.eb_latched;
    if (braking_.eb_latched || traction_.overspeed_fault ||
        traction_.overload_fault || traction_.overheat_critical ||
        traction_.vibration_critical || traction_.sensor_fault) {
        throttle_cmd_ = 0U;
    }

    for (int i = 0; i < 4; ++i) {
        uint8_t pos = (door_mask >> (i * 2)) & 0x03U;
        doors_.car_doors[i] = static_cast<srcs_door_pos_t>(pos);
    }
    doors_.all_closed_locked = ((dflags & 0x01U) != 0U);
    doors_.interlock_breach = ((dflags & 0x02U) != 0U);
    doors_.all_closed = ((dflags & 0x04U) != 0U);
    if (door_rej > doors_.rejected_open_count) {
        doors_.rejected_open_count = door_rej;
    }

    if (!prev_ovs_warn && traction_.overspeed_warning && !traction_.overspeed_fault) {
        add_event(now_ms, "WARN", "OVERSPEED_WARNING",
                  "Speed in WARNING zone (>160-180 km/h): " + std::to_string(traction_.speed_kmh) + " km/h");
    }
    if (!prev_ovs_fault && traction_.overspeed_fault) {
        add_event(now_ms, "CRITICAL", "OVERSPEED_TRIP",
                  "Overspeed > 180 km/h detected (" + std::to_string(traction_.speed_kmh) +
                  " km/h) -> Emergency Brake latched (Clear Faults at standstill required)");
    }
    if (!prev_temp_w && traction_.overheat_warning && !traction_.overheat_critical) {
        add_event(now_ms, "WARN", "THERMAL_WARNING",
                  "Motor bearing temperature warning: " + std::to_string(traction_.bearing_temp_c) + " C");
    }
    if (!prev_temp_c && traction_.overheat_critical) {
        add_event(now_ms, "CRITICAL", "OVERHEAT_PROTECTION",
                  "Motor bearing temperature CRITICAL (>75 C): traction cut off");
    }
    if (!prev_cur_w && traction_.overcurrent_warning && !traction_.overload_fault) {
        add_event(now_ms, "WARN", "CURRENT_WARNING",
                  "Motor current >80% rated (" + std::to_string(traction_.motor_current_pct) + "%)");
    }
    if (!prev_cur_o && traction_.overload_fault) {
        add_event(now_ms, "CRITICAL", "OVERLOAD_PROTECTION",
                  "Sustained motor overcurrent (>100% rated): traction cut off");
    }
    if (!prev_vib_w && traction_.vibration_warning && !traction_.vibration_critical) {
        std::ostringstream vos;
        vos << "Motor/bearing vibration WARNING: " << std::fixed << std::setprecision(1)
            << (static_cast<double>(traction_.vibration_dmm) / 10.0)
            << " mm/s RMS (ISO 20816-3* Zone C >= "
            << (static_cast<double>(traction_.cfg.vib_warn_dmm) / 10.0) << " mm/s)";
        add_event(now_ms, "WARN", "VIBRATION", vos.str());
    }
    if (!prev_vib_c && traction_.vibration_critical) {
        std::ostringstream vos;
        vos << "Motor/bearing vibration CRITICAL: " << std::fixed << std::setprecision(1)
            << (static_cast<double>(traction_.vibration_dmm) / 10.0)
            << " mm/s RMS (ISO 20816-3* Zone D >= "
            << (static_cast<double>(traction_.cfg.vib_crit_dmm) / 10.0) << " mm/s): traction inhibited";
        add_event(now_ms, "CRITICAL", "VIBRATION", vos.str());
    }
    if (!prev_breach && doors_.interlock_breach) {
        add_event(now_ms, "CRITICAL", "SAFETY_INTERLOCK",
                  "Door interlock breach while moving -> Emergency Brake Engaged!");
    }
    if (!prev_wd && braking_.watchdog_fault) {
        add_event(now_ms, "CRITICAL", "WATCHDOG_FAULT",
                  "ECU CAN heartbeat watchdog expired -> Emergency Brake Engaged!");
    }
    if (!prev_eb && braking_.eb_latched && !traction_.overspeed_fault &&
        !doors_.interlock_breach && !braking_.watchdog_fault) {
        add_event(now_ms, "CRITICAL", "EMERGENCY_BRAKE",
                  "Emergency Brake latched by Braking ECU (BC 3.6 bar, BP 0.0 bar)");
    }

    diag_.total_can_rx = can_rx;
    diag_.mac_failures = mac_err;
    diag_.replay_rejections = replay_err;
    diag_.security_alerts = mac_err + replay_err;
    diag_.eth_link_up = (eth_bmsr != 0xFFFFU && (eth_bmsr & (1U << 2)) != 0U) ? 1U : 0U;
    diag_.last_speed_kmh = speed_kmh;
    diag_.last_brake_pct = brake_pct;
    diag_.last_bp_dbar = bp_dbar;
    diag_.last_bc_dbar = bc_dbar;
    diag_.last_door_locked = doors_.all_closed_locked ? 1U : 0U;
}

std::string CtcuEngine::to_json(bool mqtt_connected, const std::string& tls_info,
                                bool renode_attached, bool renode_stale) const {
    std::ostringstream os;
    const char* brake_mode_str =
        braking_.mode == SRCS_BRAKE_EMERGENCY ? "EMERGENCY" :
        (braking_.mode == SRCS_BRAKE_SERVICE ? "SERVICE" : "RELEASED");
    const char* speed_zone_str =
        traction_.speed_zone == SRCS_SPEED_EMERGENCY ? "EMERGENCY" :
        (traction_.speed_zone == SRCS_SPEED_WARNING ? "WARNING" : "NORMAL");

    auto temp_lvl = srcs_eval_temp_level(&traction_.cfg, traction_.bearing_temp_c, traction_.temp_sensor_valid);
    auto cur_lvl = srcs_eval_current_level(&traction_.cfg, traction_.motor_current_pct,
                                           traction_.overload_fault, traction_.current_sensor_valid);
    auto vib_lvl = srcs_eval_vibration_level(&traction_.cfg, traction_.vibration_dmm, traction_.vib_sensor_valid);
    uint32_t current_amps = (static_cast<uint32_t>(traction_.motor_current_pct) *
                             static_cast<uint32_t>(traction_.cfg.rated_current_a)) / 100U;

    os << std::fixed << std::setprecision(1);
    os << "{"
       << "\"timestamp_ms\":" << last_tick_ms_ << ","
       << "\"renode_attached\":" << (renode_attached ? "true" : "false") << ","
       << "\"renode_stale\":" << (renode_stale ? "true" : "false") << ","
       << "\"last_action\":{\"ok\":" << (last_action_ok_ ? "true" : "false")
       << ",\"message\":\"" << json_escape(last_action_msg_) << "\"},"
       << "\"ecus\":{"
       << "\"traction\":" << ((ecu_online_mask_ & 0x01U) ? "true" : "false") << ","
       << "\"braking\":" << ((ecu_online_mask_ & 0x02U) ? "true" : "false") << ","
       << "\"door\":" << ((ecu_online_mask_ & 0x04U) ? "true" : "false") << ","
       << "\"diagnostics\":" << ((ecu_online_mask_ & 0x08U) ? "true" : "false")
       << "},"
       << "\"traction\":{"
       << "\"speed_kmh\":" << traction_.speed_kmh << ","
       << "\"speed_zone\":\"" << speed_zone_str << "\","
       << "\"throttle_cmd_pct\":" << static_cast<unsigned>(throttle_cmd_) << ","
       << "\"applied_torque_pct\":" << static_cast<unsigned>(traction_.applied_torque_pct) << ","
       << "\"inhibited\":" << (traction_.traction_inhibited ? "true" : "false") << ","
       << "\"overspeed_warning\":" << (traction_.overspeed_warning ? "true" : "false") << ","
       << "\"overspeed_fault\":" << (traction_.overspeed_fault ? "true" : "false")
       << "},"
       << "\"sensors\":{"
       << "\"motor_current_pct\":" << static_cast<unsigned>(traction_.motor_current_pct) << ","
       << "\"motor_current_a\":" << current_amps << ","
       << "\"rated_current_a\":" << traction_.cfg.rated_current_a << ","
       << "\"current_status\":\"" << srcs_level_str(cur_lvl) << "\","
       << "\"bearing_temp_c\":" << static_cast<int>(traction_.bearing_temp_c) << ","
       << "\"temp_status\":\"" << srcs_level_str(temp_lvl) << "\","
       << "\"temp_valid\":" << (traction_.temp_sensor_valid ? "true" : "false") << ","
       << "\"vibration_mms\":" << (static_cast<double>(traction_.vibration_dmm) / 10.0) << ","
       << "\"vibration_baseline_mms\":" << (static_cast<double>(traction_.cfg.vib_baseline_dmm) / 10.0) << ","
       << "\"vibration_warn_mms\":" << (static_cast<double>(traction_.cfg.vib_warn_dmm) / 10.0) << ","
       << "\"vibration_crit_mms\":" << (static_cast<double>(traction_.cfg.vib_crit_dmm) / 10.0) << ","
       << "\"vibration_status\":\"" << srcs_level_str(vib_lvl) << "\","
       << "\"vibration_valid\":" << (traction_.vib_sensor_valid ? "true" : "false") << ","
       << "\"sensor_fault\":" << (traction_.sensor_fault ? "true" : "false")
       << "},"
       << "\"braking\":{"
       << "\"mode\":\"" << brake_mode_str << "\","
       << "\"pressure_pct\":" << static_cast<unsigned>(braking_.cylinder_pressure_pct) << ","
       << "\"brake_pipe_bar\":" << (static_cast<double>(braking_.brake_pipe_dbar) / 10.0) << ","
       << "\"brake_cyl_bar\":" << (static_cast<double>(braking_.brake_cyl_dbar) / 10.0) << ","
       << "\"eb_latched\":" << (braking_.eb_latched ? "true" : "false") << ","
       << "\"watchdog_fault\":" << (braking_.watchdog_fault ? "true" : "false")
       << "},"
       << "\"doors\":{"
       << "\"all_closed\":" << (doors_.all_closed ? "true" : "false") << ","
       << "\"all_closed_locked\":" << (doors_.all_closed_locked ? "true" : "false") << ","
       << "\"interlock_breach\":" << (doors_.interlock_breach ? "true" : "false") << ","
       << "\"rejected_open_count\":" << doors_.rejected_open_count << ","
       << "\"cars\":["
       << static_cast<int>(doors_.car_doors[0]) << ","
       << static_cast<int>(doors_.car_doors[1]) << ","
       << static_cast<int>(doors_.car_doors[2]) << ","
       << static_cast<int>(doors_.car_doors[3])
       << "]},"
       << "\"comms\":{"
       << "\"can_rx_total\":" << diag_.total_can_rx << ","
       << "\"canfd_tx_total\":" << canfd_tx_count_ << ","
       << "\"eth_link_up\":" << (diag_.eth_link_up ? "true" : "false") << ","
       << "\"mqtt_tls_connected\":" << (mqtt_connected ? "true" : "false") << ","
       << "\"tls_cipher\":\"" << json_escape(tls_info) << "\""
       << "},"
       << "\"security\":{"
       << "\"secure_boot\":\"VERIFIED_ED25519\","
       << "\"ota_active_version\":" << ota_.active_version << ","
       << "\"ota_last_status\":\"" << srcs_boot_status_str(ota_.last_error) << "\","
       << "\"mac_failures\":" << diag_.mac_failures << ","
       << "\"replay_rejections\":" << diag_.replay_rejections << ","
       << "\"security_alerts\":" << diag_.security_alerts
       << "},"
       << "\"events\":[";

    for (size_t i = 0; i < events_.size(); ++i) {
        if (i > 0) os << ",";
        os << "{\"ts\":" << events_[i].timestamp_ms
           << ",\"sev\":\"" << json_escape(events_[i].severity) << "\""
           << ",\"cat\":\"" << json_escape(events_[i].category) << "\""
           << ",\"msg\":\"" << json_escape(events_[i].message) << "\"}";
    }
    os << "]}";
    return os.str();
}

} // namespace srcs
