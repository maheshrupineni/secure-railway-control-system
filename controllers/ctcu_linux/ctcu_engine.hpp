#ifndef SRCS_CTCU_ENGINE_HPP
#define SRCS_CTCU_ENGINE_HPP

#include "../traction/traction_logic.h"
#include "../braking/braking_logic.h"
#include "../door/door_logic.h"
#include "../diagnostics/diag_logic.h"
#include "../../communication/can_protocol.h"
#include "../../communication/canfd_protocol.h"
#include "../../security/auth/rbac.h"
#include "../../security/ota/ota_manager.h"

#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace srcs {

struct SecurityEvent {
    uint32_t timestamp_ms;
    std::string severity; /* INFO, WARN, CRITICAL */
    std::string category;
    std::string message;
};

class CtcuEngine {
public:
    CtcuEngine();

    void reset(uint32_t now_ms);
    void step(uint32_t now_ms);

    /* Authenticated operator / maintainer actions */
    bool apply_throttle(const srcs_auth_token_t& tok, uint32_t now_sec, uint8_t throttle_pct, uint32_t now_ms);
    bool apply_service_brake(const srcs_auth_token_t& tok, uint32_t now_sec, uint8_t brake_pct, uint32_t now_ms);
    bool set_emergency_brake(const srcs_auth_token_t& tok, uint32_t now_sec, bool engage, uint32_t now_ms);
    bool command_doors(const srcs_auth_token_t& tok, uint32_t now_sec, bool open_doors, uint32_t now_ms);
    bool command_doors_action(const srcs_auth_token_t& tok, uint32_t now_sec,
                              srcs_door_cmd_t cmd, uint32_t now_ms);
    bool clear_faults(const srcs_auth_token_t& tok, uint32_t now_sec, uint32_t now_ms);

    /* Virtual sensor stimulus & fault injection */
    void inject_temp_sensor(int16_t temp_c, uint32_t now_ms);
    void inject_current_sensor(uint8_t current_pct, uint32_t now_ms);
    void inject_vibration_sensor(uint8_t vib_dmm, uint32_t now_ms);
    void inject_vibration_pct(uint8_t pct, uint32_t now_ms);
    void inject_speed_sensor(uint16_t speed_kmh, uint32_t now_ms);
    void inject_invalid_sensors(uint32_t now_ms);
    void clear_sensor_overrides(uint32_t now_ms);

    void inject_door_breach_fault(uint32_t now_ms);
    void inject_overspeed_fault(uint32_t now_ms);
    void inject_can_spoof_attack(uint32_t now_ms);
    void inject_can_replay_attack(uint32_t now_ms);
    bool test_ota_image(const srcs_auth_token_t& tok, uint32_t now_sec,
                        const std::vector<uint8_t>& image, uint32_t now_ms);

    /* Update from live Renode diag_ecu telemetry line */
    void ingest_renode_diag(uint16_t speed_kmh, uint8_t torque_pct, uint8_t tflags,
                            uint8_t cur_pct, uint8_t temp_c_raw, uint8_t vib_dmm_raw,
                            uint8_t brake_pct, uint8_t bp_dbar, uint8_t bc_dbar,
                            uint8_t bmode, uint8_t bflags,
                            uint8_t door_mask, uint8_t dflags, uint8_t door_rej,
                            uint8_t ecu_mask,
                            uint32_t can_rx, uint32_t mac_err, uint32_t replay_err,
                            uint16_t eth_bmsr, uint32_t now_ms);

    std::string to_json(bool mqtt_connected, const std::string& tls_info,
                        bool renode_attached, bool renode_stale = false) const;

    const srcs_traction_state_t& traction() const { return traction_; }
    const srcs_braking_state_t& braking() const { return braking_; }
    const srcs_door_state_t& doors() const { return doors_; }
    const srcs_diag_state_t& diag() const { return diag_; }
    const srcs_ota_mgr_t& ota() const { return ota_; }
    const uint8_t* auth_key() const { return auth_key_; }
    const std::string& last_action_message() const { return last_action_msg_; }
    bool last_action_ok() const { return last_action_ok_; }

private:
    void add_event(uint32_t now_ms, const std::string& sev,
                   const std::string& cat, const std::string& msg);
    bool check_auth(const srcs_auth_token_t& tok, uint32_t now_sec,
                    uint32_t perm, uint32_t now_ms, const char* action);
    void set_action_status(bool ok, const std::string& msg);

    srcs_traction_state_t traction_{};
    srcs_braking_state_t  braking_{};
    srcs_door_state_t     doors_{};
    srcs_diag_state_t     diag_{};
    srcs_can_sec_ctx_t    can_sec_{};
    srcs_canfd_sec_ctx_t  canfd_sec_{};
    srcs_ota_mgr_t        ota_{};

    uint8_t               auth_key_[32]{};
    uint8_t               throttle_cmd_{SRCS_INITIAL_THROTTLE_PCT};
    uint8_t               brake_cmd_{0};
    bool                  eb_cmd_{true};
    uint8_t               ecu_online_mask_{0x0F};
    bool                  has_last_frame_{false};
    srcs_can_frame_t      last_valid_frame_{};
    uint32_t              canfd_tx_count_{0};
    uint32_t              last_tick_ms_{0};
    bool                  last_action_ok_{true};
    std::string           last_action_msg_{"System initialized at safe standstill: 0 km/h, Emergency Brake APPLIED"};
    std::deque<SecurityEvent> events_;
};

} // namespace srcs

#endif // SRCS_CTCU_ENGINE_HPP
