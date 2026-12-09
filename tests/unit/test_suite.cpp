#include "security/crypto/sha256.h"
#include "security/crypto/ed25519.h"
#include "security/crypto/crypto_keys.h"
#include "security/bootloader/secure_boot.h"
#include "security/auth/rbac.h"
#include "security/ota/ota_manager.h"
#include "communication/can_protocol.h"
#include "communication/canfd_protocol.h"
#include "communication/mqtt_tls_client.hpp"
#include "controllers/traction/traction_logic.h"
#include "controllers/braking/braking_logic.h"
#include "controllers/door/door_logic.h"
#include "controllers/ctcu_linux/ctcu_engine.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

static int g_passed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        std::abort(); \
    } \
} while (0)

static void hex_to_bytes(const char* hex, uint8_t* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned int b = 0;
        std::sscanf(hex + i * 2, "%2x", &b);
        out[i] = static_cast<uint8_t>(b);
    }
}

static void test_sha256_and_hmac() {
    /* NIST FIPS 180-4: SHA-256("abc") */
    uint8_t digest[32];
    const uint8_t msg[] = {'a', 'b', 'c'};
    srcs_sha256(msg, 3U, digest);
    uint8_t expected[32];
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", expected, 32);
    ASSERT_TRUE(std::memcmp(digest, expected, 32) == 0);

    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    const uint8_t key[] = {'J', 'e', 'f', 'e'};
    const char* data = "what do ya want for nothing?";
    uint8_t mac[32], exp_mac[32];
    srcs_hmac_sha256(key, 4U, reinterpret_cast<const uint8_t*>(data), std::strlen(data), mac);
    hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp_mac, 32);
    ASSERT_TRUE(std::memcmp(mac, exp_mac, 32) == 0);
    g_passed++;
}

static void test_ed25519_rfc8032_vectors() {
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    uint8_t seed[32], exp_pk[32], pk[32], exp_sig[64], sig[64];
    hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp_pk, 32);
    hex_to_bytes(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        exp_sig, 64);

    srcs_ed25519_public_key(seed, pk);
    ASSERT_TRUE(std::memcmp(pk, exp_pk, 32) == 0);

    srcs_ed25519_sign(nullptr, 0U, seed, pk, sig);
    ASSERT_TRUE(std::memcmp(sig, exp_sig, 64) == 0);
    ASSERT_TRUE(srcs_ed25519_verify(nullptr, 0U, pk, sig) == 0);

    /* Tamper signature fails */
    sig[0] ^= 0x01U;
    ASSERT_TRUE(srcs_ed25519_verify(nullptr, 0U, pk, sig) != 0);

    /* RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf 0x82) */
    uint8_t seed3[32], pk3[32], exp_pk3[32], sig3[64], exp_sig3[64];
    const uint8_t msg3[2] = {0xaf, 0x82};
    hex_to_bytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", seed3, 32);
    hex_to_bytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", exp_pk3, 32);
    hex_to_bytes(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        exp_sig3, 64);
    srcs_ed25519_public_key(seed3, pk3);
    ASSERT_TRUE(std::memcmp(pk3, exp_pk3, 32) == 0);
    srcs_ed25519_sign(msg3, 2U, seed3, pk3, sig3);
    ASSERT_TRUE(std::memcmp(sig3, exp_sig3, 64) == 0);
    ASSERT_TRUE(srcs_ed25519_verify(msg3, 2U, pk3, sig3) == 0);

    g_passed++;
}

static void test_can_and_canfd_protocols() {
    srcs_can_sec_ctx_t tx_ctx, rx_ctx;
    srcs_can_sec_init(&tx_ctx, SRCS_DEMO_BUS_IKM);
    srcs_can_sec_init(&rx_ctx, SRCS_DEMO_BUS_IKM);

    uint8_t p[3] = {55U, 1U, 0U};
    srcs_can_frame_t f{};
    ASSERT_TRUE(srcs_can_encode_auth(&tx_ctx, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_CTCU, p, &f) == 0);

    uint8_t fl = 0, outp[3] = {0};
    ASSERT_TRUE(srcs_can_verify_auth(&rx_ctx, 0U, &f, &fl, outp) == 0);
    ASSERT_TRUE(outp[0] == 55U);

    /* Replay rejected */
    ASSERT_TRUE(srcs_can_verify_auth(&rx_ctx, 0U, &f, &fl, outp) == -2);

    /* Forged MAC rejected */
    ASSERT_TRUE(srcs_can_encode_auth(&tx_ctx, SRCS_CAN_ID_TRACTION_CMD, SRCS_ECU_CTCU, p, &f) == 0);
    f.data[6] ^= 0xFFU;
    ASSERT_TRUE(srcs_can_verify_auth(&rx_ctx, 0U, &f, &fl, outp) == -1);

    /* CAN FD 64-byte frame with 128-bit MAC */
    srcs_canfd_sec_ctx_t ftx, frx;
    srcs_canfd_sec_init(&ftx, SRCS_DEMO_BUS_IKM);
    srcs_canfd_sec_init(&frx, SRCS_DEMO_BUS_IKM);

    uint8_t app[36];
    for (size_t i = 0; i < sizeof(app); ++i) app[i] = static_cast<uint8_t>(i * 3U);
    srcs_canfd_frame_t fd{};
    ASSERT_TRUE(srcs_canfd_encode_auth(&ftx, SRCS_CANFD_ID_DIAG_TELEMETRY, 0x02U, SRCS_ECU_DIAG, app, sizeof(app), &fd) == 0);
    ASSERT_TRUE(fd.len == 64U && fd.dlc_code == 15U && fd.fdf == 1U);

    uint8_t mt = 0, sid = 0, out_app[64];
    size_t out_len = 0;
    ASSERT_TRUE(srcs_canfd_verify_auth(&frx, &fd, &mt, &sid, out_app, sizeof(out_app), &out_len) == 0);
    ASSERT_TRUE(out_len == sizeof(app) && std::memcmp(out_app, app, sizeof(app)) == 0);
    ASSERT_TRUE(srcs_canfd_verify_auth(&frx, &fd, &mt, &sid, out_app, sizeof(out_app), &out_len) == -2);

    g_passed++;
}

static void test_secure_boot_and_ota() {
    uint8_t pk[32];
    srcs_ed25519_public_key(SRCS_DEMO_FW_SIGN_SEED, pk);
    ASSERT_TRUE(std::memcmp(pk, SRCS_ROOT_FW_PUBKEY, 32) == 0);

    std::vector<uint8_t> img(SRCS_FW_HEADER_SIZE + 128U, 0x5AU);
    auto* hdr = reinterpret_cast<srcs_fw_header_t*>(img.data());
    hdr->magic = SRCS_FW_MAGIC;
    hdr->header_version = SRCS_FW_HEADER_VER;
    hdr->ecu_id = SRCS_ECU_TRACTION;
    hdr->fw_version = 2U;
    hdr->image_size = 128U;
    hdr->entry_offset = SRCS_FW_HEADER_SIZE;
    srcs_sha256(img.data() + SRCS_FW_HEADER_SIZE, 128U, hdr->sha256);
    srcs_ed25519_sign(img.data(), 56U, SRCS_DEMO_FW_SIGN_SEED, pk, hdr->signature);

    ASSERT_TRUE(srcs_secure_boot_verify(img.data(), img.size(), SRCS_ECU_TRACTION, 1U, SRCS_ROOT_FW_PUBKEY) == SRCS_BOOT_OK);
    ASSERT_TRUE(srcs_secure_boot_verify(img.data(), img.size(), SRCS_ECU_BRAKING, 1U, SRCS_ROOT_FW_PUBKEY) == SRCS_BOOT_ERR_ECU_MISMATCH);
    ASSERT_TRUE(srcs_secure_boot_verify(img.data(), img.size(), SRCS_ECU_TRACTION, 3U, SRCS_ROOT_FW_PUBKEY) == SRCS_BOOT_ERR_ROLLBACK);

    /* OTA manager */
    srcs_ota_mgr_t ota;
    srcs_ota_init(&ota, SRCS_ECU_TRACTION, 1U, SRCS_ROOT_FW_PUBKEY);
    ASSERT_TRUE(srcs_ota_stage_and_verify(&ota, img.data(), img.size()) == 0);
    ASSERT_TRUE(srcs_ota_commit(&ota) == 0);
    ASSERT_TRUE(ota.active_version == 2U);

    /* Anti-rollback rejects v2 again */
    ASSERT_TRUE(srcs_ota_stage_and_verify(&ota, img.data(), img.size()) != 0);
    ASSERT_TRUE(ota.last_error == SRCS_BOOT_ERR_ROLLBACK);

    /* Tamper 1 bit */
    img[SRCS_FW_HEADER_SIZE + 5U] ^= 0x01U;
    ASSERT_TRUE(srcs_secure_boot_verify(img.data(), img.size(), SRCS_ECU_TRACTION, 1U, SRCS_ROOT_FW_PUBKEY) == SRCS_BOOT_ERR_HASH);

    g_passed++;
}

static void test_rbac_and_safety_interlocks() {
    uint8_t key[32] = {1, 2, 3, 4};
    srcs_auth_token_t op{}, aud{};
    srcs_rbac_issue_token(key, "driver1", SRCS_ROLE_OPERATOR, 100U, 60U, &op);
    srcs_rbac_issue_token(key, "aud1", SRCS_ROLE_AUDITOR, 100U, 60U, &aud);

    ASSERT_TRUE(srcs_rbac_authorize(key, &op, 120U, SRCS_PERM_TRAIN_CONTROL) == 0);
    ASSERT_TRUE(srcs_rbac_authorize(key, &op, 120U, SRCS_PERM_OTA_UPDATE) == -4);
    ASSERT_TRUE(srcs_rbac_authorize(key, &op, 200U, SRCS_PERM_TRAIN_CONTROL) == -3); /* Expired */
    ASSERT_TRUE(srcs_rbac_authorize(key, &aud, 120U, SRCS_PERM_TRAIN_CONTROL) == -4);

    /* Verify exact initial safe standstill values (0 km/h, 0% throttle, 25C, 0% current, 0.0/3.6 bar, 0.8 mm/s, LOCKED, EB APPLIED) */
    srcs::CtcuEngine ctcu;
    ASSERT_TRUE(ctcu.traction().speed_kmh == 0U && ctcu.traction().speed_zone == SRCS_SPEED_NORMAL);
    ASSERT_TRUE(ctcu.traction().throttle_cmd_pct == 0U && ctcu.traction().applied_torque_pct == 0U);
    ASSERT_TRUE(ctcu.traction().traction_inhibited);
    ASSERT_TRUE(ctcu.traction().bearing_temp_c == 25 && ctcu.traction().motor_current_pct == 0U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 8U);
    ASSERT_TRUE(ctcu.braking().brake_pipe_dbar == 0U && ctcu.braking().brake_cyl_dbar == 36U);
    ASSERT_TRUE(ctcu.braking().mode == SRCS_BRAKE_EMERGENCY && ctcu.braking().eb_latched);
    ASSERT_TRUE(ctcu.doors().all_closed_locked);

    srcs_auth_token_t c_op{}, c_maint{};
    srcs_rbac_issue_token(ctcu.auth_key(), "op", SRCS_ROLE_OPERATOR, 100U, 3600U, &c_op);
    srcs_rbac_issue_token(ctcu.auth_key(), "maint", SRCS_ROLE_MAINTAINER, 100U, 3600U, &c_maint);

    /* Throttle MUST be rejected while initial EB is applied; operator must Release EB first */
    ASSERT_TRUE(!ctcu.apply_throttle(c_op, 100U, 30U, 1U));
    ASSERT_TRUE(ctcu.set_emergency_brake(c_maint, 100U, false, 2U));
    ctcu.step(3U);
    ASSERT_TRUE(!ctcu.braking().eb_latched && ctcu.braking().mode == SRCS_BRAKE_RELEASED);
    ASSERT_TRUE(!ctcu.traction().traction_inhibited);

    /* Accelerate gradually with 50% throttle -> coast check -> door open MUST reject while moving */
    ASSERT_TRUE(ctcu.apply_throttle(c_op, 101U, 50U, 4U));
    for (uint32_t t = 5U; t < 60U; t++) ctcu.step(t);
    uint16_t spd_move = ctcu.traction().speed_kmh;
    ASSERT_TRUE(spd_move > 50U);
    ASSERT_TRUE(ctcu.apply_throttle(c_op, 101U, 0U, 61U));
    ctcu.step(62U);
    ASSERT_TRUE(ctcu.traction().speed_kmh > 0U && ctcu.traction().speed_kmh < spd_move); /* Coasting, not instant 0 */
    ASSERT_TRUE(ctcu.apply_throttle(c_op, 101U, 50U, 63U));
    for (uint32_t t = 64U; t < 110U; t++) ctcu.step(t);
    ASSERT_TRUE(!ctcu.command_doors(c_op, 101U, true, 111U));
    ASSERT_TRUE(ctcu.doors().rejected_open_count == 1U);

    /* Service brake 25%, 50%, 100% produce progressive BP drop & BC rise (never EMERGENCY) */
    for (uint8_t pct : {25U, 50U, 100U}) {
        ASSERT_TRUE(ctcu.apply_service_brake(c_op, 102U, pct, 2U));
        ctcu.step(3U);
        ASSERT_TRUE(ctcu.braking().mode == SRCS_BRAKE_SERVICE);
        ASSERT_TRUE(!ctcu.braking().eb_latched);
        ASSERT_TRUE(ctcu.braking().brake_pipe_dbar < 50U && ctcu.braking().brake_cyl_dbar > 0U);
        ASSERT_TRUE(!ctcu.apply_throttle(c_op, 102U, 10U, 4U)); /* Rejected while service brake active */
    }
    /* Decelerate to 0 km/h under 100% service brake */
    for (uint32_t t = 10U; t < 500U; t += 10U) {
        ctcu.step(t);
        if (ctcu.traction().speed_kmh == 0U) break;
    }
    ASSERT_TRUE(ctcu.traction().speed_kmh == 0U);
    ASSERT_TRUE(ctcu.apply_service_brake(c_op, 103U, 0U, 510U));
    ctcu.step(520U);
    ASSERT_TRUE(ctcu.braking().mode == SRCS_BRAKE_RELEASED &&
                ctcu.braking().brake_pipe_dbar == 50U && ctcu.braking().brake_cyl_dbar == 0U);

    /* Door open -> close (unlocked) -> lock -> verify traction inhibition at standstill */
    ASSERT_TRUE(ctcu.command_doors_action(c_op, 104U, SRCS_DOOR_CMD_OPEN, 530U));
    ASSERT_TRUE(!ctcu.doors().all_closed && !ctcu.doors().all_closed_locked);
    ASSERT_TRUE(!ctcu.apply_throttle(c_op, 105U, 20U, 540U));
    ASSERT_TRUE(!ctcu.command_doors_action(c_op, 106U, SRCS_DOOR_CMD_LOCK, 550U));
    ASSERT_TRUE(ctcu.command_doors_action(c_op, 107U, SRCS_DOOR_CMD_CLOSE, 560U));
    ASSERT_TRUE(ctcu.doors().all_closed && !ctcu.doors().all_closed_locked);
    ASSERT_TRUE(!ctcu.apply_throttle(c_op, 108U, 20U, 570U));
    ASSERT_TRUE(ctcu.command_doors_action(c_op, 109U, SRCS_DOOR_CMD_LOCK, 580U));
    ASSERT_TRUE(ctcu.doors().all_closed_locked);

    /* Throttle -> current & temp & speed respond; speed zones 0-160 NORMAL, >160-180 WARNING, >180 EMERGENCY */
    ASSERT_TRUE(ctcu.apply_throttle(c_op, 110U, 65U, 590U)); /* 65% -> target 169 km/h (WARNING) */
    for (uint32_t t = 600U; t < 2000U; t += 10U) ctcu.step(t);
    ASSERT_TRUE(ctcu.traction().speed_kmh > 160U && ctcu.traction().speed_kmh <= 180U);
    ASSERT_TRUE(ctcu.traction().speed_zone == SRCS_SPEED_WARNING && ctcu.traction().overspeed_warning);
    ASSERT_TRUE(!ctcu.traction().overspeed_fault);

    ASSERT_TRUE(ctcu.apply_throttle(c_op, 111U, 85U, 2010U)); /* >180 -> EMERGENCY */
    for (uint32_t t = 2020U; t < 3000U; t += 10U) {
        ctcu.step(t);
        if (ctcu.traction().overspeed_fault) break;
    }
    ASSERT_TRUE(ctcu.traction().overspeed_fault && ctcu.traction().speed_zone == SRCS_SPEED_EMERGENCY);
    ASSERT_TRUE(ctcu.braking().eb_latched && ctcu.braking().brake_cyl_dbar == 36U && ctcu.braking().brake_pipe_dbar == 0U);
    ASSERT_TRUE(ctcu.traction().traction_inhibited);

    /* Cannot release EB while moving or while overspeed fault is latched at standstill */
    ASSERT_TRUE(!ctcu.set_emergency_brake(c_maint, 112U, false, 3010U));
    ASSERT_TRUE(!ctcu.clear_faults(c_maint, 112U, 3015U)); /* Cannot clear faults while moving */
    for (uint32_t t = 3020U; t < 4500U; t += 10U) ctcu.step(t);
    ASSERT_TRUE(ctcu.traction().speed_kmh == 0U);
    ASSERT_TRUE(ctcu.traction().overspeed_fault && ctcu.doors().all_closed_locked);
    ASSERT_TRUE(!ctcu.set_emergency_brake(c_maint, 113U, false, 4505U));
    ASSERT_TRUE(ctcu.last_action_message().find("overspeed fault") != std::string::npos);
    ASSERT_TRUE(!ctcu.clear_faults(c_op, 113U, 4507U)); /* Operator cannot clear faults (Maintainer only) */
    ASSERT_TRUE(ctcu.clear_faults(c_maint, 114U, 4510U));
    ASSERT_TRUE(!ctcu.traction().overspeed_fault && ctcu.traction().throttle_cmd_pct == 0U);
    ASSERT_TRUE(ctcu.braking().eb_latched); /* Clear Faults must NOT force-release EB */
    ASSERT_TRUE(ctcu.set_emergency_brake(c_maint, 115U, false, 4515U));
    ASSERT_TRUE(!ctcu.braking().eb_latched && ctcu.braking().mode == SRCS_BRAKE_RELEASED);

    /* Virtual sensor protection: Temp >75C, Current >100% sustained, Vibration, Invalid sensor */
    ctcu.inject_temp_sensor(80, 4520U);
    ctcu.step(4530U);
    ASSERT_TRUE(ctcu.traction().overheat_critical && ctcu.traction().traction_inhibited);
    ctcu.clear_sensor_overrides(4540U);

    ctcu.inject_current_sensor(115U, 4550U);
    ctcu.step(4560U);
    ASSERT_TRUE(ctcu.traction().overload_fault && ctcu.traction().traction_inhibited);
    ctcu.clear_sensor_overrides(4570U);

    /* Vibration injection at 0%, 25%, 50%, 75%, 100% -> strictly monotonic mm/s RMS & ISO 20816-3* zones */
    ctcu.inject_vibration_pct(0U, 4575U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 8U && !ctcu.traction().vibration_warning && !ctcu.traction().vibration_critical);
    ctcu.inject_vibration_pct(25U, 4576U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 33U && !ctcu.traction().vibration_warning && !ctcu.traction().vibration_critical);
    ctcu.inject_vibration_pct(50U, 4577U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 58U && ctcu.traction().vibration_warning && !ctcu.traction().vibration_critical);
    ctcu.inject_vibration_pct(75U, 4578U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 83U && ctcu.traction().vibration_critical);
    ctcu.step(4579U);
    ASSERT_TRUE(ctcu.traction().traction_inhibited);
    ctcu.inject_vibration_pct(100U, 4580U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 108U && ctcu.traction().vibration_critical);
    ctcu.clear_sensor_overrides(4585U);
    ASSERT_TRUE(ctcu.traction().vibration_dmm == 8U && !ctcu.traction().vibration_warning && !ctcu.traction().vibration_critical);

    ctcu.inject_invalid_sensors(4590U);
    ctcu.step(4600U);
    ASSERT_TRUE(ctcu.traction().sensor_fault && ctcu.traction().traction_inhibited);
    ctcu.clear_sensor_overrides(4610U);

    /* Door breach while moving triggers Emergency Brake */
    ASSERT_TRUE(ctcu.apply_throttle(c_op, 114U, 40U, 4620U));
    ctcu.step(4630U);
    ctcu.inject_door_breach_fault(4640U);
    ctcu.step(4650U);
    ASSERT_TRUE(ctcu.braking().eb_latched);
    ASSERT_TRUE(ctcu.traction().traction_inhibited);

    /* Reset restores initial safe standstill state with EB APPLIED */
    ctcu.reset(4660U);
    ASSERT_TRUE(ctcu.traction().speed_kmh == 0U && ctcu.traction().throttle_cmd_pct == 0U);
    ASSERT_TRUE(ctcu.braking().eb_latched && ctcu.braking().mode == SRCS_BRAKE_EMERGENCY);
    ASSERT_TRUE(ctcu.traction().traction_inhibited && ctcu.traction().vibration_dmm == 8U);

    /* MQTT packet framing sanity */
    auto pkt = srcs::MqttTlsClient::build_publish_packet("railway/test", "{\"ok\":true}");
    std::string t, p;
    ASSERT_TRUE(srcs::MqttTlsClient::parse_publish(pkt.data(), pkt.size(), t, p));
    ASSERT_TRUE(t == "railway/test" && p == "{\"ok\":true}");

    g_passed++;
}

int main() {
    test_sha256_and_hmac();
    test_ed25519_rfc8032_vectors();
    test_can_and_canfd_protocols();
    test_secure_boot_and_ota();
    test_rbac_and_safety_interlocks();
    std::printf("PASS: All %d unit test groups succeeded.\n", g_passed);
    return 0;
}
