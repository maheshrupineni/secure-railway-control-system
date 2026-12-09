#include "ctcu_engine.hpp"
#include "../../communication/mqtt_tls_client.hpp"
#include "../../security/bootloader/secure_boot.h"
#include "../../security/crypto/crypto_keys.h"
#include "../../security/crypto/ed25519.h"
#include "../../security/crypto/sha256.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

namespace {

int connect_tcp_nonblock(const std::string& host, uint16_t port) {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        return -1;
    }
    int fd = -1;
    for (auto* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            int fl = fcntl(fd, F_GETFL, 0);
            fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

bool extract_int_field(const std::string& line, const std::string& key, int& out) {
    size_t pos = line.find(key);
    if (pos == std::string::npos) return false;
    pos += key.size();
    out = std::atoi(line.c_str() + pos);
    return true;
}

bool extract_hex_field(const std::string& line, const std::string& key, uint32_t& out) {
    size_t pos = line.find(key);
    if (pos == std::string::npos) return false;
    pos += key.size();
    out = static_cast<uint32_t>(std::strtoul(line.c_str() + pos, nullptr, 16));
    return true;
}

} // namespace

int main(int argc, char** argv) {
    std::string mqtt_host = "127.0.0.1";
    uint16_t mqtt_port = 8883;
    std::string ca_cert;
    std::string renode_host = "127.0.0.1";
    uint16_t renode_port = 0; /* 0 = standalone host mode */
    bool once = false;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--mqtt-host" && i + 1 < argc) mqtt_host = argv[++i];
        else if (a == "--mqtt-port" && i + 1 < argc) mqtt_port = static_cast<uint16_t>(std::atoi(argv[++i]));
        else if (a == "--ca-cert" && i + 1 < argc) ca_cert = argv[++i];
        else if (a == "--renode-host" && i + 1 < argc) renode_host = argv[++i];
        else if (a == "--renode-port" && i + 1 < argc) renode_port = static_cast<uint16_t>(std::atoi(argv[++i]));
        else if (a == "--once") once = true;
    }

    srcs::CtcuEngine engine;
    srcs_auth_token_t op_tok{};
    srcs_auth_token_t maint_tok{};
    srcs_rbac_issue_token(engine.auth_key(), "ctcu-operator", SRCS_ROLE_OPERATOR, 1000U, 86400U, &op_tok);
    srcs_rbac_issue_token(engine.auth_key(), "ctcu-maintainer", SRCS_ROLE_MAINTAINER, 1000U, 86400U, &maint_tok);

    srcs::MqttTlsClient mqtt;
    std::string tls_info = "DISCONNECTED";
    if (!ca_cert.empty()) {
        if (mqtt.connect_tls(mqtt_host, mqtt_port, ca_cert, "ctcu-linux-01", "ctcu", "railway-tls")) {
            tls_info = mqtt.negotiated_tls_version() + " " + mqtt.negotiated_cipher();
        } else {
            tls_info = mqtt.last_error();
        }
    }

    int renode_fd = (renode_port > 0) ? connect_tcp_nonblock(renode_host, renode_port) : -1;
    std::string renode_rx_buf;
    uint32_t last_renode_rx_ms = 0U;
    uint32_t last_ping_ms = 0U;

    int stdin_fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    fcntl(STDIN_FILENO, F_SETFL, stdin_fl | O_NONBLOCK);
    std::string stdin_buf;

    auto t0 = std::chrono::steady_clock::now();
    while (true) {
        auto now_ms = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count());
        uint32_t now_sec = 1000U + now_ms / 1000U;

        if (renode_port > 0 && renode_fd < 0) {
            renode_fd = connect_tcp_nonblock(renode_host, renode_port);
            if (renode_fd >= 0) {
                last_renode_rx_ms = now_ms;
                last_ping_ms = 0U;
                renode_rx_buf.clear();
            }
        }

        char buf[1024];
        ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
        if (n > 0) {
            stdin_buf.append(buf, static_cast<size_t>(n));
            size_t nl;
            while ((nl = stdin_buf.find('\n')) != std::string::npos) {
                std::string cmd = stdin_buf.substr(0, nl);
                stdin_buf.erase(0, nl + 1);
                if (!cmd.empty() && cmd.back() == '\r') cmd.pop_back();

                auto send_renode = [&](const std::string& s) {
                    if (renode_fd >= 0) {
                        std::string line = s + "\n";
                        if (send(renode_fd, line.data(), line.size(), 0) < 0 &&
                            errno != EAGAIN && errno != EWOULDBLOCK) {
                            close(renode_fd);
                            renode_fd = -1;
                        }
                    }
                };

                if (cmd.rfind("THROTTLE=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 9);
                    if (engine.apply_throttle(op_tok, now_sec, static_cast<uint8_t>(v), now_ms)) {
                        send_renode(cmd);
                    }
                } else if (cmd.rfind("BRAKE=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 6);
                    if (engine.apply_service_brake(op_tok, now_sec, static_cast<uint8_t>(v), now_ms)) {
                        send_renode(cmd);
                    }
                } else if (cmd == "EB=1") {
                    if (engine.set_emergency_brake(op_tok, now_sec, true, now_ms)) {
                        send_renode("EB=1");
                    }
                } else if (cmd == "EB=0") {
                    if (engine.set_emergency_brake(maint_tok, now_sec, false, now_ms)) {
                        send_renode("EB=0");
                    }
                } else if (cmd == "DOOR=1" || cmd == "DOOR=OPEN") {
                    if (engine.command_doors_action(op_tok, now_sec, SRCS_DOOR_CMD_OPEN, now_ms)) {
                        send_renode("DOOR=1");
                    } else if (renode_fd >= 0) {
                        send_renode("DOOR=1");
                    }
                } else if (cmd == "DOOR=2" || cmd == "DOOR=CLOSE") {
                    if (engine.command_doors_action(op_tok, now_sec, SRCS_DOOR_CMD_CLOSE, now_ms)) {
                        send_renode("DOOR=2");
                    }
                } else if (cmd == "DOOR=3" || cmd == "DOOR=LOCK") {
                    if (engine.command_doors_action(op_tok, now_sec, SRCS_DOOR_CMD_LOCK, now_ms)) {
                        send_renode("DOOR=3");
                    }
                } else if (cmd == "DOOR=0" || cmd == "DOOR=CLOSE_LOCK") {
                    if (engine.command_doors_action(op_tok, now_sec, SRCS_DOOR_CMD_CLOSE_LOCK, now_ms)) {
                        send_renode("DOOR=0");
                    }
                } else if (cmd.rfind("SENS:TEMP=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 10);
                    engine.inject_temp_sensor(static_cast<int16_t>(v), now_ms);
                    send_renode(cmd);
                } else if (cmd.rfind("SENS:CURRENT=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 13);
                    engine.inject_current_sensor(static_cast<uint8_t>(v < 0 ? 0 : (v > 200 ? 200 : v)), now_ms);
                    send_renode(cmd);
                } else if (cmd.rfind("SENS:VIB_PCT=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 13);
                    engine.inject_vibration_pct(static_cast<uint8_t>(v < 0 ? 0 : (v > 100 ? 100 : v)), now_ms);
                    send_renode(cmd);
                } else if (cmd.rfind("SENS:VIB=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 9);
                    engine.inject_vibration_sensor(static_cast<uint8_t>(v < 0 ? 0 : (v > 250 ? 250 : v)), now_ms);
                    send_renode(cmd);
                } else if (cmd.rfind("SENS:SPEED=", 0) == 0) {
                    int v = std::atoi(cmd.c_str() + 11);
                    engine.inject_speed_sensor(static_cast<uint16_t>(v < 0 ? 0 : v), now_ms);
                    send_renode(cmd);
                } else if (cmd == "SENS:INVALID=1") {
                    engine.inject_invalid_sensors(now_ms);
                    send_renode("SENS:INVALID=1");
                } else if (cmd == "SENS:CLEAR") {
                    engine.clear_sensor_overrides(now_ms);
                    send_renode("SENS:CLEAR");
                } else if (cmd == "CLEAR_FAULTS" || cmd.rfind("CLEAR_FAULTS:", 0) == 0) {
                    srcs_auth_token_t role_tok = maint_tok;
                    if (cmd == "CLEAR_FAULTS:OPERATOR") {
                        role_tok = op_tok;
                    } else if (cmd == "CLEAR_FAULTS:AUDITOR") {
                        srcs_rbac_issue_token(engine.auth_key(), "ctcu-auditor", SRCS_ROLE_AUDITOR,
                                              now_sec, 60U, &role_tok);
                    }
                    if (engine.clear_faults(role_tok, now_sec, now_ms)) {
                        send_renode("CLEAR_FAULTS");
                    }
                } else if (cmd == "FAULT=DOOR_BREACH") {
                    engine.inject_door_breach_fault(now_ms);
                    send_renode("FAULT=DOOR_BREACH");
                } else if (cmd == "FAULT=OVERSPEED") {
                    engine.inject_overspeed_fault(now_ms);
                    send_renode("FAULT=OVERSPEED");
                } else if (cmd == "ATTACK=SPOOF") {
                    engine.inject_can_spoof_attack(now_ms);
                    send_renode("SPOOF=1");
                } else if (cmd == "ATTACK=REPLAY") {
                    engine.inject_can_replay_attack(now_ms);
                    send_renode("REPLAY=1");
                } else if (cmd == "ATTACK=UNAUTH_DOOR") {
                    srcs_auth_token_t aud_tok{};
                    srcs_rbac_issue_token(engine.auth_key(), "external-auditor", SRCS_ROLE_AUDITOR,
                                          now_sec, 60U, &aud_tok);
                    (void)engine.command_doors(aud_tok, now_sec, true, now_ms);
                } else if (cmd == "OTA=VALID" || cmd == "OTA=TAMPER") {
                    std::vector<uint8_t> img(SRCS_FW_HEADER_SIZE + 64U, 0xA5U);
                    auto* hdr = reinterpret_cast<srcs_fw_header_t*>(img.data());
                    hdr->magic = SRCS_FW_MAGIC;
                    hdr->header_version = SRCS_FW_HEADER_VER;
                    hdr->ecu_id = SRCS_ECU_TRACTION;
                    hdr->fw_version = engine.ota().active_version + 1U;
                    hdr->image_size = 64U;
                    hdr->entry_offset = SRCS_FW_HEADER_SIZE;
                    srcs_sha256(img.data() + SRCS_FW_HEADER_SIZE, 64U, hdr->sha256);
                    uint8_t pk[32];
                    srcs_ed25519_public_key(SRCS_DEMO_FW_SIGN_SEED, pk);
                    srcs_ed25519_sign(img.data(), 56U, SRCS_DEMO_FW_SIGN_SEED, pk, hdr->signature);
                    if (cmd == "OTA=TAMPER") {
                        img[SRCS_FW_HEADER_SIZE + 10U] ^= 0x40U;
                    }
                    (void)engine.test_ota_image(maint_tok, now_sec, img, now_ms);
                } else if (cmd == "RESET") {
                    engine.reset(now_ms);
                    send_renode("RESET_SIM");
                }
            }
        }

        bool renode_stale = false;
        if (renode_fd >= 0) {
            if (now_ms - last_ping_ms >= 500U) {
                last_ping_ms = now_ms;
                const char* ping = "PING\n";
                (void)send(renode_fd, ping, 5, 0);
            }
            while (true) {
                ssize_t rn = recv(renode_fd, buf, sizeof(buf), 0);
                if (rn > 0) {
                    last_renode_rx_ms = now_ms;
                    renode_rx_buf.append(buf, static_cast<size_t>(rn));
                } else if (rn == 0) {
                    close(renode_fd);
                    renode_fd = -1;
                    break;
                } else {
                    if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        close(renode_fd);
                        renode_fd = -1;
                    }
                    break;
                }
            }
            size_t nl;
            while ((nl = renode_rx_buf.find('\n')) != std::string::npos) {
                std::string line = renode_rx_buf.substr(0, nl);
                renode_rx_buf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.rfind("DIAG|", 0) == 0) {
                    int spd = 0, trq = 0, tflg = 1, cur = 0, temp = 25, vib = 8;
                    int brk = 100, bp = 0, bc = 36, bmode = 2, bflg = 0;
                    int dmask = 0, dflg = 5, drej = 0, ecus = 15;
                    int can_rx = 0, mac_err = 0, replay = 0;
                    uint32_t phy = 0;
                    (void)extract_int_field(line, "spd=", spd);
                    (void)extract_int_field(line, "trq=", trq);
                    (void)extract_int_field(line, "tflg=", tflg);
                    (void)extract_int_field(line, "cur=", cur);
                    (void)extract_int_field(line, "temp=", temp);
                    (void)extract_int_field(line, "vib=", vib);
                    (void)extract_int_field(line, "brk=", brk);
                    (void)extract_int_field(line, "bp=", bp);
                    (void)extract_int_field(line, "bc=", bc);
                    (void)extract_int_field(line, "bmode=", bmode);
                    (void)extract_int_field(line, "bflg=", bflg);
                    (void)extract_int_field(line, "dmask=", dmask);
                    (void)extract_int_field(line, "dflg=", dflg);
                    (void)extract_int_field(line, "drej=", drej);
                    (void)extract_int_field(line, "ecus=", ecus);
                    (void)extract_int_field(line, "can_rx=", can_rx);
                    (void)extract_int_field(line, "mac_err=", mac_err);
                    (void)extract_int_field(line, "replay=", replay);
                    (void)extract_hex_field(line, "phy=", phy);
                    engine.ingest_renode_diag(
                        static_cast<uint16_t>(spd),
                        static_cast<uint8_t>(trq),
                        static_cast<uint8_t>(tflg),
                        static_cast<uint8_t>(cur),
                        static_cast<uint8_t>(temp),
                        static_cast<uint8_t>(vib),
                        static_cast<uint8_t>(brk),
                        static_cast<uint8_t>(bp),
                        static_cast<uint8_t>(bc),
                        static_cast<uint8_t>(bmode),
                        static_cast<uint8_t>(bflg),
                        static_cast<uint8_t>(dmask),
                        static_cast<uint8_t>(dflg),
                        static_cast<uint8_t>(drej),
                        static_cast<uint8_t>(ecus),
                        static_cast<uint32_t>(can_rx),
                        static_cast<uint32_t>(mac_err),
                        static_cast<uint32_t>(replay),
                        static_cast<uint16_t>(phy),
                        now_ms);
                }
            }
            if (renode_fd >= 0 && (now_ms - last_renode_rx_ms) > 3000U) {
                renode_stale = true;
            }
        } else {
            engine.step(now_ms);
        }

        if (!ca_cert.empty() && !mqtt.is_connected()) {
            if (mqtt.connect_tls(mqtt_host, mqtt_port, ca_cert, "ctcu-linux-01", "ctcu", "railway-tls")) {
                tls_info = mqtt.negotiated_tls_version() + " " + mqtt.negotiated_cipher();
            }
        }

        std::string payload = engine.to_json(mqtt.is_connected(), tls_info, renode_fd >= 0, renode_stale);
        if (mqtt.is_connected()) {
            (void)mqtt.publish("railway/ctcu/telemetry", payload, 0);
        }
        std::cout << payload << "\n" << std::flush;

        if (once) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }

    if (renode_fd >= 0) close(renode_fd);
    mqtt.disconnect();
    return 0;
}
