#ifndef SRCS_MQTT_TLS_CLIENT_HPP
#define SRCS_MQTT_TLS_CLIENT_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace srcs {

/*
 * Minimal MQTT 3.1.1 over TLS 1.3 client backed by OpenSSL.
 * Provides strict certificate verification (CA pinning) and bounded packet framing.
 */
class MqttTlsClient {
public:
    MqttTlsClient();
    ~MqttTlsClient();

    MqttTlsClient(const MqttTlsClient&) = delete;
    MqttTlsClient& operator=(const MqttTlsClient&) = delete;

    bool connect_tls(const std::string& host,
                     uint16_t port,
                     const std::string& ca_cert_path,
                     const std::string& client_id,
                     const std::string& username = "",
                     const std::string& password = "");

    bool publish(const std::string& topic, const std::string& payload, uint8_t qos = 0);
    bool ping();
    void disconnect();
    bool is_connected() const;
    std::string last_error() const;
    std::string negotiated_tls_version() const;
    std::string negotiated_cipher() const;

    /* Pure framing helpers exposed for unit & fuzz testing */
    static std::vector<uint8_t> build_connect_packet(const std::string& client_id,
                                                     const std::string& username,
                                                     const std::string& password,
                                                     uint16_t keepalive_sec = 30);
    static std::vector<uint8_t> build_publish_packet(const std::string& topic,
                                                     const std::string& payload);
    static bool parse_connack(const uint8_t* data, size_t len, uint8_t& out_return_code);
    static bool parse_publish(const uint8_t* data, size_t len,
                              std::string& out_topic, std::string& out_payload);

private:
    struct Impl;
    Impl* impl_;
};

} // namespace srcs

#endif // SRCS_MQTT_TLS_CLIENT_HPP
