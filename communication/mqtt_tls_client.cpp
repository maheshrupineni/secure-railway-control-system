#include "mqtt_tls_client.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cstring>

namespace srcs {

struct MqttTlsClient::Impl {
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int sock = -1;
    bool connected = false;
    std::string error;
    std::string tls_version;
    std::string cipher;
};

static void append_u16_str(std::vector<uint8_t>& out, const std::string& s) {
    uint16_t n = static_cast<uint16_t>(s.size());
    out.push_back(static_cast<uint8_t>((n >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>(n & 0xFFU));
    out.insert(out.end(), s.begin(), s.end());
}

static void append_remaining_len(std::vector<uint8_t>& out, size_t len) {
    do {
        uint8_t byte = static_cast<uint8_t>(len % 128U);
        len /= 128U;
        if (len > 0U) {
            byte |= 0x80U;
        }
        out.push_back(byte);
    } while (len > 0U);
}

MqttTlsClient::MqttTlsClient() : impl_(new Impl()) {}

MqttTlsClient::~MqttTlsClient() {
    disconnect();
    delete impl_;
}

std::vector<uint8_t> MqttTlsClient::build_connect_packet(const std::string& client_id,
                                                         const std::string& username,
                                                         const std::string& password,
                                                         uint16_t keepalive_sec) {
    std::vector<uint8_t> body;
    append_u16_str(body, "MQTT");
    body.push_back(0x04U); /* Protocol Level 4 = MQTT 3.1.1 */

    uint8_t flags = 0x02U; /* Clean Session */
    if (!username.empty()) {
        flags |= 0x80U;
    }
    if (!password.empty()) {
        flags |= 0x40U;
    }
    body.push_back(flags);
    body.push_back(static_cast<uint8_t>((keepalive_sec >> 8) & 0xFFU));
    body.push_back(static_cast<uint8_t>(keepalive_sec & 0xFFU));

    append_u16_str(body, client_id);
    if (!username.empty()) {
        append_u16_str(body, username);
    }
    if (!password.empty()) {
        append_u16_str(body, password);
    }

    std::vector<uint8_t> pkt;
    pkt.push_back(0x10U); /* CONNECT */
    append_remaining_len(pkt, body.size());
    pkt.insert(pkt.end(), body.begin(), body.end());
    return pkt;
}

std::vector<uint8_t> MqttTlsClient::build_publish_packet(const std::string& topic,
                                                         const std::string& payload) {
    std::vector<uint8_t> body;
    append_u16_str(body, topic);
    body.insert(body.end(), payload.begin(), payload.end());

    std::vector<uint8_t> pkt;
    pkt.push_back(0x30U); /* PUBLISH QoS 0 */
    append_remaining_len(pkt, body.size());
    pkt.insert(pkt.end(), body.begin(), body.end());
    return pkt;
}

bool MqttTlsClient::parse_connack(const uint8_t* data, size_t len, uint8_t& out_return_code) {
    if (!data || len < 4U) {
        return false;
    }
    if (data[0] != 0x20U || data[1] != 0x02U) {
        return false;
    }
    out_return_code = data[3];
    return true;
}

bool MqttTlsClient::parse_publish(const uint8_t* data, size_t len,
                                  std::string& out_topic, std::string& out_payload) {
    if (!data || len < 4U) {
        return false;
    }
    if ((data[0] & 0xF0U) != 0x30U) {
        return false;
    }
    uint8_t qos = (data[0] >> 1) & 0x03U;
    if (qos > 2U) {
        return false;
    }

    size_t idx = 1U;
    size_t rem_len = 0U;
    size_t mult = 1U;
    uint8_t encoded = 0U;
    do {
        if (idx >= len || mult > 128U * 128U * 128U) {
            return false;
        }
        encoded = data[idx++];
        rem_len += static_cast<size_t>(encoded & 0x7FU) * mult;
        mult *= 128U;
    } while ((encoded & 0x80U) != 0U);

    if (idx + rem_len > len || rem_len < 2U) {
        return false;
    }

    size_t end = idx + rem_len;
    uint16_t topic_len = (static_cast<uint16_t>(data[idx]) << 8) | data[idx + 1];
    idx += 2U;
    if (idx + topic_len > end) {
        return false;
    }
    out_topic.assign(reinterpret_cast<const char*>(data + idx), topic_len);
    idx += topic_len;

    if (qos > 0U) {
        if (idx + 2U > end) {
            return false;
        }
        idx += 2U; /* Packet ID */
    }
    out_payload.assign(reinterpret_cast<const char*>(data + idx), end - idx);
    return true;
}

bool MqttTlsClient::connect_tls(const std::string& host,
                                uint16_t port,
                                const std::string& ca_cert_path,
                                const std::string& client_id,
                                const std::string& username,
                                const std::string& password) {
    disconnect();

    impl_->ctx = SSL_CTX_new(TLS_client_method());
    if (!impl_->ctx) {
        impl_->error = "SSL_CTX_new failed";
        return false;
    }

    if (SSL_CTX_set_min_proto_version(impl_->ctx, TLS1_3_VERSION) != 1) {
        impl_->error = "Failed to enforce TLS 1.3 minimum version";
        disconnect();
        return false;
    }

    if (SSL_CTX_load_verify_locations(impl_->ctx, ca_cert_path.c_str(), nullptr) != 1) {
        impl_->error = "Failed to load CA certificate: " + ca_cert_path;
        disconnect();
        return false;
    }
    SSL_CTX_set_verify(impl_->ctx, SSL_VERIFY_PEER, nullptr);

    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0) {
        impl_->error = "getaddrinfo failed for " + host;
        disconnect();
        return false;
    }

    int fd = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv {3, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        impl_->error = "TCP connect failed to " + host + ":" + port_str;
        disconnect();
        return false;
    }
    impl_->sock = fd;

    impl_->ssl = SSL_new(impl_->ctx);
    if (!impl_->ssl) {
        impl_->error = "SSL_new failed";
        disconnect();
        return false;
    }
    SSL_set_tlsext_host_name(impl_->ssl, host.c_str());
    SSL_set_fd(impl_->ssl, impl_->sock);

    if (SSL_connect(impl_->ssl) != 1) {
        unsigned long err = ERR_get_error();
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        impl_->error = std::string("TLS handshake failed: ") + buf;
        disconnect();
        return false;
    }

    if (SSL_get_verify_result(impl_->ssl) != X509_V_OK) {
        impl_->error = "Server certificate verification failed";
        disconnect();
        return false;
    }

    impl_->tls_version = SSL_get_version(impl_->ssl);
    impl_->cipher = SSL_get_cipher_name(impl_->ssl);

    auto pkt = build_connect_packet(client_id, username, password, 30);
    if (SSL_write(impl_->ssl, pkt.data(), static_cast<int>(pkt.size())) <= 0) {
        impl_->error = "MQTT CONNECT write failed";
        disconnect();
        return false;
    }

    uint8_t ack[8] = {0};
    int n = SSL_read(impl_->ssl, ack, sizeof(ack));
    uint8_t rc = 0xFFU;
    if (n < 4 || !parse_connack(ack, static_cast<size_t>(n), rc) || rc != 0U) {
        impl_->error = "MQTT CONNACK rejected or malformed (rc=" + std::to_string(rc) + ")";
        disconnect();
        return false;
    }

    impl_->connected = true;
    impl_->error.clear();
    return true;
}

bool MqttTlsClient::publish(const std::string& topic, const std::string& payload, uint8_t qos) {
    (void)qos;
    if (!impl_->connected || !impl_->ssl) {
        return false;
    }
    auto pkt = build_publish_packet(topic, payload);
    int written = SSL_write(impl_->ssl, pkt.data(), static_cast<int>(pkt.size()));
    if (written != static_cast<int>(pkt.size())) {
        impl_->error = "MQTT PUBLISH write failed";
        impl_->connected = false;
        return false;
    }
    return true;
}

bool MqttTlsClient::ping() {
    if (!impl_->connected || !impl_->ssl) {
        return false;
    }
    const uint8_t pingreq[2] = {0xC0U, 0x00U};
    if (SSL_write(impl_->ssl, pingreq, 2) != 2) {
        impl_->connected = false;
        return false;
    }
    uint8_t resp[2] = {0};
    int n = SSL_read(impl_->ssl, resp, 2);
    return (n == 2 && resp[0] == 0xD0U && resp[1] == 0x00U);
}

void MqttTlsClient::disconnect() {
    if (impl_->ssl) {
        if (impl_->connected) {
            const uint8_t disc[2] = {0xE0U, 0x00U};
            SSL_write(impl_->ssl, disc, 2);
        }
        SSL_shutdown(impl_->ssl);
        SSL_free(impl_->ssl);
        impl_->ssl = nullptr;
    }
    if (impl_->sock >= 0) {
        close(impl_->sock);
        impl_->sock = -1;
    }
    if (impl_->ctx) {
        SSL_CTX_free(impl_->ctx);
        impl_->ctx = nullptr;
    }
    impl_->connected = false;
}

bool MqttTlsClient::is_connected() const {
    return impl_->connected;
}

std::string MqttTlsClient::last_error() const {
    return impl_->error;
}

std::string MqttTlsClient::negotiated_tls_version() const {
    return impl_->tls_version;
}

std::string MqttTlsClient::negotiated_cipher() const {
    return impl_->cipher;
}

} // namespace srcs
