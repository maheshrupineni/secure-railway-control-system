#include "communication/can_protocol.h"
#include "communication/canfd_protocol.h"
#include "communication/mqtt_tls_client.hpp"
#include "security/bootloader/secure_boot.h"
#include "security/crypto/crypto_keys.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

static uint32_t xorshift32(uint32_t& state) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static void fuzz_one_input(const uint8_t* data, size_t size) {
    /* 1. Fuzz Classic CAN frame verification */
    srcs_can_sec_ctx_t can_ctx;
    srcs_can_sec_init(&can_ctx, SRCS_DEMO_BUS_IKM);
    if (size >= 13U) {
        srcs_can_frame_t f{};
        f.id = (static_cast<uint32_t>(data[0]) << 8) | data[1];
        f.dlc = data[2];
        std::memcpy(f.data, data + 3, 8U);
        uint8_t fl = 0;
        uint8_t p[3] = {0};
        (void)srcs_can_verify_auth(&can_ctx, data[11] & 0x1FU, &f, &fl, p);
    }

    /* 2. Fuzz CAN FD 64-byte decoder */
    srcs_canfd_sec_ctx_t fd_ctx;
    srcs_canfd_sec_init(&fd_ctx, SRCS_DEMO_BUS_IKM);
    if (size >= 8U) {
        srcs_canfd_frame_t fd{};
        fd.id = (static_cast<uint32_t>(data[0]) << 8) | data[1];
        fd.dlc_code = data[2];
        fd.len = data[3];
        fd.fdf = data[4] & 1U;
        fd.brs = data[5] & 1U;
        size_t copy_n = size - 6U;
        if (copy_n > SRCS_CANFD_MAX_PAYLOAD) copy_n = SRCS_CANFD_MAX_PAYLOAD;
        std::memcpy(fd.data, data + 6U, copy_n);
        uint8_t mt = 0, sid = 0, out[64];
        size_t olen = 0;
        (void)srcs_canfd_verify_auth(&fd_ctx, &fd, &mt, &sid, out, sizeof(out), &olen);
    }

    /* 3. Fuzz Secure Boot header & image verifier */
    (void)srcs_secure_boot_verify(data, size, SRCS_ECU_TRACTION, 1U, SRCS_ROOT_FW_PUBKEY);

    /* 4. Fuzz MQTT CONNACK and PUBLISH decoders */
    uint8_t rc = 0;
    (void)srcs::MqttTlsClient::parse_connack(data, size, rc);
    std::string topic, payload;
    (void)srcs::MqttTlsClient::parse_publish(data, size, topic, payload);
}

int main(int argc, char** argv) {
    uint32_t iterations = 15000U;
    for (int i = 1; i < argc; ++i) {
        if (std::strncmp(argv[i], "--iterations=", 13) == 0) {
            iterations = static_cast<uint32_t>(std::strtoul(argv[i] + 13, nullptr, 10));
        }
    }

    uint32_t rng = 0xCAFEBABEU;
    std::vector<uint8_t> buf;
    for (uint32_t it = 0; it < iterations; ++it) {
        size_t len = xorshift32(rng) % 512U;
        buf.resize(len);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = static_cast<uint8_t>(xorshift32(rng) & 0xFFU);
        }
        /* Inject realistic headers on 25% of iterations to penetrate deeper paths */
        if (len >= 4U && (it % 4U) == 0U) {
            buf[0] = 0x30U; /* MQTT PUBLISH */
        } else if (len >= 4U && (it % 4U) == 1U) {
            uint32_t magic = SRCS_FW_MAGIC;
            std::memcpy(buf.data(), &magic, 4U);
        }
        fuzz_one_input(buf.data(), buf.size());
    }

    std::printf("PASS: ASan/UBSan parser fuzzer completed %u mutated iterations with 0 crashes.\n",
                iterations);
    return 0;
}
