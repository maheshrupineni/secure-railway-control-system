#include "secure_boot.h"
#include "../crypto/crypto_keys.h"
#include "../crypto/ed25519.h"
#include "../crypto/sha256.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static void print_usage(const char *prog) {
    std::fprintf(stderr,
        "Usage: %s --in <raw.bin> --out <signed.bin> [--ecu <id>] [--ver <n>] [--tamper]\n",
        prog);
}

int main(int argc, char **argv) {
    const char *in_path = nullptr;
    const char *out_path = nullptr;
    uint32_t ecu_id = 1U;
    uint32_t fw_ver = 1U;
    bool tamper = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (std::strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (std::strcmp(argv[i], "--ecu") == 0 && i + 1 < argc) {
            ecu_id = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (std::strcmp(argv[i], "--ver") == 0 && i + 1 < argc) {
            fw_ver = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (std::strcmp(argv[i], "--tamper") == 0) {
            tamper = true;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!in_path || !out_path) {
        print_usage(argv[0]);
        return 1;
    }

    std::FILE *fp = std::fopen(in_path, "rb");
    if (!fp) {
        std::perror("fopen input");
        return 1;
    }
    std::fseek(fp, 0, SEEK_END);
    long sz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > static_cast<long>(SRCS_FW_MAX_SIZE)) {
        std::fprintf(stderr, "Invalid firmware size: %ld\n", sz);
        std::fclose(fp);
        return 1;
    }

    std::vector<uint8_t> payload(static_cast<size_t>(sz));
    if (std::fread(payload.data(), 1, payload.size(), fp) != payload.size()) {
        std::fclose(fp);
        return 1;
    }
    std::fclose(fp);

    srcs_fw_header_t hdr {};
    std::memset(&hdr, 0, sizeof(hdr));
    hdr.magic = SRCS_FW_MAGIC;
    hdr.header_version = SRCS_FW_HEADER_VER;
    hdr.ecu_id = ecu_id;
    hdr.fw_version = fw_ver;
    hdr.image_size = static_cast<uint32_t>(payload.size());
    hdr.entry_offset = SRCS_FW_HEADER_SIZE;

    srcs_sha256(payload.data(), payload.size(), hdr.sha256);

    uint8_t pk[32];
    srcs_ed25519_public_key(SRCS_DEMO_FW_SIGN_SEED, pk);
    srcs_ed25519_sign(reinterpret_cast<const uint8_t *>(&hdr), 56U,
                      SRCS_DEMO_FW_SIGN_SEED, pk, hdr.signature);

    if (tamper && !payload.empty()) {
        payload[payload.size() / 2] ^= 0x01U; /* Flip 1 bit in payload */
    }

    std::FILE *out = std::fopen(out_path, "wb");
    if (!out) {
        std::perror("fopen output");
        return 1;
    }
    std::fwrite(&hdr, 1, sizeof(hdr), out);
    std::fwrite(payload.data(), 1, payload.size(), out);
    std::fclose(out);
    return 0;
}
