# Cryptographic Key Management Design

## Key Hierarchy & Separation of Duties

1. **Firmware Root Signing Keypair (Asymmetric Ed25519 — RFC 8032)**
   - **Purpose**: Offline firmware image & OTA manifest signing (`srcs_fw_signer`), verified on-target by STM32F4 Secure Bootloader (`bootloader_main.c`) and `ota_manager.c`.
   - **Demonstrator Provisioning**: `SRCS_DEMO_FW_SIGN_SEED` & `SRCS_ROOT_FW_PUBKEY` in [`security/crypto/crypto_keys.h`](../security/crypto/crypto_keys.h).
   - **Production Guidance**: Private signing seed must live exclusively in an offline air-gapped HSM; only the 32-byte public key is fused into MCU OTP/option-bytes/immutable boot ROM.

2. **Consist Bus Master Secret & HKDF Domain Separation**
   - **Master IKM**: `SRCS_DEMO_BUS_IKM` (32 bytes).
   - **Derived Keys via HKDF-SHA256 (`srcs_hkdf_sha256`)**:
     - Classic CAN Auth Key: salt `SRCS-CAN-V1`, info `can-bus-mac` (`can_protocol.c`).
     - CAN FD Auth Key: salt `SRCS-CANFD`, info `canfd-mac128` (`canfd_protocol.cpp`).
     - RBAC Token Auth Key: salt `SRCS-RBAC`, info `rbac-token` (`ctcu_engine.cpp`).
   - **Why HKDF**: Compromise or rotation of one domain key (e.g. RBAC session tokens) does not reuse raw key material across CAN or CAN FD domains.

3. **Transport Layer Keys (TLS 1.3 ECDSA P-256)**
   - Generated dynamically into gitignored `build/certs/` by [`scripts/generate_certs.py`](../scripts/generate_certs.py) (`ca.key`, `ca.crt`, `server.key`, `server.crt` with `chmod 0600` on private keys).
   - Never committed to version control (`.gitignore` excludes `*.key`, `*.csr`, `build/`).
