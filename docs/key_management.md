# Cryptographic Key Management Design

## Key Hierarchy & Separation of Duties

1. **Firmware Root Signing Keypair (Asymmetric Ed25519 — RFC 8032)**
   - **Purpose**: Offline firmware image & OTA manifest signing (`srcs_fw_signer`), verified on-target by STM32F4 Secure Bootloader (`bootloader_main.c`) and `ota_manager.c`.
   - **Demonstrator Provisioning**: `scripts/generate_demo_keys.py` creates a fresh Ed25519 signing seed and matching public key in the gitignored `security/crypto/crypto_keys.h` before each build. The generated header is never committed.
   - **Production Guidance**: Private signing seed must live exclusively in an offline air-gapped HSM; only the 32-byte public key is fused into MCU OTP/option-bytes/immutable boot ROM.

2. **Consist Bus Master Secret & HKDF Domain Separation**
   - **Master IKM**: `SRCS_DEMO_BUS_IKM` (32 bytes), randomly generated for each local build and stored only in the ignored generated header.
   - **Derived Keys via HKDF-SHA256 (`srcs_hkdf_sha256`)**:
     - Classic CAN Auth Key: salt `SRCS-CAN-V1`, info `can-bus-mac` (`can_protocol.c`).
     - CAN FD Auth Key: salt `SRCS-CANFD`, info `canfd-mac128` (`canfd_protocol.cpp`).
     - RBAC Token Auth Key: salt `SRCS-RBAC`, info `rbac-token` (`ctcu_engine.cpp`).
   - **Why HKDF**: Compromise or rotation of one domain key (e.g. RBAC session tokens) does not reuse raw key material across CAN or CAN FD domains.

3. **Transport Layer Keys (TLS 1.3 ECDSA P-256)**
   - Generated dynamically into gitignored `build/certs/` by [`scripts/generate_certs.py`](../scripts/generate_certs.py) (`ca.key`, `ca.crt`, `server.key`, `server.crt` with `chmod 0600` on private keys).
   - Never committed to version control (`.gitignore` excludes `*.key`, `*.csr`, `build/`).


## Demonstrator Key Lifecycle

- Run `./scripts/build_all.sh`; it creates a fresh random firmware-signing seed and bus IKM in the gitignored `security/crypto/crypto_keys.h` before compilation.
- The matching Ed25519 public key is derived by the project Ed25519 implementation and compiled into the demonstrator bootloader.
- Generated keys are local to that build and are not committed. A clean rebuild creates a new demonstrator trust root; previously signed demo images must be regenerated.
- These keys are for simulation and education only. Do not use this mechanism as production key provisioning.
