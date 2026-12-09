# Secure Railway Control System

An educational embedded railway control and cybersecurity demonstrator built for **Renode 1.17.1** (virtual STM32F4 Discovery & STM32H7 hardware), **C/C++**, **OpenSSL TLS 1.3**, and a **real-time recruiter-facing web operations dashboard**.

> **Disclaimer**: Educational software demonstrator only. Not SIL-certified and not suitable for real railway control.

## Highlights
- **Distributed Virtual ECUs (STM32F4 Discovery in Renode 1.17.1)**:
  - **Traction ECU** (`controllers/traction/`), **Braking ECU** (`controllers/braking/`), **Door ECU** (`controllers/door/`), and **Diagnostics & Ethernet Gateway ECU** (`controllers/diagnostics/` with `stm32f4_discovery-bb.repl` PHY) communicating over Renode `CANHub` (`STMCAN` bxCAN).
  - Deterministic Cortex-M4 RTOS task/queue scheduler (`controllers/common/rtos_kernel.c`).
- **CAN FD Demonstrator (STM32H7 in Renode 1.17.1)**:
  - `controllers/stm32h7_canfd/main_stm32h7.c` on `stm32h7_renode_reference_platform.repl` (`CAN.MCAN`) + host 64-byte CAN FD 128-bit HMAC protocol (`communication/canfd_protocol.cpp`).
- **Linux/POSIX Central Train Control Unit (CTCU) + MQTT/TLS 1.3**:
  - `controllers/ctcu_linux/` enforces speed-door interlocks, overspeed trip, RBAC authorization, and streams telemetry over **OpenSSL TLS 1.3** (`communication/mqtt_tls_client.cpp`) to a local TLS 1.3 MQTT broker (`dashboard/server.py`).
- **Cybersecurity & Verification**:
  - **Secure Boot & OTA**: FIPS 180-4 SHA-256 + RFC 8032 Ed25519 firmware verification with anti-rollback (`security/bootloader/`, `security/ota/`).
  - **Testing**: C/C++ unit tests (NIST/RFC 4231/RFC 8032 vectors), ASan+UBSan parser fuzzer, SAST (`clang --analyze`), SCA (CycloneDX SBOM), DAST, security regression, and automated Renode HIL tests.

## Quick Start
```bash
# 1. Build host binaries, TLS certs, ARM Cortex-M4/M7 ELFs, and signed firmware images
./scripts/build_all.sh

# 2. Run all unit, fuzzer, SAST, SCA, DAST, security regression, Renode HIL, and E2E tests
./scripts/run_all_tests.sh

# 3. Launch live Recruiter Web Dashboard (http://127.0.0.1:8080)
./scripts/run_demo.sh
```

See [`docs/installation_and_usage.md`](docs/installation_and_usage.md), [`docs/renode_platform_verification.md`](docs/renode_platform_verification.md), and [`docs/architecture.md`](docs/architecture.md) for full details.
