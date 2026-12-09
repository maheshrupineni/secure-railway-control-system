# Installation, Build, Test, and Run Guide

## Prerequisites (Verified on macOS Apple Silicon)
- Renode `1.17.1`
- Apple Clang (`Xcode Command Line Tools`)
- CMake `>= 3.20` and Ninja
- GNU Binutils (`objcopy`, `readelf` via Homebrew `binutils`)
- OpenSSL 3 (`brew install openssl@3`)
- Python `>= 3.12` (tested on `3.15.2`)

## Single-Command Build
Builds host C/C++ libraries, `ctcu_daemon`, `srcs_fw_signer`, unit tests, ASan/UBSan parser fuzzers, local TLS 1.3 certificates, all 4 STM32F4 ECU ELFs, the STM32F4 Secure Bootloader ELF, signed/tampered application binaries, and the STM32H7 CAN FD ELF:
```bash
./scripts/build_all.sh
```

## Single-Command Full Verification Suite
Runs CTest (unit tests + 15,000-iteration ASan/UBSan fuzzer), SAST (`clang --analyze` + unsafe API scan), SCA (CycloneDX SBOM), security regression tests, live DAST, Renode 1.17.1 HIL tests (4-ECU CAN network, Secure Boot pass/tamper, STM32H7 CAN FD), and E2E integration:
```bash
./scripts/run_all_tests.sh
```

## Running the Live Recruiter Dashboard
### Mode A: Full 4-ECU Renode STM32F4 Simulation + CTCU + MQTT/TLS 1.3 + Web UI (Default)
```bash
./scripts/run_demo.sh
```
Open `http://127.0.0.1:8080`. Press `Ctrl+C` to cleanly stop both the dashboard and Renode.

### Mode B: Fast Host-Only CTCU + ECU Logic + MQTT/TLS 1.3 + Web UI
```bash
./scripts/run_demo.sh --no-renode
```

## Known Limitations
- On macOS in sandboxed shells where `~/Library/Application Support` is restricted, Renode `.NET` runtime initialization requires normal user terminal permissions (`BypassSandbox: true` in automated agents).
- `stm32f4_discovery.repl` does not support CAN FD or hardware crypto; CAN FD is demonstrated on `stm32h7_renode_reference_platform.repl` (`CAN.MCAN`) and in host C++.
- Educational demo keys are generated locally into the gitignored `security/crypto/crypto_keys.h` on each build; no private signing seed or bus master key is committed. See [`docs/key_management.md`](key_management.md).
