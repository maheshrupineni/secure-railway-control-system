# Threat Model (STRIDE & Railway Zone-and-Conduit)

> Educational threat model aligned with IEC 62443 / EN 50159 security concepts. Not a formal safety/security certification artifact.

## Trust Boundaries & Zones
1. **Zone A — Safety-Critical Consist Bus (STM32F4 ECUs on `canHub`)**: Traction, Braking, Door ECUs. Untrusted physical/maintenance access could inject rogue CAN frames.
2. **Zone B — Supervisory & Gateway Boundary (`diag_ecu` + Linux `ctcu_daemon`)**: Bridges CAN bus to Ethernet/TCP and external diagnostics.
3. **Zone C — Remote Diagnostics Cloud/Backend (`MqttTlsBroker` + Dashboard)**: Exposed to network-level eavesdropping, downgrade, and malformed packet attacks.

## STRIDE Analysis & Implemented Mitigations

| Threat | Target | Attack Scenario | Implemented Control | Verification |
|---|---|---|---|---|
| **Spoofing** | CAN Bus | Attacker injects forged `0x130` traction throttle frame | HKDF-derived 24-bit SecOC HMAC-SHA256 (`can_protocol.c`); 128-bit HMAC on CAN FD | `test_suite.cpp`, `test_security_regression.py`, `run_renode_hil.py` (`SPOOF=1`) |
| **Tampering** | ECU Flash / OTA | Attacker flips 1 bit or replaces firmware in Flash/OTA | Bootloader + OTA verify SHA-256 + Ed25519 signature over `srcs_fw_header_t` | `run_renode_hil.py` (Secure Boot lockdown), `test_suite.cpp` |
| **Replay / Downgrade** | CAN Bus & OTA | Replaying captured brake release frame or older signed firmware | Monotonic per-slot CAN sequence window + OTA `fw_version >= active + 1` check | `can_protocol.c`, `ota_manager.c`, `test_security_regression.py` |
| **Repudiation** | Operator / Maintainer | Unattributed safety command or fault clear | HMAC-signed RBAC tokens (`rbac.c`) + timestamped security event feed | `ctcu_engine.cpp`, `test_security_regression.py` |
| **Information Disclosure** | Remote Telemetry | Passive sniffing on MQTT telemetry link | OpenSSL TLS 1.3 minimum version (`TLS1_3_VERSION`) with CA verification | `mqtt_tls_client.cpp`, `test_dast.py` (TLS 1.2 rejected) |
| **Denial of Service** | Protocol Parsers | Malformed CAN FD DLC, oversized MQTT remaining length, fuzzing | Strict bounds checks, 64 KB MQTT limit, ASan+UBSan fuzzer | `fuzz_parsers.cpp`, `test_dast.py` |
| **Elevation of Privilege** | CTCU / Dashboard | `AUDITOR` token attempting `DOOR=1` or HTTP command injection | RBAC permission bitmask (`SRCS_PERM_*`) + strict command allowlist in `server.py` | `rbac.c`, `test_dast.py` |
