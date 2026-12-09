# Architecture & Design Decisions

> **Disclaimer**: Educational software and cybersecurity demonstrator only. Not certified for operational railway use.

## System Topology

```
+-----------------------------------------------------------------------+
|  Renode 1.17.1 Virtual Hardware (STM32F4 Discovery + BB + STM32H7)    |
|                                                                       |
|  [Traction ECU]   [Braking ECU]   [Door ECU]   [Diagnostics Gateway]  |
|   STM32F4+RTOS     STM32F4+RTOS    STM32F4+RTOS   STM32F4-BB + PHY    |
|       |                |              |               |          |    |
|  -----+----------------+--------------+---------------+-- CANHub |    |
|                        (Classic CAN 2.0A + 24b HMAC)             |    |
|                                                       ethSwitch -+    |
|  [STM32H7 CAN FD Node] -- CAN.MCAN (64B FDF/BRS)                 |    |
+------------------------------------------------------------------|----+
                                                                   | UART TCP (:3456)
+------------------------------------------------------------------v----+
|  Host POSIX / Embedded Linux Style Daemon (C++20 + OpenSSL 3)         |
|  [CTCU Engine] -> Safety Interlocks, RBAC, OTA Mgr, CAN FD Codec      |
|       |                                                               |
|       +--> MQTT 3.1.1 over TLS 1.3 (OpenSSL)                          |
+------------------------------------------------------------------|----+
                                                                   | TLS 1.3 (:8883)
+------------------------------------------------------------------v----+
|  Remote Diagnostics & Operations Center (dashboard/server.py)         |
|  [TLS 1.3 MQTT Broker] ---> [HTTP/SSE API] ---> [Recruiter Web UI]    |
+-----------------------------------------------------------------------+
```

## Key Design Decisions
1. **Shared Portable Safety & Crypto Core**: `security/crypto/` (SHA-256, HMAC, HKDF, Ed25519), `communication/can_protocol.c`, and ECU safety logic (`traction_logic.c`, `braking_logic.c`, `door_logic.c`, `diag_logic.c`) compile cleanly for both ARM Cortex-M4 (`-ffreestanding -nostdlib`) and host C++20/ASan/UBSan tests.
2. **Honest Hardware Separation**:
   - Classic CAN 2.0A with 24-bit SecOC-style truncated HMAC-SHA256 + 8-bit rolling counter runs on STM32F4 `CAN.STMCAN`.
   - CAN FD (up to 64 bytes with 128-bit HMAC-SHA256) runs on STM32H7 `CAN.MCAN` in Renode and in the host C++ diagnostics stack.
3. **Fail-Safe Interlocks**:
   - **Door Speed-Lock**: Door open commands are rejected whenever `speed_kmh > 0`; uncommanded door opening while moving latches Emergency Brake (`EB`). Doors have separate `OPEN`, `CLOSED_UNLOCKED`, `CLOSED_LOCKED`, and `FAULT` states; traction requires `CLOSED_LOCKED`.
   - **Overspeed Protection**: `0–120 km/h` (`NORMAL`), `121–180 km/h` (`WARNING`), `> 180 km/h` (`EMERGENCY` — latches Emergency Brake and inhibits traction).
   - **Supervision Watchdog**: Loss of CTCU/bus supervision (`5000 ms`) triggers fail-safe Emergency Brake.
4. **Zero Heavy Dependencies**: Standard library Python 3.15 HTTP/SSE/TLS-MQTT server + OpenSSL 3 + Apple Clang + CMake/Ninja + Renode 1.17.1.
