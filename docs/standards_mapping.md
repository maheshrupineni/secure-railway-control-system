# Educational Standards Mapping & Evidence

> **IMPORTANT SAFETY & ACCURACY NOTICE**
>
> This project is an **educational software demonstrator** running virtually on Renode and macOS.
> **It is NOT certified to EN 50126, EN 50128, EN 50129, EN 50159, IEC 62443, or ISO/SAE 21434, and must NEVER be used in safety-critical or operational railway systems.**
> Referencing a standard below documents *engineering inspiration and educational traceability* — **not** compliance or SIL certification.

| Standard / Concept | Educational Topic | Demonstrator Implementation | Verification Evidence |
|---|---|---|---|
| **EN 50128** (Software Architecture & Verification) | Modular safety vs non-safety separation, static analysis, unit/integration testing | Hardware-independent C99 logic (`traction_logic.c`, `braking_logic.c`, `door_logic.c`), CTest suite, Clang Static Analyzer | `tests/unit/test_suite.cpp`, `scripts/run_sast.py` |
| **EN 50159** (Safety-Related Communication in Closed/Open Networks) | Protection against message corruption, masquerade, insertion, replay, and delay | CAN 2.0A 24-bit HMAC + sequence counter (`can_protocol.c`), CAN FD 128-bit HMAC (`canfd_protocol.cpp`), OpenSSL TLS 1.3 (`mqtt_tls_client.cpp`), watchdog EB fail-safe | `tests/renodetests/run_renode_hil.py`, `tests/security/test_security_regression.py` |
| **IEC 62443-4-2** (Component Cybersecurity Requirements) | Identification/auth, use control (RBAC), software integrity, data confidentiality | `rbac.c` token permissions, `secure_boot.c` Ed25519+SHA-256 boot verification, `ota_manager.c` anti-rollback, TLS 1.3 minimum version | `tests/security/test_dast.py`, `run_renode_hil.py` |
| **ISO/SAE 21434** (TARA & Security Testing) | Threat analysis, CWE mapping, SAST, DAST, fuzzing, SBOM | `docs/threat_model.md`, `docs/cwe_analysis.md`, `fuzz_parsers.cpp` (ASan+UBSan), `run_sca.py` CycloneDX SBOM | `build/reports/sast_report.json`, `build/reports/sbom.cdx.json` |
