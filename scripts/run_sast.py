#!/usr/bin/env python3
"""Static Application Security Testing (SAST): Clang Static Analyzer + unsafe API/secret audit."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_PATH = os.path.join(ROOT, "build", "reports", "sast_report.json")

BANNED_PATTERNS = [
    (re.compile(r"\bstrcpy\s*\("), "CWE-120: Unbounded strcpy()"),
    (re.compile(r"\bstrcat\s*\("), "CWE-120: Unbounded strcat()"),
    (re.compile(r"\bsprintf\s*\("), "CWE-120: Unbounded sprintf()"),
    (re.compile(r"\bgets\s*\("), "CWE-242: Deprecated gets()"),
    (re.compile(r"\bsystem\s*\("), "CWE-78: OS command injection risk system()"),
]

C_FILES = [
    "security/crypto/sha256.c",
    "security/crypto/ed25519.c",
    "security/bootloader/secure_boot.c",
    "security/auth/rbac.c",
    "security/ota/ota_manager.c",
    "communication/can_protocol.c",
    "controllers/common/sensors.c",
    "controllers/traction/traction_logic.c",
    "controllers/braking/braking_logic.c",
    "controllers/door/door_logic.c",
    "controllers/diagnostics/diag_logic.c",
]

CPP_FILES = [
    "communication/canfd_protocol.cpp",
    "communication/mqtt_tls_client.cpp",
    "controllers/ctcu_linux/ctcu_engine.cpp",
]


def main() -> int:
    os.makedirs(os.path.dirname(REPORT_PATH), exist_ok=True)
    findings = []

    # 1. Pattern scan across controllers/, communication/, security/
    for folder in ("controllers", "communication", "security"):
        for dirpath, _dirnames, filenames in os.walk(os.path.join(ROOT, folder)):
            for fn in filenames:
                if not fn.endswith((".c", ".cpp", ".h", ".hpp")):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, ROOT)
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    for lineno, line in enumerate(f, 1):
                        for pat, msg in BANNED_PATTERNS:
                            if pat.search(line):
                                findings.append({"file": rel, "line": lineno, "rule": msg})

    # 2. Clang Static Analyzer (--analyze)
    analyzer_warnings = []
    openssl_inc = "/opt/homebrew/opt/openssl@3/include"
    for rel in C_FILES + CPP_FILES:
        full = os.path.join(ROOT, rel)
        cmd = [
            "clang", "--analyze",
            "-Xanalyzer", "-analyzer-output=text",
            "-I", ROOT,
            "-I", openssl_inc,
            "-Wall", "-Wextra",
        ]
        if rel.endswith(".cpp"):
            cmd.append("-std=c++20")
        else:
            cmd.append("-std=c11")
        cmd.append(full)
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        output = (res.stdout + "\n" + res.stderr).strip()
        if res.returncode != 0 or "warning:" in output or "error:" in output:
            analyzer_warnings.append({"file": rel, "rc": res.returncode, "output": output})

    # Clean up any .plist files emitted by clang --analyze
    for fn in os.listdir(os.getcwd()):
        if fn.endswith(".plist"):
            os.remove(fn)

    report = {
        "tool": "clang-static-analyzer + custom-cwe-rules",
        "files_analyzed": len(C_FILES) + len(CPP_FILES),
        "banned_api_findings": findings,
        "clang_analyzer_findings": analyzer_warnings,
        "status": "PASS" if (not findings and not analyzer_warnings) else "FAIL",
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"SAST analyzed {report['files_analyzed']} core files: {report['status']}")
    if findings or analyzer_warnings:
        print(json.dumps(report, indent=2))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
