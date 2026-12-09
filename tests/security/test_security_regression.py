#!/usr/bin/env python3
"""Automated Security Regression Tests against compiled binaries and signed images."""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CTCU = os.path.join(ROOT, "build", "host", "ctcu_daemon")
SIGNED_BIN = os.path.join(ROOT, "build", "firmware", "traction_app_signed.bin")
TAMPERED_BIN = os.path.join(ROOT, "build", "firmware", "traction_app_tampered.bin")


def main() -> int:
    assert os.path.exists(SIGNED_BIN) and os.path.exists(TAMPERED_BIN), "Signed/tampered binaries missing"
    with open(SIGNED_BIN, "rb") as f1, open(TAMPERED_BIN, "rb") as f2:
        b1 = f1.read()
        b2 = f2.read()
    assert len(b1) == len(b2) and b1 != b2, "Tampered binary must differ by 1 bit"

    proc = subprocess.Popen(
        [CTCU],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        def read_snap() -> dict:
            while True:
                ln = proc.stdout.readline()
                if not ln:
                    raise RuntimeError("ctcu_daemon exited unexpectedly")
                ln = ln.strip()
                if ln.startswith("{"):
                    return json.loads(ln)

        # Verify initial safe standstill with EB applied, then release EB and apply throttle
        snap0 = read_snap()
        assert snap0["traction"]["speed_kmh"] == 0, f"Expected initial speed 0, got {snap0['traction']}"
        assert snap0["braking"]["eb_latched"] is True, f"Expected initial EB latched, got {snap0['braking']}"
        proc.stdin.write("EB=0\n")
        proc.stdin.flush()
        for _ in range(8):
            snap0 = read_snap()
            if not snap0["braking"]["eb_latched"]:
                break
        assert not snap0["braking"]["eb_latched"], "Failed to release EB at standstill"

        proc.stdin.write("THROTTLE=60\n")
        proc.stdin.flush()
        snap = read_snap()
        for _ in range(10):
            if snap["traction"]["speed_kmh"] > 0:
                break
            snap = read_snap()
        assert snap["traction"]["speed_kmh"] > 0, f"Train did not accelerate: {snap['traction']}"

        # Now send cyber/safety attacks while train is moving
        for c in (
            "DOOR=1",
            "ATTACK=SPOOF",
            "ATTACK=REPLAY",
            "ATTACK=UNAUTH_DOOR",
            "OTA=TAMPER",
            "OTA=VALID",
        ):
            proc.stdin.write(c + "\n")
        proc.stdin.flush()

        # Drain a couple ticks until OTA=VALID is processed
        last = snap
        for _ in range(8):
            last = read_snap()
            if last["security"]["ota_active_version"] == 2 and last["security"]["security_alerts"] >= 4:
                break

        assert last["traction"]["speed_kmh"] > 0, f"Expected moving train, got {last['traction']}"
        assert last["doors"]["rejected_open_count"] >= 1, "Speed-lock door interlock failed"
        assert last["security"]["mac_failures"] >= 1, "CAN spoof attack was not rejected"
        assert last["security"]["replay_rejections"] >= 1, "CAN replay attack was not rejected"
        assert last["security"]["security_alerts"] >= 4, f"Expected >=4 security alerts, got {last['security']}"
        assert last["security"]["ota_active_version"] == 2, "Valid OTA did not commit to v2"

        cats = [e["cat"] for e in last["events"]]
        assert "OTA_REJECTED" in cats, f"Tampered OTA was not logged as rejected: {cats}"
        assert "RBAC_DENY" in cats, f"Unauthorized auditor door command was not denied: {cats}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

    print("PASS: Security regression suite verified CAN MAC/replay, RBAC, door interlock, and OTA checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
