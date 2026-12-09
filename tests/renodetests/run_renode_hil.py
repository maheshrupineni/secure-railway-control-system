#!/usr/bin/env python3
"""
Automated Renode 1.17.1 Hardware-in-the-Loop (HIL) Verification Suite.

Tests:
  1. 4-ECU STM32F4 Discovery network (Traction, Braking, Door, Diagnostics+ETH-PHY)
     connected via CANHub, verifying authenticated CAN exchange, throttle -> speed,
     spoofed CAN rejection (HMAC failure), and emergency brake activation.
  2. STM32F4 Secure Bootloader PASS with Ed25519+SHA-256 signed application.
  3. STM32F4 Secure Bootloader LOCKDOWN with 1-bit tampered application.
  4. STM32H7 CAN FD (CAN.MCAN) 64-byte frame emission.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPORT_PATH = os.path.join(ROOT, "build", "reports", "renode_hil_report.json")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def connect_retry(port: int, timeout: float = 15.0) -> socket.socket:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            s.settimeout(0.5)
            return s
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"Could not connect to Renode socket port {port}")


def read_until(sock: socket.socket, needle: str, timeout: float = 10.0) -> str:
    buf = ""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            chunk = sock.recv(4096)
            if chunk:
                buf += chunk.decode("utf-8", errors="replace")
                if needle in buf:
                    return buf
        except socket.timeout:
            continue
    raise AssertionError(f"Timeout waiting for {needle!r}; captured:\n{buf}")


def test_four_ecu_can_network() -> dict:
    mon_port = free_port()
    uart_port = free_port()
    resc = os.path.join(ROOT, "simulation", "railway_system.resc")
    proc = subprocess.Popen(
        [
            "renode", "--disable-gui", "--plain",
            "-P", str(mon_port),
            "-e", f"$uart_port={uart_port}; i @{resc}",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        mon = connect_retry(mon_port)
        uart = connect_retry(uart_port)
        mon.sendall(b"start\n")

        # 1. Verify initial boot at safe standstill (spd=0, bmode=2 EB applied) & periodic DIAG telemetry
        boot_log = read_until(uart, "bmode=2|", timeout=12.0)
        assert "DIAG|spd=0|" in boot_log, f"Expected initial standstill DIAG|spd=0| at boot, got:\n{boot_log}"

        # 2. Release EB at safe standstill, then THROTTLE=60 over diag_ecu UART -> speed > 0
        uart.sendall(b"EB=0\n")
        time.sleep(0.3)
        uart.sendall(b"THROTTLE=60\n")
        time.sleep(0.8)
        uart.sendall(b"\n")
        log2 = read_until(uart, "DIAG|", timeout=8.0)

        # 3. Inject spoofed CAN frame -> ECUs & diag_ecu reject forged MAC
        uart.sendall(b"SPOOF=1\n")
        log3 = read_until(uart, "INJECTED_SPOOF_FRAME", timeout=8.0)
        time.sleep(0.5)
        log4 = read_until(uart, "DIAG|", timeout=8.0)

        # 4. Trigger Emergency Brake -> braking_ecu latches 100% pressure
        uart.sendall(b"EB=1\n")
        time.sleep(0.5)
        log5 = read_until(uart, "brk=100", timeout=8.0)

        combined = boot_log + log2 + log3 + log4 + log5
        # Parse latest DIAG lines
        diag_lines = [ln for ln in combined.splitlines() if ln.startswith("DIAG|")]
        assert diag_lines, "No DIAG telemetry lines captured"
        last_diag = diag_lines[-1]

        # Confirm speed rose above 0 before EB and mac_err >= 1 after SPOOF=1
        speeds = []
        mac_errs = []
        for ln in diag_lines:
            for part in ln.split("|"):
                if part.startswith("spd="):
                    speeds.append(int(part.split("=")[1]))
                elif part.startswith("mac_err="):
                    mac_errs.append(int(part.split("=")[1]))

        assert any(s > 0 for s in speeds), f"Expected traction speed > 0 in Renode CAN loop, got {speeds}"
        assert mac_errs and max(mac_errs) >= 1, f"Expected mac_err >= 1 after SPOOF=1, got {mac_errs}"
        assert "phy=0x0000782D" in combined or "phy=0x" in combined, "Missing Ethernet PHY status"

        mon.sendall(b"quit\n")
        mon.close()
        uart.close()
        return {
            "status": "PASS",
            "max_speed_kmh": max(speeds),
            "mac_failures_detected": max(mac_errs),
            "last_diag": last_diag,
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def run_secure_boot_case(app_bin_rel: str, expect_substring: str, forbid_substring: str | None = None) -> str:
    mon_port = free_port()
    uart_port = free_port()
    resc = os.path.join(ROOT, "simulation", "railway_secure_boot.resc")
    cmd = (
        f"$app_bin=@{app_bin_rel}; "
        f"i @{resc}; "
        f'emulation CreateServerSocketTerminal {uart_port} "boot_uart" false; '
        f"connector Connect sysbus.usart2 boot_uart"
    )
    proc = subprocess.Popen(
        ["renode", "--disable-gui", "--plain", "-P", str(mon_port), "-e", cmd],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        mon = connect_retry(mon_port)
        uart = connect_retry(uart_port)
        mon.sendall(b"start\n")
        captured = read_until(uart, expect_substring, timeout=12.0)
        time.sleep(0.3)
        try:
            extra = uart.recv(4096)
            if extra:
                captured += extra.decode("utf-8", errors="replace")
        except socket.timeout:
            pass
        if forbid_substring:
            assert forbid_substring not in captured, f"Forbidden string {forbid_substring!r} appeared!\n{captured}"
        mon.sendall(b"quit\n")
        mon.close()
        uart.close()
        return captured.strip()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def test_stm32h7_canfd() -> str:
    mon_port = free_port()
    uart_port = free_port()
    resc = os.path.join(ROOT, "simulation", "stm32h7_canfd.resc")
    cmd = (
        f"i @{resc}; "
        f'emulation CreateServerSocketTerminal {uart_port} "h7_uart" false; '
        f"connector Connect sysbus.usart2 h7_uart"
    )
    proc = subprocess.Popen(
        ["renode", "--disable-gui", "--plain", "-P", str(mon_port), "-e", cmd],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        mon = connect_retry(mon_port)
        uart = connect_retry(uart_port)
        mon.sendall(b"start\n")
        captured = read_until(uart, "TX 64-byte CAN FD frame", timeout=12.0)
        mon.sendall(b"quit\n")
        mon.close()
        uart.close()
        return captured.strip()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def main() -> int:
    os.makedirs(os.path.dirname(REPORT_PATH), exist_ok=True)
    print("[Renode HIL 1/4] Testing 4-ECU STM32F4 CANHub + ETH-PHY network...")
    four_ecu = test_four_ecu_can_network()
    print(f"  PASS: {four_ecu}")

    print("[Renode HIL 2/4] Testing STM32F4 Secure Bootloader with valid Ed25519 image...")
    boot_ok = run_secure_boot_case(
        "build/firmware/traction_app_signed.bin",
        "[TRACTION] STM32F4 ECU Booted",
    )
    assert "BOOT_VERIFIED_OK" in boot_ok
    print("  PASS: Signed image verified and booted into Traction ECU.")

    print("[Renode HIL 3/4] Testing STM32F4 Secure Bootloader with 1-bit tampered image...")
    boot_fail = run_secure_boot_case(
        "build/firmware/traction_app_tampered.bin",
        "ERR_SHA256_TAMPER_DETECTED",
        forbid_substring="[TRACTION] STM32F4 ECU Booted",
    )
    print("  PASS: Tampered image rejected in SECURITY_LOCKDOWN.")

    print("[Renode HIL 4/4] Testing STM32H7 CAN.MCAN 64-byte CAN FD node...")
    h7_out = test_stm32h7_canfd()
    print("  PASS: STM32H7 CAN.MCAN transmitted 64-byte CAN FD frame.")

    report = {
        "renode_version": "1.17.1",
        "four_ecu_can_hil": four_ecu,
        "secure_boot_pass": "PASS",
        "secure_boot_tamper_lockdown": "PASS",
        "stm32h7_canfd_mcan": "PASS",
        "status": "PASS",
    }
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
