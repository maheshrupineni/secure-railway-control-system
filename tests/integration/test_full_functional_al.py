#!/usr/bin/env python3
"""
Complete 24-Point Functional, Sensor, Interconnection & Cybersecurity Verification
against the REAL running stack:
  Renode 4-ECU STM32F4 Simulation (CANHub + STMCAN)
    <-> diag_ecu UART TCP bridge
    <-> Linux ctcu_daemon (C++20 + OpenSSL TLS 1.3)
    <-> MqttTlsBroker (TLS 1.3)
    <-> Web Dashboard HTTP API + SSE
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "dashboard"))

from server import ReusableThreadingHTTPServer, SystemSupervisor, make_handler  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def connect_retry(port: int, timeout: float = 15.0) -> None:
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            s.close()
            return
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"Timeout waiting for port {port}")


def post_cmd(http_port: int, cmd: str) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{http_port}/api/command",
        data=json.dumps({"command": cmd}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def get_state(http_port: int) -> dict:
    with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/state", timeout=4.0) as r:
        return json.loads(r.read().decode("utf-8"))


def wait_until(http_port: int, pred, desc: str, timeout: float = 15.0) -> dict:
    dl = time.time() + timeout
    last = {}
    while time.time() < dl:
        last = get_state(http_port)
        if pred(last):
            return last
        time.sleep(0.2)
    raise AssertionError(f"Condition timed out ({desc}); last state={json.dumps(last)}")


def main() -> int:
    mon_port = free_port()
    uart_port = free_port()
    resc = os.path.join(ROOT, "simulation", "railway_system.resc")
    renode = subprocess.Popen(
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
    mon = None
    supervisor = None
    httpd = None
    checks: dict[str, str] = {}

    try:
        connect_retry(mon_port)
        mon = socket.create_connection(("127.0.0.1", mon_port), timeout=3.0)
        connect_retry(uart_port)
        mon.sendall(b"start\n")

        supervisor = SystemSupervisor(ROOT, os.path.join(ROOT, "build"), mqtt_port=0, renode_port=uart_port)
        supervisor.start()
        httpd = ReusableThreadingHTTPServer(("127.0.0.1", 0), make_handler(supervisor, os.path.join(ROOT, "dashboard", "static")))
        http_port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        # 0. Verify initial safe standstill state (0 km/h, 0% throttle, 25C, 0% current, 0.0/3.6 bar, 0.8 mm/s RMS, LOCKED, EB APPLIED, INHIBITED)
        s = wait_until(
            http_port,
            lambda st: st.get("renode_attached") is True
            and st.get("comms", {}).get("mqtt_tls_connected") is True
            and st.get("comms", {}).get("can_rx_total", 0) >= 6
            and st.get("ecus", {}).get("traction") is True
            and st.get("ecus", {}).get("braking") is True
            and st.get("ecus", {}).get("door") is True,
            "All 4 Renode ECUs + MQTT/TLS ready",
            timeout=15.0,
        )
        assert s["traction"]["speed_kmh"] == 0 and s["traction"]["speed_zone"] == "NORMAL"
        assert s["traction"]["throttle_cmd_pct"] == 0 and s["traction"]["applied_torque_pct"] == 0
        assert s["traction"]["inhibited"] is True
        assert s["sensors"]["bearing_temp_c"] == 25 and s["sensors"]["motor_current_pct"] == 0
        assert abs(s["braking"]["brake_pipe_bar"] - 0.0) < 0.05
        assert abs(s["braking"]["brake_cyl_bar"] - 3.6) < 0.15
        assert s["braking"]["mode"] == "EMERGENCY" and s["braking"]["eb_latched"] is True
        assert abs(s["sensors"]["vibration_mms"] - 0.8) < 0.15
        assert s["doors"]["all_closed_locked"] is True
        # Throttle MUST be rejected while initial EB is latched
        assert post_cmd(http_port, "THROTTLE=30")[0] == 409
        checks["0_initial_values"] = "PASS"

        # 0b. Explicit Release EB at safe standstill -> traction becomes permitted, gradual acceleration & coasting
        assert post_cmd(http_port, "EB=0")[0] == 200
        s = wait_until(
            http_port,
            lambda st: not st["braking"]["eb_latched"]
            and st["braking"]["mode"] == "RELEASED"
            and abs(st["braking"]["brake_pipe_bar"] - 5.0) < 0.05
            and abs(st["braking"]["brake_cyl_bar"]) < 0.05
            and not st["traction"]["inhibited"],
            "Initial EB explicitly released at standstill",
        )
        assert post_cmd(http_port, "THROTTLE=50")[0] == 200
        s_acc = wait_until(http_port, lambda st: st["traction"]["speed_kmh"] >= 60, "Gradual throttle acceleration", timeout=10.0)
        spd_before_coast = s_acc["traction"]["speed_kmh"]
        assert post_cmd(http_port, "THROTTLE=0")[0] == 200
        s_coast = wait_until(http_port, lambda st: st["traction"]["applied_torque_pct"] == 0, "Throttle zeroed -> coasting", timeout=4.0)
        assert s_coast["traction"]["speed_kmh"] > 0, f"Speed dropped instantly to 0 on THROTTLE=0: {s_coast['traction']}"
        assert post_cmd(http_port, "THROTTLE=50")[0] == 200
        s = wait_until(http_port, lambda st: st["traction"]["speed_kmh"] >= 90, "Cruise speed >= 90 km/h before service brake test", timeout=10.0)

        # 5 & 6. Service brake 25%, 50%, 100%, release 0% (check BP & BC bar + gradual deceleration)
        spd_before = s["traction"]["speed_kmh"]
        for pct, exp_bp, exp_bc in ((25, 4.6, 0.9), (50, 4.2, 1.7), (100, 3.4, 3.4)):
            assert post_cmd(http_port, f"BRAKE={pct}")[0] == 200
            s = wait_until(
                http_port,
                lambda st, p=pct, bc=exp_bc: st["braking"]["mode"] == "SERVICE"
                and abs(st["braking"]["pressure_pct"] - p) <= 2
                and abs(st["braking"]["brake_cyl_bar"] - bc) <= 0.15,
                f"Service brake {pct}%",
            )
            assert abs(s["braking"]["brake_pipe_bar"] - exp_bp) <= 0.15
            assert s["braking"]["eb_latched"] is False
            assert post_cmd(http_port, "THROTTLE=10")[0] == 409 # Rejected while service brake active
        s = wait_until(http_port, lambda st: st["traction"]["speed_kmh"] == 0, "Decelerated to 0 under service brake", timeout=15.0)
        assert s["traction"]["speed_kmh"] < spd_before
        assert post_cmd(http_port, "BRAKE=0")[0] == 200
        s = wait_until(http_port, lambda st: st["braking"]["mode"] == "RELEASED" and abs(st["braking"]["brake_pipe_bar"] - 5.0) < 0.05 and abs(st["braking"]["brake_cyl_bar"]) < 0.05, "Service brake released")
        checks["5_service_brake_25_50_100"] = "PASS"
        checks["6_service_brake_release"] = "PASS"

        # 1-4. Doors: Open -> Close (unlock) -> Lock -> 4 cars verified -> traction inhibit
        assert post_cmd(http_port, "DOOR=1")[0] == 200
        s = wait_until(http_port, lambda st: st["doors"]["cars"] == [2, 2, 2, 2], "All 4 cars OPEN")
        assert post_cmd(http_port, "THROTTLE=20")[0] == 409
        assert post_cmd(http_port, "DOOR=3")[0] == 409
        assert post_cmd(http_port, "DOOR=2")[0] == 200
        s = wait_until(http_port, lambda st: st["doors"]["cars"] == [1, 1, 1, 1] and st["doors"]["all_closed"] and not st["doors"]["all_closed_locked"], "All 4 cars CLOSED_UNLOCKED")
        assert post_cmd(http_port, "THROTTLE=20")[0] == 409
        assert post_cmd(http_port, "DOOR=3")[0] == 200
        s = wait_until(http_port, lambda st: st["doors"]["cars"] == [0, 0, 0, 0] and st["doors"]["all_closed_locked"], "All 4 cars CLOSED_LOCKED")
        checks["1_open_doors"] = "PASS"
        checks["2_close_doors"] = "PASS"
        checks["3_lock_doors"] = "PASS"
        checks["4_verify_four_cars"] = "PASS"

        # 9-12. Increase & decrease throttle -> verify speed, motor current & temp response
        temp_before = get_state(http_port)["sensors"]["bearing_temp_c"]
        assert post_cmd(http_port, "THROTTLE=65")[0] == 200
        s_hi = wait_until(
            http_port,
            lambda st: st["traction"]["speed_kmh"] > 40
            and st["sensors"]["motor_current_pct"] >= 65
            and st["sensors"]["bearing_temp_c"] >= temp_before + 3,
            "Throttle increase -> current, temp, speed rise",
            timeout=15.0,
        )
        assert post_cmd(http_port, "THROTTLE=20")[0] == 200
        s_lo = wait_until(
            http_port,
            lambda st: st["sensors"]["motor_current_pct"] <= 30,
            "Throttle decrease -> current drops",
            timeout=8.0,
        )
        checks["9_throttle_inc_dec"] = "PASS"
        checks["10_speed_response"] = "PASS"
        checks["11_current_response"] = "PASS"
        checks["12_temperature_response"] = "PASS"

        # 7 & 8. Emergency brake engage -> block unsafe release -> release safely at standstill
        assert post_cmd(http_port, "EB=1")[0] == 200
        s = wait_until(
            http_port,
            lambda st: st["braking"]["mode"] == "EMERGENCY"
            and abs(st["braking"]["brake_cyl_bar"] - 3.6) <= 0.15
            and abs(st["braking"]["brake_pipe_bar"]) < 0.05
            and st["traction"]["applied_torque_pct"] == 0,
            "Emergency brake engaged (BC 3.6 bar, BP 0.0 bar)",
        )
        if s["traction"]["speed_kmh"] > 0:
            assert post_cmd(http_port, "EB=0")[0] == 409
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] == 0, "Stopped under EB", timeout=15.0)
        assert post_cmd(http_port, "EB=0")[0] == 200
        s = wait_until(http_port, lambda st: st["braking"]["mode"] == "RELEASED" and not st["braking"]["eb_latched"] and abs(st["braking"]["brake_pipe_bar"] - 5.0) < 0.05, "EB safely released")
        checks["7_emergency_brake"] = "PASS"
        checks["8_emergency_release"] = "PASS"

        # 13. Door-breach fault while moving
        assert post_cmd(http_port, "THROTTLE=30")[0] == 200
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] >= 15, "Moving before door breach")
        assert post_cmd(http_port, "FAULT=DOOR_BREACH")[0] == 200
        wait_until(http_port, lambda st: st["doors"]["cars"][2] == 3 and st["braking"]["eb_latched"] and st["traction"]["inhibited"], "Door breach -> EB")
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] == 0, "Stopped after door breach", timeout=15.0)
        assert post_cmd(http_port, "CLEAR_FAULTS")[0] == 200
        wait_until(http_port, lambda st: st["doors"]["cars"] == [0, 0, 0, 0] and not st["doors"]["interlock_breach"], "Door breach cleared (EB still latched)")
        assert post_cmd(http_port, "EB=0")[0] == 200
        wait_until(http_port, lambda st: not st["braking"]["eb_latched"], "EB released after door breach clear")
        checks["13_door_breach_fault"] = "PASS"

        # 14. Overspeed protection (WARNING >160-180, EMERGENCY >180)
        assert post_cmd(http_port, "SENS:SPEED=172")[0] == 200
        s = wait_until(http_port, lambda st: st["traction"]["speed_zone"] == "WARNING" and not st["traction"]["overspeed_fault"], "Speed WARNING 161-180")
        assert post_cmd(http_port, "SENS:SPEED=190")[0] == 200
        wait_until(http_port, lambda st: st["traction"]["speed_zone"] == "EMERGENCY" and st["traction"]["overspeed_fault"] and st["braking"]["eb_latched"], "Speed >180 EMERGENCY")
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] == 0, "Stopped after overspeed", timeout=15.0)
        assert post_cmd(http_port, "EB=0")[0] == 409
        assert post_cmd(http_port, "CLEAR_FAULTS")[0] == 200
        wait_until(http_port, lambda st: st["traction"]["speed_zone"] == "NORMAL" and not st["traction"]["overspeed_fault"], "Overspeed cleared (EB still latched)")
        assert post_cmd(http_port, "EB=0")[0] == 200
        wait_until(http_port, lambda st: not st["braking"]["eb_latched"] and st["braking"]["mode"] == "RELEASED", "EB released after overspeed clear")
        checks["14_overspeed_protection"] = "PASS"

        # 15, 16, 17, 23. Virtual sensor stimuli: Vibration % (0, 25, 50, 75, 100%), Overcurrent, Overheating, Disconnection
        vib_readings = []
        for pct, exp_mms, exp_status in (
            (0, 0.8, "NORMAL"),
            (25, 3.3, "NORMAL"),
            (50, 5.8, "WARNING"),
            (75, 8.3, "CRITICAL"),
            (100, 10.8, "CRITICAL"),
        ):
            assert post_cmd(http_port, f"SENS:VIB_PCT={pct}")[0] == 200
            sv = wait_until(
                http_port,
                lambda st, em=exp_mms, es=exp_status: abs(st["sensors"]["vibration_mms"] - em) <= 0.15
                and st["sensors"]["vibration_status"] == es,
                f"Vibration injection {pct}% -> {exp_mms} mm/s RMS ({exp_status})",
            )
            vib_readings.append(sv["sensors"]["vibration_mms"])
        assert all(vib_readings[i] < vib_readings[i + 1] for i in range(len(vib_readings) - 1)), vib_readings
        assert any("5.8 mm/s RMS" in ev["msg"] for ev in get_state(http_port)["events"])
        assert post_cmd(http_port, "SENS:CLEAR")[0] == 200
        wait_until(http_port, lambda st: abs(st["sensors"]["vibration_mms"] - 0.8) < 0.2 and st["sensors"]["vibration_status"] == "NORMAL", "Vibration restored before overcurrent/temp")
        assert post_cmd(http_port, "SENS:CURRENT=115")[0] == 200
        wait_until(http_port, lambda st: st["sensors"]["current_status"] == "CRITICAL" and st["traction"]["inhibited"], "Overcurrent overload")
        assert post_cmd(http_port, "SENS:TEMP=82")[0] == 200
        wait_until(http_port, lambda st: st["sensors"]["temp_status"] == "CRITICAL" and st["traction"]["inhibited"], "Overheating critical")
        assert post_cmd(http_port, "SENS:INVALID=1")[0] == 200
        wait_until(http_port, lambda st: st["sensors"]["sensor_fault"] is True and st["sensors"]["temp_status"] == "SENSOR_FAULT" and st["traction"]["inhibited"], "Sensor disconnection fault")
        assert post_cmd(http_port, "SENS:CLEAR")[0] == 200
        wait_until(http_port, lambda st: st["sensors"]["sensor_fault"] is False and st["sensors"]["temp_status"] == "NORMAL", "Sensors restored")
        checks["15_vibration_warning"] = "PASS"
        checks["16_overcurrent_warning"] = "PASS"
        checks["17_overheating_warning"] = "PASS"
        checks["23_sensor_disconnection"] = "PASS"

        # 18, 19, 20, 21, 22. Cybersecurity & OTA
        s = get_state(http_port)
        mac_0 = s["security"]["mac_failures"]
        rep_0 = s["security"]["replay_rejections"]
        assert post_cmd(http_port, "ATTACK=SPOOF")[0] == 200
        wait_until(http_port, lambda st: st["security"]["mac_failures"] > mac_0, "Spoof rejected")
        assert post_cmd(http_port, "ATTACK=REPLAY")[0] == 200
        wait_until(http_port, lambda st: st["security"]["replay_rejections"] > rep_0, "Replay rejected")
        assert post_cmd(http_port, "ATTACK=UNAUTH_DOOR")[0] == 409
        assert post_cmd(http_port, "OTA=TAMPER")[0] == 409
        assert get_state(http_port)["security"]["ota_active_version"] == 1
        assert post_cmd(http_port, "OTA=VALID")[0] == 200
        wait_until(http_port, lambda st: st["security"]["ota_active_version"] == 2, "OTA v2 committed")
        checks["18_can_replay_attack"] = "PASS"
        checks["19_spoofed_can_frame"] = "PASS"
        checks["20_unauthorized_door_open"] = "PASS"
        checks["21_tampered_ota"] = "PASS"
        checks["22_valid_signed_ota"] = "PASS"

        # 24. Rapid throttle 0->80% overspeed -> EB latched -> RBAC & sensor-health & standstill Clear Faults -> EB=0 -> gradual throttle + service brake
        assert post_cmd(http_port, "BRAKE=100")[0] == 200
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] == 0, "Stop before rapid throttle", timeout=15.0)
        assert post_cmd(http_port, "BRAKE=0")[0] == 200
        wait_until(http_port, lambda st: st["braking"]["mode"] == "RELEASED", "Brake released before rapid throttle")
        assert post_cmd(http_port, "THROTTLE=80")[0] == 200
        wait_until(
            http_port,
            lambda st: st["traction"]["overspeed_fault"] and st["braking"]["eb_latched"] and st["traction"]["speed_kmh"] == 0,
            "Rapid 0->80% overspeed EB latched and stopped",
            timeout=15.0,
        )
        eb_code, eb_resp = post_cmd(http_port, "EB=0")
        assert eb_code == 409 and "overspeed" in eb_resp.get("message", "").lower(), (eb_code, eb_resp)
        # Non-maintainer role must be denied CLEAR_FAULTS
        assert post_cmd(http_port, "CLEAR_FAULTS:OPERATOR")[0] == 409
        # Fault clear must reject while sensors are unhealthy
        assert post_cmd(http_port, "SENS:INVALID=1")[0] == 200
        wait_until(http_port, lambda st: st["sensors"]["sensor_fault"], "Sensor fault active before clear check")
        assert post_cmd(http_port, "CLEAR_FAULTS")[0] == 409
        assert post_cmd(http_port, "SENS:CLEAR")[0] == 200
        wait_until(http_port, lambda st: not st["sensors"]["sensor_fault"], "Sensors restored before clear")
        # Maintainer Clear Faults clears faults at standstill WITHOUT force-releasing EB
        assert post_cmd(http_port, "CLEAR_FAULTS")[0] == 200
        s_cleared = wait_until(
            http_port,
            lambda st: st["traction"]["speed_zone"] == "NORMAL"
            and not st["traction"]["overspeed_fault"]
            and st["traction"]["throttle_cmd_pct"] == 0,
            "Clear faults standstill verified while EB remains latched",
        )
        assert s_cleared["braking"]["eb_latched"] is True, f"CLEAR_FAULTS must not force-release EB: {s_cleared['braking']}"
        # Explicit Release EB now succeeds once all safety conditions are satisfied
        assert post_cmd(http_port, "EB=0")[0] == 200
        wait_until(
            http_port,
            lambda st: not st["braking"]["eb_latched"] and st["braking"]["mode"] == "RELEASED",
            "EB safely released after fault clear",
        )
        assert post_cmd(http_port, "THROTTLE=30")[0] == 200
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] >= 20, "Gradual throttle 30% accelerates")
        assert post_cmd(http_port, "THROTTLE=50")[0] == 200
        wait_until(http_port, lambda st: st["traction"]["speed_kmh"] >= 60 and st["traction"]["speed_zone"] == "NORMAL", "Gradual throttle 50% nominal")
        assert post_cmd(http_port, "BRAKE=25")[0] == 200
        wait_until(http_port, lambda st: st["braking"]["mode"] == "SERVICE" and not st["braking"]["eb_latched"], "Normal service brake 25%")
        assert post_cmd(http_port, "BRAKE=50")[0] == 200
        wait_until(http_port, lambda st: st["braking"]["mode"] == "SERVICE" and 45 <= st["braking"]["pressure_pct"] <= 55, "Normal service brake 50%")
        assert post_cmd(http_port, "BRAKE=0")[0] == 200
        wait_until(http_port, lambda st: st["braking"]["mode"] == "RELEASED" and st["braking"]["pressure_pct"] == 0, "Service brake released cleanly")
        checks["24_rapid_throttle_overspeed_recovery"] = "PASS"

        # 25. Final recovery back to initial safe standstill state (0 km/h, 0% throttle, EB APPLIED)
        assert post_cmd(http_port, "RESET")[0] == 200
        s_fin = wait_until(
            http_port,
            lambda st: st["traction"]["speed_kmh"] == 0
            and st["traction"]["speed_zone"] == "NORMAL"
            and st["traction"]["throttle_cmd_pct"] == 0
            and st["traction"]["inhibited"] is True
            and st["sensors"]["bearing_temp_c"] == 25
            and st["sensors"]["motor_current_pct"] == 0
            and abs(st["sensors"]["vibration_mms"] - 0.8) < 0.15
            and abs(st["braking"]["brake_pipe_bar"] - 0.0) < 0.05
            and abs(st["braking"]["brake_cyl_bar"] - 3.6) < 0.15
            and st["braking"]["mode"] == "EMERGENCY"
            and st["braking"]["eb_latched"] is True
            and st["doors"]["cars"] == [0, 0, 0, 0]
            and not st["sensors"]["sensor_fault"],
            "Final clean reset to safe standstill (0 km/h, EB APPLIED)",
        )
        checks["25_final_recovery"] = "PASS"

        report_path = os.path.join(ROOT, "build", "reports", "functional_al_report.json")
        os.makedirs(os.path.dirname(report_path), exist_ok=True)
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump({"status": "PASS", "checks": checks, "final_state": s_fin["sensors"]}, f, indent=2)

        print(f"PASS: All {len(checks)} functional, sensor, interconnection & security checks succeeded on live Renode 4-ECU stack!")
        return 0
    finally:
        if httpd:
            httpd.shutdown()
        if supervisor:
            supervisor.stop()
        if mon:
            try:
                mon.sendall(b"quit\n")
                mon.close()
            except OSError:
                pass
        if renode.poll() is None:
            renode.terminate()
            try:
                renode.wait(timeout=3)
            except subprocess.TimeoutExpired:
                renode.kill()


if __name__ == "__main__":
    sys.exit(main())
