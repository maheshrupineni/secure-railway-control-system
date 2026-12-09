#!/usr/bin/env python3
"""
Dynamic Application Security Testing (DAST) against live TLS 1.3 MQTT Broker
and Web Dashboard HTTP API.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "dashboard"))

from server import MqttTlsBroker, SystemSupervisor, make_handler  # noqa: E402
import http.server  # noqa: E402
import threading  # noqa: E402


def main() -> int:
    build_dir = os.path.join(ROOT, "build")
    supervisor = SystemSupervisor(ROOT, build_dir, mqtt_port=0, renode_port=0)
    supervisor.start()

    static_dir = os.path.join(ROOT, "dashboard", "static")
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(supervisor, static_dir))
    http_port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        mqtt_port = supervisor.broker.port

        # 1. DAST: Plaintext connection to TLS 1.3 MQTT port must be rejected
        with socket.create_connection(("127.0.0.1", mqtt_port), timeout=2.0) as s:
            s.sendall(b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x1e\x00\x00")
            try:
                resp = s.recv(16)
                assert b"\x20\x02\x00\x00" not in resp, "Broker accepted plaintext MQTT!"
            except OSError:
                pass

        # 2. DAST: TLS 1.2 downgrade attempt must fail handshake
        ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx12.load_verify_locations(os.path.join(build_dir, "certs", "ca.crt"))
        ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
        downgrade_rejected = False
        try:
            with socket.create_connection(("127.0.0.1", mqtt_port), timeout=2.0) as raw:
                with ctx12.wrap_socket(raw, server_hostname="localhost"):
                    pass
        except (ssl.SSLError, OSError):
            downgrade_rejected = True
        assert downgrade_rejected, "TLS 1.2 downgrade was NOT rejected!"

        # 3. DAST: Malformed MQTT packet over valid TLS 1.3 must not crash broker
        ctx13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx13.load_verify_locations(os.path.join(build_dir, "certs", "ca.crt"))
        ctx13.minimum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection(("127.0.0.1", mqtt_port), timeout=2.0) as raw:
            with ctx13.wrap_socket(raw, server_hostname="localhost") as tls:
                # Truncated/malformed PUBLISH without CONNECT
                tls.sendall(b"\x30\x05\x00\x20bad")

        # 4. DAST: HTTP path traversal & command injection attempts on dashboard
        for bad_url in (
            f"http://127.0.0.1:{http_port}/../etc/passwd",
            f"http://127.0.0.1:{http_port}/api/unknown",
        ):
            try:
                urllib.request.urlopen(bad_url, timeout=2.0)
                raise AssertionError(f"Expected 404 for {bad_url}")
            except urllib.error.HTTPError as e:
                assert e.code == 404, f"Unexpected HTTP code {e.code}"

        for bad_cmd in ("THROTTLE=9999", "rm -rf /", "THROTTLE=10;whoami", ""):
            req = urllib.request.Request(
                f"http://127.0.0.1:{http_port}/api/command",
                data=json.dumps({"command": bad_cmd}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=2.0)
                raise AssertionError(f"Dashboard accepted invalid command: {bad_cmd!r}")
            except urllib.error.HTTPError as e:
                assert e.code == 400

        # Confirm broker & dashboard remain healthy after attack probes
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/state", timeout=2.0) as r:
            assert r.status == 200
        assert supervisor.broker.tls_rejected >= 1, "Expected tls_rejected counter >= 1"
        assert supervisor.broker.malformed_packets >= 1, "Expected malformed_packets >= 1"

        print("PASS: DAST verified TLS 1.3 enforcement, malformed MQTT resilience, and HTTP input validation.")
    finally:
        httpd.shutdown()
        supervisor.stop()

    return 0


if __name__ == "__main__":
    sys.exit(main())
