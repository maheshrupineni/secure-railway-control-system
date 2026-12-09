#!/usr/bin/env python3
"""
Secure Railway Control System - TLS 1.3 MQTT Broker & Recruiter Web Dashboard Backend.

Provides:
  1. Genuine TLS 1.3 MQTT 3.1.1 broker (stdlib ssl + socket) receiving live CTCU telemetry.
  2. CTCU Linux daemon supervisor (pipes operator/fault/attack commands via stdin).
  3. Optional Renode simulation attachment (--renode-port 3456).
  4. HTTP + Server-Sent Events (SSE) API serving the recruiter-facing web dashboard.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import queue
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple


class MqttTlsBroker:
    """Minimal RFC-compliant MQTT 3.1.1 over TLS 1.3 broker for telemetry ingestion."""

    def __init__(self, host: str, port: int, cert_file: str, key_file: str) -> None:
        self.host = host
        self.port = port
        self.cert_file = cert_file
        self.key_file = key_file
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.latest_messages: Dict[str, str] = {}
        self.total_publishes = 0
        self.tls_rejected = 0
        self.malformed_packets = 0

        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(16)
        srv.settimeout(0.5)
        self._sock = srv
        actual_port = srv.getsockname()[1]
        self.port = actual_port
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return actual_port

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                raw_conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(raw_conn,), daemon=True)
            t.start()

    @staticmethod
    def _read_exact(conn: ssl.SSLSocket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError("Connection closed")
            buf.extend(chunk)
        return bytes(buf)

    @classmethod
    def _read_packet(cls, conn: ssl.SSLSocket) -> Tuple[int, bytes]:
        hdr = cls._read_exact(conn, 1)[0]
        mult = 1
        rem_len = 0
        for _ in range(4):
            b = cls._read_exact(conn, 1)[0]
            rem_len += (b & 0x7F) * mult
            if (b & 0x80) == 0:
                break
            mult *= 128
        else:
            raise ValueError("Malformed MQTT remaining length")
        if rem_len > 65536:
            raise ValueError("MQTT packet exceeds 64 KB safety limit")
        body = cls._read_exact(conn, rem_len) if rem_len > 0 else b""
        return hdr, body

    def _handle_client(self, raw_conn: socket.socket) -> None:
        raw_conn.settimeout(5.0)
        try:
            conn = self.ctx.wrap_socket(raw_conn, server_side=True)
        except (ssl.SSLError, OSError):
            with self._lock:
                self.tls_rejected += 1
            raw_conn.close()
            return

        connected = False
        try:
            conn.settimeout(10.0)
            while not self._stop.is_set():
                try:
                    hdr, body = self._read_packet(conn)
                except socket.timeout:
                    continue
                pkt_type = hdr & 0xF0
                if pkt_type == 0x10:  # CONNECT
                    if len(body) < 10 or body[2:6] != b"MQTT":
                        with self._lock:
                            self.malformed_packets += 1
                        conn.sendall(bytes([0x20, 0x02, 0x00, 0x01]))
                        break
                    connected = True
                    conn.sendall(bytes([0x20, 0x02, 0x00, 0x00]))
                elif pkt_type == 0x30 and connected:  # PUBLISH
                    if len(body) < 2:
                        with self._lock:
                            self.malformed_packets += 1
                        break
                    tlen = struct.unpack("!H", body[:2])[0]
                    if 2 + tlen > len(body):
                        with self._lock:
                            self.malformed_packets += 1
                        break
                    topic = body[2 : 2 + tlen].decode("utf-8", errors="replace")
                    qos = (hdr >> 1) & 0x03
                    offset = 2 + tlen + (2 if qos > 0 else 0)
                    if offset > len(body):
                        with self._lock:
                            self.malformed_packets += 1
                        break
                    payload = body[offset:].decode("utf-8", errors="replace")
                    with self._lock:
                        self.latest_messages[topic] = payload
                        self.total_publishes += 1
                elif pkt_type == 0xC0 and connected:  # PINGREQ
                    conn.sendall(bytes([0xD0, 0x00]))
                elif pkt_type == 0xE0:  # DISCONNECT
                    break
                else:
                    with self._lock:
                        self.malformed_packets += 1
                    break
        except (EOFError, ValueError, ssl.SSLError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class SystemSupervisor:
    """Manages CTCU daemon, MQTT/TLS broker, and SSE subscriber queues."""

    ALLOWED_COMMANDS = {
        "EB=1", "EB=0",
        "DOOR=0", "DOOR=1", "DOOR=2", "DOOR=3",
        "DOOR=OPEN", "DOOR=CLOSE", "DOOR=LOCK", "DOOR=CLOSE_LOCK",
        "CLEAR_FAULTS", "CLEAR_FAULTS:MAINTAINER", "CLEAR_FAULTS:OPERATOR", "CLEAR_FAULTS:AUDITOR",
        "FAULT=DOOR_BREACH", "FAULT=OVERSPEED",
        "SENS:INVALID=1", "SENS:CLEAR",
        "ATTACK=SPOOF", "ATTACK=REPLAY", "ATTACK=UNAUTH_DOOR",
        "OTA=VALID", "OTA=TAMPER", "RESET",
    }

    def __init__(self, root_dir: str, build_dir: str, mqtt_port: int, renode_port: int) -> None:
        self.root_dir = root_dir
        self.build_dir = build_dir
        self.renode_port = renode_port
        self.broker = MqttTlsBroker(
            "127.0.0.1",
            mqtt_port,
            os.path.join(build_dir, "certs", "server.crt"),
            os.path.join(build_dir, "certs", "server.key"),
        )
        self.ctcu_proc: Optional[subprocess.Popen[str]] = None
        self._lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self._state_seq = 0
        self._state_cv = threading.Condition(self._lock)
        self.latest_state: dict = {"status": "initializing"}
        self.subscribers: List[queue.Queue[str]] = []
        self._stop = threading.Event()
        self._reader_thread: Optional[threading.Thread] = None
        self.security_report = self._load_security_summary()

    def _load_security_summary(self) -> dict:
        summary_path = os.path.join(self.build_dir, "reports", "test_summary.json")
        if os.path.exists(summary_path):
            try:
                with open(summary_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (OSError, json.JSONDecodeError):
                pass
        return {"note": "Run scripts/run_all_tests.sh to populate verification metrics"}

    def start(self) -> None:
        actual_mqtt_port = self.broker.start()
        ctcu_bin = os.path.join(self.build_dir, "host", "ctcu_daemon")
        ca_cert = os.path.join(self.build_dir, "certs", "ca.crt")
        cmd = [
            ctcu_bin,
            "--mqtt-host", "127.0.0.1",
            "--mqtt-port", str(actual_mqtt_port),
            "--ca-cert", ca_cert,
        ]
        if self.renode_port > 0:
            cmd.extend(["--renode-host", "127.0.0.1", "--renode-port", str(self.renode_port)])

        self.ctcu_proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._reader_thread = threading.Thread(target=self._read_ctcu_loop, daemon=True)
        self._reader_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self.ctcu_proc and self.ctcu_proc.poll() is None:
            self.ctcu_proc.terminate()
            try:
                self.ctcu_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.ctcu_proc.kill()
        self.broker.stop()

    def _read_ctcu_loop(self) -> None:
        assert self.ctcu_proc and self.ctcu_proc.stdout
        for line in self.ctcu_proc.stdout:
            if self._stop.is_set():
                break
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            data["broker"] = {
                "mqtt_port": self.broker.port,
                "total_publishes": self.broker.total_publishes,
                "tls_rejected": self.broker.tls_rejected,
                "malformed_packets": self.broker.malformed_packets,
            }
            data["verification_summary"] = self.security_report
            payload = json.dumps(data)
            with self._lock:
                self.latest_state = data
                self._state_seq += 1
                self._state_cv.notify_all()
                dead = []
                for q in self.subscribers:
                    try:
                        q.put_nowait(payload)
                    except queue.Full:
                        dead.append(q)
                for q in dead:
                    if q in self.subscribers:
                        self.subscribers.remove(q)

    def send_command(self, cmd: str) -> Tuple[bool, str]:
        cmd = cmd.strip()
        valid = cmd in self.ALLOWED_COMMANDS
        if cmd.startswith("THROTTLE="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = 0 <= v <= 100
            except ValueError:
                valid = False
        elif cmd.startswith("BRAKE="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = 0 <= v <= 100
            except ValueError:
                valid = False
        elif cmd.startswith("SENS:TEMP="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = -50 <= v <= 250
            except ValueError:
                valid = False
        elif cmd.startswith("SENS:CURRENT="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = 0 <= v <= 200
            except ValueError:
                valid = False
        elif cmd.startswith("SENS:VIB_PCT="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = 0 <= v <= 100
            except ValueError:
                valid = False
        elif cmd.startswith("SENS:VIB="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = 0 <= v <= 250
            except ValueError:
                valid = False
        elif cmd.startswith("SENS:SPEED="):
            try:
                v = int(cmd.split("=", 1)[1])
                valid = 0 <= v <= 210
            except ValueError:
                valid = False

        if not valid:
            return False, f"Rejected command: {cmd}"
        if not self.ctcu_proc or not self.ctcu_proc.stdin:
            return False, "CTCU daemon not running"
        with self._cmd_lock:
            with self._lock:
                seq_before = self._state_seq
            try:
                self.ctcu_proc.stdin.write(cmd + "\n")
                self.ctcu_proc.stdin.flush()
            except OSError as exc:
                return False, str(exc)

            # Wait up to 0.8s for CTCU to emit the post-command state
            with self._lock:
                deadline = time.time() + 0.8
                while self._state_seq <= seq_before:
                    rem = deadline - time.time()
                    if rem <= 0:
                        break
                    self._state_cv.wait(timeout=rem)
                la = self.latest_state.get("last_action")
                if isinstance(la, dict) and "ok" in la and "message" in la:
                    return bool(la["ok"]), str(la["message"])
            return True, f"Executed {cmd}"


def make_handler(supervisor: SystemSupervisor, static_dir: str):
    class DashboardHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass

        def _send_file(self, rel_path: str, content_type: str) -> None:
            full = os.path.join(static_dir, rel_path)
            if not os.path.isfile(full):
                self.send_error(404)
                return
            with open(full, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path == "/" or self.path == "/index.html":
                self._send_file("index.html", "text/html; charset=utf-8")
            elif self.path == "/styles.css":
                self._send_file("styles.css", "text/css; charset=utf-8")
            elif self.path == "/app.js":
                self._send_file("app.js", "application/javascript; charset=utf-8")
            elif self.path == "/api/state":
                with supervisor._lock:
                    body = json.dumps(supervisor.latest_state).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q: queue.Queue[str] = queue.Queue(maxsize=16)
                with supervisor._lock:
                    supervisor.subscribers.append(q)
                try:
                    while not supervisor._stop.is_set():
                        try:
                            msg = q.get(timeout=1.0)
                            self.wfile.write(f"data: {msg}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    with supervisor._lock:
                        if q in supervisor.subscribers:
                            supervisor.subscribers.remove(q)
            else:
                self.send_error(404)

        def do_POST(self) -> None:
            if self.path != "/api/command":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                self.send_error(400)
                return
            raw = self.rfile.read(length)
            try:
                req = json.loads(raw.decode("utf-8"))
                cmd = str(req.get("command", ""))
                role = req.get("role")
                if cmd == "CLEAR_FAULTS" and role is not None:
                    role_upper = str(role).upper()
                    if role_upper not in ("MAINTAINER", "OPERATOR", "AUDITOR"):
                        self.send_error(400)
                        return
                    cmd = f"CLEAR_FAULTS:{role_upper}"
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_error(400)
                return
            ok, msg = supervisor.send_command(cmd)
            resp = json.dumps({"ok": ok, "message": msg}).encode("utf-8")
            code = 200 if ok else (400 if msg.startswith("Rejected command:") else 409)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    return DashboardHandler


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="SRCS TLS 1.3 MQTT Broker + Web Dashboard")
    ap.add_argument("--build-dir", default=os.path.join(root_dir, "build"))
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--mqtt-port", type=int, default=8883)
    ap.add_argument("--renode-port", type=int, default=0)
    args = ap.parse_args()

    static_dir = os.path.join(root_dir, "dashboard", "static")
    supervisor = SystemSupervisor(root_dir, args.build_dir, args.mqtt_port, args.renode_port)
    supervisor.start()

    server = ReusableThreadingHTTPServer(("127.0.0.1", args.http_port), make_handler(supervisor, static_dir))
    print(f"SRCS Dashboard listening at http://127.0.0.1:{args.http_port} (MQTT/TLS 1.3 on port {supervisor.broker.port})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        supervisor.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
