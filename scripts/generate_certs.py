#!/usr/bin/env python3
"""Generate local educational CA and TLS 1.3 server certificates into build/certs/."""

import argparse
import os
import shutil
import subprocess
import sys


def find_openssl() -> str:
    for candidate in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl@4/bin/openssl",
        shutil.which("openssl") or "",
    ):
        if candidate and os.path.exists(candidate):
            return candidate
    raise RuntimeError("openssl binary not found")


def run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{res.stderr}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate local TLS 1.3 certificates for MQTT broker")
    ap.add_argument("--out-dir", default="build/certs", help="Output directory for certs")
    ap.add_argument("--force", action="store_true", help="Regenerate even if files exist")
    args = ap.parse_args()

    out = os.path.abspath(args.out_dir)
    os.makedirs(out, exist_ok=True)

    ca_key = os.path.join(out, "ca.key")
    ca_crt = os.path.join(out, "ca.crt")
    srv_key = os.path.join(out, "server.key")
    srv_csr = os.path.join(out, "server.csr")
    srv_crt = os.path.join(out, "server.crt")
    ext_cfg = os.path.join(out, "san.cnf")

    if not args.force and all(os.path.exists(p) for p in (ca_crt, srv_key, srv_crt)):
        print(f"Certificates already exist in {out}")
        return 0

    openssl = find_openssl()

    with open(ext_cfg, "w", encoding="utf-8") as f:
        f.write(
            "[req]\n"
            "distinguished_name = req_distinguished_name\n"
            "x509_extensions = v3_ext\n"
            "prompt = no\n"
            "[req_distinguished_name]\n"
            "CN = localhost\n"
            "[v3_ext]\n"
            "subjectAltName = DNS:localhost,IP:127.0.0.1\n"
            "keyUsage = digitalSignature, keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
        )

    # Generate ECDSA P-256 CA
    run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key])
    run([
        openssl, "req", "-x509", "-new", "-nodes",
        "-key", ca_key, "-sha256", "-days", "365",
        "-subj", "/CN=SRCS-Educational-Root-CA",
        "-out", ca_crt,
    ])

    # Generate ECDSA P-256 Server Key + Cert signed by CA
    run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key])
    run([
        openssl, "req", "-new", "-key", srv_key,
        "-subj", "/CN=localhost",
        "-out", srv_csr,
    ])
    run([
        openssl, "x509", "-req", "-in", srv_csr,
        "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
        "-out", srv_crt, "-days", "365", "-sha256",
        "-extfile", ext_cfg, "-extensions", "v3_ext",
    ])

    os.chmod(ca_key, 0o600)
    os.chmod(srv_key, 0o600)
    print(f"Generated TLS 1.3 ECDSA P-256 certificates in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
