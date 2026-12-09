#!/usr/bin/env python3
"""Wrapper script to sign or tamper-test STM32F4 firmware binaries using srcs_fw_signer."""

import argparse
import os
import subprocess
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign STM32F4 firmware with SHA-256 + Ed25519")
    ap.add_argument("--signer", required=True, help="Path to compiled srcs_fw_signer binary")
    ap.add_argument("--input", required=True, help="Raw application binary (.bin)")
    ap.add_argument("--output", required=True, help="Signed firmware image (.bin)")
    ap.add_argument("--ecu", type=int, default=1, help="Target ECU ID")
    ap.add_argument("--ver", type=int, default=1, help="Monotonic firmware version")
    ap.add_argument("--tamper", action="store_true", help="Flip 1 payload bit after signing")
    args = ap.parse_args()

    cmd = [
        args.signer,
        "--in", args.input,
        "--out", args.output,
        "--ecu", str(args.ecu),
        "--ver", str(args.ver),
    ]
    if args.tamper:
        cmd.append("--tamper")

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    res = subprocess.run(cmd, check=False)
    return res.returncode


if __name__ == "__main__":
    sys.exit(main())
