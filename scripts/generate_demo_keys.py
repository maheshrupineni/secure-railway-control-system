#!/usr/bin/env python3
"""Generate per-build educational keys without storing secrets in the repository."""
from __future__ import annotations
import argparse
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

def derive_public_key(root: Path, seed: bytes) -> bytes:
    compiler = shutil.which("clang") or shutil.which("cc")
    if not compiler:
        raise RuntimeError("A C compiler (clang or cc) is required to derive the demo Ed25519 public key")
    helper_source = r'''#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ed25519.h"
int main(int argc, char **argv) {
    uint8_t seed[32], pub[32];
    if (argc != 2 || strlen(argv[1]) != 64) return 2;
    for (size_t i = 0; i < 32; ++i) {
        unsigned int value = 0;
        if (sscanf(argv[1] + (i * 2), "%2x", &value) != 1) return 3;
        seed[i] = (uint8_t)value;
    }
    srcs_ed25519_public_key(seed, pub);
    for (size_t i = 0; i < 32; ++i) printf("%02x", pub[i]);
    putchar('\n');
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="srcs-keygen-") as td:
        helper = Path(td) / "derive_pub.c"
        binary = Path(td) / "derive_pub"
        helper.write_text(helper_source, encoding="utf-8")
        subprocess.run([compiler, "-std=c11", f"-I{root / 'security/crypto'}",
                        str(helper), str(root / "security/crypto/ed25519.c"),
                        "-o", str(binary)], check=True, capture_output=True, text=True)
        result = subprocess.run([str(binary), seed.hex()], check=True, capture_output=True, text=True)
        return bytes.fromhex(result.stdout.strip())

def c_array(name: str, value: bytes) -> str:
    rows = []
    for i in range(0, len(value), 8):
        rows.append("    " + ", ".join(f"0x{x:02x}" for x in value[i:i + 8]) + ",")
    return f"static const uint8_t {name}[{len(value)}] = {{\n" + "\n".join(rows) + "\n};\n"

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("security/crypto/crypto_keys.h"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    seed = secrets.token_bytes(32)
    bus_ikm = secrets.token_bytes(32)
    public_key = derive_public_key(root, seed)
    content = """#ifndef SRCS_CRYPTO_KEYS_H
#define SRCS_CRYPTO_KEYS_H
#include <stdint.h>
/* Generated locally for this educational build. Never commit this file. */
/* The signing seed and bus IKM are disposable demo secrets, not production keys. */
"""
    content += c_array("SRCS_DEMO_FW_SIGN_SEED", seed)
    content += c_array("SRCS_ROOT_FW_PUBKEY", public_key)
    content += c_array("SRCS_DEMO_BUS_IKM", bus_ikm)
    content += "#endif /* SRCS_CRYPTO_KEYS_H */\n"
    output = args.output if args.output.is_absolute() else root / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8")
    output.chmod(0o600)
    print(f"Generated ephemeral educational keys: {output.relative_to(root)}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
