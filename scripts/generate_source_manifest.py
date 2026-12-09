#!/usr/bin/env python3
"""Create a SHA-256 manifest for repository source and documentation files."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_DIRS = {".git", "build", "__pycache__", ".vscode"}
EXCLUDED_SUFFIXES = {".pyc", ".o", ".elf", ".bin", ".key", ".csr", ".srl", ".log"}

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("build/reports/SOURCE_SHA256.json"))
    args = parser.parse_args()
    files = {}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in EXCLUDED_DIRS for part in rel.parts):
            continue
        if rel.as_posix() == "security/crypto/crypto_keys.h":
            continue
        if path.suffix in EXCLUDED_SUFFIXES or path.name == ".DS_Store":
            continue
        files[rel.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {"algorithm": "SHA-256", "file_count": len(files), "files": files}
    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Generated SHA-256 manifest: {output}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
