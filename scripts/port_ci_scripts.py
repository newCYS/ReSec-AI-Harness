#!/usr/bin/env python3
"""
Port and rebrand CI test sharding scripts from reference/prime-agent/scripts to scripts/.
"""

from __future__ import annotations
from pathlib import Path

REPLACEMENTS: list[tuple[str, str]] = [
    ("pa-types", "resec-types"),
    ("pa-telemetry", "resec-telemetry"),
    ("pa-ai", "resec-ai"),
    ("pa-models", "resec-models"),
    ("pa-agent", "resec-agent"),
    ("pa-core", "resec-core"),
    ("pa-daemon", "resec-daemon"),
    ("pa-tui", "resec-tui"),
    ("pa-cli", "resec-cli"),
    ("pa-future", "resec-future"),
    ("pa-nonexistent", "resec-nonexistent"),
    ("prime-agent", "resec"),
    ("Prime Agent", "ReSec AI"),
    ("prime agent", "resec ai"),
]

FILES = [
    "ci_test_shard.py",
    "ci_pr_crates.py",
    "ci_test_shard_summary.py",
    "test_ci_test_shard.py",
    "test_ci_pr_crates.py",
    "test_ci_test_shard_summary.py",
]

def rebrand(text: str) -> str:
    for src, dst in REPLACEMENTS:
        text = text.replace(src, dst)
    return text

def main() -> None:
    root = Path(__file__).resolve().parent.parent
    src_dir = root / "reference" / "prime-agent" / "scripts"
    dst_dir = root / "scripts"

    for filename in FILES:
        src = src_dir / filename
        dst = dst_dir / filename
        content = src.read_text(encoding="utf-8")
        rebranded = rebrand(content)
        dst.write_text(rebranded, encoding="utf-8")
        print(f"Ported and rebranded {filename}")

if __name__ == "__main__":
    main()
