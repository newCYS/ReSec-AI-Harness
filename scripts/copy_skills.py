#!/usr/bin/env python3
"""
Port and rebrand kernel skills for ReSec AI (P00-U08).
Copies skills from reference/prime-agent/skills to skills/, omitting vendor-specific prime-intellect.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

SKILL_REPLACEMENTS: list[tuple[str, str]] = [
    ("application/vnd.prime-agent.", "application/vnd.resec."),
    ("prime-agent-skill-", "resec-skill-"),
    ("prime-agent-runtime", "resec-runtime"),
    ("Prime Agent", "ReSec AI"),
    ("prime agent", "resec ai"),
    ("prime-agent", "resec"),
    ("PRIME_AGENT_", "RESEC_"),
    ("~/.prime/agent", "~/.resec"),
    ("~/.prime", "~/.resec"),
]

def rebrand_text(text: str) -> str:
    for src, dst in SKILL_REPLACEMENTS:
        text = text.replace(src, dst)
    return text

def main() -> None:
    root = Path(__file__).resolve().parent.parent
    src_dir = root / "reference" / "prime-agent" / "skills"
    dst_dir = root / "skills"

    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)

    # Copy root .gitignore for skills
    if (src_dir / ".gitignore").exists():
        shutil.copy2(src_dir / ".gitignore", dst_dir / ".gitignore")

    skill_names = [
        d for d in os.listdir(src_dir)
        if (src_dir / d).is_dir() and d != "prime-intellect"
    ]
    skill_names.sort()

    print(f"Porting {len(skill_names)} kernel skills to {dst_dir}:")
    for name in skill_names:
        print(f"  - {name}")
        src_skill = src_dir / name
        dst_skill = dst_dir / name
        shutil.copytree(src_skill, dst_skill)

        # Rebrand all text files in dst_skill
        for path in dst_skill.rglob("*"):
            if path.is_file():
                try:
                    content = path.read_text(encoding="utf-8")
                    rebranded = rebrand_text(content)
                    if rebranded != content:
                        path.write_text(rebranded, encoding="utf-8")
                except UnicodeDecodeError:
                    pass

    print(f"Successfully ported {len(skill_names)} skills.")

if __name__ == "__main__":
    main()
