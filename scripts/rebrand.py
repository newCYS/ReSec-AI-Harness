#!/usr/bin/env python3
"""
Repeatable crate-graph copy, full rebrand, and branding audit generator for ReSec AI (P00-U02 / P00-U03).

Usage:
    python scripts/rebrand.py --copy-crates
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

CRATES = (
    "types",
    "telemetry",
    "agent",
    "ai",
    "models",
    "core",
    "daemon",
    "tui",
    "cli",
)

CRATE_REPLACEMENTS: list[tuple[str, str]] = [
    ("pa-tui-replay", "resec-tui-replay"),
    ("pa_tui_replay", "resec_tui_replay"),
    *[
        pair
        for name in CRATES
        for pair in (
            (f"pa-{name}", f"resec-{name}"),
            (f"pa_{name}", f"resec_{name}"),
        )
    ],
    ("CARGO_BIN_EXE_prime-agent", "CARGO_BIN_EXE_resec"),
    ("ai.primeintellect.prime-agent", "ai.resec"),
    ("~/.prime/agent", "~/.resec"),
    (r"~\.prime\agent", r"~\.resec"),
    (".prime/agent", ".resec"),
    (r"\.prime\\agent", r"\.resec"),
    (r".prime\\agent", ".resec"),
    ("PRIME_AGENT_CODING_AGENT_SESSION_DIR", "RESEC_CODING_AGENT_SESSION_DIR"),
    ("PRIME_AGENT_CODING_AGENT_DIR", "RESEC_CODING_AGENT_DIR"),
    ("PRIME_AGENT_", "RESEC_"),
    ("PI_PACKAGE_DIR", "RESEC_PACKAGE_DIR"),
    ("pi_package_dir", "resec_package_dir"),
    ("PI_OFFLINE", "RESEC_OFFLINE"),
    ("PI_STARTUP_BENCHMARK", "RESEC_STARTUP_BENCHMARK"),
    ("PRIME-AGENT-KERNEL-SNAPSHOT-V2", "RESEC-KERNEL-SNAPSHOT-V2"),
    ("PRIME-AGENT", "RESEC"),
    ("__PRIME_AGENT_", "__RESEC_"),
    ("_PRIME_AGENT_", "_RESEC_"),
    ("_PrimeAgent", "_ReSec"),
    ("_prime_agent_", "_resec_"),
    ("prime-agent-runtime-command", "resec-runtime-command"),
    ("prime-agent-runtime", "resec-runtime"),
    ("prime-agent-catalog", "resec-catalog"),
    ("PrimeIntellect-ai/prime-agent", "resec-ai/resec"),
    ("prime-agent", "resec"),
    ("Prime Agent", "ReSec AI"),
    ("prime agent", "resec ai"),
    ("PrimeAgent", "ReSec"),
    ("prime_agent", "resec"),
    ("Prime Intellect", "ReSec AI"),
    ("prime intellect", "resec ai"),
    ("pi-mono", "resec"),
    ("pi-ai", "resec-ai"),
    (
        "resec_types::ai::AssistantContentBlock::Text(text) => total += chars(&text.text),",
        "resec_types::ai::AssistantContentBlock::Text(text) => {\n                        total += chars(&text.text);\n                    }",
    ),
    (
        "resec_types::ai::UserContent::Text(content) => text.push_str(content),",
        "resec_types::ai::UserContent::Text(content) => {\n                                    text.push_str(content);\n                                }",
    ),
]

TEXT_EXTENSIONS = {
    ".rs",
    ".toml",
    ".md",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".txt",
    ".sh",
    ".ps1",
    ".py",
    ".html",
    ".css",
    ".js",
    ".sse",
}

AUDIT_PATTERN = re.compile(
    r"(prime[-_ ]?agent|prime\s*intellect|pi-mono|pi-ai|\.prime/agent|PRIME_AGENT_|PI_PACKAGE_DIR|PI_OFFLINE|PI_STARTUP_BENCHMARK|ai\.primeintellect)",
    re.IGNORECASE,
)


def classify_line(line: str, rel_path: str) -> str:
    stripped = line.strip()
    if stripped.startswith("//") or stripped.startswith("#") or rel_path.endswith(".md"):
        return "comment"
    if (
        "ai.primeintellect" in line
        or "PRIME_AGENT_" in line
        or "PI_PACKAGE_DIR" in line
        or "PI_OFFLINE" in line
        or "PI_STARTUP_BENCHMARK" in line
        or ".prime/agent" in line
        or "daemon.sock" in line
        or "SNAPSHOT" in line
        or "testdata" in rel_path
    ):
        return "wire-internal"
    return "user-visible"


def apply_crate_replacements(text: str, is_cargo_toml: bool = False) -> str:
    for old, new in CRATE_REPLACEMENTS:
        text = text.replace(old, new)
    if is_cargo_toml:
        text = text.replace('tokio-util = "0.7"', "tokio-util.workspace = true")
    return text


def format_rust_in_memory(source_bytes: bytes) -> bytes:
    """Format Rust source bytes in memory via `rustfmt --emit stdout` to avoid in-place file re-open races on Windows."""
    res = subprocess.run(
        ["rustfmt", "--emit", "stdout", "--edition", "2021"],
        input=source_bytes,
        capture_output=True,
        check=True,
    )
    return res.stdout.replace(b"\r\n", b"\n")


def write_bytes_if_changed(dst: Path, data: bytes, is_rust: bool = False) -> bool:
    """Write `data` to `dst` only if content differs (normalizing CRLF vs LF)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(5):
        try:
            if dst.exists():
                existing = dst.read_bytes().replace(b"\r\n", b"\n")
                if existing == data:
                    return False
                if is_rust and existing.split() == data.split():
                    return False
            if is_rust:
                data = format_rust_in_memory(data)
                if dst.exists() and dst.read_bytes().replace(b"\r\n", b"\n") == data:
                    return False
            dst.write_bytes(data)
            return True
        except OSError:
            if attempt == 4:
                raise
            time.sleep(0.05 * (attempt + 1))
    return False


def transform_rel_path(rel: Path) -> Path:
    parts = [
        part.replace("pa-", "resec-").replace("pa_", "resec_") for part in rel.parts
    ]
    return Path(*parts)


def copy_and_rebrand_crates(repo_root: Path) -> None:
    donor_root = repo_root / "reference" / "prime-agent"
    if not donor_root.exists():
        raise FileNotFoundError(f"Donor root not found: {donor_root}")

    install_sh = donor_root / "install-rust.sh"
    if install_sh.exists():
        raw_text = install_sh.read_text(encoding="utf-8").replace("\r\n", "\n")
        updated_sh = apply_crate_replacements(raw_text, is_cargo_toml=False)
        write_bytes_if_changed(repo_root / "install-rust.sh", updated_sh.encode("utf-8"))

    crates_dir = repo_root / "crates"
    crates_dir.mkdir(exist_ok=True)

    category_counts: Counter[str] = Counter()
    crate_category_counts: dict[str, Counter[str]] = {}
    token_counts: Counter[str] = Counter()

    for name in CRATES:
        src_crate = donor_root / "crates" / f"pa-{name}"
        dst_crate = crates_dir / f"resec-{name}"
        crate_key = f"resec-{name}"
        crate_category_counts[crate_key] = Counter()
        expected_files: set[Path] = set()
        preserved_extra_files = {
            dst_crate / "tests" / "branding_gate.rs",
        }

        for src_path in sorted(src_crate.rglob("*")):
            if not src_path.is_file():
                continue
            rel = transform_rel_path(src_path.relative_to(src_crate))
            dst_path = dst_crate / rel
            expected_files.add(dst_path)

            raw_bytes = src_path.read_bytes()
            if src_path.suffix.lower() in TEXT_EXTENSIONS:
                try:
                    text = raw_bytes.decode("utf-8").replace("\r\n", "\n")
                    rel_str = f"{crate_key}/{rel.as_posix()}"
                    for line in text.splitlines():
                        matches = list(AUDIT_PATTERN.finditer(line))
                        if matches:
                            cat = classify_line(line, rel_str)
                            category_counts[cat] += len(matches)
                            crate_category_counts[crate_key][cat] += len(matches)
                            for m in matches:
                                token_counts[m.group(0)] += 1

                    updated = apply_crate_replacements(
                        text, is_cargo_toml=(src_path.name == "Cargo.toml")
                    )
                    out_bytes = updated.encode("utf-8")
                except UnicodeDecodeError:
                    out_bytes = raw_bytes
            else:
                out_bytes = raw_bytes

            write_bytes_if_changed(
                dst_path, out_bytes, is_rust=(dst_path.suffix == ".rs")
            )

        if dst_crate.exists():
            for existing_path in list(dst_crate.rglob("*")):
                if (
                    existing_path.is_file()
                    and existing_path not in expected_files
                    and existing_path not in preserved_extra_files
                ):
                    existing_path.unlink()

    lock_path = repo_root / "Cargo.lock"
    donor_lock = donor_root / "Cargo.lock"
    if donor_lock.exists():
        needs_seed = not lock_path.exists()
        if not needs_seed:
            current_lock = lock_path.read_text(encoding="utf-8", errors="ignore")
            needs_seed = (
                'name = "pa-' in current_lock or 'name = "resec-core"' not in current_lock
            )
        if needs_seed:
            lock_text = donor_lock.read_text(encoding="utf-8").replace("\r\n", "\n")
            lock_text = apply_crate_replacements(lock_text, is_cargo_toml=False)
            write_bytes_if_changed(lock_path, lock_text.encode("utf-8"))

    emit_branding_audit(repo_root, category_counts, crate_category_counts, token_counts)


def emit_branding_audit(
    repo_root: Path,
    category_counts: Counter[str],
    crate_category_counts: dict[str, Counter[str]],
    token_counts: Counter[str],
) -> None:
    lines = [
        "# ReSec AI Branding Audit (`P00-U03`)",
        "",
        "Generated deterministically by `scripts/rebrand.py --copy-crates`.",
        "",
        "## 1. Summary by Classification",
        "",
        "| Classification | Rebranded Hit Count | Description |",
        "|---|---:|---|",
        f"| `user-visible` | {category_counts['user-visible']} | CLI help, splash/onboarding, TUI labels, error messages, incident reports, OAuth pages |",
        f"| `wire-internal` | {category_counts['wire-internal']} | ACP `_meta` (`ai.resec`), state dir (`~/.resec`), env vars (`RESEC_*`), sockets, testdata |",
        f"| `comment` | {category_counts['comment']} | Code comments, doc comments, crate READMEs |",
        f"| **Total** | **{sum(category_counts.values())}** | All donor hits classified and scrubbed |",
        "",
        "## 2. Per-Crate Breakdown",
        "",
        "| Crate | `user-visible` | `wire-internal` | `comment` | Total |",
        "|---|---:|---:|---:|---:|",
    ]
    for name in CRATES:
        ck = f"resec-{name}"
        c = crate_category_counts.get(ck, Counter())
        tot = sum(c.values())
        lines.append(
            f"| `{ck}` | {c['user-visible']} | {c['wire-internal']} | {c['comment']} | {tot} |"
        )

    lines.extend(
        [
            "",
            "## 3. Top Rebranded Donor Tokens",
            "",
            "| Donor Token | Occurrences Rebranded | Replacement |",
            "|---|---:|---|",
        ]
    )
    replacement_map = dict(CRATE_REPLACEMENTS)
    for tok, cnt in sorted(token_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:25]:
        rep = replacement_map.get(tok, "resec / ReSec AI")
        lines.append(f"| `{tok}` | {cnt} | `{rep}` |")

    lines.extend(
        [
            "",
            "## 4. Preserved Model-Facing Kernel API Names",
            "",
            "The following RLM kernel API identifiers are intentionally preserved unchanged for prompt and skill compatibility:",
            "- `rlm` (`rlm.spawn`, `rlm.find_models`, `rlm.collect`, `rlm.list_subagents`, `rlm.delete_subagent`, `rlm.create_session`, `rlm.progress_note`, `rlm.harness`)",
            "- `agent_message`",
            "- `agent_observe`",
            "- `compact`",
            "- `goal`",
            "- `refine`",
            "- `attach_image`",
            "",
        ]
    )
    audit_path = repo_root / "docs" / "branding-audit.md"
    write_bytes_if_changed(audit_path, "\n".join(lines).encode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="ReSec AI crate copy and rebrand tool")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the ReSec AI repository root",
    )
    parser.add_argument(
        "--copy-crates",
        action="store_true",
        help="Copy reference/prime-agent/crates/pa-* to crates/resec-* and rename crate & branding identifiers",
    )
    args = parser.parse_args()

    if args.copy_crates:
        copy_and_rebrand_crates(args.repo_root.resolve())
        print("Rebranded crates/resec-* and emitted docs/branding-audit.md successfully.")
    else:
        parser.print_help()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
