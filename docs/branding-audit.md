# ReSec AI Branding Audit (`P00-U03`)

Generated deterministically by `scripts/rebrand.py --copy-crates`.

## 1. Summary by Classification

| Classification | Rebranded Hit Count | Description |
|---|---:|---|
| `user-visible` | 1363 | CLI help, splash/onboarding, TUI labels, error messages, incident reports, OAuth pages |
| `wire-internal` | 19615 | ACP `_meta` (`ai.resec`), state dir (`~/.resec`), env vars (`RESEC_*`), sockets, testdata |
| `comment` | 326 | Code comments, doc comments, crate READMEs |
| **Total** | **21304** | All donor hits classified and scrubbed |

## 2. Per-Crate Breakdown

| Crate | `user-visible` | `wire-internal` | `comment` | Total |
|---|---:|---:|---:|---:|
| `resec-types` | 39 | 37 | 10 | 86 |
| `resec-telemetry` | 4 | 1 | 7 | 12 |
| `resec-agent` | 1 | 0 | 1 | 2 |
| `resec-ai` | 5 | 0 | 3 | 8 |
| `resec-models` | 13 | 5 | 6 | 24 |
| `resec-core` | 335 | 198 | 101 | 634 |
| `resec-daemon` | 291 | 19035 | 55 | 19381 |
| `resec-tui` | 206 | 33 | 21 | 260 |
| `resec-cli` | 469 | 306 | 122 | 897 |

## 3. Top Rebranded Donor Tokens

| Donor Token | Occurrences Rebranded | Replacement |
|---|---:|---|
| `prime-agent` | 13691 | `resec` |
| `ai.primeintellect` | 6334 | `resec / ReSec AI` |
| `PRIME_AGENT` | 502 | `resec / ReSec AI` |
| `Prime Agent` | 204 | `ReSec AI` |
| `.prime/agent` | 148 | `.resec` |
| `prime_agent` | 132 | `resec` |
| `PrimeAgent` | 126 | `ReSec` |
| `primeintellect` | 58 | `resec / ReSec AI` |
| `PI_OFFLINE` | 51 | `RESEC_OFFLINE` |
| `PI_PACKAGE_DIR` | 22 | `RESEC_PACKAGE_DIR` |
| `prime agent` | 14 | `resec ai` |
| `Prime Intellect` | 10 | `ReSec AI` |
| `PI_STARTUP_BENCHMARK` | 5 | `RESEC_STARTUP_BENCHMARK` |
| `PrimeIntellect` | 5 | `resec / ReSec AI` |
| `PRIME-AGENT` | 1 | `RESEC` |
| `pi_package_dir` | 1 | `resec_package_dir` |

## 4. Preserved Model-Facing Kernel API Names

The following RLM kernel API identifiers are intentionally preserved unchanged for prompt and skill compatibility:
- `rlm` (`rlm.spawn`, `rlm.find_models`, `rlm.collect`, `rlm.list_subagents`, `rlm.delete_subagent`, `rlm.create_session`, `rlm.progress_note`, `rlm.harness`)
- `agent_message`
- `agent_observe`
- `compact`
- `goal`
- `refine`
- `attach_image`
