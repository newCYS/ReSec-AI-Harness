# AGENTS.md — standing rules for every agent working on ReSec AI
(Identical file is kept as GEMINI.md. Read fully before touching code.)

## What we are building
ReSec AI: a Rust agent runtime + TUI. The internal build plan and per-unit specifications are kept
outside this public repository; see `README.md` for the public roadmap. Work is organised as one
unit at a time. Never widen scope.

## Reference repos are READ-ONLY and are NOT the code to paste
The porting work was derived from five upstream projects (not checked in here). Their licences
govern the adapted code:
| Repo | Licence | How you may use it |
|---|---|---|
| prime-agent (Rust crates + Python RLM runtime) | MIT | Vendor/adapt code (rename `pa-`→`resec-`). Keep copyright header + `THIRD_PARTY_NOTICES.md` entry. |
| craft-anything | MIT OR Apache-2.0 | Vendor/adapt code. Keep NOTICE + attribution. |
| opencode | MIT | **Behaviour/UX/wire-shape spec.** Re-implement in Rust; do not transliterate TypeScript line by line. |
| sentinel-agents | (no licence file) | Use as prompt/policy inspiration; re-author the agent text, do not copy verbatim. |
| anyps5 | **GPL-2.0-only** | **SPEC ONLY. Never copy, translate or paraphrase its code into this repo.** Follow the clean-room protocol in P13/P14. |

## How to look things up
1. Start from the crate's `lib.rs` and follow its public API; do not read whole crates.
2. Ported code keeps an origin header and a `THIRD_PARTY_NOTICES.md` entry. Preserve both.
3. The third-party reference checkouts are not published here; do not add them back to the tree.

## Hard engineering rules (inherited from Prime Agent's AGENTS.md — they earned them)
- `unsafe_code = "forbid"` workspace-wide (any exception needs a written justification + isolated crate).
- No `todo!()`, no stubs, no swallowed errors, no `unwrap()/expect()/panic!` on input-derived data in non-test code.
- One owned area per crate; `resec-types` is the only shared vocabulary crate; dependency direction is one-way and enforced by `cargo xtask layers`.
- Files < 2,000 lines; modules named for what they own (never `utils`/`common`). Prefer private modules + explicit public API.
- Inline format args; exhaustive `match`; no opaque positional `bool` params; native async-fn-in-trait with `Send` bounds.
- Every external program runs through `resec-sandbox::process` (closed stdin, deadlines, output caps, process-group kill). Never `std::process::Command` directly.
- The UI critical path (first paint, key echo) never awaits network, disk sync or telemetry. A hanging-sink test guards this.
- No secrets/personal data in code, logs, tests, fixtures. Fakes only (`sk-test`).

## Verification rules
- "Verifiers over self-assessment." A unit is done only when its named verifier passes in a **fresh worktree**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p <crates>`, `cargo xtask layers`, plus the unit's own check.
- The agent that writes code does not certify it. Reviewer and verifier are separate agents/conversations (see `03-BUILD-METHOD.md`).
- Never claim a live run you did not do. Report what you verified and what you did not.
- A bug fix needs a regression test that fails without the fix.

## Safety scope for the pillars
- Porting / clean-room / shader work is for software the user owns or may lawfully analyse (interoperability, preservation, research).
- Never implement or fetch: console/firmware keys, DRM or licence-check circumvention, decryption of protected content, malware/exploit payloads.
- Reverse-engineering tools run in Clean-room mode by default; Deep mode is an explicit, logged opt-in per project (P12).
- Reward-hack discipline: an agent never edits, reads or weakens the verifier/grader that scores it (P16).

## Git
Branch per unit: `feature/p<phase>-<unit-id>`. One unit per PR. Squash-merge. Never commit to `main`. Never set git identity.
