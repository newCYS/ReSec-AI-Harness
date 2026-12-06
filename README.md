<div align="center">

<img src="docs/assets/banner.svg" alt="ReSec AI: a Rust-native AI coding agent runtime with a terminal UI" width="100%">

<br>

[![CI](https://img.shields.io/github/actions/workflow/status/newCYS/ReSec-AI-Harness/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white)](https://github.com/newCYS/ReSec-AI-Harness/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.10.0-22d3ee?style=flat-square)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-a78bfa?style=flat-square)](#license)
[![Rust](https://img.shields.io/badge/rust-2021%20edition-f74c00?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-34d399?style=flat-square)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-64748b?style=flat-square)](.github/workflows/ci.yml)
[![Status](https://img.shields.io/badge/status-early%20development-fbbf24?style=flat-square)](#roadmap)

**One binary. Any model. Every tool call checked in Rust, not just in the prompt.**

[Quick start](#quick-start) ·
[Features](#what-you-get) ·
[Architecture](#architecture) ·
[Security](#security-model) ·
[RLM](#rlm-and-the-continual-harness) ·
[Roadmap](#roadmap) ·
[Contributing](#development)

</div>

<br>

<img src="docs/assets/stats.svg" alt="670K+ lines of Rust, 16 crates, 5,800+ test functions, unsafe_code forbidden, 18 of 18 roadmap phases verified" width="100%">

<br>

`resec` is a coding agent that runs in your terminal, headless in scripts, or as a background daemon behind an HTTP/SSE and ACP API. It talks to Anthropic, OpenAI, Gemini, Bedrock, Mistral and a long tail of OpenAI-compatible providers. It reads the same `opencode.json`, `AGENTS.md` and markdown agents you may already have, and it runs every external program through a sandbox with deadlines and output caps.

> [!NOTE]
> **Status: early development (`0.10.0`).** The workspace builds, phases P00 to P17 have recorded verifier passes — all 18 roadmap phases verified — and the session, tool, config, daemon, sandbox, benchmarking, and TUI layers are usable. Public APIs, wire formats and storage layouts may still change. See the [roadmap](#roadmap).

<br>

## What you get

<table>
<tr>
<td width="33%" valign="top">

### 🔌 Provider-agnostic
Anthropic, OpenAI (Chat and Responses), Azure OpenAI, Gemini, Vertex AI, AWS Bedrock, Mistral, plus presets for OpenRouter, Ollama, LM Studio, vLLM, DeepSeek, Groq, Cerebras, Together and xAI. Keys from env vars, a credential store, or OAuth/PKCE.

</td>
<td width="33%" valign="top">

### 🧩 OpenCode-compatible
`resec.json` and `opencode.json`, `.resec/` and `.opencode/` roots, markdown agents, commands and skills, `AGENTS.md` and `CLAUDE.md` discovery, and the familiar tool names and permission semantics.

</td>
<td width="33%" valign="top">

### 🛡️ Security-first execution
Permissions are ordered allow/ask/deny rules enforced in Rust. Paths are contained to the workspace, shell commands are parsed into resources, and every process runs through `resec-sandbox`.

</td>
</tr>
<tr>
<td width="33%" valign="top">

### 💾 Durable sessions
An append-only JSONL tree is the source of truth. A rebuildable SQLite index (WAL, FTS5) adds listing, search and usage summaries. Per-turn git-object snapshots power `/undo` and `/redo`.

</td>
<td width="33%" valign="top">

### 🖥️ A terminal UI that stays fast
First paint and key echo never await network, disk sync or telemetry, and a hanging-sink test guards that. Tool cards, unified diffs, interactive permission prompts, pickers and 7 themes.

</td>
<td width="33%" valign="top">

### 🧠 RLM and a continual harness
An isolated Python REPL kernel lets the agent spawn sub-agents as function calls, run state-machine workflows, and refine its own harness behind guardrails and rollback.

</td>
</tr>
</table>

<details>
<summary><b>Full feature matrix</b></summary>

<br>

| Area | Implemented today |
|---|---|
| **Providers** | Anthropic Messages, OpenAI Chat Completions and Responses, Azure OpenAI, Google Gemini, Vertex AI, AWS Bedrock, Mistral, and 10 OpenAI-compatible presets. Streaming SSE, parallel tool calls, thinking levels, retries and failover, quota parking. |
| **Auth** | API-key discovery, saved credential store, Google loopback PKCE, Anthropic, GitHub Copilot, OpenAI Codex and xAI OAuth flows. |
| **Models** | Live catalog with cache, offline snapshot, transport pinning, per-model prompt rules, token and cost accounting with cached-token multipliers. |
| **Tools** | `read`, `write`, `edit`, `patch`, `glob`, `grep`, `shell`, `webfetch`, `websearch`, `todowrite`, `question`, `skill`, `subagent`, `schedule_*`, `list_mcp_resources`, `read_mcp_resource`, with a 20-tool conformance suite and Gemini schema round-trip checks. |
| **Config** | `resec.json` + `opencode.json`, JSONC, `{env:VAR}` and `{file:path}` substitution, layered precedence, live config watching, `.resec`/`.opencode`/`.claude`/`.agents` discovery. |
| **Agents** | Built-in `build`, `plan`, `general`, `explore`, `compaction`, `title`, `summary`. Markdown-defined agents, commands and skills. `@name` subagent dispatch. |
| **Sessions** | Branch, fork, clone and move. Portable JSON bundle import/export with secret and path redaction. Static HTML export. Threshold and manual compaction with recoverable pre-compaction history. `/btw` side questions that never touch main history. Prompt inbox, background runs, interrupted-run restart, single-flight coordination, corruption-tolerant reads and repair, `v1` to `v3` migration. |
| **Daemon, HTTP, ACP** | Supervisor with a worker per session, Unix sockets and Windows named pipes, crash recovery and reattach. OpenCode-compatible HTTP/SSE API with OpenAPI docs at `/doc`, Basic Auth and CORS. Hardened `resec acp` JSON-RPC transport. |
| **Integrations** | Native Rust MCP client (stdio and Streamable HTTP/SSE), Git VCS inspection, managed worktrees, sandboxed PTY sessions, `$FILE` formatters, and `plugin.use`-gated plugins with lifecycle hooks and fault isolation. |
| **TUI** | Ratatui prompt-centric UI, OpenCode-parity tool cards and diffs, FIFO permission and question prompts, `/model`, `/agent`, `/resume`, `/sessions`, live-preview `/theme`, and the Agents View. |
| **Orchestrator & KG** | Cognitive orchestrator with task routing, DAG plan validation/replanning, budgeted context compiler with immutable prefix caching, and persistent SQLite/FTS5 knowledge graph wired to `rlm.kg.*`. |
| **Env & Self-Play** | `Agent`/`Env`/`Episode`/`Trace` runtime with JSONL trace integrity, isolated rubric/panel judging, curriculum proposer-solver self-play, and persona-driven user simulation. |
| **Sentinel Team** | Six-specialist agent team (orchestrator, coding, security-testing, devops, infrastructure, documentation) with role separation and an enforced non-bypassable security gate. |
| **Craft Agent** | Clean-room boundary guard (`PathGuard`), SHA-256 evidence ledger, frozen `CleanRoomEnvelope` with 6-word shingle provenance checks, P11 security-gated rebuild verification, and iterative build-check-refine loop with SQLite KG persistence. |
| **Binary Porting** | Pure-Rust bounds-checked ELF64/PE64/Mach-O 64 triage, ABI import validation, clean-room Sentinel-gated Rust shim generation, atomic SHA-256 relink/patch plans with inverse rollback, and differential verification with SQLite KG persistence. |
| **Shader Translation** | Typed SSA shader IR with SHA-256 addressing, clean-room 5-target translation (`GLSL`, `HLSL`, `WGSL`, `MSL`, `SPIR-V` assembly), deterministic fragment rasterizer with pixel-level differential verification, and SQLite KG persistence. |
| **Secure Coding** | Deterministic 7-class CWE vulnerability finder with secret redaction, non-weaponized proof harness, exact-once remediation synthesis and patching, precision/recall/fix-rate evaluation, P11 Sentinel gating, and SQLite KG persistence. |
| **OS Sandboxes** | Multi-platform OS sandbox policy compilation (`Landlock`/`seccomp`, `Seatbelt`, `Windows` Job Object), host environment secret scrubbing, structural verifier isolation (`VerifierBoundaryGuard` + `SHA-256` grader sealing), P11 Sentinel output audit, and SQLite KG provenance. |
| **Benchmarks & Release** | Versioned benchmark tasksets with gold/no-op validation under P16 structural verifier isolation, deterministic baseline-vs-candidate parity diff gating, bounded held-out hillclimbing with automatic regression/Sentinel/reward-hack rollback, `SHA-256` release manifests, and SQLite KG provenance. |

</details>

<br>

## See it

<div align="center">
<img src="docs/assets/terminal.svg" alt="Illustrative rendering of the ReSec AI terminal UI" width="92%">
<br>
<sub><i>Illustrative rendering of the TUI flow: tool cards, a unified diff, and a permission prompt. Not a captured screenshot.</i></sub>
</div>

<br>

## Quick start

**Prerequisites:** Rust stable, a C toolchain (SQLite is compiled from source: `build-essential` on Linux, Xcode Command Line Tools on macOS, MSVC Build Tools on Windows), and Git.

```bash
git clone git@github.com:newCYS/ReSec-AI-Harness.git
cd ReSec-AI-Harness
cargo build --release
./target/release/resec --version      # ReSec AI 0.10.0
```

<details>
<summary>Windows, or install onto your <code>PATH</code></summary>

```powershell
cargo build --release
.\target\release\resec.exe --version
```

```bash
cargo install --path crates/resec-cli --locked
```

</details>

**Connect a model, then start in any project directory:**

```bash
export ANTHROPIC_API_KEY="..."        # or OPENAI_API_KEY, GEMINI_API_KEY, ...
resec auth login                      # interactive OAuth / saved credentials
resec models --available              # only models with usable credentials

cd ~/your/project && resec
```

### Ways to run it

| You want | Run |
|---|---|
| Interactive TUI | `resec` |
| One-shot, scriptable | `resec run "Summarize the session storage design"` |
| Machine-readable output | `resec run --format json "List the tools that can modify files"` |
| Print mode | `resec -p "Run a single print prompt"` |
| Pick up where you left off | `resec --continue` or `resec --resume <session-id>` |
| HTTP/SSE API server | `resec serve --port 4096` |
| Attach to a running server | `resec run --attach http://127.0.0.1:4096 "Inspect the open session"` |
| JSON-RPC over ACP (editors) | `resec acp` |
| See the assembled system prompt | `resec prompt` |
| Diagnose your setup | `resec doctor` |

Modes are also selectable with `--mode text|json|rpc|acp|daemon`.

```mermaid
flowchart LR
    U1["Terminal (TUI)"] --> CLI
    U2["Scripts / CI<br/>resec run, -p"] --> CLI
    U3["Editors<br/>resec acp"] --> CLI
    U4["Other clients<br/>HTTP + SSE"] --> SRV["resec-server"]
    CLI["resec-cli<br/>composition root"] --> D["resec-daemon<br/>supervisor"]
    SRV --> D
    D --> W1["worker<br/>session A"]
    D --> W2["worker<br/>session B"]
    D --> W3["worker<br/>session N"]
    W1 & W2 & W3 --> CORE["resec-core<br/>session engine"]
```

<br>

## Architecture

<img src="docs/assets/layers.svg" alt="Layered crate architecture, tiers T0 to T9" width="100%">

<br>

Sixteen crates, each owning one area. Dependency direction is one-way, and CI fails the build if a crate reaches upward. The tiers above also reserve slots for the crates that later roadmap phases will add.

<details>
<summary><b>Crate responsibilities</b></summary>

<br>

| Crate | Responsibility | Rust LOC |
|---|---|---:|
| [`resec-types`](crates/resec-types) | Shared domain and wire vocabulary. | 13.5K |
| [`resec-telemetry`](crates/resec-telemetry) | Local event schema, queueing and sinks. | 4.3K |
| [`resec-ai`](crates/resec-ai) | Provider APIs, streaming, OAuth, model registry, usage accounting. | 42.7K |
| [`resec-models`](crates/resec-models) | Live model catalog: fetch, cache, offline snapshot, pinning. | 4.9K |
| [`resec-agent`](crates/resec-agent) | Provider-independent agent loop with steer, follow-up and abort. | 7.0K |
| [`resec-sandbox`](crates/resec-sandbox) | Sandboxed process execution. | 1.7K |
| [`resec-perm`](crates/resec-perm) | Permission rules, shell resource extraction, saved grants, path guards. | 9.5K |
| [`resec-config`](crates/resec-config) | Config schema, layered discovery, markdown agent/command/skill loaders. | 4.4K |
| [`resec-store`](crates/resec-store) | Append-only JSONL session tree and rebuildable SQLite index. | 5.1K |
| [`resec-tools`](crates/resec-tools) | OpenCode-parity tools and the registry. | 18.7K |
| [`resec-core`](crates/resec-core) | Session engine, prompts, skills, instructions, commands, compaction, kernel. | 165.7K |
| [`resec-daemon`](crates/resec-daemon) | Session supervisor, worker processes, wire protocol, ACP. | 160.8K |
| [`resec-server`](crates/resec-server) | OpenCode-compatible HTTP/SSE server, OpenAPI docs, Basic Auth, daemon bridge. | 5.4K |
| [`resec-tui`](crates/resec-tui) | Terminal UI. | 142.0K |
| [`resec-testkit`](crates/resec-testkit) | Scripted faux provider harness and fixtures. | 1.2K |
| [`resec-cli`](crates/resec-cli) | The `resec` binary and command surface. | 79.7K |
| [`xtask`](xtask) | Architecture, lock-order, secrets, attribution and CI gates. | 1.9K |

</details>

<br>

## Security model

An agent that can run shell commands needs more than a polite system prompt. In ReSec AI every tool call walks the same gauntlet, and each stage is ordinary Rust code with tests.

```mermaid
flowchart LR
    A["Model proposes<br/>a tool call"] --> B{"Permission engine<br/>ordered rules<br/>last match wins"}
    B -- deny --> X["Blocked"]
    B -- ask --> C["Interactive prompt<br/>never_unasked-safe"]
    B -- allow --> D
    C --> D["PathGuard<br/>workspace containment<br/>symlink escapes<br/>protected paths"]
    D --> E["Shell scanner<br/>parse into resources<br/>opaque = fail closed"]
    E --> F["resec-sandbox<br/>closed stdin, deadlines,<br/>output caps, process-group kill"]
    F --> G["Result streamed back<br/>and recorded in the session"]
```

| Layer | What it enforces |
|---|---|
| **Permissions are code** | Ordered allow/ask/deny rules with last-match-wins semantics. Grants are saved per project or per user. |
| **Path containment** | `PathGuard` keeps file operations inside the workspace, rejects symlink escapes, and protects `.git/hooks`, `~/.ssh`, read-only reference trees and root deletion. |
| **Shell scanning** | Commands are parsed into resources before they run. Opaque or dynamic commands fail closed, and sensitive operations require an explicit prompt. |
| **Process isolation** | External programs run through `resec-sandbox::process`: closed stdin, wall and idle deadlines, bounded output with file spill, cancellation, and process-group or Job Object teardown. Tool execution never calls `std::process::Command` directly. |
| **No hidden telemetry** | Telemetry is a local file sink and is off by default. There is no analytics beacon and no required vendor update endpoint. |
| **Clean-room discipline** | Porting and reverse-engineering features are scoped to software you own or may lawfully analyse. DRM and licence circumvention and key extraction are out of scope. A GPL-licensed research reference is a behavioural spec only; none of its code is linked or translated. |
| **Reward-hack discipline** | An agent never edits, reads or weakens the verifier that scores it. |

<br>

## RLM and the continual harness

Beyond the classic agent loop, `resec` ships a Recursive Language Model runtime. The agent gets a persistent Python REPL kernel (the [`resec-runtime`](resec-runtime) sidecar) and can treat other agents as function calls.

```mermaid
flowchart TB
    T["Agent turn"] --> K["Python REPL kernel<br/>persistent variables, pickle snapshots"]
    K -->|"rlm.spawn()"| C1["child session"]
    K -->|"rlm.spawn()"| C2["child session"]
    K -->|"rlm.factory.run()"| F["Factory<br/>state-machine / DAG of children"]
    C1 & C2 -->|"rlm.collect()"| K
    C1 <-. "agent_message" .-> C2
    L[("rlm-ledger<br/>crash recovery")] -.-> C1 & C2
    T -->|"repeated failure<br/>or reusable tactic"| R["/refine"]
    R --> H["Harness entry<br/>guardrails + rollback"]
    H -.-> T
```

- **Sub-agents as function calls.** `rlm.spawn`, `rlm.collect`, `rlm.find_models` and friends run daemon-supervised child sessions, with `rlm-ledger` crash recovery and parent, sibling and child steering through `agent_message`.
- **Factory workflows.** Validated machine or DAG specs run as spawned child agents. Bundled examples: `builder` (parallel section writers fanned in to a collector), `pr-manager` and `review-sweep`.
- **Goals and autonomy.** `/goal` and `/autonomous` continue work inside one run, behind quality gates and budgets.
- **Continual harness.** `/refine` persists a repeated failure or a reusable tactic as a harness entry, with guardrails and rollback.
- **System One decision API.** An experimental, vendor-neutral fast-loop pattern: a small model picks actions from observations while the parent routes goals.

<details>
<summary><b>Bundled kernel skills</b></summary>

<br>

| Skill | Purpose |
|---|---|
| `agent-message` | Message a parent, siblings or direct children through the daemon. |
| `agent-observe` | Read-only roster and bounded previews of reachable agents. |
| `attach-image` | Load an image into the model's context (vision-capable models). |
| `compact` | Check context usage and compact from the REPL. |
| `decision-api` | Experimental System 1 / System 2 low-latency loop. |
| `edit` | Replace an exact, unique string in a file from the kernel. |
| `factory` | Run state-machine workflows of spawned child agents. |
| `goal` | Read or complete the persistent thread goal. |
| `mcp` | Call any MCP service generically from Python. |
| `refine` | Trigger continual harness refinement. |
| `rlm-heartbeat` | Manage agent-owned heartbeats. |
| `skill-creator` | Create, validate and install markdown or Python-backed skills. |
| `websearch` | Web search through the Serper API via `/mcp`. |

</details>

<br>

## Sessions that survive crashes

```mermaid
flowchart LR
    S["Session events"] --> J[("JSONL tree<br/>append-only<br/>source of truth")]
    J --> I[("SQLite index<br/>WAL + FTS5<br/>rebuildable")]
    S --> G["Per-turn git-object<br/>workspace snapshot"]
    I --> Q["resec stats<br/>/resume, /sessions<br/>full-text search"]
    G --> U["/undo, /redo,<br/>diffs"]
    J --> X["Bundle export<br/>(secrets and paths redacted)<br/>HTML export"]
```

If the index is lost, it is rebuilt from the JSONL. If a file is damaged, reads tolerate it and repair tooling exists. Compaction never destroys history: tool-result pruning is non-destructive and pre-compaction history stays recoverable.

<br>

## Configuration

`resec.json` (or `opencode.json`) is merged in layers: managed, global, project, `$RESEC_CONFIG`, then inline environment. JSONC comments and `{env:VAR}` / `{file:path}` substitution work everywhere.

```jsonc
{
  "model": "anthropic/claude-sonnet-4-5",
  "small_model": "anthropic/claude-haiku-4-5",
  "default_agent": "build",
  "instructions": ["AGENTS.md"],
  "permission": {
    "edit": "ask",
    "bash": {
      "*": "ask",
      "git status": "allow",
      "git diff *": "allow"
    }
  }
}
```

Markdown agents, commands and skills live under `.resec/`, `.opencode/`, `.claude/` or `.agents/` with YAML frontmatter. `AGENTS.md` and `CLAUDE.md` are discovered from the working directory upward, nearest file winning.

**Themes:** `prime`, `dark`, `light`, `tokyo-night`, `catppuccin`, `gruvbox`, `nord`, plus your own in `~/.resec/themes/<name>.json` with a live-preview `/theme` picker.

<br>

## Development

The merge gate mirrors CI, and all of it runs from one command:

```bash
make check
```

| Gate | Command | Catches |
|---|---|---|
| Format | `cargo fmt --all --check` | Style drift |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | Pedantic Clippy findings |
| Tests | `cargo test --workspace` | Regressions |
| Layers | `cargo xtask layers` | A crate depending upward |
| Locks | `cargo xtask locks` | Lock acquisition order violations |
| Secrets | `cargo xtask secrets` | Secret patterns in the tree |
| Notices | `cargo xtask notices` | Missing attribution and clean-room overlap |
| Supply chain | `make deny` | Advisories and licence violations (`cargo-deny`) |
| Cross-compile | `make windows-cross`, `make windows-msvc-cross` | Windows breakage from Linux |

CI runs clippy on Linux, macOS and Windows, shards the test suite, smoke-tests macOS and Windows, and cross-checks `x86_64-pc-windows-gnu`.

<details>
<summary><b>Engineering rules</b></summary>

<br>

- `unsafe_code = "forbid"` workspace-wide.
- No `todo!()`, stubs, swallowed errors, or `unwrap()`/`expect()`/`panic!` on input-derived data in non-test code.
- One owned area per crate. `resec-types` is the only shared vocabulary crate.
- Files stay under 2,000 lines, and modules are named for what they own (never `utils` or `common`).
- Every external program runs through `resec-sandbox::process`.
- The UI critical path (first paint, key echo) never awaits network, disk sync or telemetry.
- No secrets or personal data in code, logs, tests or fixtures.
- "Verifiers over self-assessment": a unit is done only when its named verifier passes in a fresh worktree, and the agent that writes the code does not certify it.
- A bug fix ships with a regression test that fails without the fix.
- One unit of work per branch and pull request. Never commit directly to `main`.

</details>

<br>

## Roadmap

<img src="docs/assets/roadmap.svg" alt="Roadmap: all 18 phases (P00 to P17) complete" width="100%">

<br>

The roadmap is deliberately honest: code that exists in the ported chassis is not counted as complete until its phase verifier passes. All 18 planned phases (`P00` through `P17`) now have independent verifier passes in fresh worktrees.

<br>

## Repository layout

```text
ReSec-AI-Harness/
├── crates/          16 Rust crates (the workspace)
├── xtask/           architecture, lock-order, secrets and attribution gates
├── resec-runtime/   Python RLM kernel sidecar and factory machines
├── skills/          13 bundled kernel skills
├── vendor/          patched crossterm (caps the kitty-support query poll at 250 ms)
├── docs/            branding spec, audit, README assets
├── scripts/         CI sharding tools and one-time porting helpers
└── .github/         CI workflow
```

The internal build plan, per-unit specifications and third-party reference checkouts are intentionally not published in this repository.

<br>

## Heritage

ReSec AI's chassis was adapted from permissively licensed upstream projects (MIT and MIT OR Apache-2.0), keeping their copyright headers. OpenCode served as a behaviour and wire-shape specification and was re-implemented in Rust rather than transliterated. A GPL-2.0-only project was used as a specification only, and none of its code was copied, translated or paraphrased. The `cargo xtask notices` gate enforces attribution and checks for clean-room overlap.

<br>

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.

<br>

<div align="center">
<sub>Built in Rust 🦀 &nbsp;·&nbsp; every tool call checked before it runs</sub>
</div>
