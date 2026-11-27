# ReSec AI

**A Rust-native AI coding agent runtime with a terminal UI.**

ReSec AI ships a single binary, `resec`, that combines an interactive terminal UI, a headless
print mode, a background daemon with HTTP/SSE and ACP surfaces, and a provider-agnostic model
layer. It is built as an OpenCode-compatible agent harness: the same configuration style, agent
and command model, tool names, and permission semantics, implemented natively in Rust with a
stronger focus on sandboxed execution and durable sessions.

> **Status: early development (`0.10.0`).** The workspace compiles, the completed phases below
> have recorded verifier passes, and the session/tool/config layers are usable. The remaining
> phases in the [roadmap](#roadmap-and-remaining-work) are not complete, and public APIs, wire
> formats, and storage layouts may still change.

---

## Why ReSec AI

- **Provider-agnostic.** Anthropic, OpenAI, Google Gemini, Vertex AI, Azure OpenAI, AWS Bedrock,
  Mistral, and a long tail of OpenAI-compatible providers and local runners. Credentials can come
  from environment variables, a saved credential store, or OAuth/PKCE flows.
- **OpenCode-compatible by design.** `resec.json` and `opencode.json`, `.resec/` and `.opencode/`
  roots, markdown agents/commands/skills, `AGENTS.md`/`CLAUDE.md` instructions, and the familiar
  tool surface (`read`, `write`, `edit`, `patch`, `glob`, `grep`, `shell`, …).
- **Durable sessions.** An append-only JSONL session tree is the source of truth; a rebuildable
  SQLite index adds fast listing, usage summaries, and FTS5 search.
- **Security-first execution.** Every external program runs through `resec-sandbox` with closed
  stdin, deadlines, output caps, and process-group teardown. Permissions are enforced in Rust,
  not only in prompts, with path guards and "never unasked" protections.
- **No phone-home by default.** Telemetry is local and off by default; no analytics beacon or
  hard-coded vendor update endpoint is required to run the agent.

---

## Feature overview

| Area | Implemented today |
|---|---|
| **Workspace** | 16-crate Rust workspace, `unsafe_code = "forbid"`, pedantic Clippy, one-way crate layering enforced by `cargo xtask layers`, supply-chain and secrets gates. |
| **Providers** | Anthropic Messages, OpenAI Chat Completions and Responses, Azure OpenAI, Google Gemini, Vertex AI, AWS Bedrock, Mistral, plus OpenAI-compatible presets (OpenRouter, Ollama, LM Studio, vLLM, DeepSeek, Groq, Cerebras, Together, xAI). Streaming SSE, parallel tool calls, thinking levels, retries/failover, quota parking. |
| **Auth** | API-key discovery, saved credential store, Google loopback PKCE, Anthropic, GitHub Copilot, OpenAI Codex, and xAI OAuth flows. |
| **Models** | Live model catalog with cache, offline snapshot, transport pinning, and per-model prompt rules. Token and cost accounting with cached-token multipliers. |
| **Tools** | OpenCode-parity `read`, `write`, `edit`, `patch`, `glob`, `grep`, `shell`, `webfetch`, `websearch`, `todowrite`, `question`, `skill`, `subagent`, `schedule_*`, `list_mcp_resources`, `read_mcp_resource`, plus a 20-tool conformance suite and Gemini schema round-trip checks. |
| **Sandbox** | `resec-sandbox::process` with closed stdin, wall/idle deadlines, bounded output capture, file spill, cancellation, and Job Object/process-group kill. |
| **Configuration** | `resec.json` + `opencode.json`, JSONC stripping, `{env:VAR}` / `{file:path}` substitution, layered precedence, config watching, and `.resec`/`.opencode`/`.claude`/`.agents` discovery. |
| **Agents & commands** | Built-in `build`, `plan`, `general`, `explore`, `compaction`, `title`, and `summary` agents; markdown-defined agents, commands, and skills; `@name` subagent dispatch; `AGENTS.md`/`CLAUDE.md` instruction discovery. |
| **Permissions** | Ordered last-match-wins allow/ask/deny rules, saved grants (global/project), shell resource scanning, workspace path guards, symlink containment, and never-unasked protections for sensitive paths and commands. |
| **Sessions** | Append-only JSONL tree with branches, fork/clone/move, portable JSON bundle import/export (with secret/path redaction), static HTML export, per-turn git-object workspace snapshots (`/undo`/`/redo` and diffs), a durable `resec-agent` turn loop (parallel/sequential tools, max-steps wrap-up, steering/follow-up queues, abort), layered system-prompt/context assembly (`static prefix` + `dynamic tail`, agent/instruction/skill/MCP gating, `resec prompt`), threshold and manual compaction with non-destructive tool-result pruning and recoverable pre-compaction history, `/btw`-style side questions without mutating main session history, prompt inbox queueing, background runs, interrupted-execution restart, and single-flight run coordination, corruption-tolerant reads and repair, `v1→v3` migration, SQLite WAL index with FTS5 search and usage summaries, and auto-titling via the small model. |
| **CLI** | `resec` interactive, `resec run` (standalone and `--attach`), `--print`, `--mode text\|json\|rpc\|acp\|daemon`, `resec serve`, `resec acp`, session resume/fork/export, usage statistics (`resec stats`), model and auth management, prompt layer dump, doctor, daemon and schedule commands. |
| **Daemon, HTTP & ACP** | Multi-client session supervisor with worker-per-session isolation, cross-platform Unix sockets and Windows named pipes, crash recovery, reattach, `resec-server` OpenCode-compatible HTTP/SSE API (`/global/health`, `/doc` OpenAPI, `/session`, `/event`, `/mcp`, `/vcs`, `/experimental/worktree`, `/pty`, `/formatter`, `/plugin`, Basic Auth, CORS), and hardened `resec acp` JSON-RPC transport. |
| **Integrations & Extensibility** | Native Rust MCP JSON-RPC 2.0 client/manager (stdio and Streamable HTTP/SSE with endpoint-bound auth), Git VCS inspection and containment-enforced managed worktrees, sandboxed interactive PTY sessions with cursor ring buffers, configurable `$FILE` code formatters, and `plugin.use`-gated subprocess/in-process plugins with lifecycle hooks, fault isolation, and custom tool definitions. |
| **TUI** | Ratatui prompt-centric terminal UI with non-blocking first-paint/key-echo path, OpenCode-parity tool cards and unified diffs, interactive FIFO permission and question prompts (`never_unasked`-safe), `/model` and `/agent` (`Shift+Tab`, `set_agent`) pickers, `/resume` / `/sessions` list, 7 built-in themes (`prime`, `dark`, `light`, `tokyo-night`, `catppuccin`, `gruvbox`, `nord`) plus custom `~/.resec/themes/<name>.json` live-preview `/theme` picker, and the unified Agents View. |
| **RLM & Continual Harness** | Isolated Python REPL kernel (`resec-runtime`, `RESEC-KERNEL-SNAPSHOT-V2` snapshots with stdlib `pickle` fallback, `rlm.kg` / `rlm.env` host hooks), `/mode` (`classic` / `rlm`) execution-mode gating, daemon-supervised RLM child sessions with `rlm-ledger` crash recovery and nuclear-family `agent_message` steering, vendor-neutral System One `decision-api`, autonomous/goal continuations with quality gates, cron standing rules, and guardrail-protected `/refine` + rollback. |

---

## Architecture

```text
                            resec (binary / composition root)
              ┌──────────────────────┼──────────────────────┐
              │                      │                      │
          resec-tui             resec-cli             resec-server
        terminal UI          commands, modes       HTTP/SSE, OpenAPI
                                                            │
                                                            ▼
                                                      resec-daemon
                                                 supervisor + worker
                                                     per session
                                                            │
                                                            ▼
                                                      resec-core
                                          session engine, prompts, skills,
                                          commands, compaction, kernel
              ┌───────────────┬───────────────┬───────────┴───────┬──────────────┐
              │               │               │                   │              │
         resec-agent     resec-tools     resec-config        resec-perm    resec-store
              │               │               │                   │              │
          resec-ai       resec-sandbox   resec-models        resec-testkit   resec-types
              └───────────────┴───────────────┴───────────────────┴──────────────┘
                                          resec-telemetry
```

Dependency direction is one-way and checked in CI by `cargo xtask layers`.

| Crate | Responsibility |
|---|---|
| `resec-types` | Shared domain and wire vocabulary. |
| `resec-telemetry` | Local event schema, queueing, and sinks. |
| `resec-ai` | Provider APIs, streaming, OAuth, model registry, usage accounting. |
| `resec-models` | Live model catalog: fetch, cache, offline snapshot, pinning. |
| `resec-agent` | Provider-independent agent loop with steer/follow-up/abort. |
| `resec-sandbox` | Sandboxed process execution and runtime security. |
| `resec-perm` | Permission rules, shell resource extraction, saved grants, path guards. |
| `resec-config` | Config schema, layered discovery, markdown agent/command/skill loaders. |
| `resec-store` | Append-only JSONL session tree and rebuildable SQLite index. |
| `resec-tools` | Discrete OpenCode-parity tools and the tool registry. |
| `resec-core` | Session engine, prompts, skills, instructions, commands, compaction, kernel. |
| `resec-daemon` | Session supervisor, worker processes, wire protocol, ACP. |
| `resec-server` | OpenCode-compatible HTTP/SSE server, OpenAPI docs, Basic Auth, and daemon bridge. |
| `resec-tui` | Terminal UI. |
| `resec-testkit` | Scripted faux provider harness and test fixtures. |
| `resec-cli` | The `resec` binary and command surface. |
| `xtask` | Architecture, lock-order, secrets, attribution, and CI gates. |

---

## Getting started

### Prerequisites

- Rust stable (the workspace uses the 2021 edition).
- A C toolchain, because SQLite is compiled from source: MSVC Build Tools on Windows,
  Xcode Command Line Tools on macOS, or `build-essential` on Linux.
- Git.

### Build

```bash
git clone git@github.com:newCYS/ReSec-AI-Harness.git
cd ReSec-AI-Harness
cargo build --release
./target/release/resec --version
# ReSec AI 0.10.0
```

On Windows:

```powershell
cargo build --release
.\target\release\resec.exe --version
```

Optionally install the binary on `PATH`:

```bash
cargo install --path crates/resec-cli --locked
```

### Configure a model

ReSec reads credentials from the environment or from its credential store:

```bash
export ANTHROPIC_API_KEY="..."      # or OPENAI_API_KEY, GEMINI_API_KEY, ...
resec auth login                    # interactive OAuth / saved credentials
resec auth list
resec models --available            # only models with usable credentials
```

Then start the agent from any project directory:

```bash
resec
```

### Headless & server use

```bash
resec run "Summarize the session storage design"
resec run --format json "List the tools that can modify files"
resec -p "Run a single print prompt"
resec --continue
resec --resume <session-id>

# Start the HTTP/SSE API server and attach from another terminal
resec serve --port 4096
resec run --attach http://127.0.0.1:4096 "Inspect the open session"

# Start the JSON-RPC ACP server
resec acp
```

Inspect the assembled system prompt and its layer breakdown:

```bash
resec prompt
```

Run diagnostics:

```bash
resec doctor
```

---

## Configuration

ReSec reads `resec.json` and, for compatibility, `opencode.json`. Configuration is merged in
layers (managed → global → project → `$RESEC_CONFIG` → inline environment) and supports JSONC
comments plus `{env:VAR}` and `{file:path}` substitution.

```json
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

Markdown agents, commands, and skills live under `.resec/`, `.opencode/`, `.claude/`, or
`.agents/` and are loaded with YAML frontmatter. `AGENTS.md` and `CLAUDE.md` files are discovered
from the working directory upward, nearest file winning.

---

## Security model

- **Permissions are code.** Every tool call is checked against an ordered ruleset with
  last-match-wins semantics. Rules can allow, ask, or deny, and saved grants are scoped to a
  project or the user.
- **Path containment.** `PathGuard` keeps file operations inside the workspace, rejects symlink
  escapes, and protects `.git/hooks`, `~/.ssh`, read-only reference trees, and root deletion.
- **Shell scanning.** Commands are parsed into resources before execution; opaque or dynamic
  commands fail closed, and sensitive operations require an explicit prompt.
- **Process isolation.** External programs run through `resec-sandbox` with closed stdin,
  deadlines, output caps, and process-group/Job Object teardown. Direct `std::process::Command`
  is not used for tool execution.
- **No hidden telemetry.** Telemetry is a local file sink and is off by default. There is no
  analytics phone-home and no required vendor update beacon.
- **Clean-room discipline.** Porting and reverse-engineering features are scoped to software the
  user owns or may lawfully analyse. DRM/licence circumvention and key extraction are out of
  scope. The GPL-licensed reference project used during research is a behavioural spec only; no
  code from it is linked or translated.

---

## Repository layout

```text
crates/        Rust workspace (16 crates)
xtask/         Build, architecture, and integrity gates
vendor/        Patched crossterm (terminal input timeout fix)
skills/        Bundled kernel skills
docs/          Branding specification and audit
scripts/       CI sharding tools and one-time porting helpers
.github/       CI workflow
```

The internal build plan, the per-unit specifications, and the third-party reference checkouts are
intentionally **not** published in this repository.

---

## Development

The merge gate mirrors CI:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask layers      # one-way crate dependency DAG
cargo xtask locks       # lock acquisition ordering
cargo xtask secrets     # secret-pattern scan
cargo xtask notices     # attribution and clean-room shingle gate
cargo xtask ci          # the CI aggregate
```

or simply:

```bash
make check
```

Additional targets: `make deny` (supply-chain advisories and licences), `make windows-cross`,
and `make windows-msvc-cross`.

Contribution rules of thumb:

- One unit of work per branch and pull request; never commit directly to `main`.
- A change is done only when the named verifier passes in a fresh worktree.
- Bug fixes include a regression test that fails without the fix.
- No `unsafe`, no `todo!()`, no stubs, and no `unwrap()`/`expect()` on input-derived data in
  non-test code.

---

## Roadmap and remaining work

### Completed phases

| Phase | Scope | State |
|---|---|---|
| **P00** | Bootstrap, rebrand, workspace gates, CI | Complete |
| **P01** | Provider-agnostic model layer, auth, catalog, usage | Complete |
| **P02** | OpenCode-parity toolset and sandboxed process runner | Complete |
| **P03** | Config, agents, commands, instructions, permissions | Complete |
| **P04** | Sessions, storage, revert/fork, compaction | Complete |
| **P05** | Daemon supervisor contract, HTTP/SSE API, ACP, headless `resec run` | Complete |
| **P06** | TUI parity: first-paint budget, prompt-centric layout, tool cards, diffs, permission prompts, model/agent pickers, session list, themes, and the Agents View | Complete |
| **P07** | MCP manager and login, VCS/worktree integration, PTY sessions, formatters, and the plugin surface | Complete |
| **P08** | RLM core: Python REPL sidecar, persistent context variables, sub-agents as function calls, and the continual harness with `/refine` | Complete |

### What remains

| Phase | Remaining work |
|---|---|
| **P09** | Cognitive orchestrator, dynamic knowledge graph, and the budgeted context compiler. |
| **P10** | `Agent`/`Env`/`Episode`/`Trace` abstractions, agentic judging, proposer–solver self-play, and user simulation. |
| **P11** | Sentinel agent team (orchestrator plus coding, security-testing, devops, infrastructure, and documentation specialists) with an enforced security gate. |
| **P12** | Craft agent: evidence-backed study, clean-room rebuild, check, and refine loop. |
| **P13** | Binary porting pipeline: triage, ABI/import model, shim generation, relink/patch, and differential tests. |
| **P14** | Shader translation across GLSL/HLSL/WGSL/MSL/SPIR-V, rendered differential tests, and a spec-driven RDNA→SPIR-V path. |
| **P15** | Secure-coding pillar: find, prove, and fix vulnerabilities with evaluated results. |
| **P16** | Product-grade OS sandboxes and structural verifier isolation (reward-hack resistance). |
| **P17** | Benchmark tasksets, gold/no-op validation, parity diffs, hillclimbing, and the release pipeline. |

Phases P09–P17 are sequenced. The roadmap is deliberately honest: code that exists in the ported
chassis is not counted as complete until its phase verifier passes.

---

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this project by you, as defined in the Apache-2.0 license, shall be dual-licensed as above,
without any additional terms or conditions.
