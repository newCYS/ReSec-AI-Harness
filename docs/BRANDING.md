# ReSec AI Branding Specification (`P00-U03`)

## 1. Product Identity
- **Product Name:** `ReSec AI`
- **Lowercase / Banner Label:** `resec ai`
- **CLI Binary Name:** `resec`
- **Daemon Binary Name:** `resec-daemon`
- **TUI Replay Binary Name:** `resec-tui-replay`

## 2. Renamed Wire, Storage, and Environment Identifiers
Unlike the upstream TypeScript migration phase, ReSec AI has no legacy TypeScript daemon peer. All wire, filesystem, and environment identifiers use `resec` / `RESEC_*`:

| Surface | Upstream (`prime-agent`) | ReSec AI (`resec`) |
|---|---|---|
| State / session directory | `~/.prime/agent` | `~/.resec` |
| State dir env override | `PRIME_AGENT_CODING_AGENT_DIR` | `RESEC_CODING_AGENT_DIR` |
| Session dir env override | `PRIME_AGENT_SESSION_DIR` | `RESEC_SESSION_DIR` |
| Legacy session dir env | `PRIME_AGENT_CODING_AGENT_SESSION_DIR` | `RESEC_CODING_AGENT_SESSION_DIR` |
| Daemon socket env override | `PRIME_AGENT_DAEMON_SOCKET` | `RESEC_DAEMON_SOCKET` |
| Package dir env override | `PI_PACKAGE_DIR` | `RESEC_PACKAGE_DIR` |
| Offline mode env flag | `PI_OFFLINE` | `RESEC_OFFLINE` |
| Startup benchmark env flag | `PI_STARTUP_BENCHMARK` | `RESEC_STARTUP_BENCHMARK` |
| All other `PRIME_AGENT_*` vars | `PRIME_AGENT_*` | `RESEC_*` |
| ACP `_meta` namespace | `ai.primeintellect.prime-agent` | `ai.resec` |
| Kernel snapshot magic | `PRIME-AGENT-KERNEL-SNAPSHOT-V2` | `RESEC-KERNEL-SNAPSHOT-V2` |
| Runtime sidecar directory | `prime-agent-runtime` | `resec-runtime` |

## 3. Preserved Model-Facing Kernel API Names
To preserve compatibility with RLM prompts, trajectories, and kernel skills, the following Python REPL kernel API names **must not** be renamed:
- `rlm` (`rlm.spawn`, `rlm.find_models`, `rlm.collect`, `rlm.list_subagents`, `rlm.delete_subagent`, `rlm.create_session`, `rlm.progress_note`, `rlm.harness`)
- `agent_message` (`agent_message.send`)
- `agent_observe`
- `compact`
- `goal`
- `refine`
- `attach_image`

## 4. Grep Gate
Running `rg -i "prime[- ]?agent|prime intellect|pi-mono" crates/` must return zero unapproved matches across `crates/`.
