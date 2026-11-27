# SPDX-License-Identifier: MIT
# Adapted for ReSec AI from Prime Intellect's prime-agent-runtime (MIT License).
from __future__ import annotations

import copy
import json
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from .validation import (
    FAILURE_POLICIES, FOREACH_MAX_MAX, FOREACH_MAX_MIN, GUARD_OPS, LIFECYCLES,
    MAX_CHILDREN_CAP, MAX_GUARD_VALUE_DEPTH, MAX_NODES, MAX_PARALLEL_MAX,
    MAX_PARALLEL_MIN, MAX_RETRIES, MAX_STATES, MAX_TRANSITIONS_CAP,
    NODE_LIFECYCLE_DEFAULT, NODE_RETRIES_DEFAULT, PORT_TYPES,
    RUN_FAILURE_POLICY_DEFAULT, RUN_MAX_CHILDREN_DEFAULT, RUN_MAX_PARALLEL_DEFAULT,
    STATE_ENTRY_DEFAULT, STATE_MAX_ENTRIES_DEFAULT, SUBAGENT_NAME_MAX_LENGTH,
    TRANSITIONS_PER_STATE_DEFAULT, TRANSITION_ON_KINDS,
    _is_int, _is_nonempty_str, _is_number, _is_positive_int, _is_scalar,
    _suffixed_spawn_form, _valid_node_id, canonicalize_factory_spec,
    compile_factory_dag, topological_order, validate_factory_machine,
    validate_factory_spec,
)

# Executor: run a canonicalized machine through the RLM supervisor.
# ---------------------------------------------------------------------------

ANSWER_CAPTURE_CAP = 200
"""Local cap for captured-answer PREVIEWS: the ``answer_captured`` ledger
event and the status node's ``answer_preview`` stay compact (the host's
own roster previews cap at 160 characters, ``compactRlmText``).
"""

ANSWER_BINDING_CAP = 8192
"""Local cap for the settle-capture binding lane.

``rlm.collect`` carries the child's full final answer (``answer_text``,
host-bounded at 64 KiB): input binding and output capture work on that
text, not the roster preview — a fenced JSON output longer than the old
200-character preview cap was truncated before the executor ever saw it,
and the downstream bind failed with "no JSON object containing output"
although the child settled with exactly the fenced JSON (the M2 class).
The factory caps its own storage here so a run of many long answers
cannot balloon kernel memory; a bind failure names this cap when the
capture was cut at it. Full child transcripts stay in the child's own
session regardless.
"""

EVENT_WINDOW = 200
"""Number of trailing ledger events returned by ``status()``.

200 (not 50): a state-machine run's ledger grows fast — the pr-manager
happy path alone is ~43 events, and retries or rate-limit backoff would
otherwise push early evidence (a round-1 fix answer) out of the window a
parent or replay checker reads.
"""

POLL_TIMEOUT_MS = 2000
"""How long each control-loop ``rlm.collect`` waits for unsettled children."""

WATCH_TIMEOUT_CAP_SECONDS = 60.0
"""Upper bound on one ``factory.watch`` timeout (seconds), the agent-side
streaming monitor's ceiling. The host bridge caps its own lane lower
(``FACTORY_HOST_WATCH_TIMEOUT_MS``); this is the kernel-side bound."""

LAST_FIRED_WINDOW = 10
# The unscoped graph's terminal-history window: the newest terminal runs
# the all-runs reply carries (every live run reports regardless).
GRAPH_RUNS_WINDOW = 20
"""Trailing fired transitions the graph snapshot reports for edge marking."""

GRAPH_EVENTS_TAIL = 40
"""Trailing ledger events a compact (host-lane) graph snapshot carries."""

FACTORY_FRAME_CAP = 262_144
"""Serialized byte cap on one factory_activity reply frame. A graph for the
full 1024-state machine cap fits; a snapshot that cannot shrink under the
cap fails loudly instead of being silently truncated."""

ACTIVITY_ACTIONS = ("graph", "status", "watch", "run", "stop", "resume")
"""The host bridge's actions over one factory run, the ``factory_activity``
frame's action vocabulary (the kernel namespace is the same surface plus
``graph``/``watch`` for agents)."""

ACTIVITY_TIMEOUT_MS_CAP = int(WATCH_TIMEOUT_CAP_SECONDS * 1000)
"""Upper bound on one factory_activity frame's timeoutMs (the watch wait
bound on the wire); the host bridge pins its own lower bound."""

BACKOFF_MAX_ATTEMPTS = 5
"""Spawn admissions per node before a persistent rate limit fails the node."""

BACKOFF_BASE_SECONDS = 1.0
BACKOFF_CAP_SECONDS = 60.0
_RATE_LIMIT_MARKERS = (
    "rate limit",
    "rate-limit",
    "ratelimit",
    "429",
    "too many requests",
    "throttled",
    "quota",
    "usage limit",
)

_FENCED_JSON_RE = re.compile(r"```json\s*(.*?)\s*```", re.DOTALL)
TERMINAL_ENTRY_STATUSES = ("done", "error", "cancelled")


def _is_rate_limit_error(message: str) -> bool:
    """Heuristic: the host reports admission failures as error strings."""
    lowered = message.lower()
    return any(marker in lowered for marker in _RATE_LIMIT_MARKERS)


def _child_name(run_id: str, state_id: str, instance_index: int, attempt: int) -> str:
    """Unique, readable sibling name for one spawned instance (host caps names at 64).

    A long state id is truncated but always disambiguated with a digest of
    the full id: two states sharing a 20-character prefix would otherwise
    produce the same sibling name, and the second admission would fail the
    supervisor's unique-name requirement. The digest is 64-bit (16 hex
    characters), so even a pathological 1024-state run sharing one prefix
    has a negligible collision chance; the longest name stays under the
    host's 64-character cap.
    """
    if len(state_id) <= 20:
        token = state_id
    else:
        digest = hashlib.sha256(state_id.encode("utf-8")).hexdigest()[:16]
        token = f"{state_id[:20]}-{digest}"
    parts = ["sw", token, run_id[:6]]
    if instance_index >= 0:
        parts.append(f"i{instance_index}")
    if attempt > 1:
        parts.append(f"a{attempt}")
    return "-".join(parts)


def _run_prefix(run_id: str) -> str:
    """The run-scoped label prefix (the generated label's third part)."""
    return run_id[:6]


def _spawn_label(
    configured: str | None, run_id: str, state_id: str, instance_index: int, attempt: int
) -> str:
    """Sibling label for one spawned instance: the state's configured inline
    subagent ``name`` prefixed with the run id, else the generated label.

    Every machine child label is run-scoped: the supervisor's sibling
    names are per-parent-session, and a parent session outlives its runs,
    so a verbatim configured name would collide with a prior run's
    settled children (they stay registered for the run's life) or with a
    live agent of the same name -- the M1 unresolvable-pause class.
    The ``<run6>-`` prefix (the same run slug the generated label
    carries) keeps cross-run admissions unique; agents message the child
    by the label the run reports (the ``spawned`` event's ``name`` and
    the status node's instance rows), not by the configured name alone.

    The SAME disambiguation suffixes as the generated label -- ``i<n>``
    for later instances (re-entry, foreach fan-out), ``a<n>`` for retries
    -- keep every admission within a run unique: the supervisor rejects
    duplicate sibling names, and one state's settled children stay
    registered for the run's life, so a re-entering state
    (``max_entries`` > 1) would collide with its own earlier child on an
    unprefixed repeat.

    A suffixed label never exceeds the host's 64-character spawn-name cap:
    an overflowing base shrinks to a digest-suffixed token of the full
    name, exactly like the generated label's state-id token.
    """
    if configured is None:
        return _child_name(run_id, state_id, instance_index, attempt)
    suffix_parts = [f"i{instance_index}"] if instance_index > 0 else []
    if attempt > 1:
        suffix_parts.append(f"a{attempt}")
    suffix = "".join(f"-{part}" for part in suffix_parts)
    base = f"{_run_prefix(run_id)}-{configured}"
    if len(base) + len(suffix) > SUBAGENT_NAME_MAX_LENGTH:
        # The host caps spawn names at 64 characters, so a suffixed label
        # that would exceed it shrinks its base first -- and a bare
        # truncation could collide (two long configured names sharing the
        # truncated prefix), so the base keeps a digest of the full name
        # exactly like the generated label's state-id token: distinct
        # names stay distinct, and every admission fits the cap.
        digest = hashlib.sha256(base.encode("utf-8")).hexdigest()[:16]
        room = max(SUBAGENT_NAME_MAX_LENGTH - len(suffix) - len(digest) - 1, 0)
        base = f"{base[:room]}-{digest}"
    return base + suffix


def _parse_json_output(
    answer: str, output_name: str, *, truncated_at: int | None = None
) -> tuple[Any, str | None]:
    """Extract one named JSON output from an upstream answer.

    Prefers the fenced `````json`` block whose object contains the output
    name, scanning trailing blocks first (an answer with several fences,
    e.g. a verdict block followed by a summary block, binds from whichever
    block carries the port), then falls back to parsing the whole answer.
    Returns ``(value, None)`` or ``(None, error_sentence)``. A capture cut
    at the binding cap (``truncated_at``) names the size and the cap in the
    error, so a too-large fenced JSON reads as a size problem, not a
    missing output.
    """
    candidates: list[str] = list(reversed(_FENCED_JSON_RE.findall(answer)))
    candidates.append(answer.strip())
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, dict) and output_name in parsed:
            return parsed[output_name], None
    error = f"no JSON object containing output {output_name!r} in the upstream answer"
    if truncated_at is not None:
        error += (
            f"; the captured answer is truncated at {truncated_at} characters"
            " - keep the fenced JSON block compact"
        )
    return None, error


def _render_prompt(template: str, values: dict[str, str]) -> str:
    """Render bound input values into a prompt template.

    Each ``{input_name}`` placeholder is replaced in a single pass (a value
    that itself looks like a placeholder is never re-substituted). Inputs
    without a placeholder are appended in a trailing ``## Inputs`` section,
    so no bound value is dropped.
    """
    if not values:
        return template
    pattern = re.compile("|".join(re.escape("{" + name + "}") for name in values))
    used: set[str] = set()

    def _substitute(match: "re.Match[str]") -> str:
        name = match.group(0)[1:-1]
        used.add(name)
        return values[name]

    rendered = pattern.sub(_substitute, template)
    unplaced = [(name, value) for name, value in values.items() if name not in used]
    if unplaced:
        rendered += "\n\n## Inputs\n" + "".join(f"- {name}: {value}\n" for name, value in unplaced)
    return rendered


def _json_equal(actual: Any, expected: Any) -> bool:
    """JSON-strict equality for eq/ne guards: a boolean never equals a
    number (true != 1, false != 0), numbers compare numerically (1 == 1.0),
    and everything else compares within its own type."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return isinstance(actual, bool) and isinstance(expected, bool) and actual is expected
    if actual is None or expected is None:
        return actual is None and expected is None
    if _is_number(actual) and _is_number(expected):
        # Exact: Python compares int/int, int/float, and float/float
        # mathematically (no lossy float conversion), so distinct large
        # JSON integers never compare equal (9007199254740993 != 9007199254740992).
        return actual == expected
    if isinstance(actual, str) and isinstance(expected, str):
        return actual == expected
    return False


def _guard_passes(when: dict[str, Any], outputs: dict[str, Any]) -> bool:
    """Evaluate one transition guard over a settle's captured outputs.

    A missing or unparseable port fails every op except ``exists`` (which is
    explicitly false then); ``ne`` needs a found value to compare against.
    ``eq``/``ne`` compare JSON-strictly (bools never equal numbers); an
    empty ``contains`` needle is defensively false.
    """
    port = when.get("output")
    value: Any = None
    found = False
    path = when.get("path")
    if path:
        current = outputs.get(port)
        if isinstance(current, dict):
            found = True
            for part in path.split("."):
                if isinstance(current, dict) and part in current:
                    current = current[part]
                else:
                    found = False
                    break
            value = current
    elif port in outputs:
        found = True
        value = outputs[port]
    op = when.get("op")
    if op == "exists":
        return found
    if not found:
        return False
    if op == "eq":
        return _json_equal(value, when.get("value"))
    if op == "ne":
        return not _json_equal(value, when.get("value"))
    if op in ("gt", "gte", "lt", "lte"):
        bound = when.get("value")
        if not _is_number(value) or not _is_number(bound):
            return False
        if op == "gt":
            return value > bound
        if op == "gte":
            return value >= bound
        if op == "lt":
            return value < bound
        return value <= bound
    if op == "contains":
        needle = when.get("value")
        if not isinstance(needle, list) or not needle:
            return False
        if isinstance(value, list):
            return all(item in value for item in needle)
        if isinstance(value, str):
            return all(isinstance(item, str) and item in value for item in needle)
        return False
    return False


def _validate_spawn_settings(model: Any, thinking: Any) -> str | None:
    for key, value in (("model", model), ("thinking", thinking)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            return f"subagent {key} must be a non-empty string when provided"
    return None


@dataclass
class _NodeInstance:
    """One spawned child of one state entry (a foreach entry has one per item)."""

    index: int  # per-state running counter; unique within the state
    prompt: str  # fully rendered; re-spawns reuse it verbatim
    status: str = "pending"  # pending | running | done | error | cancelled
    attempt: int = 0  # spawn admissions tried for this instance; a rate-limit
    # deferral counts here too, and ``retries`` compares against this same
    # counter, so one transient 429 admission consumes one declared retry.
    rate_limit_streak: int = 0  # consecutive rate-limited admissions in the
    # control loop's backoff path; a successful spawn resets it, and
    # BACKOFF_MAX_ATTEMPTS in a row fails the node. An admission-phase
    # deferral (run()/resume(), allow_backoff=False) consumes an attempt
    # but never counts toward the backoff episode.
    child_id: str | None = None
    spawned_at: float | None = None
    duration_ms: int | None = None
    answer: str | None = None  # the binding lane's captured answer (ANSWER_BINDING_CAP)
    provisional: bool = False  # the answer came from a child EXIT, not a
    # settle: the state reads needs-verify instead of silently counting the
    # exit's last assistant text as delivered work (the M4 class).
    error: str | None = None
    tool_uses: int = 0


@dataclass
class _StateEntry:
    """One entry (activation) of a state; re-entry creates a fresh entry.

    An entry settles when all of its instances settle done; the settle
    captures the state's declared outputs, and
    the control loop then evaluates the outgoing transitions once
    (``consumed`` marks that evaluation done).
    """

    index: int  # per-state entry index, 0-based
    status: str = "pending"  # pending | running | done | error | cancelled
    instances: list[_NodeInstance] = field(default_factory=list)
    error: str | None = None
    answer: str | None = None  # joined captured answers of this entry
    outputs: dict[str, Any] | None = None  # captured settle outputs (port name -> value)
    output_errors: dict[str, str] | None = None  # ports whose json capture failed
    is_settle: bool = False  # True once the entry settled (done or error)
    consumed: bool = False  # True once the settle's transitions were evaluated
    needs_verify: bool = False  # a child exit carried a provisional answer
    # (the M4 oversight mark): the entry failed, but the child's last
    # assistant text is preserved as a provisional answer and the run
    # surfaces the state in status()["needs_verify"].


@dataclass
class _StateRun:
    """Executor-side state for one machine state of one run."""

    state_id: str
    spec: dict[str, Any]  # canonical state spec
    position: int  # stable list position for deterministic ordering
    prompt_template: str | None = None
    name: str | None = None  # configured inline subagent name; labels children
    model: str | None = None
    thinking: str | None = None
    max_entries: int = STATE_MAX_ENTRIES_DEFAULT
    entries_used: int = 0
    entries: list[_StateEntry] = field(default_factory=list)
    instance_counter: int = 0
    error: str | None = None
    cancelled: bool = False  # set by stop()/fail_fast for never-entered states

    @property
    def lifecycle(self) -> str:
        return self.spec.get("lifecycle", NODE_LIFECYCLE_DEFAULT)

    @property
    def status(self) -> str:
        if self.entries:
            return self.entries[-1].status
        return "cancelled" if self.cancelled else "pending"

    def latest_settle(self) -> _StateEntry | None:
        for entry in reversed(self.entries):
            if entry.is_settle:
                return entry
        return None


@dataclass
class FactoryRun:
    """Executor-side state for one run. Kernel memory only: it does not
    survive a kernel restart; the children (supervisor-owned) keep running."""

    run_id: str
    spec_id: str
    name: str | None
    # The canonicalized machine this run executes: a stored entry's spec or
    # a library machine's template, kept read-only. The graph snapshot's
    # static structure (states, transitions, run block) reads it, so
    # agents and the TUI see the machine the run validated, and
    # export_machine serializes the exact machine a run is running
    # (byte-pretty, stable formatting).
    machine: "dict[str, Any]" = field(default_factory=dict)
    state: str = "running"  # running | stopping | paused | done | failed | stopped
    started_at: float = 0.0
    max_parallel: int = RUN_MAX_PARALLEL_DEFAULT
    max_transitions: int = MAX_TRANSITIONS_CAP
    max_children: int = RUN_MAX_CHILDREN_DEFAULT
    max_transitions_reported: bool = False
    max_children_reported: bool = False
    run_budget_ms: int | None = None
    budget_reported: bool = False
    pause_reason: str | None = None
    # The last entry-failure reason (admission or binding): a paused run's
    # status payload carries it with a one-line remedy (the M6 class), so
    # an operator reads WHAT failed from status() instead of archaeology.
    last_error: str | None = None
    states: dict[str, _StateRun] = field(default_factory=dict)
    order: list[str] = field(default_factory=list)
    transitions_from: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    pending_evaluations: list[tuple[str, int, int]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    milestones: set[str] = field(default_factory=set)
    spawn_count: int = 0
    settle_count: int = 0
    transitions_fired: int = 0
    tool_use_total: int = 0
    task: "Any | None" = None
    # The control loop's generation: resume() bumps it so a pause-path task
    # that is still winding down (an in-flight milestone await) can never
    # continue as a second concurrent control loop. The task captures its
    # generation at start and re-checks it after every await.
    loop_generation: int = 0
    # Rate-limit backoff deadline (seconds on the injected clock): admission
    # defers instead of sleeping inside the loop, so the loop can keep
    # collecting children while admission waits out the deadline.
    admission_backoff_until: float | None = None
    # Join-transition bookkeeping: the last-fired (source id, settle index)
    # signature per join (keyed by the transition object), so a join whose
    # sources settle in one collect batch fires once, not once per source
    # settle, and re-fires only when a source settles again.
    join_fired: dict[tuple[int, str], frozenset[tuple[str, int]]] = field(default_factory=dict)
    # Watch bookkeeping: bumped on every ledger event (every observable
    # mutation emits one), and every registered watch future resolves with
    # the new revision. ``factory.watch`` compares signatures, so a bump
    # that leaves the run's state/instance shape unchanged just re-arms.
    revision: int = 0
    watchers: list = field(default_factory=list)


