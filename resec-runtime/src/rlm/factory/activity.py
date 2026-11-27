# SPDX-License-Identifier: MIT
# Adapted for ReSec AI from Prime Intellect's prime-agent-runtime (MIT License).
from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from .validation import _is_int
from .runtime_helpers import (
    ACTIVITY_ACTIONS, ACTIVITY_TIMEOUT_MS_CAP, FACTORY_FRAME_CAP,
    GRAPH_EVENTS_TAIL, GRAPH_RUNS_WINDOW, WATCH_TIMEOUT_CAP_SECONDS,
)

def _executor_cls():
    from .executor import FactoryExecutor
    return FactoryExecutor

FACTORY_DISABLED_MESSAGE = "the factory is disabled; run /factory on to enable it"

_SETTINGS_FILE_NAME = "settings.json"


def factory_enabled() -> bool:
    """Read the ``factory.enabled`` opt-in setting (default off).

    The factory is opt-in: it ships disabled, and the user turns it on with
    ``/factory on`` (the persisted setting is ``factory.enabled`` in the
    agent dir's ``settings.json`` -- the same nested-camelCase document the
    daemon and TUI settings surface write, e.g. ``{"factory": {"enabled":
    true}}`` beside ``compaction``/``agentTraces``). The read mirrors the
    lenient settings loading on the Rust side: a missing file or key, a
    wrong-typed value, or a corrupt document all read as unset, and unset
    means disabled -- the opt-in default is fail-closed, so an unreadable
    settings file refuses the factory instead of silently enabling it.
    """
    # One home for the agent-dir resolution (harness.py owns it); imported
    # lazily because harness imports this module at its own top.
    from ..harness import _agent_dir

    path = _agent_dir() / _SETTINGS_FILE_NAME
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return False
    if not isinstance(document, dict):
        return False
    factory = document.get("factory")
    if not isinstance(factory, dict):
        return False
    return factory.get("enabled") is True


def require_factory_enabled() -> None:
    """Refuse with one clean error while the factory is disabled.

    Every gated surface funnels through here -- the ``rlm.factory``
    namespace calls (``run``/``status``/``stop``/``resume``, and the later
    ``graph``/``watch``) and the factory harness writes -- so the refusal is
    one message at every seam. ``help()`` is deliberately exempt: the
    authoring reference must stay readable before opting in.
    """
    if not factory_enabled():
        raise ValueError(FACTORY_DISABLED_MESSAGE)


_DEFAULT_EXECUTOR: Any = None


def default_factory_executor() -> Any:
    """The process-wide executor behind the ``rlm.factory`` namespace."""
    global _DEFAULT_EXECUTOR
    pkg = sys.modules.get("rlm.factory")
    if pkg is not None and pkg.__dict__.get("_DEFAULT_EXECUTOR") is not None:
        return pkg.__dict__["_DEFAULT_EXECUTOR"]
    if _DEFAULT_EXECUTOR is None:
        _DEFAULT_EXECUTOR = _executor_cls()()
        if pkg is not None:
            pkg.__dict__["_DEFAULT_EXECUTOR"] = _DEFAULT_EXECUTOR
    return _DEFAULT_EXECUTOR


from .library import MachineResolutionError, resolve_machine


async def run_factory(spec_id: str, *, name: str | None = None) -> dict[str, Any]:
    """Validate a factory spec and start a nonblocking run of it.

    The argument names a stored factory entry (a runtime instance) first;
    when no entry carries that id, it resolves a machine from the library
    (repo directory first, user second) and runs the template directly:
    ``await rlm.factory.run("review-sweep")`` starts the library machine
    without creating a harness entry. Harness entries remain runtime
    instances; machines are templates.
    """
    require_factory_enabled()
    executor = default_factory_executor()
    harness = executor._resolve_harness()
    if harness.get("factory", spec_id) is None:
        try:
            machine, path = resolve_machine(spec_id)
        except MachineResolutionError as error:
            if error.broken:
                raise ValueError(
                    f"the library machine {spec_id!r} exists but is broken ({error})"
                ) from None
            raise ValueError(
                f"unknown factory spec {spec_id!r}: no stored factory entry and "
                f"no library machine with that name ({error})"
            ) from None
        except ValueError as error:
            # An id that is not a legal machine name (spaces, capitals) can
            # never resolve from the library either; the unknown-spec frame
            # must not lose the lookup to the name-rule sentence. Only the
            # name-rule error can arrive here: every library-file failure
            # (unreadable, non-UTF-8, unparseable, spec-invalid) is a
            # MachineResolutionError in the first except arm.
            raise ValueError(
                f"unknown factory spec {spec_id!r}: no stored factory entry, and "
                f"the id is not a valid machine name either ({error})"
            ) from None
        return await executor.run_machine(machine, machine_path=path, name=name)
    return await executor.run(spec_id, name=name)


async def status_factory(run_id: str) -> dict[str, Any]:
    """Return state states, the event window, elapsed time, and usage."""
    require_factory_enabled()
    return await default_factory_executor().status(run_id)


async def stop_factory(run_id: str) -> dict[str, Any]:
    """Cancel every running child of the run and mark it stopped."""
    require_factory_enabled()
    return await default_factory_executor().stop(run_id)


async def resume_factory(run_id: str) -> dict[str, Any]:
    """Resume a paused run (escalate, budget, or max_transitions pause)."""
    require_factory_enabled()
    return await default_factory_executor().resume(run_id)


def graph_factory(ref: str | None = None, *, compact: bool = False) -> dict[str, Any]:
    """Return one machine's structure fused with live state (see
    ``FactoryExecutor.graph``): a live run id, a stored spec id, or no ref
    for every live run."""
    require_factory_enabled()
    return default_factory_executor().graph(ref, compact=compact)


async def watch_factory(
    run_id: str, timeout: float = 0.0, *, compact: bool = False
) -> dict[str, Any]:
    """Block until the run's state/instance shape changes or the bounded
    timeout elapses, then return the same fused snapshot ``graph()``
    returns plus ``changed``."""
    require_factory_enabled()
    return await default_factory_executor().watch(run_id, timeout, compact=compact)


def _machine_structure(
    machine: dict[str, Any],
    resolved: "dict[str, tuple[str | None, str | None]] | None" = None,
) -> dict[str, Any]:
    """One canonical machine's static graph structure: the run block, every
    state's declared shape (id, entry, lifecycle, caps, spawn settings), the
    transitions with their guards, and the declared state order. Live runs
    pass their resolved spawn settings (``resolved``); spec graphs pass none
    and surface the inline-declared ones only. The diagram layers read the
    declared order, and edge identity pairs ``from`` (a state id, or a join's
    id list) with ``to``.
    """
    run_block = machine.get("run") if isinstance(machine.get("run"), dict) else {}
    run_out: dict[str, Any] = {
        "max_parallel": run_block.get("max_parallel", RUN_MAX_PARALLEL_DEFAULT),
        "max_transitions": run_block.get("max_transitions", MAX_TRANSITIONS_CAP),
        "failure_policy": run_block.get("failure_policy", RUN_FAILURE_POLICY_DEFAULT),
        "max_children": run_block.get("max_children", RUN_MAX_CHILDREN_DEFAULT),
    }
    if "budget_ms" in run_block:
        run_out["budget_ms"] = run_block["budget_ms"]
    states_out: list[dict[str, Any]] = []
    for state in machine["states"]:
        row: dict[str, Any] = {
            "id": state["id"],
            "entry": bool(state.get("entry", STATE_ENTRY_DEFAULT)),
            "lifecycle": state.get("lifecycle", NODE_LIFECYCLE_DEFAULT),
            "max_entries": state.get("max_entries", STATE_MAX_ENTRIES_DEFAULT),
            "retries": state.get("retries", NODE_RETRIES_DEFAULT),
        }
        model, thinking = (resolved or {}).get(state["id"], (None, None))
        subagent = state.get("subagent")
        if isinstance(subagent, dict):
            # A resolved live run carries the executor's spawn settings for
            # both subagent forms; a spec graph surfaces the inline-declared
            # ones only (a reference form's settings resolve at run time).
            if model is None and subagent.get("model") is not None:
                model = subagent["model"]
            if thinking is None and subagent.get("thinking") is not None:
                thinking = subagent["thinking"]
            if subagent.get("name"):
                row["subagent"] = subagent["name"]
        else:
            row["subagent"] = subagent
        if model is not None:
            row["model"] = model
        if thinking is not None:
            row["thinking"] = thinking
        states_out.append(row)
    transitions_out: list[dict[str, Any]] = []
    for transition in machine.get("transitions") or []:
        # The snapshot owns its mutable rows: a join's ``from`` list is
        # deep-copied like ``when`` so a consumer mutating the snapshot
        # (appending an unknown source) can never corrupt the active run's
        # machine — a corrupted join would wait for a state that never
        # settles and the transition would never fire.
        row_transition: dict[str, Any] = {
            "from": copy.deepcopy(transition["from"]),
            "to": transition["to"],
            "on": transition.get("on", TRANSITION_ON_KINDS[0]),
        }
        if "when" in transition:
            row_transition["when"] = copy.deepcopy(transition["when"])
        transitions_out.append(row_transition)
    return {
        "run": run_out,
        "states": states_out,
        "transitions": transitions_out,
        "order": [state["id"] for state in machine["states"]],
    }


def _wire_keys(key: str) -> str:
    """snake_case -> the wire's camelCase (``run_id`` -> ``runId``)."""
    head, *rest = key.split("_")
    return head + "".join(part.capitalize() for part in rest)


def _wire_payload(value: Any) -> Any:
    """The activity lane's wire conversion: the ``factory_activity``
    protocol is camelCase end to end (the request frame's ``runId``/
    ``specId``/``timeoutMs``), so the reply's result payload re-keys its
    own snake_case rows to the same wire spelling. Only dict KEYS convert
    (values ride verbatim: state ids, milestone text). A guard dict
    (``output`` + ``op`` — the validated guard signature) rides the wire
    VERBATIM: its structure keys are single words already, and its
    comparison ``value`` mirrors the executor's declared condition
    exactly, so re-keying it would display a condition that no longer
    matches the machine. The in-kernel conversation API
    (``rlm.factory.graph()`` and friends) stays snake_case.
    """
    if isinstance(value, dict):
        if "output" in value and "op" in value:
            return copy.deepcopy(value)
        return {_wire_keys(key): _wire_payload(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_wire_payload(item) for item in value]
    return value


def schedule_activity(request: dict[str, Any]) -> None:
    """Schedule one out-of-band ``factory_activity`` request on the running
    loop. The kernel's reader thread calls this (the frame bypasses the
    cell FIFO like ``bash_activity``); the activity runs as a loop task so
    a busy cell never delays the host bridge, and the reply frame lands
    when the activity settles."""
    import asyncio

    asyncio.get_running_loop().create_task(_run_activity(request))


async def _run_activity(request: dict[str, Any]) -> None:
    """Run one factory_activity request to completion and emit its reply."""
    from ..repl import _send

    rid = request["id"]
    try:
        result = await default_factory_executor().activity(request)
    except Exception as exc:  # noqa: BLE001 - the reply lane must never hang
        # An internal executor error still answers: a dropped reply would
        # leave the host waiter on its timeout instead of the reason. The
        # error frame rides the same wire cap as the success frame — a
        # multi-megabyte reason (an unknown id carrying a huge value) must
        # never exceed the transport bound; the cap's fallback replaces it
        # with the loud wire-cap message when it cannot fit.
        frame: dict[str, Any] = {"event": "done", "id": rid, "status": "error", "reason": str(exc)}
        _cap_factory_frame(frame)
        _send(frame)
        return
    frame: dict[str, Any] = {"event": "done", "id": rid, "status": "ok", "result": result}
    _cap_factory_frame(frame)
    _send(frame)


_WIRE_LIVE_RUN_STATES = ("running", "stopping", "paused")


def _wire_run_row_is_live(row: Any) -> bool:
    """Whether a wire run row is LIVE in the dock/page sense — the same
    rule the TUI's ``is_live`` reads and the unscoped list builds (a live
    state, or children still in flight): the wire cap's eviction must
    never silently drop a row the dock counts and the ``/factory off``
    guard trusts (every live run reports — the live-exactness contract)."""
    if not isinstance(row, dict):
        return False
    if row.get("state") in _WIRE_LIVE_RUN_STATES:
        return True
    usage = row.get("usage")
    return isinstance(usage, dict) and usage.get("running", 0) > 0


def _shed_runs_frame(runs: list[Any]) -> bool:
    """One shed step for an all-runs reply under the wire cap, newest data
    kept longest: a run row's event tail trims from its oldest end first
    (the by-ref reply's own trim rule, applied per row, oldest row first),
    then the oldest DROPPABLE row drops — a live row never silently drops
    (the count and panels read it; the honest answer for a frame only
    live rows cannot fit is the loud failure). At least one row always
    stays, so a reply never claims a registry it did not read. Returns
    whether one step shed; ``False`` means only unsheddable rows remain."""
    for row in runs:
        if not isinstance(row, dict):
            continue
        tail = row.get("events")
        if isinstance(tail, list) and len(tail) > 1:
            tail.pop(0)
            return True
    if len(runs) > 1:
        for index, row in enumerate(runs):
            if not _wire_run_row_is_live(row):
                runs.pop(index)
                return True
    return False


def _cap_factory_frame(frame: dict[str, Any]) -> None:
    """Keep one reply under the ``FACTORY_FRAME_CAP`` wire cap. Compacted
    snapshots already shed answer payloads, so the events tail trims from
    the oldest end first; an all-runs reply sheds the same way — each
    row's event tail floors before any whole row drops, and the drop
    takes the oldest DROPPABLE row (a live row never silently drops: the
    dock's count, the page's panels, and the ``/factory off`` guard read
    this list, and every live run reports). A frame that still cannot fit
    fails loudly (a graph must never truncate silently)."""
    while len(json.dumps(frame)) > FACTORY_FRAME_CAP:
        result = frame.get("result")
        events = result.get("events") if isinstance(result, dict) else None
        if isinstance(events, list) and len(events) > 1:
            events.pop(0)
            continue
        runs = result.get("runs") if isinstance(result, dict) else None
        if isinstance(runs, list) and _shed_runs_frame(runs):
            continue
        frame.pop("result", None)
        frame["status"] = "error"
        frame["reason"] = "factory activity reply exceeds the wire cap"
        return
    # A non-finite float anywhere in the frame would serialize as the
    # non-JSON tokens NaN/Infinity and break every strict consumer of
    # the reply (the host bridge's parser included) — validation blocks
    # them at the machine's source; this belt fails loudly if one ever
    # slips through, instead of emitting the token.
    try:
        json.dumps(frame, allow_nan=False)
    except ValueError:
        frame.pop("result", None)
        frame["status"] = "error"
        frame["reason"] = "factory activity reply contains non-finite values"


# ---------------------------------------------------------------------------
# Machine library: MACHINE.md files (import, export, share).
#
# A MACHINE.md is the shareable unit of the machine library, mirroring the
# SKILL.md/skills conventions: YAML frontmatter (name, description, version,
# author) followed by one fenced ``machine-spec`` block whose payload is a
# JSON factory spec in the exact schema ``validate_factory_spec`` accepts
# (machine form, or dag sugar that compiles to one) -- no new spec parser.
# The library resolves from two levels, repo first, user second:
#
# - repo: the bundled machines shipped INSIDE the runtime package
#   (``src/rlm/machines/<name>/MACHINE.md``, wheel package data, so every
#   installed kernel sees the same seeds a checkout does);
#   ``RESEC_MACHINES_DIR`` redirects the level at a team directory.
# - user: ``<agent dir>/machines/<name>/MACHINE.md`` (personal machines).
#
# ``import_machine`` is the library's gate: it parses the file, passes the
# spec through the SAME write-time validator as every factory write (an
# invalid spec never persists, with exact user-correctable errors), then
# writes the file verbatim into the user library so its documentation
# travels with the spec. ``export_machine`` serializes a library machine, a
# stored factory entry's spec, or a run's canonical machine back to
# MACHINE.md (byte-pretty, stable formatting for diffs). Harness entries
# remain runtime instances; machines in the library are templates, so
# ``run_factory`` falls back to the library when its argument names no
# stored entry: ``await rlm.factory.run("review-sweep")``.
# ---------------------------------------------------------------------------

