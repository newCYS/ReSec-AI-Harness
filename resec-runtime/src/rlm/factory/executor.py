# SPDX-License-Identifier: MIT
# Adapted for ReSec AI from Prime Intellect's prime-agent-runtime (MIT License).
from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Callable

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
from .runtime_helpers import (
    ACTIVITY_ACTIONS, ACTIVITY_TIMEOUT_MS_CAP, ANSWER_BINDING_CAP, ANSWER_CAPTURE_CAP,
    BACKOFF_BASE_SECONDS, BACKOFF_CAP_SECONDS, BACKOFF_MAX_ATTEMPTS, EVENT_WINDOW,
    FACTORY_FRAME_CAP, GRAPH_EVENTS_TAIL, GRAPH_RUNS_WINDOW, LAST_FIRED_WINDOW,
    POLL_TIMEOUT_MS, TERMINAL_ENTRY_STATUSES, WATCH_TIMEOUT_CAP_SECONDS,
    FactoryRun, _FENCED_JSON_RE, _NodeInstance, _RATE_LIMIT_MARKERS,
    _StateEntry, _StateRun, _child_name, _guard_passes, _is_rate_limit_error,
    _json_equal, _parse_json_output, _render_prompt, _run_prefix,
    _spawn_label, _validate_spawn_settings,
)
from .executor_core import _FactoryControlMixin
from .activity import _wire_payload, require_factory_enabled
from .library import MachineFile


class FactoryExecutor(_FactoryControlMixin):
    """Runs canonicalized state-machine factories through the existing RLM supervisor.

    Ownership split: the supervisor owns the children (admission via
    ``rlm.spawn``, settlement via ``rlm.collect``, cancellation via
    ``rlm.delete_subagent``); this executor owns the run state in kernel
    memory. Every host call resolves through the module-level ``rlm``
    functions and ``host_request`` at call time, so tests can patch
    ``rlm.host_request``. ``now`` (default ``time.monotonic``) and ``sleep``
    (default ``asyncio.sleep``) are injectable: budgets measure admission
    to settlement and rate-limit backoff is testable with fake sleeps.

    Machine semantics: admission enters every entry state; each settle is
    queued and its outgoing transitions evaluated once -- every guard that
    passes fires (fan-out is legal), a fire enters the target unless it is
    out of ``max_entries`` (recorded as ``transition_blocked``), and a
    self-loop or back-edge re-enters its target with freshly re-bound
    inputs. A run completes at quiescence: no state entry in flight
    (pending/running/waiting) and no unevaluated settle.

    Runs do not survive a kernel restart (the registry lives in kernel
    memory); children are supervisor-owned and keep running, so
    ``rlm.list_subagents`` can still see and stop them after a restart.
    """

    def __init__(
        self,
        *,
        now: "Callable[[], float] | None" = None,
        sleep: "Callable[[float], Any] | None" = None,
        harness: Any = None,
    ) -> None:
        import asyncio

        self._now_fn: Callable[[], float] = now or time.monotonic
        self._sleep_fn: Callable[[float], Any] = sleep or asyncio.sleep
        self._harness = harness
        self._runs: dict[str, FactoryRun] = {}

    # -- public API ---------------------------------------------------------

    async def run(self, spec_id: str, *, name: str | None = None) -> dict[str, Any]:
        """Validate a stored factory spec and start a run of it.

        The dry run happens in two halves. Write time (``create_factory``)
        validated the machine; here ``run`` re-validates and canonicalizes
        it (dag sugar compiles to machine form), then resolves every state's
        subagent reference, reporting ALL failures in one ``ValueError`` and
        starting nothing on any failure. The resolved state count and
        ``max_parallel`` are reported in the result; actual admission limits
        (concurrency, tree depth, provider rate limits) are enforced at
        spawn time through the backoff path. Admission enters every entry
        state up to ``max_parallel``, records handles, and returns; a
        background asyncio task continues the run, so the calling model turn
        ends immediately (nonblocking).
        """
        harness = self._resolve_harness()
        entry = harness.get("factory", spec_id)
        if entry is None:
            raise ValueError(f"unknown factory spec {spec_id!r}")
        arguments = entry.arguments if isinstance(entry.arguments, dict) else {}
        spec = arguments.get("machine")
        if spec is None:
            spec = arguments.get("dag")
        canonical = canonicalize_factory_spec(spec)
        resolved, reference_errors = self._resolve_subagents(harness, canonical)
        if reference_errors:
            raise ValueError("; ".join(reference_errors))
        run = self._create_run(entry.id, canonical, resolved, name=name)
        return await self._launch_run(run)

    async def run_machine(
        self, machine: MachineFile, *, machine_path: Path | None = None, name: str | None = None
    ) -> dict[str, Any]:
        """Validate a library machine and start a run of it.

        Harness entries remain runtime instances; machines in the library
        are templates, so a library run never creates one. The machine's
        spec goes through the same validation and canonicalization as a
        stored entry's (``canonicalize_factory_spec``), the run records the
        machine's name as its spec id, and the result reports the machine
        fields so a caller can trace the run back to the library file.
        """
        canonical = canonicalize_factory_spec(machine.spec)
        harness = self._resolve_harness()
        resolved, reference_errors = self._resolve_subagents(harness, canonical)
        if reference_errors:
            raise ValueError("; ".join(reference_errors))
        run = self._create_run(machine.name, canonical, resolved, name=name)
        result = await self._launch_run(run)
        result["machine"] = machine.name
        if machine_path is not None:
            result["machine_path"] = str(machine_path)
        return result

    async def _launch_run(self, run: FactoryRun) -> dict[str, Any]:
        """Register a run, enter its entry states, and start the control loop.

        Shared by ``run`` (stored entries) and ``run_machine`` (library
        machines): both validate first, so this never sees an invalid
        spec. Nonblocking: admission enters every entry state up to
        ``max_parallel`` and returns; a background task continues the run.
        """
        self._runs[run.run_id] = run
        self._event(
            run, "run_started", detail=f"{len(run.states)} states, max_parallel {run.max_parallel}"
        )
        for state_id in run.order:
            state = run.states[state_id]
            if state.spec.get("entry"):
                self._enter_state(run, state, from_state=None)
        started = await self._spawn_ready(run, generation=run.loop_generation, allow_backoff=False)
        if self._run_complete(run):
            await self._finalize(run)
        elif run.state == "running":
            # A budget pause during the initial admission leaves the run
            # paused with no loop: resuming is the operator's decision.
            self._start_loop(run)
        return {
            "run_id": run.run_id,
            "spec_id": run.spec_id,
            "name": run.name,
            "nodes": len(run.states),
            "max_parallel": run.max_parallel,
            "started": started,
            "pending": self._pending_state_ids(run),
        }

    async def status(self, run_id: str) -> dict[str, Any]:
        """State states, the trailing event window, elapsed time, and usage.

        Each call marks the events the parent has not seen yet
        (``recorded``/``arrived``) ``delivered``; ``shown`` events keep their
        stage because their notice already reached the parent conversation,
        so the stage taxonomy stays observable. The returned window is the
        last ``EVENT_WINDOW`` events.
        Raises ``ValueError`` for an unknown run id.
        """
        run = self._require_run(run_id)
        nodes = [self._state_report(run.states[state_id]) for state_id in run.order]
        for event in run.events:
            if event["stage"] in ("recorded", "arrived"):
                event["stage"] = "delivered"
        payload: dict[str, Any] = {
            "run_id": run.run_id,
            "spec_id": run.spec_id,
            "name": run.name,
            "state": run.state,
            "nodes": nodes,
            "events": [dict(event) for event in run.events[-EVENT_WINDOW:]],
            "elapsed_ms": int((self._now_fn() - run.started_at) * 1000),
            "usage": self._usage_report(run),
        }
        # The M4 oversight signal: every state whose latest terminal entry
        # carried a provisional answer (a child exit) needs verification —
        # root-visible without ledger archaeology.
        needs_verify = [
            state_id
            for state_id in run.order
            if any(entry.needs_verify for entry in run.states[state_id].entries)
        ]
        if needs_verify:
            payload["needs_verify"] = needs_verify
        # A paused run carries the LAST failed admission/bind error and a
        # one-line remedy (the M6 class), so the operator reads WHAT failed
        # and what to do next from status() alone.
        if run.state == "paused":
            payload["pause_reason"] = run.pause_reason
            if run.last_error is not None:
                payload["last_error"] = run.last_error
                payload["remedy"] = (
                    f"resume with await rlm.factory.resume('{run.run_id}') to continue the "
                    "remaining states; the failed state stays error - fix its subagent and "
                    "start a fresh run to redo it"
                )
        return payload

    async def stop(self, run_id: str) -> dict[str, Any]:
        """Cancel every running child of the run and mark it stopped.

        Sets the transitional ``stopping`` state before the first await so
        the control loop cannot admit new children or finalize the run while
        the cancellations are in flight. Idempotent: a second stop returns
        the same result without another ledger event.
        """
        run = self._require_run(run_id)
        # The transitional "stopping" state is guarded as well: two
        # concurrent stop() calls would otherwise both pass a bare
        # "stopped" check, both enter the cancellation pass, and issue
        # duplicate delete_subagent requests plus a second run_stopped
        # ledger event.
        if run.state in ("stopping", "stopped"):
            return {"run_id": run.run_id, "state": run.state, "cancelled": []}
        run.state = "stopping"
        self._touch(run)
        stopped = await self._halt_nonterminal(run, "run stopped")
        run.state = "stopped"
        self._event(run, "run_stopped", detail=f"stopped; {len(stopped)} state(s) cancelled")
        return {"run_id": run.run_id, "state": "stopped", "cancelled": stopped}

    async def resume(self, run_id: str) -> dict[str, Any]:
        """Resume a paused run (escalate, budget, or max_transitions pause).

        A budget or max_transitions pause is reported once per run:
        resuming after it is an explicit operator decision and no further
        budget pauses fire. Raises ``ValueError`` when the run is not paused.
        """
        run = self._require_run(run_id)
        if run.state != "paused":
            raise ValueError(f"factory run {run_id!r} is {run.state!r}, not paused")
        # Bump the loop generation FIRST: the pause-path control-loop task
        # may still be winding down (an in-flight milestone await). Its
        # state re-checks would otherwise see "running" again and continue
        # as a SECOND loop, admitting and settling the same instances
        # alongside the loop started below.
        run.loop_generation += 1
        run.state = "running"
        run.pause_reason = None
        self._touch(run)
        self._event(run, "resumed", detail="resumed by caller")
        # Evaluate settles first: paused runs may still carry transitions to
        # fire (escalate) before anything can be admitted.
        await self._evaluate_settles(run)
        # allow_backoff=False: like run(), resume() must never sleep inside
        # the calling model turn; rate-limited admissions defer to the loop.
        started = await self._spawn_ready(run, generation=run.loop_generation, allow_backoff=False)
        if self._run_complete(run):
            await self._finalize(run)
        elif run.state == "running":
            self._start_loop(run)
        return {
            "run_id": run.run_id,
            "state": run.state,
            "started": started,
            "pending": self._pending_state_ids(run),
        }

    # -- graph, watch, host activity ------------------------------------------

    def _state_report(
        self, state: _StateRun, *, include_answer: bool = True
    ) -> dict[str, Any]:
        """One state's live report, the exact ``status()`` node shape.

        The graph snapshot reuses it verbatim so the fused view is
        ``status()``'s data plus the static graph (``include_answer=False``
        drops the settle answer preview on the compact host lane, where
        nothing renders answers). The report carries the stage's agent
        occupancy — ``running`` (admitted children in flight) and
        ``queued`` (prepared instances waiting for a parallel slot) —
        so every surface reads "how many agents are at this stage"
        without re-deriving it from the instance rows; both keys are
        single words, so the wire's camelCase conversion carries them
        unchanged.
        """
        report: dict[str, Any] = {
            "id": state.state_id,
            "status": state.status,
            "lifecycle": state.lifecycle,
            "attempts": sum(
                instance.attempt for entry in state.entries for instance in entry.instances
            ),
            "entries_used": state.entries_used,
            "max_entries": state.max_entries,
            "entries": [
                self._entry_report(entry) for entry in state.entries
            ],
            "instances": [
                {
                    "index": instance.index,
                    "entry": entry.index,
                    "status": instance.status,
                    "attempt": instance.attempt,
                    "child": instance.child_id,
                    "duration_ms": instance.duration_ms,
                    "error": instance.error,
                }
                for entry in state.entries
                for instance in entry.instances
            ],
            "running": sum(
                1
                for entry in state.entries
                for instance in entry.instances
                if instance.status == "running"
            ),
            "queued": sum(
                1
                for entry in state.entries
                for instance in entry.instances
                if instance.status == "pending"
            ),
        }
        if include_answer:
            latest = state.latest_settle()
            if latest is not None and latest.answer:
                # The report previews the settle answer compactly; the
                # full binding text stays on the entry.
                report["answer_preview"] = latest.answer[:ANSWER_CAPTURE_CAP]
        if state.error is not None:
            report["error"] = state.error
        if any(entry.needs_verify for entry in state.entries):
            report["needs_verify"] = True
        return report

    def _entry_report(self, entry: _StateEntry) -> dict[str, Any]:
        """One entry's report row: its status/error plus, for a needs-verify
        entry, the provisional answer the child exit captured (compacted)."""
        row: dict[str, Any] = {"index": entry.index, "status": entry.status, "error": entry.error}
        if entry.needs_verify:
            row["needs_verify"] = True
            provisional = next(
                (
                    instance.answer
                    for instance in reversed(entry.instances)
                    if instance.provisional and instance.answer
                ),
                None,
            )
            if provisional is not None:
                row["provisional_answer"] = provisional[:ANSWER_CAPTURE_CAP]
        return row

    def _usage_report(self, run: FactoryRun) -> dict[str, Any]:
        """The usage block ``status()`` returns; the graph snapshot reuses it."""
        return {
            "spawns": run.spawn_count,
            "settled": run.settle_count,
            "tool_uses": run.tool_use_total,
            "max_parallel": run.max_parallel,
            "max_children": run.max_children,
            "running": self._running_instance_count(run),
            "transitions_fired": run.transitions_fired,
        }

    def _last_fired(self, run: FactoryRun) -> list[dict[str, Any]]:
        """The trailing fired transitions (newest firing first, at most
        ``LAST_FIRED_WINDOW`` edges) for the diagram's edge marking. The
        ledger is the authority: an edge that fired twice keeps its latest
        firing only."""
        latest: dict[str, dict[str, Any]] = {}
        for event in run.events:
            if event.get("kind") != "transition_fired":
                continue
            from_field = event.get("from")
            # The guard rides the edge's identity: two guarded transitions
            # may share one from+to pair, and the diagram's fired marking
            # needs the one that actually fired (the event's ``when``).
            edge = {
                "from": from_field,
                "to": event.get("to"),
                "seq": event.get("seq"),
                "when": event.get("when"),
            }
            latest[
                f"{json.dumps(from_field, sort_keys=True)}->{event.get('to')}"
                f"@{json.dumps(event.get('when'), sort_keys=True, default=str)}"
            ] = edge
        ordered = sorted(latest.values(), key=lambda edge: edge["seq"], reverse=True)
        return ordered[:LAST_FIRED_WINDOW]

    def _graph_events(self, run: FactoryRun, *, compact: bool) -> list[dict[str, Any]]:
        """The trailing event window. The compact host lane sheds answer
        payloads (the ``answer_captured`` rows) and carries the shorter
        ``GRAPH_EVENTS_TAIL`` tail; the agent lane sees ``status()``'s full
        ``EVENT_WINDOW`` window with stages untouched (``graph`` is a pure
        read; only ``status()`` marks events delivered)."""
        window = run.events[-(GRAPH_EVENTS_TAIL if compact else EVENT_WINDOW) :]
        events = [dict(event) for event in window]
        if compact:
            events = [event for event in events if event.get("kind") != "answer_captured"]
        return events

    def _graph_snapshot(self, run: FactoryRun, *, compact: bool) -> dict[str, Any]:
        """One live run's fused snapshot: the machine structure plus the
        live overlay (nodes, active nodes, last-fired edges, events tail,
        usage, budget consumed)."""
        elapsed_ms = int((self._now_fn() - run.started_at) * 1000)
        return {
            "run_id": run.run_id,
            "spec_id": run.spec_id,
            "name": run.name,
            "state": run.state,
            "pause_reason": run.pause_reason,
            "elapsed_ms": elapsed_ms,
            "machine": _machine_structure(
                run.machine,
                {
                    state_id: (run.states[state_id].model, run.states[state_id].thinking)
                    for state_id in run.order
                },
            ),
            "nodes": [
                self._state_report(run.states[state_id], include_answer=not compact)
                for state_id in run.order
            ],
            # Activity is children-shaped, not entry-shaped alone: a
            # foreach entry that failed permanently (failure_policy
            # continue) is terminal at the entry layer while its
            # admitted siblings still run -- the quiescence contract
            # (_run_complete) counts those instances, and the node report
            # carries them as the stage's occupancy, so a stage with
            # live children stays in the overlay exactly while its
            # occupancy label can be nonzero.
            "active_nodes": [
                state_id
                for state_id in run.order
                if any(
                    entry.status in ("pending", "running")
                    or any(
                        instance.status in ("pending", "running")
                        for instance in entry.instances
                    )
                    for entry in run.states[state_id].entries
                )
            ],
            "last_fired": self._last_fired(run),
            "events": self._graph_events(run, compact=compact),
            "usage": self._usage_report(run),
            "budget": {"limit_ms": run.run_budget_ms, "consumed_ms": elapsed_ms},
        }

    def _spec_snapshot(
        self, spec_id: str, canonical: dict[str, Any], *, compact: bool
    ) -> dict[str, Any]:
        """A stored spec's static graph: no live run exists, so the overlay
        reports the shape a fresh run starts from (nothing entered, nothing
        consumed). The compact flag is accepted for lane symmetry; a spec
        graph carries no answers to shed."""
        run_block = canonical["run"]
        return {
            "run_id": None,
            "spec_id": spec_id,
            "name": None,
            "state": None,
            "pause_reason": None,
            "elapsed_ms": 0,
            "machine": _machine_structure(canonical),
            "nodes": [],
            "active_nodes": [],
            "last_fired": [],
            "events": [],
            "usage": None,
            "budget": {"limit_ms": run_block.get("budget_ms"), "consumed_ms": 0},
        }

    def graph(self, ref: str | None = None, *, compact: bool = False) -> dict[str, Any]:
        """One machine's structure fused with live runtime state.

        ``ref`` naming a live run id returns that run's fused snapshot
        (``status()``'s data plus the static graph and the diagram overlay);
        ``ref`` naming a stored factory spec id returns the static
        structure with no live overlay. ``ref=None`` returns every live
        run's snapshot, oldest run first, as ``{"runs": [...]}`` (the view
        lane's polling shape). Raises ``ValueError`` when ``ref`` names
        neither a live run nor a stored spec, or a stored spec fails its
        own validation.
        """
        if ref is None:
            # Insertion order is start order (runs append to the registry),
            # so the oldest run reports first; a clock tie between two
            # starts never shuffles the panels. The unscoped list is
            # BOUNDED: every live run reports (the dock's count and the
            # view's panels stay exact), and the terminal history keeps
            # at most the newest ``GRAPH_RUNS_WINDOW`` runs — the wire cap
            # would drop older terminal runs anyway, and the bound keeps
            # one polling reply's construction O(window), not
            # O(registry) (the registry retains every run it ever
            # hosted; by-ref snapshots stay available for all of them).
            # Liveness is children-shaped, not state-shaped alone: a
            # ``done``/``failed`` run whose instances are still in
            # flight (the resident lifecycle — admitted residents never
            # block completion, and the finished milestone tells the
            # operator to ``rlm.factory.stop()`` them) is LIVE, so the
            # page keeps the run and its stop control while any child
            # runs; the terminal history window holds only runs with no
            # child in flight.
            live_states = ("running", "stopping", "paused")
            # The registry's insertion order is start order, so the list's
            # tail is the newest terminal history.
            terminal_ids = [
                run.run_id
                for run in self._runs.values()
                if run.state not in live_states and self._running_instance_count(run) == 0
            ]
            newest_terminal_ids = set(terminal_ids[-GRAPH_RUNS_WINDOW:])
            return {
                "runs": [
                    self._graph_snapshot(run, compact=compact)
                    for run in self._runs.values()
                    if run.state in live_states
                    or self._running_instance_count(run) > 0
                    or run.run_id in newest_terminal_ids
                ]
            }
        run = self._runs.get(ref)
        if run is not None:
            return self._graph_snapshot(run, compact=compact)
        harness = self._resolve_harness()
        entry = harness.get("factory", ref)
        if entry is None:
            raise ValueError(f"unknown factory run or spec {ref!r}")
        arguments = entry.arguments if isinstance(entry.arguments, dict) else {}
        spec = arguments.get("machine")
        if spec is None:
            spec = arguments.get("dag")
        try:
            canonical = canonicalize_factory_spec(spec)
        except ValueError as exc:
            raise ValueError(f"factory spec {ref!r} does not validate: {exc}") from exc
        return self._spec_snapshot(entry.id, canonical, compact=compact)

    def _signature(self, run: FactoryRun) -> tuple[Any, ...]:
        """The run's live shape a watch treats as a change: the run state,
        every state's entries and per-instance statuses, and the transition
        counter. Ledger-only movement (backoff notices, repeated
        milestones) leaves the shape unchanged, so the wait re-arms instead
        of waking the caller with an identical graph (no per-transition
        spam at the watch surface either).
        """

        def state_shape(state: _StateRun) -> tuple[Any, ...]:
            return (
                state.status,
                state.entries_used,
                tuple(
                    (entry.index, entry.status, tuple(i.status for i in entry.instances))
                    for entry in state.entries
                ),
            )

        return (
            run.state,
            run.pause_reason,
            run.transitions_fired,
            tuple((state_id, state_shape(run.states[state_id])) for state_id in run.order),
        )

    async def watch(
        self, run_id: str, timeout: float = 0.0, *, compact: bool = False
    ) -> dict[str, Any]:
        """Block until the run's state/instance shape changes or the bounded
        ``timeout`` (seconds, capped at ``WATCH_TIMEOUT_CAP_SECONDS``)
        elapses, then return the same fused snapshot ``graph()`` returns
        with one extra ``changed`` key: whether a change ended the wait or
        the deadline did. An already-changed run returns immediately; the
        clock and sleep are the executor's injected pair, so the wait is
        testable and bounded on the same lane the control loop uses.
        Raises ``ValueError`` for an unknown run id or a negative or
        non-numeric timeout.
        """
        import asyncio

        run = self._require_run(run_id)
        # NaN passes every arithmetic check (every comparison is false), so
        # it must be rejected by identity: a NaN deadline would reach
        # asyncio.sleep, which raises instead of returning the bounded
        # snapshot (a NaN timeout is not a number here).
        if not _is_number(timeout) or math.isnan(float(timeout)):
            raise ValueError("timeout must be a non-negative number of seconds")
        if timeout < 0:
            raise ValueError("timeout must be a non-negative number of seconds")
        timeout = min(float(timeout), WATCH_TIMEOUT_CAP_SECONDS)
        deadline = self._now_fn() + timeout
        baseline = self._signature(run)
        changed = False
        while True:
            if self._signature(run) != baseline:
                changed = True
                break
            remaining = deadline - self._now_fn()
            if remaining <= 0:
                break
            waiter = asyncio.get_running_loop().create_future()
            run.watchers.append(waiter)
            sleeper = asyncio.ensure_future(self._sleep_fn(remaining))
            try:
                await asyncio.wait({sleeper, waiter}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                if waiter in run.watchers:
                    run.watchers.remove(waiter)
                sleeper.cancel()
                try:
                    await sleeper
                except asyncio.CancelledError:
                    pass
        snapshot = self._graph_snapshot(run, compact=compact)
        return {"changed": changed, **snapshot}

    async def activity(self, request: dict[str, Any]) -> Any:
        """Handle one out-of-band ``factory_activity`` request frame (the
        host bridge's lane): route the action to ``graph``/``status``/
        ``watch``/``run``/``stop``/``resume`` and return the reply's result
        payload. Raises ``ValueError`` for malformed requests and unknown
        runs/specs (the reply carries it as the error reason). ``graph``
        and ``watch`` answer with the compact snapshots (the host lane
        renders diagrams, not answers); ``run`` is the lane that starts a
        run from the daemon or TUI, so it rides the full ``run()``
        validation. The reply's result payload carries the WIRE's
        camelCase keys (``_wire_payload`` re-keys the snake_case rows: the
        protocol's request frame is camelCase end to end) — the
        conversation API (``rlm.factory.graph()`` in-kernel) stays
        snake_case.
        """
        # The lane rides the same opt-in gate as the namespace: while
        # ``factory.enabled`` is off, every activity action -- ``run``
        # included, which would otherwise bypass the namespace's gate --
        # refuses with the one refusal message.
        require_factory_enabled()
        action = request.get("action")
        if action not in ACTIVITY_ACTIONS:
            raise ValueError(f"unknown factory activity action {action!r}")
        run_id = request.get("runId")
        spec_id = request.get("specId")
        for key, value in (("runId", run_id), ("specId", spec_id)):
            if value is not None and not isinstance(value, str):
                raise ValueError(f"factory activity {key} must be a string when provided")
        timeout_ms = request.get("timeoutMs")
        if timeout_ms is None:
            timeout_ms = 0
        if not _is_int(timeout_ms) or not 0 <= timeout_ms <= ACTIVITY_TIMEOUT_MS_CAP:
            raise ValueError(
                f"factory activity timeoutMs must be an integer between 0 and {ACTIVITY_TIMEOUT_MS_CAP}"
            )
        if action == "graph":
            return _wire_payload(self.graph(run_id or spec_id, compact=True))
        if action == "status":
            if not run_id:
                raise ValueError("factory activity status requires runId")
            return _wire_payload(await self.status(run_id))
        if action == "watch":
            if not run_id:
                raise ValueError("factory activity watch requires runId")
            return _wire_payload(
                await self.watch(run_id, timeout_ms / 1000.0, compact=True)
            )
        if action == "run":
            if not spec_id:
                raise ValueError("factory activity run requires specId")
            return _wire_payload(await self.run(spec_id))
        if not run_id:
            raise ValueError(f"factory activity {action} requires runId")
        if action == "stop":
            return _wire_payload(await self.stop(run_id))
        return _wire_payload(await self.resume(run_id))

