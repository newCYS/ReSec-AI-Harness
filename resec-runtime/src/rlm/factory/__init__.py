# SPDX-License-Identifier: MIT
# Adapted for ReSec AI from Prime Intellect's prime-agent-runtime (MIT License).
"""State-machine factory validation, execution, and machine library for ReSec AI."""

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
from .executor import FactoryExecutor
from .activity import (
    FACTORY_DISABLED_MESSAGE, _WIRE_LIVE_RUN_STATES,
    _cap_factory_frame, _machine_structure,
    _shed_runs_frame, _wire_keys, _wire_payload, _wire_run_row_is_live,
    default_factory_executor, factory_enabled, graph_factory,
    require_factory_enabled, resume_factory, run_factory,
    schedule_activity, status_factory, stop_factory, watch_factory,
)
from .library import (
    FACTORY_HELP, MACHINE_DESCRIPTION_MAX_LENGTH, MACHINE_FILE_NAME,
    MACHINE_FRONTMATTER_FIELDS, MACHINE_NAME_MAX_LENGTH, MACHINE_SPEC_FENCE,
    MACHINES_DIR_NAME, MachineFile, MachineResolutionError,
    cli_dispatch, export_factory_spec, export_library_machine, export_machine,
    import_machine, list_machines, machine_description_errors,
    machine_library_dirs, machine_name_errors, parse_machine_file,
    render_machine_file, repo_machines_dir, resolve_machine, user_machines_dir,
)

_DEFAULT_EXECUTOR = None
__all__ = [
    "FACTORY_DISABLED_MESSAGE",
    "FACTORY_HELP",
    "FactoryExecutor",
    "FactoryRun",
    "MachineFile",
    "MachineResolutionError",
    "canonicalize_factory_spec",
    "cli_dispatch",
    "compile_factory_dag",
    "default_factory_executor",
    "export_factory_spec",
    "export_library_machine",
    "export_machine",
    "factory_enabled",
    "import_machine",
    "list_machines",
    "machine_library_dirs",
    "parse_machine_file",
    "render_machine_file",
    "repo_machines_dir",
    "require_factory_enabled",
    "resolve_machine",
    "resume_factory",
    "run_factory",
    "status_factory",
    "stop_factory",
    "topological_order",
    "user_machines_dir",
    "validate_factory_machine",
    "validate_factory_spec",
]


