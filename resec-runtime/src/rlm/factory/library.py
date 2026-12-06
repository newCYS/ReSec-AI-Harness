# SPDX-License-Identifier: MIT
# ReSec AI RLM runtime module (MIT License).
from __future__ import annotations

import copy
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
from .activity import default_factory_executor, require_factory_enabled

MACHINE_FILE_NAME = "MACHINE.md"
MACHINE_SPEC_FENCE = "machine-spec"
MACHINES_DIR_NAME = "machines"
MACHINE_NAME_MAX_LENGTH = 64
MACHINE_DESCRIPTION_MAX_LENGTH = 1024
MACHINE_FRONTMATTER_FIELDS: tuple[str, ...] = ("name", "description", "version", "author")

_MACHINE_NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]*")
_PLAIN_FRONTMATTER_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/@+~-]*")


def machine_name_errors(name: Any) -> list[str]:
    """Name rules mirrored from the skill library (validate_name)."""
    if not isinstance(name, str) or not name:
        return ["machine name must be a non-empty string"]
    errors: list[str] = []
    if len(name) > MACHINE_NAME_MAX_LENGTH:
        errors.append(f"machine name exceeds {MACHINE_NAME_MAX_LENGTH} characters ({len(name)})")
    if _MACHINE_NAME_PATTERN.fullmatch(name) is None:
        errors.append(
            "machine name contains invalid characters (must be lowercase a-z, 0-9, hyphens only)"
        )
    if name.endswith("-"):
        errors.append("machine name must not end with a hyphen")
    return errors


def machine_description_errors(description: Any) -> list[str]:
    """Description rules mirrored from the skill library (validate_description).

    One rule is the library's own: the description is one listing row, so
    embedded line breaks are a format error.
    """
    if not isinstance(description, str) or not description.strip():
        return ["frontmatter description is required"]
    if len(description) > MACHINE_DESCRIPTION_MAX_LENGTH:
        return [
            "frontmatter description exceeds "
            f"{MACHINE_DESCRIPTION_MAX_LENGTH} characters ({len(description)})"
        ]
    if "\n" in description or "\r" in description:
        return ["frontmatter description must be a single line"]
    return []


def _unquote_frontmatter_value(raw: str, field: str) -> "tuple[str | None, str | None]":
    """Unquote one frontmatter value: plain, single-quoted, or double-quoted.

    Plain values must stay YAML-safe (no colon anywhere), so a rendered
    value always parses back identically.
    """
    value = raw.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            unquoted = json.loads(value)
        except ValueError as error:
            return None, f"frontmatter {field} has an invalid double-quoted value ({error})"
        if not isinstance(unquoted, str):
            return None, f"frontmatter {field} must be a string scalar"
        return unquoted, None
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'"), None
    if ":" in value:
        return (
            None,
            f"frontmatter {field} is not a plain scalar (quote the value to include ':' characters)",
        )
    return value, None


def _parse_machine_frontmatter(
    text: str, *, source: str
) -> "tuple[dict[str, str] | None, str, list[str]]":
    """Parse the strict frontmatter subset MACHINE.md allows.

    The subset is deliberately narrower than full YAML: one ``key: value``
    line per field, the four machine fields only, quoted values for
    anything that is not a plain scalar. The error sentences are the
    import gate's user-correctable surface. Returns
    ``(fields, body, [])`` on success or ``(None, "", errors)``.
    """
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0].rstrip() != "---":
        return None, "", [f"{source}: MACHINE.md must start with a `---` frontmatter block"]
    fields: dict[str, str] = {}
    errors: list[str] = []
    close_index: int | None = None
    for index in range(1, len(lines)):
        line = lines[index].rstrip()
        if line == "---":
            close_index = index
            break
        if not line.strip():
            errors.append(f"{source}: frontmatter line {index + 1} is empty (one `key: value` line per field)")
            continue
        key, separator, raw_value = line.partition(":")
        if not separator:
            errors.append(f"{source}: frontmatter line {index + 1} must be `key: value`")
            continue
        key = key.strip()
        if key not in MACHINE_FRONTMATTER_FIELDS:
            errors.append(
                f"{source}: unknown frontmatter key {key!r} "
                f"(allowed: {', '.join(MACHINE_FRONTMATTER_FIELDS)})"
            )
            continue
        if key in fields:
            errors.append(f"{source}: frontmatter field {key!r} is declared more than once")
            continue
        if not raw_value.strip():
            errors.append(f"{source}: frontmatter field {key!r} requires a value")
            continue
        unquoted, error = _unquote_frontmatter_value(raw_value, key)
        if error is not None:
            errors.append(f"{source}: {error}")
            continue
        assert unquoted is not None
        fields[key] = unquoted
    if close_index is None:
        return None, "", [f"{source}: frontmatter is not closed (end it with a `---` line)"]
    body = "\n".join(lines[close_index + 1 :])
    if errors:
        return None, "", errors
    return fields, body, []


def _extract_machine_spec_blocks(body: str, *, source: str) -> "tuple[str | None, list[str]]":
    """Return the single fenced ``machine-spec`` payload from the body.

    Other fenced blocks (prose examples, JSON listings) are skipped as
    opaque units: their content never participates in the fence scan.
    """
    lines = body.split("\n")
    contents: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index].rstrip()
        if not line.lstrip().startswith("```"):
            index += 1
            continue
        open_index = index
        info = line.strip()[3:].strip()
        index += 1
        content_lines: list[str] = []
        closed = False
        while index < len(lines):
            fence_line = lines[index].rstrip()
            if fence_line == "```":
                closed = True
                index += 1
                break
            content_lines.append(lines[index])
            index += 1
        if info != MACHINE_SPEC_FENCE:
            if not closed:
                return None, [f"{source}: the ```{info} fence opened at line {open_index + 1} is never closed"]
            continue
        if not closed:
            return None, [f"{source}: the ```{MACHINE_SPEC_FENCE} fence is never closed"]
        contents.append("\n".join(content_lines))
    if not contents:
        return None, [
            f"{source}: MACHINE.md requires exactly one fenced ```{MACHINE_SPEC_FENCE} block; found none"
        ]
    if len(contents) > 1:
        return None, [
            f"{source}: MACHINE.md requires exactly one fenced ```{MACHINE_SPEC_FENCE} block; "
            f"found {len(contents)}"
        ]
    return contents[0], []


@dataclass(frozen=True)
class MachineFile:
    """A parsed MACHINE.md: strict frontmatter plus the machine-spec payload."""

    name: str
    description: str
    version: str
    author: str
    spec: "dict[str, Any]"


def parse_machine_file(text: str, *, source: str = "machine file") -> "tuple[MachineFile | None, list[str]]":
    """Parse one MACHINE.md. Returns ``(machine, [])`` or ``(None, errors)``.

    This owns the FILE format only (frontmatter, fence, JSON payload); the
    spec stays in the existing validated schema, and the import and run
    gates pass it through ``validate_factory_spec`` separately.
    """
    fields, body, errors = _parse_machine_frontmatter(text, source=source)
    if fields is None:
        return None, errors
    payload, errors = _extract_machine_spec_blocks(body, source=source)
    if errors:
        return None, errors
    assert payload is not None
    try:
        spec = json.loads(payload)
    except ValueError as error:
        return None, [
            f"{source}: the ```{MACHINE_SPEC_FENCE} block must contain a JSON object ({error})"
        ]
    if not isinstance(spec, dict):
        return None, [
            f"{source}: the ```{MACHINE_SPEC_FENCE} block must contain a JSON object, "
            f"got a {type(spec).__name__}"
        ]
    name = fields.get("name", "")
    errors = machine_name_errors(name)
    errors.extend(machine_description_errors(fields.get("description")))
    if errors:
        return None, errors
    return (
        MachineFile(
            name=name,
            description=fields["description"],
            version=fields.get("version", ""),
            author=fields.get("author", ""),
            spec=spec,
        ),
        [],
    )


def _render_frontmatter_value(value: str) -> str:
    """Render one frontmatter value: plain when YAML-safe, else double-quoted."""
    if _PLAIN_FRONTMATTER_VALUE.fullmatch(value) is not None:
        return value
    return json.dumps(value, ensure_ascii=False)


def _machine_contract_lines(spec: "dict[str, Any]") -> list[str]:
    """Deterministic contract prose generated from the spec (both forms)."""
    lines: list[str] = []
    run = spec.get("run")
    if isinstance(run, dict):
        parts = [
            f"failure_policy={run.get('failure_policy')}",
            f"max_parallel={run.get('max_parallel')}",
        ]
        if "budget_ms" in run:
            parts.append(f"budget_ms={run['budget_ms']}")
        if "max_transitions" in run:
            parts.append(f"max_transitions={run['max_transitions']}")
        lines.append("Run: " + ", ".join(parts))
    states = spec.get("states") if isinstance(spec.get("states"), list) else spec.get("nodes")
    if not isinstance(states, list):
        return lines
    lines.append("")
    lines.append("States:")
    for state in states:
        if not isinstance(state, dict):
            continue
        flags = []
        if state.get("entry"):
            flags.append("entry")
        for key in ("lifecycle", "max_entries", "retries", "failure_policy", "budget_ms"):
            if key in state:
                flags.append(f"{key}={state[key]}")
        label = f"- {state.get('id')}"
        if flags:
            label += f" ({', '.join(flags)})"
        lines.append(label)
        subagent = state.get("subagent")
        if isinstance(subagent, dict):
            settings = subagent.get("name") or subagent.get("prompt", "")[:60]
            lines.append(f"  subagent: inline ({settings})")
        elif isinstance(subagent, str):
            lines.append(f"  subagent: {subagent}")
        for inp in state.get("inputs") or []:
            if isinstance(inp, dict):
                optional = " [optional]" if inp.get("optional") else ""
                lines.append(
                    f"  input: {inp.get('name')} ({inp.get('type')}) <- {inp.get('from')}{optional}"
                )
        for out in state.get("outputs") or []:
            if isinstance(out, dict):
                lines.append(f"  output: {out.get('name')} ({out.get('type')})")
        foreach = state.get("foreach")
        if isinstance(foreach, dict):
            lines.append(f"  foreach: over {foreach.get('over')}, max {foreach.get('max')}")
    transitions = spec.get("transitions")
    if isinstance(transitions, list):
        lines.append("")
        lines.append("Transitions:")
        for transition in transitions:
            if not isinstance(transition, dict):
                continue
            raw_from = transition.get("from")
            if isinstance(raw_from, list):
                source_text = "[" + ", ".join(str(item) for item in raw_from) + "]"
            else:
                source_text = str(raw_from)
            guard = transition.get("when")
            guard_text = ""
            if isinstance(guard, dict):
                port = guard.get("output")
                path = guard.get("path")
                target = f"{port}.{path}" if path else str(port)
                guard_text = f" when {target} {guard.get('op')} {json.dumps(guard.get('value'))}"
            lines.append(f"- {source_text} -> {transition.get('to')}{guard_text}")
    return lines


def render_machine_file(machine: MachineFile) -> str:
    """Render a MachineFile back to canonical MACHINE.md text.

    Byte-stable: the same machine always renders to the same bytes (stable
    formatting for diffs), and ``parse_machine_file`` of the output
    recovers the same machine.
    """
    frontmatter = [
        "---",
        f"name: {_render_frontmatter_value(machine.name)}",
        f"description: {_render_frontmatter_value(machine.description)}",
        f"version: {_render_frontmatter_value(machine.version)}",
        f"author: {_render_frontmatter_value(machine.author)}",
        "---",
    ]
    sections = [
        "\n".join(frontmatter),
        "",
        f"# {machine.name}",
        "",
        "## Machine contract",
        "",
    ]
    sections.extend(_machine_contract_lines(machine.spec))
    sections.append("")
    sections.append(f"```{MACHINE_SPEC_FENCE}")
    sections.append(json.dumps(machine.spec, indent=2, ensure_ascii=False))
    sections.append("```")
    return "\n".join(sections) + "\n"


def _machine_env_dir(name: str) -> str | None:
    # Set-but-empty env values behave as unset (mirrors harness._env_dir).
    value = (os.environ.get(name) or "").strip()
    return value or None


def repo_machines_dir() -> Path:
    """The bundled machine library shipped inside the runtime package.

    An explicit ``RESEC_MACHINES_DIR`` wins (a team can point the
    shared level at their own directory); otherwise the library resolves
    relative to this module â€” ``src/rlm/machines`` in a checkout, exactly
    the wheel-package data a kernel venv installs into
    ``site-packages/rlm/machines`` â€” so an installed kernel sees the same
    seeds a checkout does, with no source-tree walk-up that could pick up
    a stray directory above an installed venv.
    """
    override = _machine_env_dir("RESEC_MACHINES_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parent.parent / MACHINES_DIR_NAME


def user_machines_dir() -> Path:
    """The personal machines directory (``<agent dir>/machines``)."""
    raw = (
        _machine_env_dir("RESEC_CODING_AGENT_DIR")
        or str(Path.home() / ".resec")
    )
    return Path(raw).expanduser().resolve() / MACHINES_DIR_NAME


def machine_library_dirs(
    *, repo_dir: "str | Path | None" = None, user_dir: "str | Path | None" = None
) -> "list[tuple[str, Path]]":
    """Library levels in resolution order: repo first, user second.

    Both levels always exist (the repo level is the packaged library;
    the user level is the personal directory under the agent dir); a
    missing directory is simply empty, so listing and resolving skip it.
    """
    repo = Path(repo_dir).expanduser() if repo_dir is not None else repo_machines_dir()
    user = Path(user_dir).expanduser() if user_dir is not None else user_machines_dir()
    return [("repo", repo), ("user", user)]


def _read_library_machine(path: Path) -> "tuple[MachineFile | None, str]":
    """One library file's validity verdict, shared by scan and resolve.

    The four gates both surfaces apply â€” read, decode, the file format's
    strict parser, the write-time spec validator â€” in one helper, so
    `factory list` and `resolve_machine` can never disagree: a file
    invalid here is never listed as usable and never claims its name at
    resolve time. Returns ``(machine, "")`` when the file parses and
    validates, ``(None, "<path>: <exact errors>")`` when it fails to read,
    decode, or parse, and ``(machine, "<path>: <exact spec errors>")``
    when it parses but its spec fails the validator (the machine rides
    along so resolve can tell which name the file carries).
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        return None, f"{path}: unreadable ({error})"
    except UnicodeDecodeError as error:
        return None, f"{path}: not valid UTF-8 ({error})"
    machine, errors = parse_machine_file(text, source=str(path))
    if machine is None or errors:
        return None, f"{path}: {'; '.join(errors)}"
    spec_errors = validate_factory_spec(machine.spec)
    if spec_errors:
        return machine, f"{path}: {'; '.join(spec_errors)}"
    return machine, ""


def _scan_machine_library(
    *, repo_dir: "str | Path | None" = None, user_dir: "str | Path | None" = None
) -> "tuple[list[dict[str, Any]], list[str]]":
    """One pass over both levels: the listed machines and broken-file
    warnings (``<path>: <errors>``).

    The shared scan behind ``list_machines`` and the CLI's ``factory list``:
    both levels resolve identically, repo wins on name conflicts, and the
    gates are ``_read_library_machine`` â€” the same verdict
    ``resolve_machine`` applies, so a machine the listing shows always
    parses and validates for resolve/run/import, while the files it skips
    surface as warnings here and never claim their name on the resolve
    surface either (their exact errors surface there only when no valid
    machine carries the name).
    """
    machines: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    for source, directory in machine_library_dirs(repo_dir=repo_dir, user_dir=user_dir):
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob(f"*/{MACHINE_FILE_NAME}")):
            machine, error = _read_library_machine(path)
            if error:
                warnings.append(error)
                continue
            if machine.name in machines:
                continue  # repo first: the earlier level keeps the name
            machines[machine.name] = {
                "name": machine.name,
                "description": machine.description,
                "version": machine.version,
                "author": machine.author,
                "source": source,
                "path": str(path),
            }
    return [machines[name] for name in sorted(machines)], warnings


def list_machines(
    *, repo_dir: "str | Path | None" = None, user_dir: "str | Path | None" = None
) -> "list[dict[str, Any]]":
    """Library contents with descriptions, resolution-deduped (repo wins).

    Broken files are skipped silently here (the agent-facing list);
    ``cli_dispatch``'s ``list`` op surfaces them as warnings so the CLI's
    ``factory list`` can say why a machine does not show.
    """
    return _scan_machine_library(repo_dir=repo_dir, user_dir=user_dir)[0]


class MachineResolutionError(ValueError):
    """One library lookup failure, with its kind.

    ``broken`` distinguishes the two outcomes a caller must not blur: the
    name's only carriers are machine files that failed to parse or
    validate (the first file's errors say why) versus no machine carrying
    the name at all.
    """

    def __init__(self, message: str, *, broken: bool) -> None:
        super().__init__(message)
        self.broken = broken


def resolve_machine(
    name: str,
    *,
    repo_dir: "str | Path | None" = None,
    user_dir: "str | Path | None" = None,
) -> "tuple[MachineFile, Path]":
    """Resolve one machine by name: repo directory first, user second.

    The fast path reads ``<dir>/<name>/MACHINE.md`` directly, but only
    serves what passes ``_read_library_machine`` â€” the SAME validity
    verdict the listing scan applies â€” and only when its DECLARED name
    matches: a directory named ``x`` holding ``name: y`` is not the
    machine ``x`` (the declared name is the machine's name); such a file
    resolves only through the scan below, under its declared name like it
    does in the skill library. A file that fails to read, decode, or
    parse, or carries a spec the write-time validator rejects, never
    claims its name on either surface: resolution falls through to the
    next level exactly like the listing does, so `factory list`,
    ``rlm.factory.run``, and export can never disagree about a name. A
    name whose only carriers are invalid files raises
    ``MachineResolutionError`` with ``broken=True`` and the first file's
    exact errors (in repo-to-user order) â€” broken, never missing; a name
    no machine carries raises it with ``broken=False``.
    """
    errors = machine_name_errors(name)
    if errors:
        raise ValueError("; ".join(errors))
    broken: str | None = None
    for _source, directory in machine_library_dirs(repo_dir=repo_dir, user_dir=user_dir):
        path = directory / str(name) / MACHINE_FILE_NAME
        if not path.is_file():
            continue
        machine, file_error = _read_library_machine(path)
        if file_error:
            # The same verdict the listing scan applied: an invalid file
            # does not claim the name, so the next level gets its chance.
            # Keep the broken frame only for a file that carries the name
            # â€” one that fails outright (machine is None) or declares
            # this name â€” because a file declaring another name never
            # carried this one.
            if broken is None and (machine is None or machine.name == name):
                broken = file_error
            continue
        if machine.name == name:
            return machine, path
    listed = list_machines(repo_dir=repo_dir, user_dir=user_dir)
    for entry in listed:
        if entry["name"] == name:
            machine, parse_errors = parse_machine_file(
                Path(entry["path"]).read_text(encoding="utf-8"), source=entry["path"]
            )
            if machine is None or parse_errors:
                raise MachineResolutionError("; ".join(parse_errors), broken=True)
            return machine, Path(entry["path"])
    if broken is not None:
        raise MachineResolutionError(broken, broken=True)
    listing = ", ".join(entry["name"] for entry in listed)
    raise MachineResolutionError(
        f"unknown machine {name!r}: no MACHINE.md for it in the machine library (machines: {listing or 'none'})",
        broken=False,
    )


def import_machine(path: "str | Path", *, target_dir: "str | Path | None" = None) -> "dict[str, Any]":
    """The library gate: parse a MACHINE.md, validate its spec, persist it.

    The spec goes through the SAME write-time validator as every factory
    write (``validate_factory_spec``): an invalid spec never persists, and
    the ``ValueError`` carries every error sentence, so the surface stays
    user-correctable. Valid files persist byte-for-byte (their own prose,
    formatting, and line endings travel with the machine) into the user
    library.
    """
    source_path = Path(path).expanduser()
    if not source_path.is_file():
        raise ValueError(f"machine file not found: {source_path}")
    raw = source_path.read_bytes()
    text = raw.decode("utf-8")
    machine, errors = parse_machine_file(text, source=str(source_path))
    if machine is None or errors:
        raise ValueError("; ".join(errors))
    spec_errors = validate_factory_spec(machine.spec)
    if spec_errors:
        raise ValueError("; ".join(spec_errors))
    destination_root = Path(target_dir).expanduser() if target_dir is not None else user_machines_dir()
    destination = destination_root / machine.name / MACHINE_FILE_NAME
    destination.parent.mkdir(parents=True, exist_ok=True)
    created = not destination.exists()
    destination.write_bytes(raw)
    return {"name": machine.name, "path": str(destination), "created": created}


def _single_line(text: Any) -> str:
    """Collapse free prose onto one line (whitespace runs become spaces).

    A stored entry's ``content`` is free prose while a machine description
    must be a single line, so exports collapse rather than refuse.
    """
    if not isinstance(text, str):
        return ""
    return " ".join(text.split())


def _write_export_target(destination: Path, text: str, *, overwrite: bool) -> None:
    """Write an export target, never silently clobbering one.

    The no-overwrite path creates the file exclusively (``open(..., "x"``):
    the existence check and the creation are one atomic step, so a file
    created concurrently after a plain ``exists()`` check cannot slip past
    the refusal, and a symlink planted at the target refuses instead of
    being followed); ``overwrite=True`` is the explicit opt-in that
    replaces whatever is there.
    """
    if overwrite:
        destination.write_text(text, encoding="utf-8")
        return
    try:
        with open(destination, "x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        raise ValueError(
            f"export path {destination} already exists (pass overwrite=True to replace it)"
        ) from None


def export_factory_spec(
    spec: Any,
    out_path: "str | Path",
    *,
    name: str,
    description: str,
    version: str = "1",
    author: str = "",
    overwrite: bool = False,
) -> "dict[str, Any]":
    """Serialize any spec (stored entry or run machine) to MACHINE.md.

    Byte-pretty and stable: the same spec always renders to the same bytes.
    The spec passes through the write-time validator first, so an exported
    file always re-imports. The out target is never overwritten silently: an
    existing file refuses unless ``overwrite=True`` says otherwise.
    """
    errors = validate_factory_spec(spec)
    errors.extend(machine_name_errors(name))
    errors.extend(machine_description_errors(description))
    if errors:
        raise ValueError("; ".join(errors))
    machine = MachineFile(
        name=name,
        description=description,
        version=version,
        author=author,
        spec=copy.deepcopy(spec),
    )
    destination = Path(out_path).expanduser()
    if destination.is_dir():
        raise ValueError(f"export path {destination} is a directory (pass a file path)")
    destination.parent.mkdir(parents=True, exist_ok=True)
    _write_export_target(destination, render_machine_file(machine), overwrite=overwrite)
    return {"name": name, "path": str(destination), "source": "spec"}


def export_library_machine(
    name: str,
    out_path: "str | Path",
    *,
    repo_dir: "str | Path | None" = None,
    user_dir: "str | Path | None" = None,
    overwrite: bool = False,
) -> "dict[str, Any]":
    """Export one library machine to MACHINE.md at ``out_path``.

    Resolution is the library contract only (repo directory first, user
    second); the file copies verbatim so the shared documentation travels
    with the spec. The out target is never overwritten silently: an
    existing file refuses unless ``overwrite=True`` says otherwise. The
    CLI dispatches here because a fresh CLI process has no session state
    (stored entries and live runs) to resolve from.
    """
    machine, path = resolve_machine(name, repo_dir=repo_dir, user_dir=user_dir)
    destination = Path(out_path).expanduser()
    if destination.is_dir():
        raise ValueError(f"export path {destination} is a directory (pass a file path)")
    destination.parent.mkdir(parents=True, exist_ok=True)
    _write_export_target(
        destination, path.read_text(encoding="utf-8"), overwrite=overwrite
    )
    return {"name": machine.name, "path": str(destination), "source": "library"}


def export_machine(
    target: str,
    out_path: "str | Path",
    *,
    repo_dir: "str | Path | None" = None,
    user_dir: "str | Path | None" = None,
    overwrite: bool = False,
) -> "dict[str, Any]":
    """Export one machine to MACHINE.md at ``out_path``.

    Resolution mirrors ``run_factory``: a stored factory entry first, a
    live run's canonical machine second, then the library machine (repo
    directory first, user second). Library machines copy their file
    verbatim so the shared documentation travels with the spec; entry and
    run specs render byte-pretty.
    """
    executor = default_factory_executor()
    harness = executor._resolve_harness()
    entry = harness.get("factory", target)
    if entry is not None:
        arguments = entry.arguments if isinstance(entry.arguments, dict) else {}
        spec = arguments.get("machine")
        if spec is None:
            spec = arguments.get("dag")
        if spec is None:
            raise ValueError(f"factory entry {target!r} carries no machine or dag spec")
        errors = machine_name_errors(target)
        if errors:
            raise ValueError(
                "; ".join(errors + [f"the stored entry id {target!r} cannot become a machine name"])
            )
        description = _single_line(entry.content) or _single_line(entry.title)
        return export_factory_spec(
            spec, out_path, name=target, description=description, overwrite=overwrite
        )
    run = executor._runs.get(target)
    if run is not None and run.machine:
        errors = machine_name_errors(run.spec_id)
        if errors:
            raise ValueError(
                "; ".join(errors + [f"the run's spec id {run.spec_id!r} cannot become a machine name"])
            )
        description = _single_line(run.name) or f"factory run {run.run_id}"
        return export_factory_spec(
            run.machine, out_path, name=run.spec_id, description=description, overwrite=overwrite
        )
    return export_library_machine(
        target, out_path, repo_dir=repo_dir, user_dir=user_dir, overwrite=overwrite
    )


def cli_dispatch(payload: Any) -> "dict[str, Any]":
    """JSON facade for the ``resec factory`` subcommands.

    The CLI resolves the kernel Python, feeds one JSON payload on stdin,
    and reads one JSON result from stdout: ``{"ok": true, ...}`` or
    ``{"ok": false, "errors": [...]}``. Every error surfaces as data, so
    the exact validator sentences reach the command's output verbatim.
    The payload carries only what the user typed (an op, a path, a name,
    an out target); this process resolves every library directory itself,
    so the kernel is the single resolution contract for list, import, and
    export alike â€” a fresh CLI process has no session state (stored
    entries, live runs), so export resolves the library only.
    """
    if not isinstance(payload, dict):
        return {"ok": False, "errors": ["factory cli payload must be a JSON object"]}
    op = payload.get("op")
    if op == "list":
        machines, warnings = _scan_machine_library()
        return {"ok": True, "machines": machines, "warnings": warnings}
    if op == "import":
        if not isinstance(payload.get("path"), str) or not payload["path"]:
            return {"ok": False, "errors": ["factory import requires a `path` string"]}
        try:
            result = import_machine(payload["path"])
        except (ValueError, OSError) as error:
            return {"ok": False, "errors": [str(error)]}
        return {"ok": True, **result}
    if op == "export":
        if not isinstance(payload.get("name"), str) or not payload["name"]:
            return {"ok": False, "errors": ["factory export requires a `name` string"]}
        if not isinstance(payload.get("out"), str) or not payload["out"]:
            return {"ok": False, "errors": ["factory export requires an `out` string"]}
        try:
            result = export_library_machine(payload["name"], payload["out"])
        except (ValueError, OSError) as error:
            return {"ok": False, "errors": [str(error)]}
        return {"ok": True, **result}
    return {
        "ok": False,
        "errors": [f"unknown factory cli op {op!r} (expected 'list', 'import' or 'export')"],
    }


FACTORY_HELP: str = r"""# Factory

The factory runs state-machine workflows of spawned child agents. A stored
factory entry declares the machine â€” states, each backed by a subagent
spec, plus guarded transitions between them. `await rlm.factory.run('<spec_id>')`
spawns each state's subagent as an ordinary child, feeds captured outputs
into the successors' prompts, and drives the run to quiescence in a
background kernel task; the call returns immediately and the run continues
after the model turn ends. Use it when a workflow needs shape: fan-out,
bounded loops (review/fix until a verdict approves), joins, or one child
per list item.

The factory is opt-in: it ships disabled, and the user turns it on with
`/factory on` (`/factory off` disables it again, `/factory status` reports
it; the persisted setting is `factory.enabled` in the agent dir's
settings.json). While it is disabled, every `rlm.factory` call except
`help()` â€” run, status, stop, and resume â€” plus every factory harness
write (`create_factory` and updates of factory entries) refuses with one
clean error:
"the factory is disabled; run /factory on to enable it". `help()` answers
while disabled, so this guide stays readable before opting in.

## Store the spec

A factory spec is a continual-harness entry of kind `factory`.
`rlm.harness.create_factory(...)` validates at write time; an invalid spec
is never stored (generic `create`/`update` funnel through the same check).
The spec rides `machine=` (the native form) or `dag=` (sugar that compiles
to machine form) â€” pass exactly one. This review/fix loop is the shipped
pr-manager shape:

```python
rlm.harness.create_factory(
    "pr-manager",
    "Drive a PR through review/fix cycles, then keep a resident watcher on it.",
    id="pr-manager",
    machine={
        "run": {"budget_ms": 1_800_000, "max_parallel": 8, "max_transitions": 24},
        "states": [
            {
                "id": "entry", "entry": True,
                "subagent": {"prompt": (
                    "Identify the pull request for the current branch with "
                    "`gh pr view --json url`. Return a fenced json block of the form "
                    '{"pr_url": "https://github.com/owner/repo/pull/N"}. '
                    "Output only the json block.")},
                "outputs": [{"name": "pr_url", "type": "json"}],
            },
            {
                "id": "reviewing",
                "subagent": {"prompt": (
                    "Review the pull request at {pr_url} for merge-blocking "
                    "defects with `gh pr diff`. When a fix report is bound below, "
                    "verify the described fixes landed. Return a fenced json block "
                    'of the form {"verdict": {"approved": <true|false>, '
                    '"findings": ["at most three one-line findings"]}}. '
                    "Output only the json block.")},
                "inputs": [
                    {"name": "pr_url", "type": "json", "from": "entry.pr_url"},
                    {"name": "fix_report", "type": "json", "from": "fixing.fix_report", "optional": True},
                ],
                "outputs": [{"name": "verdict", "type": "json"}],
                "max_entries": 4,
            },
            {
                "id": "fixing",
                "subagent": {"prompt": (
                    "Address the review findings in the verdict below. Make the "
                    "smallest targeted fixes, run the relevant tests, and return a "
                    "fenced json block of the form "
                    '{"fix_report": {"fixed": ["finding that was addressed"], '
                    '"skipped": ["finding left alone and why"]}}. '
                    "Output only the json block.\n\n{verdict}")},
                "inputs": [{"name": "verdict", "type": "json", "from": "reviewing.verdict"}],
                "outputs": [{"name": "fix_report", "type": "json"}],
                "max_entries": 3,
            },
            {
                "id": "monitoring",
                "subagent": {"prompt": "Stay resident as the watcher for {pr_url}: "
                    "report the `gh pr checks` state once, then remain available for "
                    "follow-up questions."},
                "inputs": [{"name": "pr_url", "type": "json", "from": "entry.pr_url"}],
                "lifecycle": "resident",
            },
        ],
        "transitions": [
            {"from": "entry", "to": "reviewing"},
            {"from": "reviewing", "to": "fixing",
             "when": {"output": "verdict", "path": "approved", "op": "eq", "value": False}},
            {"from": "reviewing", "to": "monitoring",
             "when": {"output": "verdict", "path": "approved", "op": "eq", "value": True}},
            {"from": "fixing", "to": "reviewing"},
        ],
    },
)
```

The example exercises the core forms: `entry` is an entry state; the two
guards select the next state from the reviewer's `verdict`; `fix_report` is
optional, so the reviewer's first entry binds a null sentinel before the
fixer ever runs and its re-entry re-binds the real report; `max_entries`
bounds the loop; `monitoring` is a `resident` that stays alive under the
parent session after the run ends. Both worked examples bound their
emitted payloads in the prompt â€” a capped findings list here, a capped
file list in the review-sweep example â€” because the executor's capture
cap still bounds very large payloads: an unbounded payload truncates at
the cap and fails to bind.

## Authoring reference

- **States**: 1 to 1024, unique ids matching `^[a-z0-9][a-z0-9-]{0,63}$`; at
  least one state carries `"entry": true`, and entry states declare no
  inputs. A state's `subagent` is a harness subagent entry id or title (its
  content is the prompt template; `metadata.model`/`metadata.thinking` are
  spawn settings) or an inline `{"prompt": ...}` object with optional
  `name`/`model`/`thinking`. The optional `name` labels the spawned
  children run-scoped (at most 64 characters, unique across the
  machine's states â€” a name another state's name can suffix onto, `foo`
  vs `foo-i1`, is rejected at write time): the spawn label is
  `<run6>-name` â€” the supervisor's sibling names are per-parent-session,
  and a parent session outlives its runs, so the run prefix keeps two
  runs of one machine from colliding; read the exact label from the
  `spawned` event's `name` or the status node's instance rows â€” and
  re-entries, foreach fan-out, and retries disambiguate with the same
  `-i<n>`/`-a<n>` suffixes the generated labels use; a suffixed label
  that would pass the host's 64-character cap shrinks its base with a
  digest of the full name, like the generated labels do.
- **Ports**: inputs and outputs of type `text` or `json`. An input binds
  `"from": "<state_id>.<output_name>"`; types must match, duplicates are
  rejected, and nothing can read from a resident. Bound values render into
  `{input_name}` placeholders (one pass; inputs without a placeholder are
  appended in a trailing `## Inputs` section). A required input whose source
  has not settled yet keeps the entry pending; over a settled source that
  offers no value (an errored settle, a port the settle captured no value
  for, or a JSON capture failure) it fails the dependent entry, while
  `"optional": true` binds a null sentinel in every no-value case (a
  source that offers no value is not a value, so the dependent that
  declared the input optional proceeds). A required self-input is
  rejected at validation â€”
  `state X input 'name' cannot require itself: mark the self-input optional
  - a required one can never bind on the state's first entry` â€” while an
  optional self-input is the designed self-loop form (first entry binds
  null, re-entries bind the previous settle).
- **Transitions**: `{"from": ..., "to": ..., "on": "settled", "when": ...}`.
  Each settle is evaluated exactly once and every guard that passes fires
  (fan-out is legal); a fire onto a state at `max_entries` is recorded as a
  blocked transition. `from` may be a list of states: a join that fires
  once every source settled â€” once per source-settle combination â€” and may
  not carry a guard. Guards are `{"output": ..., "path": ..., "op": ...,
  "value": ...}` over the from-state's latest settle: `op` is one of `eq`,
  `ne`, `gt`, `gte`, `lt`, `lte`, `exists`, `contains`; `path` drills a
  dotted path into a `json` output; `eq`/`ne` compare JSON-strictly (a
  boolean never equals a number), comparison ops need a numeric value,
  `contains` a non-empty list, `exists` no value, and a missing or
  unparseable port fails every op except `exists`. A failed settle still
  fires guard-less transitions, so dependents under `continue` run; their
  required input over the failed source then fails the dependent entry,
  while an optional input over the failed source binds the null sentinel
  and the dependent proceeds.
- **Cycles are legal**: there is no acyclicity requirement â€” self-loops and
  back edges validate. The one rule is an entry state somewhere; a dag
  whose every node depends on another compiles to no entry states and is
  rejected.
- **foreach**: `{"over": "<input>", "max": 1..256}` expands one entry into
  one child per item of the named `json` input (clamped at `max`), each
  child rendered with its item bound as that input; an empty list settles
  the entry with no children.
- **Residents**: `"lifecycle": "resident"` states declare no outputs, no
  foreach, and no outgoing transitions, nothing reads from them, and their
  instance stays alive under the parent session after the run completes
  (stop the run to retire it).
- **Bounds and policies**: `run.max_parallel` (1..64, default 8) is the
  run's global budget of simultaneously running instances â€” not a
  per-node limit. `run.max_children` (default 10,000, capped at
  1,000,000) is the run's global budget of total admissions over its
  life â€” foreach expansions and retry re-spawns included (neither
  `max_parallel` nor `max_transitions` bounds children); reaching it
  pauses the run once, and `resume` continues past it as an explicit
  operator decision. `run.max_transitions` (default 10 per state, capped
  at 10,000) pauses the run once at the boundary, mid-settle; `resume`
  continues after the transitions that already fired without re-firing
  them. `run.budget_ms` pauses the run once when exceeded (in-flight
  children keep running). Per state: `max_entries` (default 1), `retries`
  (0..10, same rendered prompt), `budget_ms` (admission to settlement;
  exceeding it fails the attempt without a retry), and `failure_policy` â€”
  `fail_fast` (cancel every child, run failed), `continue` (entry stays
  errored; the run finishes and reports failed if any state errored), or
  `escalate` (the default: pause the run; resuming is the operator's
  decision).
- **Dead configurations fail loudly, never wedge**: a pending entry whose
  input source never settled, a `max_parallel` cap held entirely by
  never-settling residents with work queued, or nothing in flight and
  nothing pending each end the run as failed with the reason in the
  ledger. `wait` blocks on states are rejected at validation (not
  supported yet).

## Dag form

Sugar, not a second semantics: each node becomes a state entered once, a
node with no effective dependencies becomes an entry state, and the full
dependency set â€” `depends_on` plus every `inputs[].from` source â€” compiles
to ONE join transition, so a fan-in node waits for every parent. The
shipped review-sweep shape:

```python
rlm.harness.create_factory(
    "review-sweep",
    "Sweep the branch's changed files for findings, then merge them into one list.",
    id="review-sweep",
    dag={
        "run": {"budget_ms": 900_000, "max_parallel": 8},
        "nodes": [
            {
                "id": "files",
                "subagent": {"prompt": (
                    "List the files the current branch changes relative to the "
                    "base branch, capped at the eight most relevant. Return "
                    'a fenced json block of the form {"files": ["path/to/file", ...]}. '
                    "Output only the json block.")},
                "outputs": [{"name": "files", "type": "json"}],
            },
            {
                "id": "review",
                "subagent": {"prompt": (
                    "Review the changed file {files} for merge-blocking defects: "
                    "correctness bugs, regressions, unhandled error paths, missing "
                    "tests. Reply one short line: `<path>: <the most serious "
                    "problem, or 'clean'>`.")},
                "inputs": [{"name": "files", "type": "json", "from": "files.files"}],
                "outputs": [{"name": "found", "type": "text"}],
                "foreach": {"over": "files", "max": 8},
            },
            {
                "id": "report",
                "subagent": {"prompt": (
                    "Merge the review lines below into one fenced json block of "
                    'the form {"issues": [{"file": "path", "finding": "..."}]} '
                    "listing every file that is not clean. Output only the json "
                    "block.\n\n{found}")},
                "inputs": [{"name": "found", "type": "text", "from": "review.found"}],
            },
        ],
    },
)
```

## Run and steer

```python
result = await rlm.factory.run("pr-manager")
# {"run_id": "...", "spec_id": "pr-manager", "nodes": 4, "max_parallel": 8,
#  "started": ["entry"], "pending": []}  â€” returns immediately.

status = await rlm.factory.status(result["run_id"])
status["state"]    # running | stopping | paused | done | failed | stopped
status["nodes"]    # per state: status, entries_used/max_entries, instances,
                   # latest answer_preview, error
status["events"]   # trailing ledger: spawned, settled, answer_captured,
                   # transition_fired, node_error, milestone, ...
status["usage"]    # spawns, settled, tool_uses, max_parallel, max_children, running,
                    # transitions_fired
status["needs_verify"]  # (when set) states whose child EXITED carrying a
                        # provisional answer - verify the remote state; the
                        # entry row carries the provisional_answer preview
status["pause_reason"]  # (paused) why the run paused; with "last_error" (the
status["last_error"]    # last admission/bind failure) and a one-line "remedy"
```

`graph()` and `watch()` are the live monitoring views this namespace
ships alongside the stacked live-view PR's TUI page:

```python
graph = await rlm.factory.graph(result["run_id"])
# {"run_id": "...", "spec_id": "pr-manager", "state": "running",
#  "machine": {"order": [...], "states": [...],
#              "transitions": [...], "run": {...}},
#  "nodes": [...], "active_nodes": [...], "last_fired": [...],
#  "events": [...], "usage": {...}, "budget": {"limit_ms": ...,
#  "consumed_ms": ...}}  â€” structure fused with live state.

every = await rlm.factory.graph()        # every live run ({"runs": [...]})
spec = await rlm.factory.graph("pr-manager")  # a stored spec's static graph

watched = await rlm.factory.watch(result["run_id"], 30)
# the same fused snapshot plus "changed" â€” the call blocks until the
# run's state/instance shape changes or the bounded timeout elapses,
# so one call streams a run's progress without polling `status()`.
```

- `graph(ref)` fuses the machine's structure (states, guarded
  transitions, the declared order) with the live run's overlay (the
  node reports, active nodes, recently fired edges, the event tail,
  usage, budget consumed); a stored spec id answers the static
  structure, and no ref answers every live run.
- `watch(run_id, timeout)` returns immediately with the snapshot when
  nothing changed, blocks until the run's state/instance shape changes,
  and answers `"changed": false` on the bounded timeout.

- `run` re-validates the spec and resolves every subagent reference first,
  reporting all failures in one `ValueError` and starting nothing on any
  failure; `name=` labels the run in status and the TUI.
- Pause and failure notices (escalate, budget, max_transitions,
  max_children, failed, finished) arrive as quiet notices in the
  conversation once per kind per run, the pause notices with the resume
  call spelled out â€” a paused run does not need polling to be noticed.
- `stop(run_id)` cancels every running child of the run (idempotent);
  `resume(run_id)` continues a paused run and raises on a non-paused one.
- The activity lane the daemon and TUI speak is camelCase on the wire
  (`runId`, `specId`, `timeoutMs`); the kernel API here
  (`rlm.factory.*`) is snake_case.

## Discovering machines

- The machine library: machines are `MACHINE.md` files (frontmatter plus
  one fenced `machine-spec` block), one directory per machine, resolved
  from two levels â€” the bundled seeds shipped inside the runtime (visible
  in every install; `RESEC_MACHINES_DIR` redirects the level at a
  team directory) first, the personal `machines/` library under the agent
  dir second; the earlier level wins on name conflicts. `resec
  factory list | import | export` manages them: list shows only what
  parses and validates (broken files print as warnings), import runs the same
  write-time validation as a stored spec so an invalid machine never
  persists, and export copies a library machine verbatim to a fresh path
  (an existing target is refused, never overwritten). `rlm.factory.run('<name>')`
  runs a library machine directly without creating a harness entry; a
  machine that exists but is broken names its errors
  instead of pretending the name is unknown. The bundled seeds are
  `builder`, `pr-manager`, and `review-sweep`; the worked examples above
  derive from their shapes.
- The TUI factory page: the activity dock's `âš™ N factory` group (Enter or
  click) opens one live diagram per run, newest run first. The up/down
  arrows move the run selection, Enter opens the selected run's action
  rows (stop, or resume first while the run is paused â€” the arrows walk
  the rows, Enter runs the tracked action), and Esc backs out of the rows
  before it closes the page.

## Safety

- Every state spawns real children that spend budget. Bound loops with
  `max_entries`, `max_transitions`, and `run.max_children` (total
  admissions); the default `escalate` policy pauses
  instead of failing, so read `status` (or the notice) before resuming.
- Outputs bind from the child's full final answer (the collect envelope
  carries it; the executor caps its own capture at 8,192 characters): a
  fenced json output block binds whole as long as it fits that cap, so
  keep declared outputs compact â€” the rosters and ledger previews stay
  ~160 characters â€” and let the full answer live in the child's session.
- Run registries live in kernel memory: a kernel restart loses `status`
  for old runs, but the children keep running under the supervisor
  (`rlm.list_subagents` sees them). Stop runs before restarting, or
  delete the children by hand afterwards.
- Residents outlive their run; stop the run (or tear down the session) to
  retire them. Prefer `rlm.factory.stop(run_id)` over deleting a factory
  child by hand â€” the executor claims and cancels children itself, and a
  hand deletion surfaces as a child failure through the state's policy.
"""
