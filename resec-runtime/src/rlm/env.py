"""Environment-sandbox RPC helpers for ReSec AI's RLM kernel.

Every method forwards a typed ``host_request`` to the Rust ReSec host when
``resec-env`` is wired on the active session.
"""

from __future__ import annotations

from typing import Any


async def _host_request(request_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    # Lazy import so `python -m rlm.repl` sets up the live `rlm.repl` alias first,
    # while unwrapping the host reply envelope via `rlm.host_request`.
    from . import host_request

    return await host_request(request_type, payload)


__all__ = [
    "create",
    "destroy",
    "download",
    "exec_command",
    "list_envs",
    "status",
    "upload",
]


async def list_envs() -> dict[str, Any]:
    """List active execution environments registered with the host."""
    return await _host_request("env.list")


async def create(
    kind: str,
    *,
    name: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Provision a new isolated environment via the host runtime."""
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("env.create requires a non-empty kind")
    payload: dict[str, Any] = {
        "kind": kind,
        "config": dict(config or {}),
    }
    if name is not None:
        payload["name"] = name
    return await _host_request("env.create", payload)


async def status(env_id: str) -> dict[str, Any]:
    """Fetch current lifecycle status for ``env_id``."""
    if not isinstance(env_id, str) or not env_id.strip():
        raise ValueError("env.status requires a non-empty env_id")
    return await _host_request("env.status", {"envId": env_id})


async def destroy(env_id: str) -> dict[str, Any]:
    """Destroy ``env_id`` and reap any attached resources."""
    if not isinstance(env_id, str) or not env_id.strip():
        raise ValueError("env.destroy requires a non-empty env_id")
    return await _host_request("env.destroy", {"envId": env_id})


async def exec_command(
    env_id: str,
    command: str,
    *,
    timeout_ms: int | None = None,
    cwd: str | None = None,
) -> dict[str, Any]:
    """Execute a command inside ``env_id`` via the host sandbox bridge."""
    if not isinstance(env_id, str) or not env_id.strip():
        raise ValueError("env.exec_command requires a non-empty env_id")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("env.exec_command requires a non-empty command")
    payload: dict[str, Any] = {
        "envId": env_id,
        "command": command,
    }
    if timeout_ms is not None:
        payload["timeoutMs"] = int(timeout_ms)
    if cwd is not None:
        payload["cwd"] = cwd
    return await _host_request("env.exec", payload)


async def upload(env_id: str, local_path: str, remote_path: str) -> dict[str, Any]:
    """Upload ``local_path`` to ``remote_path`` in ``env_id``."""
    for label, value in (
        ("env_id", env_id),
        ("local_path", local_path),
        ("remote_path", remote_path),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"env.upload requires a non-empty {label}")
    return await _host_request(
        "env.upload",
        {
            "envId": env_id,
            "localPath": local_path,
            "remotePath": remote_path,
        },
    )


async def download(env_id: str, remote_path: str, local_path: str) -> dict[str, Any]:
    """Download ``remote_path`` from ``env_id`` to ``local_path``."""
    for label, value in (
        ("env_id", env_id),
        ("remote_path", remote_path),
        ("local_path", local_path),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"env.download requires a non-empty {label}")
    return await _host_request(
        "env.download",
        {
            "envId": env_id,
            "remotePath": remote_path,
            "localPath": local_path,
        },
    )
