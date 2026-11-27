"""Knowledge-graph RPC helpers for ReSec AI's RLM kernel.

Every method forwards a typed ``host_request`` to the Rust ReSec host when
``resec-kg`` is wired on the active session.
"""

from __future__ import annotations

from typing import Any


async def _host_request(request_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    # Lazy import so `python -m rlm.repl` sets up the live `rlm.repl` alias first,
    # while unwrapping the host reply envelope via `rlm.host_request`.
    from . import host_request

    return await host_request(request_type, payload)


__all__ = [
    "add_entity",
    "add_relation",
    "neighbors",
    "query",
    "search",
    "stats",
]


async def query(
    query_text: str,
    *,
    limit: int | None = None,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run a structured or natural-language query against the knowledge graph."""
    if not isinstance(query_text, str) or not query_text.strip():
        raise ValueError("kg.query requires a non-empty query string")
    payload: dict[str, Any] = {"query": query_text}
    if limit is not None:
        payload["limit"] = int(limit)
    if filters is not None:
        payload["filters"] = dict(filters)
    return await _host_request("kg.query", payload)


async def search(
    text: str,
    *,
    kind: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Search knowledge-graph entities by text and optional kind."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("kg.search requires a non-empty search string")
    payload: dict[str, Any] = {"text": text}
    if kind is not None:
        payload["kind"] = kind
    if limit is not None:
        payload["limit"] = int(limit)
    return await _host_request("kg.search", payload)


async def neighbors(
    entity_id: str,
    *,
    relation: str | None = None,
    depth: int = 1,
) -> dict[str, Any]:
    """Return incident relations and neighbor entities for ``entity_id``."""
    if not isinstance(entity_id, str) or not entity_id.strip():
        raise ValueError("kg.neighbors requires a non-empty entity_id")
    payload: dict[str, Any] = {
        "entityId": entity_id,
        "depth": int(depth),
    }
    if relation is not None:
        payload["relation"] = relation
    return await _host_request("kg.neighbors", payload)


async def add_entity(
    kind: str,
    name: str,
    *,
    properties: dict[str, Any] | None = None,
    entity_id: str | None = None,
) -> dict[str, Any]:
    """Insert or update an entity node in the host knowledge graph."""
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("kg.add_entity requires a non-empty kind")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("kg.add_entity requires a non-empty name")
    payload: dict[str, Any] = {
        "kind": kind,
        "name": name,
        "properties": dict(properties or {}),
    }
    if entity_id is not None:
        payload["entityId"] = entity_id
    return await _host_request("kg.add_entity", payload)


async def add_relation(
    source_id: str,
    relation: str,
    target_id: str,
    *,
    properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Insert or update a directed relation edge in the host knowledge graph."""
    for label, value in (
        ("source_id", source_id),
        ("relation", relation),
        ("target_id", target_id),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"kg.add_relation requires a non-empty {label}")
    return await _host_request(
        "kg.add_relation",
        {
            "sourceId": source_id,
            "relation": relation,
            "targetId": target_id,
            "properties": dict(properties or {}),
        },
    )


async def stats() -> dict[str, Any]:
    """Return node/edge summary statistics for the active knowledge graph."""
    return await _host_request("kg.stats")
