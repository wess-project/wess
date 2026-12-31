"""Parsed parameters of captured request bodies.

The request-body capture (:mod:`wess.core.network`) stores whole text
bodies; the body consumers — the IDOR pass (``vuln.py``) and the
request-body secret scan (``postprocess.py``) — both read one as
``(parameter path, value)`` pairs.  One parser serves both: a JSON
object's scalar leaves (nested objects and arrays included, paths dotted
— ``user.id``), or a form-encoded payload's fields.  Booleans and nulls
carry no parameter: neither an object reference nor a secret value.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from urllib.parse import parse_qsl


def iter_body_params(body: str, max_depth: int | None = None) -> Iterator[tuple[str, str]]:
    """Yield ``(path, value)`` pairs for the scalar parameters of *body*.

    A body starting with ``{`` or ``[`` is parsed as JSON — a malformed or
    pathologically nested one yields nothing (``json.loads`` raises rather
    than returning a partial value); anything else is parsed as
    form-encoded.  Nested containers are walked while at most *max_depth*
    levels below the top level remain (``None``: no bound — the capture
    cap already bounds the work); list elements contribute the path of
    their containing object (``items.id``, no index).  A form field with
    an empty name carries no parameter identity and is skipped; repeated
    fields yield one pair each.
    """
    stripped = body.strip()
    if not stripped:
        return
    if stripped[0] in "{[":
        try:
            parsed = json.loads(stripped)
        except (ValueError, RecursionError):
            return
        yield from _json_params(parsed, max_depth)
        return
    for name, value in parse_qsl(stripped, keep_blank_values=True):
        if name:
            yield name, value


def _json_params(node: object, max_depth: int | None) -> Iterator[tuple[str, str]]:
    """Walk parsed JSON to its scalar leaves: ``(dotted path, text)``."""
    stack: list[tuple[object, str, int]] = [(node, "", 0)]
    while stack:
        current, path, depth = stack.pop()
        if isinstance(current, dict):
            for name, value in current.items():
                child = f"{path}.{name}" if path else str(name)
                if isinstance(value, (dict, list)):
                    if max_depth is None or depth + 1 <= max_depth:
                        stack.append((value, child, depth + 1))
                elif value is not None and not isinstance(value, bool):
                    yield child, str(value)
        elif isinstance(current, list) and (max_depth is None or depth < max_depth):
            stack.extend((value, path, depth + 1) for value in current if isinstance(value, (dict, list)))
