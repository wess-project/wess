"""Parsed parameters of captured request bodies.

The request-body capture (:mod:`wess.core.network`) stores whole text
bodies; the body consumers — the IDOR pass (``vuln.py``) and the
request-body secret scan (``postprocess.py``) — both read one as
``(parameter path, value)`` pairs.  One parser serves both: a JSON
object's scalar leaves (nested objects and arrays included, paths dotted
— ``user.id``), an XML body's leaf elements (paths dotted, namespace URIs
stripped), a form-encoded payload's fields, or — when the request's
Content-Type names a boundary — a ``multipart/form-data`` body's fields.
Booleans and nulls carry no parameter: neither an object reference nor a
secret value.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from urllib.parse import parse_qsl

# xml.etree is bandit-blacklisted for untrusted-XML attacks; the
# DOCTYPE/entity rejection in _xml_params removes the expansion vector
# and the capture cap bounds the input.
from xml.etree.ElementTree import Element, ParseError, fromstring  # nosec B405

#: The ``boundary`` parameter of a multipart Content-Type, quoted or bare.
_BOUNDARY_RE = re.compile(r"boundary\s*=\s*(?:\"([^\"]+)\"|([^;\s]+))", re.IGNORECASE)

#: The ``name`` parameter of a part's Content-Disposition, quoted or bare.
_FORM_DATA_NAME_RE = re.compile(r"name\s*=\s*(?:\"([^\"]*)\"|([^;\r\n]+))", re.IGNORECASE)


def iter_body_params(body: str, max_depth: int | None = None, content_type: str = "") -> Iterator[tuple[str, str]]:
    """Yield ``(path, value)`` pairs for the scalar parameters of *body*.

    A Content-Type naming a ``boundary`` is parsed as ``multipart/form-data``
    — every part with a name contributes its value (file parts included;
    their content is the capture's text of the file).  A body starting with
    ``{`` or ``[`` is parsed as JSON — a malformed or pathologically nested
    one yields nothing (``json.loads`` raises rather than returning a
    partial value).  A body starting with ``<`` is parsed as XML — a
    malformed one yields nothing, and one declaring a DOCTYPE or an entity
    is not parsed at all (the entity-expansion attack vector).  Anything
    else is parsed as form-encoded.  Nested containers are walked while at
    most *max_depth* levels below the top level remain (``None``: no bound
    — the capture cap already bounds the work); a scalar leaf — a JSON
    value, an XML leaf element — is contributed by the frame holding it,
    and a container contributes the path of the frame holding it (``items.id``
    for a JSON list element, ``items.item`` for a repeated XML element, no
    index).  A field with an empty name carries no parameter identity and
    is skipped, in every shape; repeated fields yield one pair each.
    *max_depth* is meaningless for multipart parts — their values are flat
    strings.
    """
    boundary = _multipart_boundary(content_type)
    if boundary:
        yield from _multipart_params(body, boundary)
        return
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
    if stripped[0] == "<":
        yield from _xml_params(stripped, max_depth)
        return
    for name, value in parse_qsl(stripped, keep_blank_values=True):
        if name:
            yield name, value


def _multipart_boundary(content_type: str) -> str:
    """The boundary of a multipart Content-Type, or ``""``."""
    match = _BOUNDARY_RE.search(content_type)
    if match is None:
        return ""
    return (match.group(1) if match.group(1) is not None else match.group(2)).strip()


def _multipart_params(body: str, boundary: str) -> Iterator[tuple[str, str]]:
    """Yield ``(field name, value)`` pairs of a multipart body.

    The body is cut at the closing delimiter (``--<boundary>--``) and
    split on ``--<boundary>``: every part between them contributes its
    Content-Disposition name and the text after the part headers' blank
    line, one trailing line break removed.  A part with no name carries
    no parameter identity; a truncated body's last part yields whatever
    was captured.
    """
    closing = body.find("--" + boundary + "--")
    if closing != -1:
        body = body[:closing]
    for segment in body.split("--" + boundary)[1:]:
        head, value = _split_part(segment.lstrip("\r\n"))
        name = _form_data_name(head)
        if not name:
            continue
        if value.endswith("\r\n"):
            value = value[:-2]
        elif value.endswith("\n"):
            value = value[:-1]
        yield name, value


def _split_part(part: str) -> tuple[str, str]:
    """The part headers and value, split at the first blank line."""
    for sep in ("\r\n\r\n", "\n\n"):
        idx = part.find(sep)
        if idx != -1:
            return part[:idx], part[idx + len(sep) :]
    return part, ""


def _form_data_name(head: str) -> str:
    """The Content-Disposition name of a part's headers, or ``""``."""
    for line in head.split("\n"):
        field, sep, value = line.rstrip("\r").partition(":")
        if not sep or field.strip().lower() != "content-disposition":
            continue
        match = _FORM_DATA_NAME_RE.search(value)
        if match is not None:
            return match.group(1) if match.group(1) is not None else match.group(2).strip()
    return ""


def _xml_params(body: str, max_depth: int | None) -> Iterator[tuple[str, str]]:
    """Walk an XML body to its leaf elements: ``(dotted path, text)``.

    A body declaring a DOCTYPE or an entity is not parsed at all — the
    entity-expansion attack vector (``xml.etree`` is not hardened against
    maliciously constructed data).  A leaf element — no element children —
    contributes its stripped text; an element with children contributes
    its path, its own text and its attributes skipped (namespace
    declarations dominate the attribute surface).  Repeated elements
    contribute the containing element's path, no index.
    """
    if "<!DOCTYPE" in body or "<!ENTITY" in body:
        return
    try:
        root = fromstring(body)  # nosec B314
    except (ParseError, RecursionError):
        return
    stack: list[tuple[Element, str, int]] = [(root, _xml_tag(root), 0)]
    while stack:
        node, path, depth = stack.pop()
        children = list(node)
        if not children:
            text = (node.text or "").strip()
            if text:
                yield path, text
            continue
        for child in children:
            child_path = f"{path}.{_xml_tag(child)}"
            if not list(child):
                # A leaf element: contributed by the frame holding it,
                # like a JSON scalar — no depth push needed.
                text = (child.text or "").strip()
                if text:
                    yield child_path, text
            elif max_depth is None or depth + 1 <= max_depth:
                stack.append((child, child_path, depth + 1))


def _xml_tag(node: Element) -> str:
    """The node's tag with any namespace URI stripped (``{urn}id`` → ``id``)."""
    return node.tag.rsplit("}", 1)[-1]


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
