"""`docs/config.md` must agree with `wess/config/default.yaml`.

The reference tables are the user-facing copy of every default. This test
checks both directions of that claim: each table lists exactly the fields of
the model named by its section, and every `Default` cell that states a single
value matches the shipped YAML at that dotted path.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from wess.config.defaults import default_section
from wess.config.user_models import ScanConfig

DOC_PATH = Path(__file__).resolve().parents[1] / "docs" / "config.md"
FIELD_TABLE_HEADER = ["Field", "Type", "Default", "Impact"]


def _sections(model: type[BaseModel], prefix: str = "") -> dict[str, type[BaseModel]]:
    """Every section path in the config tree -> the model whose fields its table must list.

    Derived by walking ``ScanConfig``, so a section added to the models is
    automatically held against the docs instead of needing this list updated.
    """
    sections: dict[str, type[BaseModel]] = {prefix: model}
    for name, field in model.model_fields.items():
        annotation = field.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            sections.update(_sections(annotation, f"{prefix}.{name}" if prefix else name))
    return sections


SECTIONS: dict[str, type[BaseModel]] = _sections(ScanConfig)

_HEADING_TOKEN = re.compile(r"`([^`]+)`")
_TOKEN_IN_CELL = re.compile(r"^`([^`]+)`$")


def _heading_section(line: str) -> str | None:
    """The section a heading documents: the empty string for the root
    ``ScanConfig`` table, the named section when a backtick token matches
    one, else ``None``."""
    tokens: list[str] = _HEADING_TOKEN.findall(line)
    if "ScanConfig" in tokens:
        return ""
    for token in tokens:
        if token in SECTIONS:
            return token
    return None


def _rows_by_section(text: str) -> dict[str, list[list[str]]]:
    """Data rows of every ``Field | Type | Default | Impact`` table."""
    rows: dict[str, list[list[str]]] = {}
    section: str | None = None
    table: list[list[str]] | None = None
    previous_was_row = False
    for line in text.splitlines():
        if line.startswith("#"):
            section = _heading_section(line)
            table = None
            previous_was_row = False
            continue
        is_row = line.startswith("|")
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if is_row and not previous_was_row:
            # First line of a table decides whether we track it.
            table = rows.setdefault(section, []) if section in SECTIONS and cells == FIELD_TABLE_HEADER else None
        if table is not None and is_row and cells != FIELD_TABLE_HEADER and not set("".join(cells)) <= {"-", ":"}:
            table.append(cells)
        previous_was_row = is_row
    return rows


def _shipped(section: str, field: str) -> Any:
    """The shipped value of *field* in *section*, read through the section accessor."""
    section_data = default_section(section)
    assert field in section_data, f"{section}.{field or 'root'} is not in default.yaml"
    return section_data[field]


def test_every_section_has_a_field_table() -> None:
    documented = set(_rows_by_section(DOC_PATH.read_text(encoding="utf-8")))
    assert documented == set(SECTIONS)


def test_tables_list_exactly_the_model_fields() -> None:
    for section, rows in _rows_by_section(DOC_PATH.read_text(encoding="utf-8")).items():
        documented = {row[0].strip("`") for row in rows}
        assert documented == set(SECTIONS[section].model_fields), section


def test_documented_defaults_match_the_shipped_yaml() -> None:
    for section, rows in _rows_by_section(DOC_PATH.read_text(encoding="utf-8")).items():
        for row in rows:
            stated = _TOKEN_IN_CELL.match(row[2])
            if stated is None:
                continue  # a prose cell (pattern lists, "see below") states no single value
            field = row[0].strip("`")
            assert yaml.safe_load(stated.group(1)) == _shipped(section, field), f"{section}.{field or 'root'}"
