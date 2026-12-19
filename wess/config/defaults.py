"""Access to the shipped default configuration values.

``wess/config/default.yaml`` is the single source of truth for every default
value.  This module is the only place that knows where that file lives, so both
the layered configuration loader (:mod:`wess.config.loading`, which layers
``--config`` files and CLI overrides on top and validates the result) and the
test-only section helper (:meth:`wess.config.user_models.SectionModel._from_default_config`)
read the values here instead of restating them.

It deliberately imports nothing from :mod:`wess.cli`, :mod:`wess.core` or
:mod:`wess.db` so it stays usable from the lower layers.  Field and range
declarations belong to the models (:mod:`wess.config.user_models`,
:mod:`wess.config.engine_models`); this module parses the shipped files, caches each parse keyed by the resolved path, and
hosts the helpers the configuration layers share:

* :func:`read_mapping` -- the single mapping-file read (YAML or JSON by suffix)
  for every configuration file: the shipped ``default.yaml`` and a user
  ``--config`` file.  :func:`read_text` is its sibling for a shipped text asset
  (``secret_matcher.js``).
* :func:`validate_data` -- the single "data must carry exactly the model's
  fields, then validate."  :func:`default_section_model` applies it to
  one section of the shipped file.  :func:`engine_section_model` does the
  same for one section of the shipped engine config (tests only).
  :func:`wess.config.loading.load_config` applies it to the whole merged
  tree.
* :func:`deep_merge` / :func:`set_dotted` -- layering a partial override onto
  a section, and placing a single CLI flag value at a dotted path.
* :func:`format_violations` -- one message per validation error.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

CONFIG_DIR = Path(__file__).parent

#: Shipped default configuration; this file is the single source of truth for
#: default values.
DEFAULT_CONFIG_PATH = CONFIG_DIR / "default.yaml"

#: Shipped engine configuration directory; the single source of truth for
#: the engine-only values (operational bounds, name lists, curated
#: knowledge) that are NOT user-facing knobs.  One YAML file per top-level
#: section, deep-merged in sorted order by :func:`load_engine_default_data`.
#: Loaded separately from DEFAULT_CONFIG_PATH and never merged with it (see
#: :mod:`wess.config.loading`): engine data is maintainer-managed, never
#: printed by ``wess show-config``, absent from docs/config.md apart from a
#: directory-level note, and every field is required (parity with the models
#: is enforced by validate_data).
ENGINE_CONFIG_DIR = CONFIG_DIR / "engine"


class ConfigError(Exception):
    """Raised for any configuration problem (missing file, bad YAML, validation).

    *violations* optionally carries the individual per-field messages so CLI
    commands can enumerate them; ``str(self)`` holds the full formatted text.
    """

    def __init__(self, message: str, violations: Sequence[str] | None = None) -> None:
        super().__init__(message)
        self.violations: list[str] = list(violations) if violations is not None else []


def read_mapping(path: Path, *, label: str, allow_empty: bool = False, cached: bool = False) -> dict[str, Any]:
    """Read *path* as a mapping, parsing it as YAML or JSON according to its suffix.

    The single mapping-file read for every configuration file: the shipped
    ``default.yaml`` and a user ``--config`` file both
    come through here, so the failure wording, the root check
    (:func:`_require_mapping`) and the caching are shared.  *label* names the
    file kind in error messages (``"Default config"`` for the shipped file,
    ``"Config"`` for a user ``--config`` file).  Failures are
    :class:`ConfigError`: unreadable file -> ``"<label> file not found:
    <path>"``, unparseable -> ``"Invalid YAML in <path>: <reason>"`` (JSON for a
    ``.json`` suffix), non-mapping root -> ``"<label> root must be a mapping,
    got <type>"``.  With *allow_empty*, a file that parses to ``null`` yields
    ``{}`` (a user file may be empty; the shipped file may not).

    With *cached* the path is resolved and the parse memoized per resolved path,
    so a file the package ships is read at most once per process and a test that
    redirects one of the shipped paths gets its own entry; the caller then treats
    the result as read-only (see :func:`load_default_config_data` for the
    copy-on-return wrapper).  Without it the result is uncached and
    caller-owned.
    """
    if not cached:
        return _parse_mapping(path, label=label, allow_empty=allow_empty)
    return _read_mapping_cached(path.resolve(), label, allow_empty)


def read_text(path: Path, *, label: str, cached: bool = False) -> str:
    """Read a shipped text asset (``secret_matcher.js``) as UTF-8 text.

    The text sibling of :func:`read_mapping` for the assets a mapping reader
    cannot parse: the same failure wording (``"<label> file not found: <path>"``)
    and the same *cached* semantics, so an asset the package ships is read at
    most once per process.
    """
    if not cached:
        return _read_text(path, label=label)
    return _read_text_cached(path.resolve(), label)


def _parse_mapping(path: Path, *, label: str, allow_empty: bool) -> dict[str, Any]:
    """Read and parse one mapping file: JSON for a ``.json`` suffix, YAML otherwise."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        raise ConfigError(f"{label} file not found: {path}") from None
    fmt = "JSON" if path.suffix == ".json" else "YAML"
    try:
        raw = json.loads(text) if fmt == "JSON" else yaml.safe_load(text)
    except (yaml.YAMLError, json.JSONDecodeError) as e:
        raise ConfigError(f"Invalid {fmt} in {path}: {e}") from e
    if raw is None and allow_empty:
        return {}
    return _require_mapping(raw, label=label)


@lru_cache(maxsize=16)
def _read_mapping_cached(path: Path, label: str, allow_empty: bool) -> dict[str, Any]:
    """Memoized :func:`read_mapping` keyed by the already-resolved *path*."""
    return _parse_mapping(path, label=label, allow_empty=allow_empty)


def _read_text(path: Path, *, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        raise ConfigError(f"{label} file not found: {path}") from None


@lru_cache(maxsize=16)
def _read_text_cached(path: Path, label: str) -> str:
    """Memoized :func:`read_text` keyed by the already-resolved *path*."""
    return _read_text(path, label=label)


def _require_mapping(raw: Any, *, label: str) -> dict[str, Any]:
    """Return *raw* as a mapping or raise ``"<label> root must be a mapping, got <type>"``."""
    if not isinstance(raw, dict):
        raise ConfigError(f"{label} root must be a mapping, got {type(raw).__name__}")
    return raw


def reset_config_caches() -> None:
    """Drop every cached file read (tests that redirect the shipped files call this)."""
    _read_mapping_cached.cache_clear()
    _read_text_cached.cache_clear()


def load_default_config_data() -> dict[str, Any]:
    """Return the raw default config mapping.

    ``DEFAULT_CONFIG_PATH`` is read at call time so tests can redirect it.
    The parsed file is cached per path (see :func:`read_mapping`); the
    returned mapping is a deep copy, so callers may freely mutate it without
    poisoning the cache.
    """
    return copy.deepcopy(read_mapping(DEFAULT_CONFIG_PATH, label="Default config", cached=True))


def load_engine_default_data() -> dict[str, Any]:
    """Return the raw engine config mapping.

    The engine-only counterpart of :func:`load_default_config_data`: it reads
    every ``*.yaml`` file in ``ENGINE_CONFIG_DIR`` (``wess/config/engine/``,
    one file per top-level section) at call time so tests can redirect the
    directory, deep-merges the sections in sorted file order, caches each
    parsed file per path, and returns a deep copy callers may mutate.  This
    data is never merged with the user default config — it is the
    maintainer-managed engine surface.
    """
    merged: dict[str, Any] = {}
    for path in sorted(ENGINE_CONFIG_DIR.glob("*.yaml")):
        merged = deep_merge(merged, read_mapping(path, label=f"Engine config ({path.stem})", cached=True))
    return copy.deepcopy(merged)


def deep_merge(base: dict[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    """Return *base* with *overlay* applied, recursing into nested mappings.

    A section present in *overlay* is merged field-by-field, so overriding one
    field of a section keeps the base values for its siblings (a config file
    setting ``walker.max_depth`` must not replace the whole section and
    thereby drop its other mandatory fields).  Lists and scalars — including
    ``None`` — replace wholesale.
    """
    merged = dict(base)
    for key, value in overlay.items():
        current = merged.get(key)
        if isinstance(current, dict) and isinstance(value, Mapping):
            merged[key] = deep_merge(current, value)
        else:
            merged[key] = value
    return merged


def set_dotted(overrides: dict[str, Any], dotted: str, value: Any) -> None:
    """Store *value* under the dotted key *dotted* in *overrides*.

    Lets a caller state an override by its config path (``"walker.max_depth"``)
    instead of hand-building nested dicts: the sections it does not name are
    left out entirely, so :func:`deep_merge` keeps their shipped values.  Used
    by the CLI, where every option maps to one dotted key.
    """
    *parents, leaf = dotted.split(".")
    node = overrides
    for part in parents:
        node = node.setdefault(part, {})
    node[leaf] = value


def format_violations(exc: Exception) -> list[str]:
    """Turn a validation exception into one human-readable message per violation."""
    if not isinstance(exc, ValidationError):
        return [str(exc)]
    violations: list[str] = []
    for err in exc.errors():
        field = ".".join(str(part) for part in err["loc"])
        msg = err["msg"]
        if err["type"] == "value_error":
            msg = str(err.get("ctx", {}).get("error", msg))
        violations.append(f"{field}: {msg}")
    return violations


def validate_data[T: BaseModel](data: Mapping[str, Any], model_cls: type[T], *, label: str) -> T:
    """Build *model_cls* from *data*, enforcing parity and then the model.

    The single validation path for every configuration source, whichever
    layer collected the data: the shipped default config
    (``label="Default config section 'cache'"``), or a user ``--config`` file
    merged over it (``label="Config"``).

    The data must carry exactly the model's fields — drift in either
    direction is a hard error naming the offending keys — and *every* model
    field must be present, so no layer relies on a Python-side default the
    data does not state.  The data is then run through the model, enforcing
    its constraints wherever the values came from; failures raise
    :class:`ConfigError` with every violation listed in the message and in
    ``violations``.
    """
    model_fields = set(model_cls.model_fields)
    unknown = sorted(set(data) - model_fields)
    missing = sorted(model_fields - set(data))
    if unknown:
        raise ConfigError(f"{label} has unknown fields: {', '.join(unknown)}")
    if missing:
        raise ConfigError(f"{label} is missing mandatory fields: {', '.join(missing)}")
    try:
        return model_cls.model_validate(data)
    except ValidationError as e:
        violations = format_violations(e)
        raise ConfigError(
            f"{label} failed validation:\n  - " + "\n  - ".join(violations),
            violations=violations,
        ) from None


def _section_node(node: Any, dotted: str, *, label: str) -> dict[str, Any]:
    """Walk the dotted *path* through mapping *node*; drift is a ConfigError."""
    for part in dotted.split(".") if dotted else []:
        if not isinstance(node, dict) or part not in node:
            raise ConfigError(f"{label} is missing mandatory section '{dotted}' (no '{part}' key)")
        node = node[part]
    if not isinstance(node, dict):
        raise ConfigError(f"{label} section '{dotted}' must be a mapping, got {type(node).__name__}")
    return node


def default_section(dotted: str, *, label: str = "Default config") -> dict[str, Any]:
    """Return the mapping addressed by *dotted* (e.g. ``"cli.scan"``).

    An empty *dotted* addresses the whole root mapping.  The shipped-file
    read is copy-on-return, so callers may mutate the result.  *label* names
    the data source in error messages.  Raises :class:`ConfigError` if the
    section is absent or not a mapping.
    """
    return _section_node(load_default_config_data(), dotted, label=label)


def default_section_model[T: BaseModel](
    dotted: str,
    model_cls: type[T],
    *,
    overrides: Mapping[str, Any] | None = None,
    label: str = "Default config",
) -> T:
    """Build *model_cls* from the section *dotted* (e.g. ``"cli.scan"``) of the shipped config.

    The data comes from the shipped default config (see
    :func:`default_section`); an already-loaded tree needs no rebuild --
    :meth:`wess.config.user_models.ScanConfig.section` returns its validated
    child.  *overrides* (a partial mapping of knobs, deep-merged with the same
    semantics as :func:`deep_merge` / :func:`wess.config.loading.load_config`) lets
    a caller or test change a single value without restating the section.  The
    merged section then goes through :func:`validate_data`, which enforces
    field parity with the model and the model's own constraints; failures
    raise :class:`ConfigError` naming the offending keys or listing every
    violation.
    """
    section = default_section(dotted, label=label)
    if overrides:
        section = deep_merge(section, overrides)
    where = f"section '{dotted}'" if dotted else "root"
    return validate_data(section, model_cls, label=f"{label} {where}")


def engine_section_model[T: BaseModel](
    dotted: str,
    model_cls: type[T],
    *,
    overrides: Mapping[str, Any] | None = None,
    label: str = "Engine config",
) -> T:
    """Build *model_cls* from the section *dotted* of the shipped engine config.

    The engine counterpart of :func:`default_section_model`: the same
    deep-merge and single-pass validation semantics, reading
    ``wess/config/engine/`` instead of ``default.yaml``.  Production code
    never calls it — an engine section is consumed through the tree
    :func:`wess.config.loading.load_engine_config` builds — so, like
    ``SectionModel._from_default_config``, it exists for tests that need one
    engine section in isolation: the shipped values plus *overrides*.
    """
    section = _section_node(load_engine_default_data(), dotted, label=label)
    if overrides:
        section = deep_merge(section, overrides)
    where = f"section '{dotted}'" if dotted else "root"
    return validate_data(section, model_cls, label=f"{label} {where}")
