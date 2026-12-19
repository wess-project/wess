"""The one layered configuration loader.

The typed models live in :mod:`wess.config.user_models` and
:mod:`wess.config.engine_models`; the shipped default values live in
``wess/config/default.yaml`` and are read through
:mod:`wess.config.defaults`.  This module is the loading layer: it layers the
sources (``default.yaml`` < ``--config`` file < caller overrides), validates the
merged data in a single pass, and returns a whole-tree
:class:`~wess.config.user_models.ScanConfig`.

It lives in :mod:`wess.config` and is the only loader, so it is reachable from
library code as well as from the CLI: a caller that needs the shipped values for
a whole config calls :func:`load_config` with ``path=None`` instead of inventing
a second merge.  A typed section of the loaded tree is then the validated child
model itself, reachable through :meth:`wess.config.user_models.ScanConfig.section`,
so handing a component its section model never means re-reading the shipped
file.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wess.config.defaults import (
    DEFAULT_CONFIG_PATH,
    deep_merge,
    load_default_config_data,
    load_engine_default_data,
    read_mapping,
    validate_data,
)
from wess.config.engine_models import EngineConfig
from wess.config.user_models import ScanConfig


def merge_config_data(
    path: Path | None,
    overrides: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Merge shipped defaults, an optional config file, and caller overrides.

    Precedence (low to high): ``wess/config/default.yaml`` < file at *path*
    (when given) < *overrides* (CLI flags; entries that are ``None`` mean "not
    given" and are dropped).  Sections merge recursively (see
    :func:`wess.config.defaults.deep_merge`), so a file or flag may set a single
    nested field: a ``--config`` file setting ``walker.max_depth`` must not
    replace the whole ``walker`` section and thereby drop its other mandatory
    fields.  A missing file is a hard error only when a path was explicitly
    given.  *path* naming the shipped ``default.yaml`` itself is not merged:
    that file is already the base layer, so the layers are identical and
    skipping it keeps one read per file.  The result is raw data; validation
    happens once in :func:`load_config`.
    """
    data = load_default_config_data()
    if path is not None and path.resolve() != DEFAULT_CONFIG_PATH.resolve():
        data = deep_merge(data, read_mapping(path, label="Config", allow_empty=True))
    if overrides:
        data = deep_merge(data, {key: value for key, value in overrides.items() if value is not None})
    return data


def load_config(
    path: Path | None,
    overrides: Mapping[str, Any] | None = None,
) -> ScanConfig:
    """Build the whole config from the shipped defaults, an optional file, and overrides.

    Merge and validation happen in one pass: the merged data goes through
    :func:`wess.config.defaults.validate_data`, so on failure the
    :class:`wess.config.defaults.ConfigError` lists every violation in its
    message and in its ``violations`` attribute (for CLI rendering), including
    values of a config file no section accessor would have read.
    ``target_url`` may be empty (the shipped default is ``""`` and
    ``show-config`` has no URL); the ``scan`` command enforces a non-empty
    absolute http(s) URL at its own boundary.
    """
    return validate_data(merge_config_data(path, overrides), ScanConfig, label="Config")


def load_engine_config() -> EngineConfig:
    """Build the engine-only config from the shipped ``wess/config/engine/`` directory.

    The engine counterpart of :func:`load_config`, and deliberately its
    opposite in one respect: there is no merge.  Engine values are
    maintainer-managed data, not user-facing knobs, so this reads the shipped
    files alone (no ``--config`` layer, no CLI overrides) and validates it
    through :func:`wess.config.defaults.validate_data` — every field required,
    parity enforced, constraints applied.  A user config can never reach these
    values: :class:`~wess.config.engine_models.EngineConfig` is composed into
    :class:`~wess.config.engine_models.AppConfig` beside ``ScanConfig``, not merged
    with it, and ``ScanConfig`` forbids an ``engine`` key, so a user file
    naming one is a hard error rather than a silent override.
    """
    return validate_data(load_engine_default_data(), EngineConfig, label="Engine config")
