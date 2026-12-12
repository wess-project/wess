"""Public API of the configuration layer.

One composition root: :func:`load_config` layers ``default.yaml`` <
``--config`` file < caller overrides into a single validated
:class:`~wess.config.user_models.ScanConfig`, so library callers reach components
with the same values the CLI used.  Single sections are reached through the
loaded tree: attribute access or :meth:`ScanConfig.section`.  A model's
``_from_default_config`` builds one section from the shipped file alone and
exists only for tests; production code never bypasses the layering.
"""

from wess.config.defaults import ConfigError
from wess.config.engine_models import (
    CacheEngine,
    GithubFeedSettings,
    NvdFeedSettings,
    OsvFeedSettings,
    RiskMapping,
    SecretPatterns,
    SyncFeedSettings,
)
from wess.config.loading import load_config, merge_config_data
from wess.config.user_models import (
    CliScanSettings,
    CliSettings,
    CliSyncCacheSettings,
    ScanConfig,
    SectionModel,
    StorageConfig,
    WalkerConfig,
)
from wess.config.vocabulary import CVE_SOURCES, OUTPUT_FORMATS, STORAGE_SURFACES

__all__ = [
    "CVE_SOURCES",
    "OUTPUT_FORMATS",
    "STORAGE_SURFACES",
    "CacheEngine",
    "CliScanSettings",
    "CliSettings",
    "CliSyncCacheSettings",
    "ConfigError",
    "GithubFeedSettings",
    "NvdFeedSettings",
    "OsvFeedSettings",
    "RiskMapping",
    "ScanConfig",
    "SecretPatterns",
    "SectionModel",
    "StorageConfig",
    "SyncFeedSettings",
    "WalkerConfig",
    "load_config",
    "merge_config_data",
]
