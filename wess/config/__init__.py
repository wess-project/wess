"""Public API of the configuration layer.

One composition root: :func:`load_config` layers ``default.yaml`` <
``--config`` file < caller overrides into a single validated
:class:`~wess.config.models.ScanConfig`, so library callers reach components
with the same values the CLI used.  Single sections are reached through the
loaded tree: attribute access or :meth:`ScanConfig.section`.  A model's
``_from_default_config`` builds one section from the shipped file alone and
exists only for tests; production code never bypasses the layering.
"""

from wess.config.defaults import ConfigError
from wess.config.loading import load_config, merge_config_data
from wess.config.models import (
    CVE_SOURCES,
    OUTPUT_FORMATS,
    STORAGE_SURFACES,
    CacheConfig,
    CliScanSettings,
    CliSettings,
    CliSyncCacheSettings,
    GithubFeedSettings,
    NetworkConfig,
    NvdFeedSettings,
    OsvFeedSettings,
    RiskMapping,
    ScanConfig,
    SecretPatterns,
    SectionModel,
    StorageConfig,
    SyncFeedSettings,
    WalkerConfig,
)

__all__ = [
    "CVE_SOURCES",
    "OUTPUT_FORMATS",
    "STORAGE_SURFACES",
    "CacheConfig",
    "CliScanSettings",
    "CliSettings",
    "CliSyncCacheSettings",
    "ConfigError",
    "GithubFeedSettings",
    "NetworkConfig",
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
