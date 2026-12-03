"""TEMS plugin system.

Import :func:`register_collector` and :func:`register_detector` from here to
write a plugin. Importing this package also registers the built-in plugins:
``system``, ``synthetic`` and ``pcap`` collectors, ``isolation_forest`` detector.
"""

from tems.plugins import builtin, pcap  # noqa: F401  (registers the built-ins)
from tems.plugins.registry import (
    ENTRY_POINT_GROUP,
    PluginError,
    PluginRegistry,
    register_collector,
    register_detector,
    registry,
)

__all__ = [
    "ENTRY_POINT_GROUP",
    "PluginError",
    "PluginRegistry",
    "register_collector",
    "register_detector",
    "registry",
]
