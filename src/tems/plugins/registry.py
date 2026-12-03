"""Plugin registry and loaders.

Plugins are ordinary Python modules that subclass :class:`BaseCollector` or
:class:`BaseDetector` and register the class with a decorator::

    from tems.plugins import register_collector

    @register_collector("my_sensor")
    class MySensor(BaseCollector):
        ...

Plugins are found three ways: the built-ins, files in a ``--plugin-dir``, and
installed packages that declare a ``tems.plugins`` entry point.

Security: loading a plugin runs its code with the agent's privileges.

* On POSIX, files or directories writable by other users are refused.
* **Signatures:** with ``TEMS_PLUGIN_PUBKEY`` set, every ``--plugin-dir`` file
  must carry a valid Ed25519 signature (``<plugin>.py.sig``, see
  :mod:`tems.signing`) or it is refused. Without it, each plugin is loaded
  with a warning that it is unverified.
* The bytes that are verified are the bytes that run: the file is read once,
  checked, then compiled from memory. Re-reading it for import would let a
  file swapped between check and load slip through (time-of-check/time-of-use).
* Installed (entry-point) plugins cannot be signed this way, so they are
  refused while signature enforcement is on.
"""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import sys
import types
from collections.abc import Callable
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, TypeVar, cast

from tems.collector import BaseCollector
from tems.detector import BaseDetector
from tems.safeio import InputError, read_bytes_limited
from tems.sanitize import clean
from tems.signing import (
    MAX_PLUGIN_BYTES,
    PUBKEY_ENV,
    PluginSignatureError,
    read_signature,
    verification_key_from_env,
    verify_plugin,
)

log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "tems.plugins"

C = TypeVar("C", bound=type[BaseCollector])
D = TypeVar("D", bound=type[BaseDetector])


class PluginError(Exception):
    """A plugin could not be registered, found or loaded."""


class PluginRegistry:
    """Maps plugin names to collector and detector classes."""

    def __init__(self) -> None:
        """Create an empty registry."""
        self._collectors: dict[str, type[BaseCollector]] = {}
        self._detectors: dict[str, type[BaseDetector]] = {}
        self._loaded_files: set[Path] = set()

    # -- registration --------------------------------------------------------------

    def register_collector(
        self, name: str | None = None, *, override: bool = False
    ) -> Callable[[C], C]:
        """Class decorator registering a :class:`BaseCollector` subclass.

        Args:
            name: Registry name; defaults to the class's ``name`` attribute.
            override: Replace an existing plugin with the same name.
        """

        def decorator(cls: C) -> C:
            self._register(self._collectors, BaseCollector, cls, name, override)
            return cls

        return decorator

    def register_detector(
        self, name: str | None = None, *, override: bool = False
    ) -> Callable[[D], D]:
        """Class decorator registering a :class:`BaseDetector` subclass.

        Args:
            name: Registry name; defaults to the class's ``name`` attribute.
            override: Replace an existing plugin with the same name.
        """

        def decorator(cls: D) -> D:
            self._register(self._detectors, BaseDetector, cls, name, override)
            return cls

        return decorator

    @staticmethod
    def _register(
        table: dict[str, Any], base: type, cls: type, name: str | None, override: bool
    ) -> None:
        if not (isinstance(cls, type) and issubclass(cls, base)):
            raise PluginError(f"{cls!r} is not a subclass of {base.__name__}")
        key = name or getattr(cls, "name", None)
        if not key or key == "base":
            raise PluginError(f"{cls.__name__} needs a registry name")
        if key in table and table[key] is not cls and not override:
            raise PluginError(
                f"{base.__name__} plugin {key!r} is already registered by "
                f"{table[key].__module__}.{table[key].__name__}"
            )
        cls.name = key  # type: ignore[attr-defined]
        table[key] = cls

    # -- lookup --------------------------------------------------------------------

    def collector_names(self) -> list[str]:
        """Sorted names of registered collectors."""
        return sorted(self._collectors)

    def detector_names(self) -> list[str]:
        """Sorted names of registered detectors."""
        return sorted(self._detectors)

    def get_collector_class(self, name: str) -> type[BaseCollector]:
        """Return the collector class registered as ``name``."""
        return cast(type[BaseCollector], self._lookup(self._collectors, "collector", name))

    def get_detector_class(self, name: str) -> type[BaseDetector]:
        """Return the detector class registered as ``name``."""
        return cast(type[BaseDetector], self._lookup(self._detectors, "detector", name))

    def create_collector(self, name: str, **kwargs: Any) -> BaseCollector:
        """Instantiate the collector registered as ``name``."""
        return self.get_collector_class(name)(**kwargs)

    def create_detector(self, name: str, **kwargs: Any) -> BaseDetector:
        """Instantiate the detector registered as ``name``."""
        return self.get_detector_class(name)(**kwargs)

    @staticmethod
    def _lookup(table: dict[str, Any], kind: str, name: str) -> Any:
        try:
            return table[name]
        except KeyError:
            raise PluginError(
                f"unknown {kind} {name!r}; available: {', '.join(sorted(table)) or 'none'}"
            ) from None

    # -- loading -------------------------------------------------------------------

    def load_file(self, path: str | Path) -> None:
        """Import a plugin file so its decorators register its classes.

        Loading the same file twice is a no-op.

        Raises:
            PluginError: if the file is missing, unsafe, or fails to import.
        """
        path = Path(path).resolve()
        if path in self._loaded_files:
            return
        if not path.is_file() or path.suffix != ".py":
            raise PluginError(f"plugin {path} is not a .py file")
        _check_not_world_writable(path)

        # Read once; everything below works on these exact bytes.
        try:
            content = read_bytes_limited(path, MAX_PLUGIN_BYTES, "plugin")
            key = verification_key_from_env()
        except (InputError, PluginSignatureError) as exc:
            raise PluginError(str(exc)) from None
        if key is not None:
            try:
                verify_plugin(path.name, content, read_signature(path), key)
            except PluginSignatureError as exc:
                raise PluginError(f"refusing plugin {path}: {exc}") from None
            log.info("plugin %s: signature verified", path.name)
        else:
            log.warning(
                "plugin %s is UNSIGNED/UNVERIFIED (%s is not set): it runs with the agent's "
                "privileges; loading unverified code is a security risk",
                clean(path.name, 120),
                PUBKEY_ENV,
            )

        digest = hashlib.sha256(str(path).encode()).hexdigest()[:8]
        module_name = f"tems_user_plugins.{path.stem}_{digest}"
        module = types.ModuleType(module_name)
        module.__file__ = str(path)
        sys.modules[module_name] = module
        try:
            # Compile the verified bytes from memory, never re-read from disk (TOCTOU).
            code = compile(content, str(path), "exec", dont_inherit=True)
            exec(code, module.__dict__)  # noqa: S102  # nosec B102 - verified plugin bytes
        except Exception as exc:
            sys.modules.pop(module_name, None)
            raise PluginError(f"plugin {path} failed to load: {clean(exc, 300)}") from None
        self._loaded_files.add(path)
        log.info("loaded plugin file %s", path)

    def load_directory(self, directory: str | Path) -> list[Path]:
        """Load every ``*.py`` file in ``directory`` (not recursive).

        Files whose name starts with ``_`` are skipped.

        Returns:
            The files that were loaded, in name order.
        """
        directory = Path(directory)
        if not directory.is_dir():
            raise PluginError(f"plugin directory {directory} does not exist")
        _check_not_world_writable(directory)
        files = sorted(p for p in directory.glob("*.py") if not p.name.startswith("_"))
        for file in files:
            self.load_file(file)
        return files

    def load_entry_points(self, group: str = ENTRY_POINT_GROUP) -> list[str]:
        """Import plugins from installed packages declaring the entry point ``group``.

        A broken third-party plugin is logged and skipped so it cannot stop the agent.

        Returns:
            Names of the entry points that loaded.
        """
        loaded: list[str] = []
        discovered = list(entry_points(group=group))
        if discovered and os.environ.get(PUBKEY_ENV, "").strip():
            # Installed packages cannot carry a TEMS plugin signature: under
            # enforcement they would be a way around it, so they are not loaded.
            log.warning(
                "%s is set: refusing %d installed (entry-point) plugin(s) that cannot be "
                "signature-verified: %s",
                PUBKEY_ENV,
                len(discovered),
                ", ".join(clean(ep.name, 60) for ep in discovered),
            )
            return loaded
        for ep in discovered:
            try:
                ep.load()
            except Exception as exc:
                log.warning(
                    "plugin entry point %s failed to load: %s", clean(ep.name, 60), clean(exc, 200)
                )
                continue
            loaded.append(ep.name)
        return loaded


def _check_not_world_writable(path: Path) -> None:
    """Refuse plugin paths other users could modify (POSIX only)."""
    if os.name != "posix":
        return
    mode = path.stat().st_mode
    if mode & stat.S_IWOTH:
        raise PluginError(f"refusing to load {path}: it is writable by other users")


#: The process-wide registry used by the CLI and the decorators below.
registry = PluginRegistry()
register_collector = registry.register_collector
register_detector = registry.register_detector
