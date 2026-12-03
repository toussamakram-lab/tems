import os
import textwrap

import pytest

from tems.collector import BaseCollector, Sample
from tems.plugins import PluginError, PluginRegistry, registry
from tems.plugins.builtin import IsolationForestDetector, SyntheticCollector, SystemCollector

PLUGIN_SOURCE = textwrap.dedent(
    """
    import numpy as np
    from tems.collector import BaseCollector, Sample
    from tems.detector import BaseDetector
    from tems.plugins import register_collector, register_detector

    @register_collector("constant_{suffix}")
    class Constant(BaseCollector):
        feature_names = ("a", "b")
        realtime = False

        def collect(self):
            return Sample(0.0, {{"a": 1.0, "b": 2.0}})

    @register_detector("zero_{suffix}")
    class Zero(BaseDetector):
        def fit_matrix(self, X):
            pass

        def score_matrix(self, X):
            return np.zeros(len(X))
    """
)


def write_plugin(directory, suffix, name="my_plugin.py"):
    path = directory / name
    path.write_text(PLUGIN_SOURCE.format(suffix=suffix), encoding="utf-8")
    return path


def test_builtins_are_registered():
    assert registry.get_collector_class("system") is SystemCollector
    assert registry.get_collector_class("synthetic") is SyntheticCollector
    assert registry.get_detector_class("isolation_forest") is IsolationForestDetector


def test_create_with_kwargs():
    collector = registry.create_collector("synthetic", seed=3)
    assert isinstance(collector, SyntheticCollector)


def test_unknown_plugin_lists_available():
    with pytest.raises(PluginError, match="synthetic"):
        registry.get_collector_class("nope")


def test_duplicate_name_rejected_unless_override():
    reg = PluginRegistry()

    @reg.register_collector("dup")
    class First(BaseCollector):
        def collect(self) -> Sample:
            return Sample(0.0, {})

    with pytest.raises(PluginError, match="already registered"):

        @reg.register_collector("dup")
        class Second(BaseCollector):
            def collect(self) -> Sample:
                return Sample(0.0, {})

    @reg.register_collector("dup", override=True)
    class Third(BaseCollector):
        def collect(self) -> Sample:
            return Sample(0.0, {})

    assert reg.get_collector_class("dup") is Third


def test_non_subclass_rejected():
    with pytest.raises(PluginError):
        PluginRegistry().register_detector("bad")(object)  # type: ignore[arg-type]


def test_load_directory(tmp_path):
    reg_before = set(registry.collector_names())
    write_plugin(tmp_path, "dir")
    (tmp_path / "_private.py").write_text("raise RuntimeError('must be skipped')")
    loaded = registry.load_directory(tmp_path)

    assert [p.name for p in loaded] == ["my_plugin.py"]
    assert set(registry.collector_names()) - reg_before == {"constant_dir"}
    collector = registry.create_collector("constant_dir")
    assert collector.collect().features == {"a": 1.0, "b": 2.0}
    detector = registry.create_detector("zero_dir", feature_names=collector.feature_names)
    detector.fit(collector.collect_many(3))
    assert detector.score(collector.collect()) == 0.0

    registry.load_directory(tmp_path)  # loading again is a no-op, not a duplicate error


def test_broken_plugin_reports_error(tmp_path):
    path = tmp_path / "broken.py"
    path.write_text("raise ImportError('nope')", encoding="utf-8")
    with pytest.raises(PluginError, match="failed to load"):
        PluginRegistry().load_file(path)


def test_missing_directory():
    with pytest.raises(PluginError):
        PluginRegistry().load_directory("does/not/exist")


@pytest.mark.skipif(os.name != "posix", reason="permission bits are POSIX-only")
def test_world_writable_plugin_refused(tmp_path):
    path = write_plugin(tmp_path, "ww")
    path.chmod(0o666)
    with pytest.raises(PluginError, match="writable by other users"):
        PluginRegistry().load_file(path)
