import pytest

from tems.collector import FEATURES, BaseCollector, Sample
from tems.plugins.builtin import SyntheticCollector


def test_base_collector_is_abstract():
    with pytest.raises(TypeError):
        BaseCollector()  # type: ignore[abstract]


def test_synthetic_sample_has_all_features():
    sample = SyntheticCollector(seed=0).collect()
    assert set(sample.features) == set(FEATURES)
    assert sample.vector().shape == (len(FEATURES),)


def test_synthetic_is_deterministic():
    a = SyntheticCollector(seed=3).collect_many(5)
    b = SyntheticCollector(seed=3).collect_many(5)
    assert [s.features for s in a] == [s.features for s in b]


def test_synthetic_is_not_realtime():
    assert SyntheticCollector.realtime is False


def test_synthetic_rejects_bad_anomaly_rate():
    with pytest.raises(ValueError):
        SyntheticCollector(anomaly_rate=1.5)


def test_injected_exfiltration_raises_egress():
    base = SyntheticCollector(seed=0).collect().features
    bad = SyntheticCollector.inject_exfiltration(base)
    assert bad["net_bytes_sent"] > base["net_bytes_sent"]
    assert bad["net_connections"] > base["net_connections"]


def test_vector_reports_missing_features():
    with pytest.raises(ValueError, match="missing"):
        Sample(0.0, {"cpu_percent": 1.0}).vector()
