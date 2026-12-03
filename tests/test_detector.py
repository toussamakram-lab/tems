import numpy as np
import pytest

from tems.collector import Sample
from tems.detector import BaseDetector
from tems.plugins.builtin import IsolationForestDetector, SyntheticCollector


def test_base_detector_is_abstract():
    with pytest.raises(TypeError):
        BaseDetector()  # type: ignore[abstract]


def test_unfitted_detector_refuses_to_score():
    with pytest.raises(RuntimeError):
        IsolationForestDetector().score(SyntheticCollector().collect())


def test_fit_needs_two_samples():
    with pytest.raises(ValueError):
        IsolationForestDetector().fit(SyntheticCollector().collect_many(1))


def test_anomaly_scores_higher_than_normal(fitted_detector):
    normal = SyntheticCollector(seed=99).collect()
    anomalous = Sample(0.0, SyntheticCollector.inject_exfiltration(normal.features))
    assert fitted_detector.score(anomalous) > fitted_detector.score(normal)
    assert 0.0 < fitted_detector.score(normal) <= 1.0


def test_save_and_load_roundtrip(fitted_detector, tmp_path):
    path = tmp_path / "model.joblib"
    fitted_detector.save(path)
    loaded = BaseDetector.load(path)
    sample = SyntheticCollector(seed=5).collect()
    assert loaded.score(sample) == pytest.approx(fitted_detector.score(sample))


def test_minimal_custom_detector(baseline_samples):
    class MeanDistance(BaseDetector):
        name = "mean_distance"

        def fit_matrix(self, X: np.ndarray) -> None:
            self.mean = X.mean(axis=0)

        def score_matrix(self, X: np.ndarray) -> np.ndarray:
            return np.linalg.norm(X - self.mean, axis=1)

    detector = MeanDistance().fit(baseline_samples)
    assert detector.is_fitted
    assert detector.shap_model is None
    assert detector.score(baseline_samples[0]) >= 0
