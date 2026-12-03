import numpy as np
import pytest

from tems.collector import Sample
from tems.detector import BaseDetector
from tems.explainer import Explainer
from tems.plugins.builtin import SyntheticCollector


@pytest.fixture
def anomalous_sample():
    normal = SyntheticCollector(seed=42).collect()
    return Sample(0.0, SyntheticCollector.inject_exfiltration(normal.features))


def test_zscore_explanation_points_at_egress(fitted_detector, anomalous_sample):
    explanation = Explainer(fitted_detector, method="zscore").explain(anomalous_sample)
    assert explanation.method == "zscore"
    assert explanation.top_features[0] in {"net_bytes_sent", "net_connections"}
    assert "outbound network traffic" in explanation.summary


def test_shap_explanation(fitted_detector, anomalous_sample):
    pytest.importorskip("shap")
    explanation = Explainer(fitted_detector, method="shap").explain(anomalous_sample)
    assert explanation.method == "shap"
    assert explanation.contributions
    assert explanation.summary.startswith("Anomaly score")


def test_unknown_method_rejected(fitted_detector):
    with pytest.raises(ValueError):
        Explainer(fitted_detector, method="magic")


def test_detector_without_shap_falls_back(baseline_samples, anomalous_sample):
    class Distance(BaseDetector):
        name = "distance"

        def fit_matrix(self, X: np.ndarray) -> None:
            self.mean = X.mean(axis=0)

        def score_matrix(self, X: np.ndarray) -> np.ndarray:
            return np.tanh(np.linalg.norm(X - self.mean, axis=1) / 1e6)

    detector = Distance().fit(baseline_samples)
    assert Explainer(detector).explain(anomalous_sample).method == "zscore"
    with pytest.raises(RuntimeError, match="SHAP"):
        Explainer(detector, method="shap")
