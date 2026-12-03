"""Operator-readable explanations of anomaly scores.

Ranks which features drove a score and turns them into a short sentence an
operator without security training can act on. Uses SHAP when the detector
exposes a tree model and falls back to z-scores against the baseline, so an
explanation is always produced on-device, for any detector plugin.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import numpy as np

from tems.collector import Sample
from tems.detector import BaseDetector
from tems.mitre import technique_for_features
from tems.sanitize import clean

if TYPE_CHECKING:
    from tems.behavior import BehaviorFinding
    from tems.intel import IntelMatch

log = logging.getLogger(__name__)

#: Human-readable names for the built-in features. Plugins may add entries.
FEATURE_LABELS: dict[str, str] = {
    "cpu_percent": "CPU load",
    "mem_percent": "memory use",
    "net_bytes_sent": "outbound network traffic",
    "net_bytes_recv": "inbound network traffic",
    "net_connections": "open network connections",
    "process_count": "running processes",
    "disk_write_bytes": "disk writes",
    # PCAP (deep packet inspection) features
    "pkt_rate": "packet rate",
    "dns_query_length": "DNS query name length",
    "unique_dest_ips": "distinct destination IPs",
    "tcp_syn_count": "TCP connection attempts",
}

EXPLAIN_METHODS = ("auto", "shap", "zscore")


@dataclass(frozen=True)
class Contribution:
    """How much one feature contributed to an anomaly score."""

    feature: str
    value: float
    baseline_mean: float
    zscore: float
    weight: float  # larger = pushed the score further towards "anomalous"

    @property
    def label(self) -> str:
        """Human-readable feature name."""
        return clean(FEATURE_LABELS.get(self.feature, self.feature.replace("_", " ")), 80)

    def describe(self) -> str:
        """Short phrase such as ``"CPU load 5.0x std above normal"``."""
        direction = "above" if self.zscore >= 0 else "below"
        size = abs(self.zscore)
        amount = f">{MAX_DISPLAY_Z:.0f}x" if size > MAX_DISPLAY_Z else f"{size:.1f}x"
        return f"{self.label} {amount} std {direction} normal"


#: Deviations beyond this are shown as ">999x": the exact multiple stops being meaningful.
MAX_DISPLAY_Z = 999.0


def robust_std(mean: np.ndarray, std: np.ndarray) -> np.ndarray:
    """Baseline spread with a floor for features that never varied.

    A feature that was constant during training has std 0, and any change
    would read as an infinite deviation. Such features get a spread of 10% of
    their mean (at least 1 unit), i.e. "a 10% change counts as one std".
    """
    floor = np.maximum(np.abs(mean) * 0.1, 1.0)
    return np.where(std > 1e-9, std, floor)


@dataclass(frozen=True)
class Explanation:
    """An anomaly score with its ranked contributing features and a summary.

    ``intel_matches`` is set (and ``method`` is ``"threat_intel"``) when the
    score comes from a blocklist hit rather than the ML model;
    ``behavior_findings`` (``method`` ``"behavior"``) when it comes from a
    behavior rule, a new listener or beaconing (see :mod:`tems.behavior`).

    ``mitre_id`` / ``mitre_name`` / ``mitre_label`` give the possible ATT&CK
    technique: for ML anomalies, the one mapped to the most influential
    mappable feature (see :mod:`tems.mitre`); for threat-intel matches, the
    indicator's own technique, or C2 communication.
    """

    score: float
    method: str
    contributions: list[Contribution] = field(default_factory=list)
    summary: str = ""
    intel_matches: tuple[IntelMatch, ...] = ()
    behavior_findings: tuple[BehaviorFinding, ...] = ()
    mitre_id: str | None = None
    mitre_name: str | None = None
    mitre_label: str | None = None

    @property
    def mitre_display(self) -> str | None:
        """E.g. ``"[T1048.003] DNS tunneling"``, or None without a technique."""
        if not self.mitre_id:
            return None
        return f"[{self.mitre_id}] {self.mitre_label or self.mitre_name}"

    @property
    def top_features(self) -> list[str]:
        """Feature names, most influential first."""
        return [c.feature for c in self.contributions]


class Explainer:
    """Explains a detector's scores.

    Args:
        detector: A fitted detector.
        top_k: Maximum number of contributing features to report.
        method: ``"auto"`` (SHAP if the detector supports it, else z-score),
            ``"shap"`` (fail if SHAP cannot be used) or ``"zscore"``.
    """

    def __init__(self, detector: BaseDetector, top_k: int = 3, method: str = "auto") -> None:
        """Prepare baseline statistics and, if requested, a SHAP explainer."""
        if method not in EXPLAIN_METHODS:
            raise ValueError(f"unknown method {method!r}; use one of {EXPLAIN_METHODS}")
        if not detector.is_fitted or detector.baseline_ is None:
            raise RuntimeError("explainer needs a fitted detector")
        self.detector = detector
        self.top_k = top_k
        self.method = method
        self._mean = detector.baseline_.mean(axis=0)
        self._std = robust_std(self._mean, detector.baseline_.std(axis=0))
        self._shap: Any | None = None
        if method in {"auto", "shap"}:
            self._shap = self._init_shap(required=method == "shap")

    def _init_shap(self, required: bool) -> Any | None:
        model = self.detector.shap_model
        if model is None:
            if required:
                raise RuntimeError(f"detector {self.detector.name!r} does not support SHAP")
            return None
        try:
            import shap

            return shap.TreeExplainer(model)
        except Exception as exc:  # shap missing or model unsupported
            if required:
                raise
            log.warning("SHAP unavailable (%s); using z-score explanations", exc)
            return None

    def explain(self, sample: Sample, score: float | None = None) -> Explanation:
        """Explain ``sample``'s score (computed if not given)."""
        if score is None:
            score = self.detector.score(sample)
        x = sample.vector(self.detector.feature_names)
        z = (x - self._mean) / self._std

        method = "zscore"
        weights = np.abs(z)
        if self._shap is not None:
            try:
                # SHAP explains the isolation path length, where lower = more
                # anomalous, so negate to get "push towards anomalous".
                weights = -np.asarray(self._shap.shap_values(x.reshape(1, -1)))[0]
                method = "shap"
            except Exception as exc:
                log.warning("SHAP explanation failed (%s); using z-scores", exc)

        order = np.argsort(weights)[::-1][: self.top_k]
        contributions = [
            Contribution(
                feature=self.detector.feature_names[i],
                value=float(x[i]),
                baseline_mean=float(self._mean[i]),
                zscore=float(z[i]),
                weight=float(weights[i]),
            )
            for i in order
            if weights[i] > 0
        ]
        technique = technique_for_features(c.feature for c in contributions)
        return Explanation(
            score=score,
            method=method,
            contributions=contributions,
            summary=self._summarize(score, contributions),
            mitre_id=technique.id if technique else None,
            mitre_name=technique.name if technique else None,
            mitre_label=technique.label if technique else None,
        )

    @staticmethod
    def _summarize(score: float, contributions: list[Contribution]) -> str:
        if not contributions:
            return f"Anomaly score {score:.2f}: no single factor stands out."
        reasons = "; ".join(c.describe() for c in contributions)
        return f"Anomaly score {score:.2f}. Main factors: {reasons}."
