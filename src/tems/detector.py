"""The anomaly detector plugin interface.

A detector learns what "normal" looks like from baseline samples and scores
new samples. Concrete detectors live in :mod:`tems.plugins.builtin` or in user
plugins; this module defines the contract they share.

Score contract: :meth:`BaseDetector.score` returns a float where **higher
means more anomalous**, on a roughly ``[0, 1]`` scale. Policy thresholds in
``policy_rules.yaml`` are written against that scale.
"""

from __future__ import annotations

import os
import secrets
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path
from typing import Any, ClassVar

import joblib
import numpy as np

from tems.collector import FEATURES, Sample
from tems.safeio import check_output_path, check_trusted_file, open_private


class BaseDetector(ABC):
    """Base class for anomaly detectors.

    Subclasses implement :meth:`fit_matrix` and :meth:`score_matrix`, which work
    on plain numpy matrices. The base class handles conversion from samples,
    keeps the baseline (used by the explainer for z-scores), and persistence.

    Register a subclass with :func:`tems.plugins.register_detector`.
    """

    name: ClassVar[str] = "base"

    def __init__(self, feature_names: Sequence[str] = FEATURES) -> None:
        """Create an unfitted detector over ``feature_names``."""
        self.feature_names: tuple[str, ...] = tuple(feature_names)
        self.baseline_: np.ndarray | None = None
        #: Free-form facts saved with the model (phase, training time, known destinations).
        self.metadata: dict[str, Any] = {}

    # -- methods for plugin authors -------------------------------------------------

    @abstractmethod
    def fit_matrix(self, X: np.ndarray) -> None:
        """Train on a ``(n_samples, n_features)`` baseline matrix."""

    @abstractmethod
    def score_matrix(self, X: np.ndarray) -> np.ndarray:
        """Return one anomaly score per row of ``X`` (higher = more anomalous)."""

    @property
    def shap_model(self) -> Any | None:
        """Model object SHAP's ``TreeExplainer`` can explain, or ``None``.

        Tree-based detectors should return their fitted model so explanations
        use SHAP; the default falls back to z-score explanations.
        """
        return None

    # -- public API ----------------------------------------------------------------

    @property
    def is_fitted(self) -> bool:
        """Whether :meth:`fit` has been called."""
        return self.baseline_ is not None

    def to_matrix(self, samples: Sequence[Sample]) -> np.ndarray:
        """Stack samples into a matrix ordered by :attr:`feature_names`."""
        return np.vstack([s.vector(self.feature_names) for s in samples])

    def fit(self, samples: Sequence[Sample]) -> BaseDetector:
        """Train on baseline samples, which are assumed to be mostly normal.

        Raises:
            ValueError: if fewer than two samples are given.
        """
        if len(samples) < 2:
            raise ValueError("need at least 2 baseline samples")
        X = self.to_matrix(samples)
        self.fit_matrix(X)
        self.baseline_ = X
        return self

    def score(self, sample: Sample) -> float:
        """Return the anomaly score of one sample.

        Raises:
            RuntimeError: if the detector has not been fitted.
        """
        self._check_fitted()
        x = sample.vector(self.feature_names).reshape(1, -1)
        return float(self.score_matrix(x)[0])

    def save(self, path: str | Path) -> None:
        """Persist the fitted detector with joblib, atomically and owner-only (0600)."""
        self._check_fitted()
        path = check_output_path(path, "model file")
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
        try:
            with open_private(tmp, "wb", "model file") as fh:
                joblib.dump(self, fh)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)

    @staticmethod
    def load(path: str | Path) -> BaseDetector:
        """Load a detector saved with :meth:`save`.

        Model files are pickles: loading one runs code. On POSIX, files (and
        their directory) that other users can modify, or that belong to
        another user, are refused. Only load files you created.

        Raises:
            ValueError: if the file is unsafe, unreadable, corrupted or not a detector.
        """
        path = Path(path)
        check_trusted_file(path, "model file")
        try:
            obj = joblib.load(path)
        except Exception as exc:  # corrupted/truncated/incompatible pickle
            raise ValueError(f"cannot load model {path}: {type(exc).__name__}: {exc}") from None
        if not isinstance(obj, BaseDetector):
            raise ValueError(f"{path} does not contain a TEMS detector")
        return obj

    def _check_fitted(self) -> None:
        if not self.is_fitted:
            raise RuntimeError("detector is not fitted; call fit() with baseline samples")
