"""The agent loop: collect -> intel -> behavior -> detect -> explain -> decide -> act -> audit.

**Per-phase baselines.** Normal behaviour differs by mission phase (garrison is
busy, EMCON is nearly silent), so the agent keeps one detector per phase in
:attr:`Agent.models` and scores each sample with the current phase's model.
Models can be saved to and loaded from a directory.

**Threat intel first.** If a sample's remote endpoints match the blocklist,
the ML model is bypassed: score 1.0, recommended action ``isolate_network``.

**Behavior next.** Every sample also goes through the behavior engine
(:mod:`tems.behavior`): process-launch rules, new listening ports and
beaconing. A finding bypasses the ML model too; the policy's ``behavior``
section maps its severity to a response. Behavior detection keeps working
while the circuit breaker is in cooldown (high and critical findings) and
while a baseline is trained (the sample is kept out of the baseline).

**Who carries out the recommended action:**

* Interactive mode: the operator is asked; the action runs only if authorized.
  On a decline the operator may whitelist what triggered it for the session.
* Autonomous mode: the action runs unless its rule has
  ``require_confirmation: true``, in which case it is skipped and logged.

**Evidence actions** (``snapshot_evidence``, ``capture_forensics``) triggered by
the policy run alongside the recommended action, because they only write files:
evidence is kept even when containment is declined. One whose rule requires
confirmation runs only if the operator authorized the recommended action.

The :class:`~tems.executor.ActionExecutor` then decides whether the host is
really changed (``--execute``) or the action is only described (dry run).
"""

from __future__ import annotations

import dataclasses
import logging
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from tems.behavior import BehaviorEngine, BehaviorFinding, Severity, top_severity
from tems.collector import BaseCollector, Sample
from tems.detector import BaseDetector
from tems.executor import ActionContext, ActionExecutor, ExecutionResult
from tems.explainer import Explainer, Explanation
from tems.intel import ThreatIntel, Whitelist, anomaly_subjects
from tems.logger import AuditLog
from tems.policy_enforcer import CooldownModel, Decision, PolicyEnforcer, PolicyError
from tems.safeio import secure_mkdir

log = logging.getLogger(__name__)

DetectorFactory = Callable[[], BaseDetector]

#: Cap on remote IPs remembered per baseline (bounds memory on busy hosts).
MAX_KNOWN_IPS = 10_000
_SAFE_PHASE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class OperatorInterface(Protocol):
    """How the agent talks to the human operator (see :mod:`tems.ui`)."""

    def show_anomaly(self, decision: Decision, explanation: Explanation) -> None:
        """Present an anomaly, its explanation and the recommended action."""

    def confirm(self, decision: Decision) -> bool | None:
        """Ask whether to carry out the recommended action.

        Returns True/False for the operator's answer, or None if no answer can
        be read (the agent then treats the action as declined).
        """

    def offer_whitelist(self, subjects: list[str]) -> bool | None:
        """After a decline, ask whether to whitelist ``subjects`` for the session.

        Returns the answer, or None if no answer can be read (treated as no).
        """

    def show_execution(self, result: ExecutionResult) -> None:
        """Report the outcome of an action."""

    def notify(self, message: str) -> None:
        """Show a short status message."""


COOLDOWN_MESSAGE = "COOLDOWN TRIGGERED: High anomaly rate"


class CircuitBreaker:
    """Trips when more than ``max_anomalies`` anomalies occur within ``window_seconds``.

    Times are *sample* timestamps, so the breaker behaves the same on live
    traffic, PCAP replays and synthetic data.
    """

    def __init__(self, settings: CooldownModel) -> None:
        """Create an idle breaker."""
        self.settings = settings
        self._recent: deque[float] = deque()
        self.active_until: float | None = None
        self.started_at: float | None = None
        self.suppressed = 0
        self.intel_suppressed = 0
        self.intel_handled = False
        self.behavior_suppressed = 0

    def record(self, now: float) -> bool:
        """Record an anomaly at ``now``; True if this one trips the breaker."""
        if not self.settings.enabled or self.active_until is not None:
            return False
        self._recent.append(now)
        while self._recent and self._recent[0] <= now - self.settings.window_seconds:
            self._recent.popleft()
        if len(self._recent) > self.settings.max_anomalies:
            self._recent.clear()
            self.active_until = now + self.settings.duration_seconds
            self.started_at = now
            self.suppressed = self.intel_suppressed = self.behavior_suppressed = 0
            self.intel_handled = False
            return True
        return False

    def end(self, now: float) -> dict[str, float | int]:
        """Leave cooldown and summarise it."""
        summary = {
            "duration_seconds": round(now - (self.started_at or now), 3),
            "suppressed_samples": self.suppressed,
            "intel_matches_counted": self.intel_suppressed,
            "intel_match_handled": self.intel_handled,
            "behavior_findings_counted": self.behavior_suppressed,
        }
        self.active_until = self.started_at = None
        return summary


@dataclass
class RunStats:
    """Counters for the dashboard and the end-of-run summary."""

    samples: int = 0
    anomalies: int = 0
    intel_hits: int = 0
    behavior_hits: int = 0
    suppressed: int = 0
    whitelisted: int = 0
    authorized: int = 0
    declined: int = 0
    executed: int = 0
    dry_run_actions: int = 0
    failed: int = 0
    skipped: int = 0
    cooldowns: int = 0
    cooldown_suppressed: int = 0
    cooldown_until: float | None = None
    last_score: float | None = None
    max_score: float | None = None


class Agent:
    """Runs the TEMS pipeline over a collector.

    Args:
        collector: Telemetry source.
        enforcer: Mission-phase policy.
        audit: Audit log for every anomaly, decision and action.
        detector_factory: Creates a fresh, unfitted detector; called once per
            phase baseline. Defaults to the built-in Isolation Forest.
        explain_method: ``"auto"``, ``"shap"`` or ``"zscore"``.
        interactive: Ask the operator before acting.
        executor: Carries out actions; defaults to a dry-run executor. The
            enforcer's ``dry_run`` is kept in step with it.
        operator: Operator interface; required when ``interactive`` is True
            (defaults to the rich console UI).
        intel: Blocklist checked before the ML model; None disables it.
        heartbeat_every: Write a ``heartbeat`` entry with the run counters every
            this many samples (0 disables), so totals survive a hard kill.
        behavior: Behavior engine run on every sample; None disables it.
    """

    def __init__(
        self,
        collector: BaseCollector,
        enforcer: PolicyEnforcer,
        audit: AuditLog,
        detector_factory: DetectorFactory | None = None,
        explain_method: str = "auto",
        interactive: bool = False,
        executor: ActionExecutor | None = None,
        operator: OperatorInterface | None = None,
        intel: ThreatIntel | None = None,
        heartbeat_every: int = 300,
        behavior: BehaviorEngine | None = None,
    ) -> None:
        """Wire the pipeline together; nothing is collected until train_baseline()."""
        if detector_factory is None:
            from tems.plugins.builtin import IsolationForestDetector

            def detector_factory() -> BaseDetector:
                return IsolationForestDetector(feature_names=collector.feature_names)

        if interactive and operator is None:
            from tems.ui import RichConsoleUI

            operator = RichConsoleUI(live=False)
        self.collector = collector
        self.enforcer = enforcer
        self.audit = audit
        self.detector_factory = detector_factory
        self.explain_method = explain_method
        self.interactive = interactive
        self.executor = executor if executor is not None else ActionExecutor(dry_run=True)
        self.operator = operator
        self.intel = intel
        self.behavior = behavior
        self.whitelist = Whitelist(intel)
        self.stats = RunStats()
        self.heartbeat_every = heartbeat_every
        self.breaker = CircuitBreaker(enforcer.cooldown)

        #: One fitted detector per mission phase.
        self.models: dict[str, BaseDetector] = {}
        self.explainers: dict[str, Explainer] = {}
        #: Remote IPs seen while training each phase's baseline.
        self.known_ips: dict[str, set[str]] = {}
        self._fallback_warned: set[str] = set()

        self.enforcer.dry_run = self.executor.dry_run
        self.collector.on_phase_change(self.phase)

    # -- phases and baselines ------------------------------------------------------

    @property
    def phase(self) -> str:
        """The current mission phase."""
        return self.enforcer.current_phase

    @property
    def detector(self) -> BaseDetector | None:
        """The model used for the current phase (its own, or the fallback)."""
        try:
            return self.models[self._baseline_phase_for(self.phase, warn=False)]
        except RuntimeError:
            return None

    def train_baseline(
        self, n_samples: int = 200, interval: float = 0.0, phase: str | None = None
    ) -> BaseDetector:
        """Collect ``n_samples`` and fit a new detector for ``phase`` (default: current).

        The samples should represent normal activity *for that phase*.

        Baseline poisoning protection: every sample is checked against the
        blocklist and the behavior rules first. A match is handled as an
        anomaly right away (alert, audit, response: it needs no model) and the
        sample is kept out of the baseline, so an attacker active during
        training is neither missed nor learned as "normal". The listening
        ports of clean samples become the behavior engine's known listeners.

        Raises:
            PolicyError: if the phase is not defined in the policy.
            ValueError: if too few clean samples could be collected.
        """
        phase = phase or self.phase
        if phase not in self.enforcer.phases:
            raise PolicyError(f"unknown mission phase {phase!r}")
        if phase != self.phase:
            self.collector.on_phase_change(phase)
        rejected = 0
        try:
            samples: list[Sample] = []
            for _ in range(n_samples * 2):  # bounded, even if every sample is hostile
                if len(samples) >= n_samples:
                    break
                sample = self.collector.collect()
                matches = self.intel.match(sample) if self.intel is not None else []
                findings = self._behavior(sample)
                if matches:
                    rejected += 1
                    self.audit.append(
                        "baseline_sample_rejected",
                        {"phase": phase, "reason": "threat intel match",
                         "ips": [m.ip for m in matches]},
                    )  # fmt: skip
                    self._process(sample, findings)
                elif findings:
                    rejected += 1
                    self.audit.append(
                        "baseline_sample_rejected",
                        {"phase": phase, "reason": "behavior detected",
                         "rules": sorted({f.rule_id for f in findings})},
                    )  # fmt: skip
                    self._process(sample, findings)
                else:
                    samples.append(sample)
                    if self.behavior is not None:
                        self.behavior.learn(sample)
                if interval:
                    time.sleep(interval)
        finally:
            if phase != self.phase:
                self.collector.on_phase_change(self.phase)
        if len(samples) < max(2, n_samples // 2):
            raise ValueError(
                f"only {len(samples)} clean samples for the {phase!r} baseline "
                f"({rejected} rejected by threat intel or behavior rules)"
            )

        detector = self.detector_factory()
        detector.fit(samples)
        known = {ip for s in samples for ip in s.remote_ips}
        known = set(sorted(known)[:MAX_KNOWN_IPS])
        detector.metadata.update(
            {
                "phase": phase,
                "n_samples": n_samples,
                "trained_at": time.time(),
                "known_ips": sorted(known),
            }
        )
        self._install(phase, detector, known)
        self.audit.append(
            "baseline_trained",
            {
                "phase": phase,
                "n_samples": len(samples),
                "rejected_samples": rejected,
                "detector": detector.name,
            },
        )
        return detector

    def calibrate(
        self, phase: str | None = None, n_samples: int = 30, interval: float = 0.0
    ) -> dict[str, float]:
        """Score fresh normal samples with ``phase``'s model to guide thresholds.

        In-sample scores are optimistic, so this collects ``n_samples`` *new*
        samples (blocklist hits are skipped) and reports their score
        distribution, plus a suggested ``anomaly_threshold`` just above the
        99th percentile: on this device, normal activity would rarely reach it.
        The result is stored in the model's metadata and in the audit log.

        Raises:
            KeyError: if ``phase`` has no trained model.
        """
        import numpy as np

        phase = phase or self.phase
        model = self.models[phase]
        if phase != self.phase:
            self.collector.on_phase_change(phase)
        scores = []
        try:
            for _ in range(n_samples):
                sample = self.collector.collect()
                if self.behavior is not None:
                    self.behavior.learn(sample)
                if self.intel is None or not self.intel.match(sample):
                    scores.append(model.score(sample))
                if interval:
                    time.sleep(interval)
        finally:
            if phase != self.phase:
                self.collector.on_phase_change(self.phase)
        values = np.array(scores, dtype=float) if scores else np.zeros(1)
        p99 = float(np.percentile(values, 99))
        result = {
            "n_samples": len(scores),
            "p95": round(float(np.percentile(values, 95)), 4),
            "p99": round(p99, 4),
            "max": round(float(np.max(values)), 4),
            "policy_threshold": self.enforcer.phases[phase].anomaly_threshold,
            "suggested_threshold": round(min(0.95, p99 + 0.01), 2),
        }
        model.metadata["calibration"] = result
        self.audit.append("baseline_calibrated", {"phase": phase, **result})
        return result

    def save_models(self, directory: str | Path) -> list[Path]:
        """Save each phase's model as ``<directory>/<phase>.joblib``."""
        directory = Path(directory)
        secure_mkdir(directory, "model directory")
        paths = []
        for phase, model in self.models.items():
            if not _SAFE_PHASE_NAME.match(phase):
                log.warning("not saving model for phase %r: unsafe file name", phase)
                continue
            path = directory / f"{phase}.joblib"
            model.save(path)
            paths.append(path)
        return paths

    def load_models(self, directory: str | Path) -> list[str]:
        """Load saved models for the policy's phases from ``directory``.

        Models whose features don't match the collector are skipped with a
        warning. Only load model files you created: they are pickles.

        Returns:
            The phases a model was loaded for.
        """
        directory = Path(directory)
        loaded = []
        for phase in self.enforcer.phases:
            path = directory / f"{phase}.joblib"
            if not _SAFE_PHASE_NAME.match(phase) or not path.is_file():
                continue
            model = BaseDetector.load(path)
            if model.feature_names != tuple(self.collector.feature_names):
                log.warning("skipping %s: trained on different features", path)
                continue
            metadata = getattr(model, "metadata", {}) or {}
            self._install(phase, model, set(metadata.get("known_ips", ())))
            loaded.append(phase)
        if loaded:
            self.audit.append("baselines_loaded", {"phases": loaded, "directory": str(directory)})
        return loaded

    def _install(self, phase: str, detector: BaseDetector, known_ips: set[str]) -> None:
        self.models[phase] = detector
        self.explainers[phase] = Explainer(detector, method=self.explain_method)
        self.known_ips[phase] = known_ips
        self._fallback_warned.discard(phase)

    def _baseline_phase_for(self, phase: str, warn: bool = True) -> str:
        """The phase whose model scores samples in ``phase``.

        A phase's own model is preferred. Without one, the policy's default
        phase model is used, then any trained model, with a warning.
        """
        if phase in self.models:
            return phase
        for candidate in (self.enforcer.default_phase, *self.models):
            if candidate in self.models:
                if warn and phase not in self._fallback_warned:
                    self._fallback_warned.add(phase)
                    message = f"no baseline for phase {phase!r}; using the {candidate!r} baseline"
                    log.warning(message)
                    if self.operator is not None:
                        self.operator.notify(message)
                return candidate
        raise RuntimeError("no baseline trained; call train_baseline() first")

    def set_phase(self, phase: str) -> None:
        """Change mission phase, switch baselines, and record the change."""
        old = self.phase
        self.enforcer.set_phase(phase)
        self.collector.on_phase_change(phase)
        self.audit.append(
            "phase_change", {"from": old, "to": phase, "has_baseline": phase in self.models}
        )

    # -- the loop ------------------------------------------------------------------

    def step(self) -> Decision:
        """Collect one sample, process it and return the (completed) decision."""
        self._baseline_phase_for(self.phase)  # fail before collecting if untrained
        return self.process(self.collector.collect())

    def process(self, sample: Sample) -> Decision:
        """Run one sample through intel, behavior, detection, policy, operator and response.

        Blocklist matches and behavior findings need no model, so they are
        handled even before any baseline exists (e.g. during training). While
        the circuit breaker is in cooldown, ML detection is skipped (see
        :meth:`_process_in_cooldown`).
        """
        return self._process(sample, self._behavior(sample))

    def _behavior(self, sample: Sample) -> list[BehaviorFinding]:
        """Behavior findings for ``sample`` (call exactly once per sample: it keeps state)."""
        return self.behavior.evaluate(sample) if self.behavior is not None else []

    def _process(self, sample: Sample, findings: list[BehaviorFinding]) -> Decision:
        now = sample.timestamp
        if self.breaker.active_until is not None:
            if now < self.breaker.active_until:
                return self._process_in_cooldown(sample, findings)
            self._end_cooldown(now)
        decision = self._process_now(sample, findings)
        if (decision.is_anomaly and not decision.suppressed) and self.breaker.record(now):
            self._start_cooldown(now)
        return decision

    def _process_now(self, sample: Sample, findings: list[BehaviorFinding]) -> Decision:
        """Full processing of one sample (no cooldown check)."""
        phase = self.phase
        baseline_phase: str | None = None
        matches = self.intel.match(sample) if self.intel is not None else []
        if findings:
            self.stats.behavior_hits += 1
        if matches:
            explanation = ThreatIntel.explain(matches)
            if findings:  # keep them on record alongside the blocklist hit
                explanation = dataclasses.replace(explanation, behavior_findings=tuple(findings))
            decision = self.enforcer.evaluate_threat_intel(explanation)
            self.stats.intel_hits += 1
        elif findings:
            explanation = BehaviorEngine.explain(findings)
            decision = self.enforcer.evaluate_behavior(explanation)
        else:
            baseline_phase = self._baseline_phase_for(phase)
            explanation = self.explainers[baseline_phase].explain(sample)
            decision = self.enforcer.evaluate(explanation)

        stats = self.stats
        stats.samples += 1
        stats.last_score = explanation.score
        stats.max_score = max(stats.max_score or explanation.score, explanation.score)
        if self.heartbeat_every and stats.samples % self.heartbeat_every == 0:
            self.audit.append("heartbeat", {"phase": phase, **dataclasses.asdict(stats)})
        if not decision.is_anomaly:
            return decision

        subjects = anomaly_subjects(
            sample, explanation, self.known_ips.get(baseline_phase or "", ())
        )
        # The session whitelist keys on names an attacker can choose, so it never
        # silences a high or critical behavior finding.
        severe = bool(explanation.behavior_findings) and (
            top_severity(explanation.behavior_findings).rank >= Severity.HIGH.rank
        )
        if not severe and self.whitelist.covers(subjects):
            stats.suppressed += 1
            self.audit.append(
                "anomaly_suppressed",
                {
                    "phase": phase,
                    "score": round(explanation.score, 4),
                    "subjects": subjects,
                    "reason": "all subjects whitelisted by the operator this session",
                },
            )
            return dataclasses.replace(decision, suppressed=True)

        stats.anomalies += 1
        entry = self.audit.append(
            "anomaly",
            {
                "phase": decision.phase,
                "baseline_phase": baseline_phase,
                "score": round(explanation.score, 4),
                "method": explanation.method,
                "summary": explanation.summary,
                "mitre_id": explanation.mitre_id,
                "mitre_name": explanation.mitre_name,
                "mitre_label": explanation.mitre_label,
                "features": sample.features,
                "subjects": subjects,
                "intel_matches": [dataclasses.asdict(m) for m in explanation.intel_matches],
                "behavior_findings": [dataclasses.asdict(f) for f in explanation.behavior_findings],
                "actions": [
                    {
                        "action": a.action.value,
                        "rule": a.rule_id,
                        "require_confirmation": a.require_confirmation,
                    }
                    for a in decision.actions
                ],
                "recommended_action": decision.recommended_action,
                "dry_run": decision.dry_run,
            },
        )
        if self.operator is not None:
            self.operator.show_anomaly(decision, explanation)
        else:
            log.warning(
                "[%s] %s -> %s (recommended: %s)",
                decision.phase,
                explanation.summary,
                decision.action_names,
                decision.recommended_action,
            )

        action = decision.recommended_action or "log"
        authorized, operator_response = self._authorize(decision, entry["seq"])
        if operator_response == "declined" and not severe:
            self._offer_whitelist(subjects, entry["seq"])

        target_pid, target_create_time = _kill_target(explanation.behavior_findings)
        context = ActionContext(
            anomaly_seq=entry["seq"],
            phase=decision.phase,
            score=round(explanation.score, 4),
            method=explanation.method,
            summary=explanation.summary,
            mitre_id=explanation.mitre_id,
            mitre_name=explanation.mitre_name,
            recommended_action=action,
            contributions=tuple(dataclasses.asdict(c) for c in explanation.contributions),
            intel_matches=tuple(dataclasses.asdict(m) for m in explanation.intel_matches),
            behavior_findings=tuple(dataclasses.asdict(f) for f in explanation.behavior_findings),
            subjects=tuple(subjects),
            target_pid=target_pid,
            target_create_time=target_create_time,
            target_required=bool(explanation.behavior_findings),
        )
        execution = self._run(action, context) if authorized else None
        evidence = tuple(
            self._run(planned.action.value, context)
            for planned in decision.actions
            if planned.action.is_evidence
            and planned.action.value != action
            and (authorized or not planned.require_confirmation)
        )
        return dataclasses.replace(
            decision,
            operator_response=operator_response,
            execution=execution,
            evidence=evidence,
        )

    # -- circuit breaker -----------------------------------------------------------

    def _process_in_cooldown(self, sample: Sample, findings: list[BehaviorFinding]) -> Decision:
        """Cheap path while cooling down: no ML; threat intel and behavior still checked.

        The first threat-intel match of a cooldown is processed in full (alert,
        audit, response), so a flood of noise cannot blind the agent to a known
        C2; later matches are only counted. High and critical behavior findings
        are always processed in full: they are rare and specific, and a noisy
        attacker must not be able to hide them behind a flood.
        """
        breaker, stats = self.breaker, self.stats
        if findings and top_severity(findings).rank >= Severity.HIGH.rank:
            return self._process_now(sample, findings)
        if findings:
            stats.behavior_hits += 1
            breaker.behavior_suppressed += 1
        if self.intel is not None and self.intel.match(sample):
            if not breaker.intel_handled:
                breaker.intel_handled = True
                return self._process_now(sample, findings)
            breaker.intel_suppressed += 1
        breaker.suppressed += 1
        stats.samples += 1
        stats.cooldown_suppressed += 1
        if self.heartbeat_every and stats.samples % self.heartbeat_every == 0:
            self.audit.append("heartbeat", {"phase": self.phase, **dataclasses.asdict(stats)})
        return Decision(
            phase=self.phase,
            score=0.0,
            is_anomaly=False,
            dry_run=self.enforcer.dry_run,
            cooldown=True,
        )

    def _start_cooldown(self, now: float) -> None:
        settings = self.breaker.settings
        until = now + settings.duration_seconds
        self.stats.cooldowns += 1
        self.stats.cooldown_until = until
        self.audit.append(
            "cooldown_triggered",
            {
                "message": COOLDOWN_MESSAGE,
                "phase": self.phase,
                "anomalies": settings.max_anomalies + 1,
                "window_seconds": settings.window_seconds,
                "duration_seconds": settings.duration_seconds,
                "until": until,
            },
        )
        note = (
            f"{COOLDOWN_MESSAGE}: more than {settings.max_anomalies} anomalies in "
            f"{settings.window_seconds:g}s; ML detection paused for "
            f"{settings.duration_seconds:g}s (threat intel and behavior rules stay active)"
        )
        if self.operator is not None:
            self.operator.notify(note)
        else:
            log.warning(note)

    def _end_cooldown(self, now: float) -> None:
        breaker = self.breaker
        summary = breaker.end(now)
        self.stats.cooldown_until = None
        self.audit.append("cooldown_ended", {"phase": self.phase, **summary})
        note = (
            f"Cooldown ended after {summary['duration_seconds']:.0f}s; "
            f"{summary['suppressed_samples']} samples skipped. Detection resumed."
        )
        if self.operator is not None:
            self.operator.notify(note)
        else:
            log.warning(note)

    def _run(self, action: str, context: ActionContext) -> ExecutionResult:
        """Execute one action, audit it, count it and report it."""
        result = self.executor.execute(action, context=context)
        self.audit.record_execution(context.anomaly_seq or 0, result.to_dict())
        if not result.success:
            self.stats.failed += 1
        elif result.dry_run:
            self.stats.dry_run_actions += 1
        else:
            self.stats.executed += 1
        if self.operator is not None:
            self.operator.show_execution(result)
        else:
            log.info("%s: %s", result.action, result.detail)
        return result

    def _authorize(self, decision: Decision, anomaly_seq: int) -> tuple[bool, str | None]:
        """Decide whether the recommended action may run.

        Returns:
            ``(authorized, operator_response)``; the response is None when no
            operator was asked.
        """
        action = decision.recommended_action or "log"
        if self.interactive:
            if self.operator is None:  # guarded in __init__; keeps type checkers happy
                raise RuntimeError("interactive mode needs an operator interface")
            answer = self.operator.confirm(decision)
            authorized = bool(answer)
            self.audit.record_operator_decision(
                anomaly_seq=anomaly_seq,
                phase=decision.phase,
                score=decision.score,
                recommended_action=action,
                authorized=authorized,
                answer=None if answer is None else ("y" if answer else "n"),
            )
            if authorized:
                self.stats.authorized += 1
            else:
                self.stats.declined += 1
            return authorized, "authorized" if authorized else "declined"

        if decision.requires_confirmation(action):
            self.stats.skipped += 1
            self.audit.append(
                "action_skipped",
                {
                    "anomaly_seq": anomaly_seq,
                    "action": action,
                    "reason": "rule requires operator confirmation; run with --interactive",
                },
            )
            message = f"{action} needs operator confirmation; skipped (use --interactive)"
            if self.operator is not None:
                self.operator.notify(message)
            else:
                log.warning(message)
            return False, None
        return True, None

    def _offer_whitelist(self, subjects: list[str], anomaly_seq: int) -> None:
        """After a decline, let the operator whitelist the anomaly's subjects."""
        if self.operator is None:
            return
        allowed = self.whitelist.allowed(subjects)
        if not allowed:
            if subjects:
                self.operator.notify(
                    "Blocklisted indicators can't be whitelisted; edit the blocklist instead."
                )
            return
        answer = self.operator.offer_whitelist(allowed)
        added = self.whitelist.add(allowed) if answer else []
        self.stats.whitelisted += len(added)
        self.audit.record_whitelist_decision(
            anomaly_seq=anomaly_seq,
            subjects=allowed,
            accepted=bool(answer),
            answer=None if answer is None else ("y" if answer else "n"),
            added=added,
        )


def _kill_target(findings: tuple[BehaviorFinding, ...]) -> tuple[int | None, float | None]:
    """PID and start time of the process a behavior ``kill_process`` targets.

    Only the finding that decided the response (the most severe, as in
    :meth:`PolicyEnforcer.evaluate_behavior`) is a target; if it names no
    process with a start time, nothing is killed.
    """
    if not findings:
        return None, None
    worst = max(findings, key=lambda f: Severity(f.severity).rank)
    return worst.pid, worst.create_time
