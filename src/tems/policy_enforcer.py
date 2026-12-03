"""Mission-phase-aware response policy.

Phases and rules are loaded from YAML (see ``config/policy_rules.yaml``) and
validated strictly with Pydantic (:class:`PolicyModel`): unknown keys, missing
fields, wrong types and out-of-range thresholds are rejected with a clear
message pointing at the exact location, e.g.::

    phases.emcon.anomaly_thresholds: unknown field (did you mean 'anomaly_threshold'?)

Given the current phase and an explanation, the enforcer decides which actions
are triggered and recommends the single best one. It only decides: carrying an
action out is the job of :class:`tems.executor.ActionExecutor`.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from tems.explainer import FEATURE_LABELS, Explanation

if TYPE_CHECKING:
    from tems.executor import ExecutionResult


class Action(str, Enum):
    """Response actions a policy rule can trigger."""

    LOG = "log"
    ALERT_OPERATOR = "alert_operator"
    THROTTLE_NETWORK = "throttle_network"
    ISOLATE_NETWORK = "isolate_network"
    KILL_PROCESS = "kill_process"
    SNAPSHOT_EVIDENCE = "snapshot_evidence"
    CAPTURE_FORENSICS = "capture_forensics"

    @property
    def is_evidence(self) -> bool:
        """Evidence actions only write files; the agent runs them alongside the main action."""
        return self in EVIDENCE_ACTIONS


#: Actions that collect evidence without changing how the host behaves.
EVIDENCE_ACTIONS = frozenset({Action.SNAPSHOT_EVIDENCE, Action.CAPTURE_FORENSICS})


@dataclass(frozen=True)
class Rule:
    """One policy rule: when it matches an anomaly, it triggers ``action``."""

    id: str
    action: Action
    description: str = ""
    min_score: float = 0.0
    features: tuple[str, ...] = ()  # empty = matches any feature
    require_confirmation: bool = False

    def matches(self, explanation: Explanation, score: float | None = None) -> bool:
        """Whether the rule applies to ``explanation`` (at ``score`` if given)."""
        if (explanation.score if score is None else score) < self.min_score:
            return False
        if not self.features:
            return True
        return any(f in self.features for f in explanation.top_features)


@dataclass(frozen=True)
class Phase:
    """A mission phase: its thresholds and its rules.

    Attributes:
        name: Phase name, e.g. ``"emcon"``.
        anomaly_threshold: Scores at or above this are anomalies.
        high_score_threshold: Scores at or above this are "very high": the
            recommendation favours containment over alerting. Must be between
            ``anomaly_threshold`` and 1.
        description: Free text.
        rules: The phase's response rules.
    """

    name: str
    anomaly_threshold: float
    high_score_threshold: float
    description: str = ""
    rules: tuple[Rule, ...] = ()

    def __post_init__(self) -> None:
        """Check the thresholds are consistent."""
        if not 0.0 <= self.anomaly_threshold <= 1.0:
            raise PolicyError(f"phase {self.name!r}: anomaly_threshold must be in [0, 1]")
        if not self.anomaly_threshold <= self.high_score_threshold <= 1.0:
            raise PolicyError(
                f"phase {self.name!r}: high_score_threshold ({self.high_score_threshold}) must "
                f"be between anomaly_threshold ({self.anomaly_threshold}) and 1"
            )

    def is_high(self, score: float) -> bool:
        """Whether ``score`` is in this phase's "very high" band."""
        return score >= self.high_score_threshold


@dataclass(frozen=True)
class PlannedAction:
    """An action triggered by a rule."""

    action: Action
    rule_id: str
    require_confirmation: bool


@dataclass(frozen=True)
class Decision:
    """The policy's verdict on one sample, filled in further by the agent."""

    phase: str
    score: float
    is_anomaly: bool
    actions: list[PlannedAction] = field(default_factory=list)
    dry_run: bool = True
    recommended_action: str | None = None
    #: "authorized" / "declined" in interactive mode, None when no operator was asked.
    operator_response: str | None = None
    #: Result of carrying out the recommended action, None if it was not attempted.
    execution: ExecutionResult | None = None
    #: True if the anomaly was ignored because the operator whitelisted its subjects.
    suppressed: bool = False
    #: Results of evidence actions run alongside the recommended action.
    evidence: tuple[ExecutionResult, ...] = ()
    #: True if the sample was skipped because the agent is in cooldown.
    cooldown: bool = False

    @property
    def action_names(self) -> list[str]:
        """Names of all triggered actions."""
        return [a.action.value for a in self.actions]

    def requires_confirmation(self, action: str | None = None) -> bool:
        """Whether a rule triggering ``action`` (default: the recommended one) needs approval."""
        target = action or self.recommended_action
        return any(a.require_confirmation for a in self.actions if a.action.value == target)


class PolicyError(ValueError):
    """The policy file is invalid or refers to an unknown phase."""


class PolicyEnforcer:
    """Evaluates explanations against the current mission phase's rules."""

    #: Rule id used for decisions forced by a threat-intel (blocklist) match.
    THREAT_INTEL_RULE_ID = "threat-intel-blocklist"
    #: Prefix of the rule ids of decisions made for behavior findings.
    BEHAVIOR_RULE_PREFIX = "behavior:"

    #: Preference order among triggered actions for very high scores.
    HIGH_SCORE_PRIORITY: tuple[Action, ...] = (
        Action.ISOLATE_NETWORK,
        Action.KILL_PROCESS,
        Action.THROTTLE_NETWORK,
        Action.CAPTURE_FORENSICS,
        Action.SNAPSHOT_EVIDENCE,
        Action.ALERT_OPERATOR,
        Action.LOG,
    )
    #: Preference order among triggered actions for moderate scores.
    MODERATE_SCORE_PRIORITY: tuple[Action, ...] = (
        Action.ALERT_OPERATOR,
        Action.CAPTURE_FORENSICS,
        Action.SNAPSHOT_EVIDENCE,
        Action.THROTTLE_NETWORK,
        Action.ISOLATE_NETWORK,
        Action.KILL_PROCESS,
        Action.LOG,
    )

    def __init__(
        self,
        phases: dict[str, Phase],
        default_phase: str,
        dry_run: bool = True,
        threat_intel_requires_confirmation: bool = False,
        cooldown: CooldownModel | None = None,
        warnings: list[str] | None = None,
        behavior: BehaviorPolicyModel | None = None,
    ) -> None:
        """Create an enforcer starting in ``default_phase``.

        Args:
            phases: Mission phases by name.
            default_phase: Phase to start in.
            dry_run: Recorded on decisions; kept in step with the executor by the agent.
            threat_intel_requires_confirmation: Whether isolation forced by a
                blocklist match needs operator approval in autonomous mode.
            cooldown: Circuit-breaker settings (defaults apply if None).
            warnings: Non-fatal policy findings (e.g. unknown feature names).
            behavior: Response to behavior findings (defaults apply if None).
        """
        if default_phase not in phases:
            raise PolicyError(f"default phase {default_phase!r} is not defined")
        self.phases = phases
        self.default_phase = default_phase
        self.current_phase = default_phase
        self.dry_run = dry_run
        self.threat_intel_requires_confirmation = threat_intel_requires_confirmation
        self.cooldown = cooldown or CooldownModel()
        self.warnings = list(warnings or [])
        self.behavior = behavior or BehaviorPolicyModel()

    @classmethod
    def from_yaml(cls, path: str | Path, dry_run: bool = True) -> PolicyEnforcer:
        """Load a policy file.

        Raises:
            PolicyError: if the file cannot be read or is invalid.
        """
        from tems.safeio import MAX_POLICY_BYTES, InputError, load_yaml_limited

        try:
            # Size-capped, alias-free, duplicate-key-free, depth-limited YAML.
            data = load_yaml_limited(path, MAX_POLICY_BYTES, "policy")
        except InputError as exc:
            raise PolicyError(str(exc)) from exc
        return cls.from_dict(data, dry_run=dry_run, source=str(path))

    @classmethod
    def from_dict(cls, data: Any, dry_run: bool = True, source: str = "policy") -> PolicyEnforcer:
        """Validate a parsed policy document and build an enforcer from it.

        Raises:
            PolicyError: listing every problem found, with its location.
        """
        try:
            model = PolicyModel.model_validate(data)
        except ValidationError as exc:
            raise PolicyError(format_validation_error(exc, source)) from exc
        phases = {
            name: Phase(
                name=name,
                description=spec.description,
                anomaly_threshold=spec.anomaly_threshold,
                high_score_threshold=spec.high_score_threshold,
                rules=tuple(
                    Rule(
                        id=r.id,
                        action=r.action,
                        description=r.description,
                        min_score=r.min_score,
                        features=tuple(r.features),
                        require_confirmation=r.require_confirmation,
                    )
                    for r in spec.rules
                ),
            )
            for name, spec in model.phases.items()
        }
        return cls(
            phases,
            model.default_phase,
            dry_run=dry_run,
            threat_intel_requires_confirmation=model.threat_intel.require_confirmation,
            cooldown=model.cooldown,
            warnings=model.feature_warnings(),
            behavior=model.behavior,
        )

    def set_phase(self, name: str) -> None:
        """Switch to mission phase ``name``.

        Raises:
            PolicyError: if the phase is not defined.
        """
        self.current_phase = self._phase(name).name

    def evaluate(self, explanation: Explanation) -> Decision:
        """Decide how the current phase responds to ``explanation``."""
        phase = self.phases[self.current_phase]
        actions = self._triggered(phase, explanation.score, explanation)
        return Decision(
            phase=phase.name,
            score=explanation.score,
            is_anomaly=explanation.score >= phase.anomaly_threshold,
            actions=actions,
            dry_run=self.dry_run,
            recommended_action=self.recommend_best_action(
                explanation.score, explanation, phase.name
            ),
        )

    def recommend_best_action(
        self, score: float, explanation: Explanation, phase: str | None = None
    ) -> str:
        """Pick the single action to put in front of the operator.

        Only actions the phase's rules actually trigger are candidates, so a
        phase that never isolates (e.g. garrison) never recommends isolation.
        At or above the phase's ``high_score_threshold``, containment ranks
        first (``isolate_network``); otherwise ``alert_operator`` does. If
        nothing triggers, ``"log"`` is returned.
        """
        phase_obj = self._phase(phase or self.current_phase)
        triggered = {a.action for a in self._triggered(phase_obj, score, explanation)}
        priority = (
            self.HIGH_SCORE_PRIORITY if phase_obj.is_high(score) else self.MODERATE_SCORE_PRIORITY
        )
        for action in priority:
            if action in triggered:
                return action.value
        return Action.LOG.value

    def evaluate_threat_intel(self, explanation: Explanation) -> Decision:
        """Decision for a blocklist match: maximum threat, isolate the network.

        The ML model and the phase's rules are bypassed: a connection to a
        known-bad indicator is always an anomaly and always recommends
        ``isolate_network``. Whether that needs operator approval in autonomous
        mode is set by ``threat_intel.require_confirmation`` in the policy.
        """
        isolate = PlannedAction(
            Action.ISOLATE_NETWORK,
            self.THREAT_INTEL_RULE_ID,
            self.threat_intel_requires_confirmation,
        )
        return Decision(
            phase=self.current_phase,
            score=explanation.score,
            is_anomaly=True,
            actions=[isolate],
            dry_run=self.dry_run,
            recommended_action=Action.ISOLATE_NETWORK.value,
        )

    def evaluate_behavior(self, explanation: Explanation) -> Decision:
        """Decision for behavior findings (rules, new listeners, beaconing).

        The response depends on the most severe finding, through the policy's
        ``behavior.actions`` map (by default: low -> log, medium and high ->
        alert_operator, critical -> kill_process). Containment needs operator
        approval in autonomous mode unless ``behavior.require_confirmation`` is
        false. From ``behavior.evidence_from`` up, ``capture_forensics`` runs too.
        """
        findings = explanation.behavior_findings
        ranks = list(SEVERITIES)
        top = max((f for f in findings), key=lambda f: ranks.index(f.severity), default=None)
        severity = top.severity if top is not None else "low"
        rule_id = self.BEHAVIOR_RULE_PREFIX + (top.rule_id if top is not None else "unknown")
        settings = self.behavior
        by_name: dict[str, Action] = {str(k): v for k, v in settings.actions.items()}
        action = by_name.get(severity, Action.ALERT_OPERATOR)
        containment = action not in (Action.LOG, Action.ALERT_OPERATOR) and not action.is_evidence
        actions = [PlannedAction(action, rule_id, containment and settings.require_confirmation)]
        if (
            settings.evidence_from is not None
            and ranks.index(severity) >= ranks.index(settings.evidence_from)
            and action is not Action.CAPTURE_FORENSICS
        ):
            actions.append(PlannedAction(Action.CAPTURE_FORENSICS, rule_id, False))
        return Decision(
            phase=self.current_phase,
            score=explanation.score,
            is_anomaly=True,
            actions=actions,
            dry_run=self.dry_run,
            recommended_action=action.value,
        )

    def _phase(self, name: str) -> Phase:
        if name not in self.phases:
            raise PolicyError(f"unknown mission phase {name!r}; known: {sorted(self.phases)}")
        return self.phases[name]

    @staticmethod
    def _triggered(phase: Phase, score: float, explanation: Explanation) -> list[PlannedAction]:
        if score < phase.anomaly_threshold:
            return []
        actions: list[PlannedAction] = []
        seen: set[Action] = set()
        for rule in phase.rules:
            if rule.matches(explanation, score) and rule.action not in seen:
                seen.add(rule.action)
                actions.append(PlannedAction(rule.action, rule.id, rule.require_confirmation))
        return actions


# -- policy schema (Pydantic) ---------------------------------------------------------

_PHASE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class _Strict(BaseModel):
    """Base for policy models: unknown keys are errors, instances are immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class RuleModel(_Strict):
    """``phases.<name>.rules[]``"""

    id: str = Field(min_length=1)
    action: Action
    description: str = ""
    min_score: float = Field(0.0, ge=0.0, le=1.0)
    features: list[str] = Field(default_factory=list)
    require_confirmation: bool = False


class PhaseModel(_Strict):
    """``phases.<name>``"""

    description: str = ""
    anomaly_threshold: float = Field(ge=0.0, le=1.0)
    high_score_threshold: float = Field(ge=0.0, le=1.0)
    rules: list[RuleModel] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> PhaseModel:
        if self.high_score_threshold < self.anomaly_threshold:
            raise ValueError(
                f"high_score_threshold ({self.high_score_threshold}) must be between "
                f"anomaly_threshold ({self.anomaly_threshold}) and 1"
            )
        ids = [r.id for r in self.rules]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"duplicate rule id(s): {', '.join(duplicates)}")
        return self


class ThreatIntelModel(_Strict):
    """``threat_intel``"""

    require_confirmation: bool = False


class CooldownModel(_Strict):
    """``cooldown``: the agent's circuit breaker against anomaly floods.

    If more than ``max_anomalies`` anomalies occur within ``window_seconds``
    (sample time), ML detection pauses for ``duration_seconds``.
    """

    enabled: bool = True
    max_anomalies: int = Field(30, ge=1)
    window_seconds: float = Field(60.0, gt=0)
    duration_seconds: float = Field(120.0, gt=0)


#: Behavior finding severities, lowest first (see :class:`tems.behavior.Severity`).
SEVERITIES = ("low", "medium", "high", "critical")
SeverityName = Literal["low", "medium", "high", "critical"]


def _default_behavior_actions() -> dict[SeverityName, Action]:
    return {
        "low": Action.LOG,
        "medium": Action.ALERT_OPERATOR,
        "high": Action.ALERT_OPERATOR,
        "critical": Action.KILL_PROCESS,
    }


class BehaviorPolicyModel(_Strict):
    """``behavior``: how TEMS responds to behavior findings.

    ``actions`` maps a finding's severity to the recommended action; severities
    left out keep their default. ``kill_process`` targets the process the
    finding is about, and is refused if its PID was reused by another process.
    """

    require_confirmation: bool = True
    actions: dict[SeverityName, Action] = Field(default_factory=_default_behavior_actions)
    evidence_from: SeverityName | None = "high"

    @model_validator(mode="after")
    def _fill(self) -> BehaviorPolicyModel:
        merged = {**_default_behavior_actions(), **self.actions}
        object.__setattr__(self, "actions", merged)  # frozen model; complete the map once
        return self


class PolicyModel(_Strict):
    """The whole policy document."""

    version: Literal[1] = 1
    default_phase: str
    threat_intel: ThreatIntelModel = Field(default_factory=ThreatIntelModel)
    cooldown: CooldownModel = Field(default_factory=CooldownModel)
    behavior: BehaviorPolicyModel = Field(default_factory=BehaviorPolicyModel)
    phases: dict[str, PhaseModel] = Field(min_length=1)

    @model_validator(mode="after")
    def _check(self) -> PolicyModel:
        bad = [n for n in self.phases if not _PHASE_NAME.match(n)]
        if bad:
            raise ValueError(f"invalid phase name(s) {bad}: use letters, digits, '-' and '_'")
        if self.default_phase not in self.phases:
            raise ValueError(
                f"default_phase {self.default_phase!r} is not one of the phases "
                f"({', '.join(self.phases)})"
            )
        return self

    def feature_warnings(self) -> list[str]:
        """Rules naming features no built-in collector produces (likely typos).

        Plugins may define their own features, so these are warnings, not errors.
        """
        known = set(FEATURE_LABELS)
        warnings = []
        for phase_name, phase in self.phases.items():
            for rule in phase.rules:
                for feature in rule.features:
                    if feature in known:
                        continue
                    close = difflib.get_close_matches(feature, sorted(known), n=1)
                    hint = f" (did you mean {close[0]!r}?)" if close else ""
                    warnings.append(
                        f"phases.{phase_name}: rule {rule.id!r} uses unknown feature "
                        f"{feature!r}{hint}; it only matches if a plugin provides it"
                    )
        return warnings


def _known_field_names() -> set[str]:
    names: set[str] = set()
    for model in (
        PolicyModel, PhaseModel, RuleModel, ThreatIntelModel, CooldownModel, BehaviorPolicyModel
    ):  # fmt: skip
        names.update(model.model_fields)
    return names


def format_validation_error(exc: ValidationError, source: str = "policy") -> str:
    """Turn Pydantic errors into one readable line per problem, with typo hints."""
    known = sorted(_known_field_names())
    lines = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "(document)"
        kind = error["type"]
        if kind == "extra_forbidden":
            key = str(error["loc"][-1])
            close = difflib.get_close_matches(key, known, n=1)
            hint = f" (did you mean {close[0]!r}?)" if close else ""
            message = f"unknown field{hint}"
        elif kind == "missing":
            message = "required field is missing"
        elif kind == "value_error":
            message = str(error["msg"]).removeprefix("Value error, ")
        else:
            message = error["msg"]
        lines.append(f"  - {location}: {message}")
    count = len(lines)
    return f"invalid {source} ({count} problem{'s' if count != 1 else ''}):\n" + "\n".join(lines)
