"""Behavior detection: rules over process launches, new listeners and beaconing.

The ML model sees only host counters (CPU, bytes sent, connection count), so a
careful attacker who stays "low and slow" is invisible to it. Behavior
detection looks at *what* happens instead:

**Rules** (``config/behavior_rules.yaml``) match process launches on the
process name, its parent, its executable path, its command line and its user,
for example a shell started by a web server, a script host started by an
Office application, encoded PowerShell, or shadow copies being deleted. Each
rule has a severity and an ATT&CK technique.

**New listeners.** A TCP port that starts listening after the agent has seen
the host's normal listeners (the first sample, plus every training sample) is
reported: a bind shell or an implant waiting for its operator.

**Renamed tools.** A rule's ``name`` also matches the file name of the
executable (so changing only the displayed process name does not help), a
``sha256`` condition matches the executable's content whatever it is called,
and SHA-256 indicators from the threat intel (blocklist lines, STIX
``file:hashes.'SHA-256'``) are reported as known-bad files. The
**masquerade** check reports a well-known system process name (``svchost``,
``lsass``, ``sshd``...) running from outside its usual directory.

**Beaconing.** Implants call home on a timer. For every (process, remote IP)
pair, the times at which a connection *appears* are recorded; when enough of
them are evenly spaced (low jitter), the pair is reported as beaconing. This
catches C2 traffic that is far too small for the ML model to notice.

All matching is plain string comparison and bounded regular expressions on
capped, sanitised fields. Rule files are trusted configuration, read with the
same hardened YAML loader as the policy.
"""

from __future__ import annotations

import difflib
import math
import re
from collections import OrderedDict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from tems.collector import Listener, ProcessEvent, Sample
from tems.explainer import Explanation
from tems.intel import FileHashIndicator, normalize_sha256
from tems.sanitize import clean

#: Environment variable naming the behavior rules file.
RULES_ENV = "TEMS_BEHAVIOR_RULES"
#: Rule files are small; anything bigger is refused.
MAX_RULES_BYTES = 512 * 1024
#: Regular expressions in rules are capped, so a rule can't be pathologically slow.
MAX_REGEX_LENGTH = 300
#: At most this many (process, IP) pairs are tracked for beaconing (oldest evicted).
MAX_BEACON_KEYS = 4096
_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


class Severity(str, Enum):
    """How bad a finding is; decides the score and the policy's response."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def score(self) -> float:
        """Anomaly score for this severity (threat intel is 1.0)."""
        return _SEVERITY_SCORES[self]

    @property
    def rank(self) -> int:
        """0 (low) to 3 (critical), for comparisons."""
        return list(Severity).index(self)


_SEVERITY_SCORES = {
    Severity.LOW: 0.70,
    Severity.MEDIUM: 0.80,
    Severity.HIGH: 0.90,
    Severity.CRITICAL: 0.97,
}


class BehaviorError(ValueError):
    """The behavior rules file is unreadable or invalid."""


# -- findings ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BehaviorFinding:
    """One behavior rule (or built-in check) that fired."""

    rule_id: str
    title: str
    severity: str
    mitre_id: str | None = None
    mitre_name: str | None = None
    process: str | None = None
    pid: int | None = None
    create_time: float | None = None
    parent: str | None = None
    cmdline: str = ""
    ip: str | None = None
    port: int | None = None
    detail: str = ""

    def describe(self) -> str:
        """One line for the operator, e.g. ``"Shell started by a web server: sh (pid 42)..."``."""
        who = self.process or "?"
        if self.pid is not None:
            who += f" (pid {self.pid})"
        parts = [f"{self.title}: {who}"]
        if self.parent:
            parts.append(f"started by {self.parent}")
        if self.detail:
            parts.append(self.detail)
        elif self.cmdline:
            parts.append(f"`{self.cmdline[:160]}`")
        return " ".join(parts)


# -- rule schema ------------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class MatchModel(_Strict):
    """``rules[].match``: every listed condition must hold; a list means "any of"."""

    name: list[str] = Field(default_factory=list)
    parent_name: list[str] = Field(default_factory=list)
    path_contains: list[str] = Field(default_factory=list)
    cmdline_contains: list[str] = Field(default_factory=list)
    cmdline_regex: str | None = None
    user: list[str] = Field(default_factory=list)
    sha256: list[str] = Field(default_factory=list)

    @field_validator("sha256")
    @classmethod
    def _hashes(cls, values: list[str]) -> list[str]:
        out = []
        for value in values:
            digest = normalize_sha256(value)
            if digest is None:
                raise ValueError(f"not a SHA-256 hex digest: {value[:80]!r}")
            out.append(digest)
        return out

    @field_validator("cmdline_regex")
    @classmethod
    def _regex(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) > MAX_REGEX_LENGTH:
            raise ValueError(f"regular expression longer than {MAX_REGEX_LENGTH} characters")
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from None
        return value

    @model_validator(mode="after")
    def _not_empty(self) -> MatchModel:
        if not any(
            (self.name, self.parent_name, self.path_contains, self.cmdline_contains,
             self.cmdline_regex, self.user, self.sha256)
        ):  # fmt: skip
            raise ValueError("a rule needs at least one match condition")
        return self


class RuleModel(_Strict):
    """``rules[]``"""

    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    title: str = Field(min_length=1, max_length=120)
    description: str = ""
    severity: Severity
    mitre_id: str | None = None
    mitre_name: str | None = None
    match: MatchModel

    @field_validator("mitre_id")
    @classmethod
    def _technique(cls, value: str | None) -> str | None:
        if value is not None and not _TECHNIQUE_ID.match(value):
            raise ValueError("mitre_id must look like T1059 or T1059.001")
        return value


class NewListenerModel(_Strict):
    """``new_listener``: report TCP ports that start listening after start-up."""

    enabled: bool = True
    severity: Severity = Severity.MEDIUM


class MasqueradeModel(_Strict):
    """``masquerade``: system process names that must run from their usual directories.

    ``expected`` maps a process name (case-insensitive, ``.exe`` optional) to
    the directories its executable may live in (``/`` or ``\\`` both work).
    A process with that name whose executable is elsewhere is reported.
    """

    enabled: bool = True
    severity: Severity = Severity.HIGH
    expected: dict[str, list[str]] = Field(default_factory=dict)


class BeaconingModel(_Strict):
    """``beaconing``: regular call-home connections."""

    enabled: bool = True
    severity: Severity = Severity.MEDIUM
    #: Evenly spaced connection starts needed before reporting.
    min_connections: int = Field(6, ge=4, le=100)
    #: Largest allowed (standard deviation / mean) of the intervals.
    max_jitter: float = Field(0.15, gt=0.0, le=1.0)
    min_period_seconds: float = Field(5.0, gt=0.0)
    max_period_seconds: float = Field(3600.0, gt=0.0)


class RulesFileModel(_Strict):
    """The whole behavior rules document."""

    version: Literal[1] = 1
    new_listener: NewListenerModel = Field(default_factory=NewListenerModel)
    beaconing: BeaconingModel = Field(default_factory=BeaconingModel)
    masquerade: MasqueradeModel = Field(default_factory=MasqueradeModel)
    rules: list[RuleModel] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique(self) -> RulesFileModel:
        ids = [r.id for r in self.rules]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"duplicate rule id(s): {', '.join(duplicates)}")
        if self.beaconing.max_period_seconds <= self.beaconing.min_period_seconds:
            raise ValueError("beaconing.max_period_seconds must exceed min_period_seconds")
        return self


def _format_errors(exc: ValidationError, source: str) -> str:
    known = sorted(
        set(MatchModel.model_fields) | set(RuleModel.model_fields)
        | set(RulesFileModel.model_fields) | set(BeaconingModel.model_fields)
        | set(MasqueradeModel.model_fields)
    )  # fmt: skip
    lines = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "(document)"
        if error["type"] == "extra_forbidden":
            close = difflib.get_close_matches(str(error["loc"][-1]), known, n=1)
            message = "unknown field" + (f" (did you mean {close[0]!r}?)" if close else "")
        elif error["type"] == "missing":
            message = "required field is missing"
        else:
            message = str(error["msg"]).removeprefix("Value error, ")
        lines.append(f"  - {location}: {message}")
    count = len(lines)
    return f"invalid {source} ({count} problem{'s' if count != 1 else ''}):\n" + "\n".join(lines)


# -- compiled rules ---------------------------------------------------------------------


def _norm_name(name: str | None) -> str:
    """Lower-case process name without a Windows ``.exe`` suffix."""
    return (name or "").strip().lower().removesuffix(".exe")


def _norm_path(path: str | None) -> str:
    return (path or "").replace("\\", "/").lower()


def _exe_name(path: str | None) -> str:
    """Normalised file name of an executable path (``""`` if unknown)."""
    return _norm_name(_norm_path(path).rsplit("/", 1)[-1])


def _norm_dir(path: str) -> str:
    """Normalised directory prefix ending in ``/``."""
    out = _norm_path(path)
    return out if out.endswith("/") else out + "/"


@dataclass(frozen=True)
class BehaviorRule:
    """A validated, compiled rule."""

    id: str
    title: str
    severity: Severity
    mitre_id: str | None
    mitre_name: str | None
    names: frozenset[str]
    parents: frozenset[str]
    paths: tuple[str, ...]
    cmdline_contains: tuple[str, ...]
    cmdline_regex: re.Pattern[str] | None
    users: frozenset[str]
    hashes: frozenset[str] = frozenset()

    @classmethod
    def from_model(cls, model: RuleModel) -> BehaviorRule:
        """Compile a validated rule."""
        m = model.match
        return cls(
            id=model.id,
            title=model.title,
            severity=model.severity,
            mitre_id=model.mitre_id,
            mitre_name=model.mitre_name,
            names=frozenset(_norm_name(n) for n in m.name),
            parents=frozenset(_norm_name(n) for n in m.parent_name),
            paths=tuple(_norm_path(p) for p in m.path_contains),
            cmdline_contains=tuple(c.lower() for c in m.cmdline_contains),
            cmdline_regex=re.compile(m.cmdline_regex, re.IGNORECASE) if m.cmdline_regex else None,
            users=frozenset(u.lower() for u in m.user),
            hashes=frozenset(m.sha256),
        )

    def matches(self, event: ProcessEvent) -> bool:
        """Whether every condition of the rule holds for ``event``."""
        if self.names and not (
            _norm_name(event.name) in self.names or _exe_name(event.exe) in self.names
        ):
            return False
        if self.hashes and (event.sha256 or "") not in self.hashes:
            return False
        if self.parents and _norm_name(event.parent_name) not in self.parents:
            return False
        if self.paths:
            exe = _norm_path(event.exe)
            if not exe or not any(p in exe for p in self.paths):
                return False
        if self.users:
            user = (event.user or "").lower()
            short = user.rsplit("\\", 1)[-1]  # DOMAIN\\user on Windows
            if user not in self.users and short not in self.users:
                return False
        cmdline = event.cmdline.lower()
        if self.cmdline_contains and not any(c in cmdline for c in self.cmdline_contains):
            return False
        return not (self.cmdline_regex and not self.cmdline_regex.search(event.cmdline))

    def finding(self, event: ProcessEvent) -> BehaviorFinding:
        """The finding for ``event`` (assumed to match)."""
        return BehaviorFinding(
            rule_id=self.id,
            title=self.title,
            severity=self.severity.value,
            mitre_id=self.mitre_id,
            mitre_name=self.mitre_name,
            process=event.name,
            pid=event.pid,
            create_time=event.create_time,
            parent=event.parent_name,
            cmdline=event.cmdline,
        )


# -- beaconing --------------------------------------------------------------------------


class BeaconTracker:
    """Finds (process, remote IP) pairs whose connections start on a regular timer.

    A connection "starts" in a sample where the pair is present but was absent
    from the previous one. A long-lived connection therefore counts once;
    an implant that connects, reports and disconnects every N seconds counts
    every time. Memory is bounded by :data:`MAX_BEACON_KEYS`.
    """

    def __init__(self, settings: BeaconingModel) -> None:
        """Track nothing yet."""
        self.settings = settings
        self._starts: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._present: set[tuple[str, str]] = set()
        self._reported: set[tuple[str, str]] = set()

    def update(self, sample: Sample) -> list[BehaviorFinding]:
        """Record ``sample``'s connections; return newly detected beacons."""
        s = self.settings
        present = {(e.process or "?", e.ip) for e in sample.endpoints}
        findings: list[BehaviorFinding] = []
        for key in present - self._present:
            starts = self._starts.pop(key, None) or deque(maxlen=s.min_connections)
            starts.append(sample.timestamp)
            self._starts[key] = starts  # most recently active last
            if len(self._starts) > MAX_BEACON_KEYS:
                old, _ = self._starts.popitem(last=False)
                self._reported.discard(old)
            if key in self._reported or len(starts) < s.min_connections:
                continue
            intervals = [b - a for a, b in zip(starts, list(starts)[1:], strict=False)]
            mean = sum(intervals) / len(intervals)
            if not s.min_period_seconds <= mean <= s.max_period_seconds:
                continue
            spread = math.sqrt(sum((i - mean) ** 2 for i in intervals) / len(intervals))
            jitter = spread / mean
            if jitter > s.max_jitter:
                continue
            self._reported.add(key)
            process, ip = key
            findings.append(
                BehaviorFinding(
                    rule_id="beaconing",
                    title="Regular call-home connections (beaconing)",
                    severity=s.severity.value,
                    mitre_id="T1071",
                    mitre_name="Application Layer Protocol",
                    process=None if process == "?" else process,
                    ip=ip,
                    detail=(
                        f"to {ip} every {mean:.0f}s ({len(starts)} connections, "
                        f"jitter {jitter:.0%})"
                    ),
                )
            )
        self._present = present
        return findings


# -- engine -----------------------------------------------------------------------------


class BehaviorEngine:
    """Evaluates samples against behavior rules, new listeners and beaconing.

    Args:
        rules: Compiled rules for process launches.
        new_listener: New-listener settings.
        beaconing: Beaconing settings.
        source: Where the rules came from, for messages.
    """

    def __init__(
        self,
        rules: Iterable[BehaviorRule] = (),
        new_listener: NewListenerModel | None = None,
        beaconing: BeaconingModel | None = None,
        source: str = "built-in",
        masquerade: MasqueradeModel | None = None,
        bad_hashes: Mapping[str, FileHashIndicator] | None = None,
    ) -> None:
        """Start with no known listeners; the first sample defines them."""
        self.rules = tuple(rules)
        self.new_listener = new_listener or NewListenerModel()
        self.beaconing = beaconing or BeaconingModel()
        self.masquerade = masquerade or MasqueradeModel()
        self._expected_dirs = {
            _norm_name(name): tuple(_norm_dir(d) for d in dirs)
            for name, dirs in self.masquerade.expected.items()
        }
        #: Known-bad executables by SHA-256, usually from the threat intel.
        self.bad_hashes: Mapping[str, FileHashIndicator] = dict(bad_hashes or {})
        self.source = source
        self.beacons = BeaconTracker(self.beaconing)
        self._known_listeners: set[tuple[int, str]] = set()
        self._listeners_ready = False

    def __len__(self) -> int:
        """Number of process rules."""
        return len(self.rules)

    @classmethod
    def from_dict(cls, data: Any, source: str = "behavior rules") -> BehaviorEngine:
        """Validate a parsed rules document.

        Raises:
            BehaviorError: listing every problem, with its location.
        """
        try:
            model = RulesFileModel.model_validate(data)
        except ValidationError as exc:
            raise BehaviorError(_format_errors(exc, source)) from exc
        return cls(
            (BehaviorRule.from_model(r) for r in model.rules),
            model.new_listener,
            model.beaconing,
            source,
            model.masquerade,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> BehaviorEngine:
        """Load a rules file with the hardened YAML loader.

        Raises:
            BehaviorError: if the file cannot be read or is invalid.
        """
        from tems.safeio import InputError, load_yaml_limited

        try:
            data = load_yaml_limited(path, MAX_RULES_BYTES, "behavior rules")
        except InputError as exc:
            raise BehaviorError(str(exc)) from exc
        return cls.from_dict(data, source=Path(path).name)

    def learn(self, sample: Sample) -> None:
        """Treat ``sample``'s listeners as normal (called for training samples)."""
        self._known_listeners.update(self._listener_keys(sample.listeners))
        self._listeners_ready = True

    def evaluate(self, sample: Sample) -> list[BehaviorFinding]:
        """Findings for one sample, most severe first.

        Must be called for every sample, in order: beaconing and new-listener
        detection keep state between samples.
        """
        findings = [
            rule.finding(event)
            for event in sample.processes_started
            for rule in self.rules
            if rule.matches(event)
        ]
        for event in sample.processes_started:
            findings += self._known_bad(event) + self._masquerading(event)
        findings += self._new_listeners(sample)
        if self.beaconing.enabled:
            findings += self.beacons.update(sample)
        findings.sort(key=lambda f: -Severity(f.severity).rank)
        return findings

    def _known_bad(self, event: ProcessEvent) -> list[BehaviorFinding]:
        indicator = self.bad_hashes.get(event.sha256 or "")
        if indicator is None:
            return []
        return [
            BehaviorFinding(
                rule_id="known-bad-file",
                title="Known-bad program started",
                severity=Severity.CRITICAL.value,
                mitre_id=indicator.mitre_id or "T1204.002",
                mitre_name=indicator.mitre_name or "User Execution: Malicious File",
                process=event.name,
                pid=event.pid,
                create_time=event.create_time,
                parent=event.parent_name,
                cmdline=event.cmdline,
                detail=(
                    f"SHA-256 {indicator.sha256[:16]}... matches {indicator.source}"
                    + (f" ({indicator.note})" if indicator.note else "")
                ),
            )
        ]

    def _masquerading(self, event: ProcessEvent) -> list[BehaviorFinding]:
        if not self.masquerade.enabled or not event.exe:
            return []
        allowed = self._expected_dirs.get(_norm_name(event.name))
        if allowed is None:
            allowed = self._expected_dirs.get(_exe_name(event.exe))
        if allowed is None:
            return []
        exe = _norm_path(event.exe)
        if any(exe.startswith(d) for d in allowed):
            return []
        return [
            BehaviorFinding(
                rule_id="masquerading",
                title="System process name running from an unusual place",
                severity=self.masquerade.severity.value,
                mitre_id="T1036.005",
                mitre_name="Masquerading: Match Legitimate Name or Location",
                process=event.name,
                pid=event.pid,
                create_time=event.create_time,
                parent=event.parent_name,
                cmdline=event.cmdline,
                detail=f"runs from {clean(event.exe, 200)}",
            )
        ]

    def _new_listeners(self, sample: Sample) -> list[BehaviorFinding]:
        keys = self._listener_keys(sample.listeners)
        if not self._listeners_ready:
            self._known_listeners.update(keys)  # the host's listeners at start-up
            self._listeners_ready = True
            return []
        fresh = [lst for lst in sample.listeners if self._key(lst) not in self._known_listeners]
        self._known_listeners.update(keys)  # report each new listener once
        if not self.new_listener.enabled:
            return []
        return [
            BehaviorFinding(
                rule_id="new-listener",
                title="New listening port",
                severity=self.new_listener.severity.value,
                mitre_id=None,
                process=lst.process,
                pid=lst.pid,
                port=lst.port,
                detail=f"listening on {lst.address or '*'}:{lst.port}",
            )
            for lst in fresh
        ]

    @staticmethod
    def _key(listener: Listener) -> tuple[int, str]:
        return listener.port, _norm_name(listener.process)

    def _listener_keys(self, listeners: Iterable[Listener]) -> set[tuple[int, str]]:
        return {self._key(lst) for lst in listeners}

    @staticmethod
    def explain(findings: list[BehaviorFinding]) -> Explanation:
        """An explanation scored by the most severe finding."""
        top = max(findings, key=lambda f: Severity(f.severity).rank)
        severity = Severity(top.severity)
        more = f" (+{len(findings) - 1} more)" if len(findings) > 1 else ""
        summary = (
            f"Behavior detected (severity {severity.value}): {clean(top.describe(), 400)}{more}."
        )
        return Explanation(
            score=severity.score,
            method="behavior",
            summary=summary,
            behavior_findings=tuple(findings),
            mitre_id=top.mitre_id,
            mitre_name=top.mitre_name,
            mitre_label=top.title if top.mitre_id else None,
        )


def top_severity(findings: Iterable[BehaviorFinding]) -> Severity:
    """The highest severity among ``findings`` (``low`` if there are none)."""
    return max((Severity(f.severity) for f in findings), key=lambda s: s.rank, default=Severity.LOW)
