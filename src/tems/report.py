"""After-Action Report: a standalone HTML summary of a mission's audit log.

The report is a single self-contained file (inline CSS, no scripts, no CDN),
so it opens offline and can be attached to a debrief, printed or archived.
It summarises:

* mission window and duration, runs, phases visited;
* samples processed, anomalies, threat-intel hits, behavior detections,
  suppressed anomalies;
* operator decisions (authorized / declined) and whitelisting;
* actions taken (executed, dry-run, failed);
* every piece of forensic evidence with its SHA-256;
* the audit-chain integrity verdict at the time the report was generated.

Encrypted logs are decrypted with ``TEMS_AUDIT_KEY``; the chain itself is
verified on the stored (encrypted) records.
"""

from __future__ import annotations

import datetime as dt
import socket
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from tems import __version__
from tems.logger import AuditLog

EVIDENCE_ACTIONS = {"capture_forensics", "snapshot_evidence"}
#: Anomalies listed in the report (highest scores first).
MAX_ANOMALY_ROWS = 100


@dataclass
class RunSummary:
    """One ``tems run`` invocation found in the log."""

    started: float | None = None
    ended: float | None = None
    phase: str | None = None
    collector: str | None = None
    dry_run: bool | None = None
    samples: int = 0
    samples_exact: bool = False
    end_reason: str = "unknown"


@dataclass
class MissionReport:
    """Everything the report template shows."""

    title: str
    audit_log: str
    generated_at: float
    generated_on: str
    chain_ok: bool
    chain_message: str
    encrypted: bool
    first_ts: float | None
    last_ts: float | None
    runs: list[RunSummary] = field(default_factory=list)
    phases: list[str] = field(default_factory=list)
    samples: int = 0
    samples_exact: bool = True
    anomalies: int = 0
    intel_hits: int = 0
    behavior_hits: int = 0
    suppressed: int = 0
    authorized: int = 0
    declined: int = 0
    whitelist_added: int = 0
    actions: Counter[str] = field(default_factory=Counter)
    executed: int = 0
    dry_run_actions: int = 0
    failed: int = 0
    evidence: list[dict[str, Any]] = field(default_factory=list)
    top_anomalies: list[dict[str, Any]] = field(default_factory=list)
    anomalies_by_phase: Counter[str] = field(default_factory=Counter)
    techniques: Counter[tuple[str, str]] = field(default_factory=Counter)
    cooldowns: int = 0

    @property
    def duration_seconds(self) -> float:
        """Time between the first and last audit entries."""
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(0.0, self.last_ts - self.first_ts)


def build_report(log: AuditLog, title: str = "TEMS After-Action Report") -> MissionReport:
    """Read (and decrypt) ``log`` and summarise it.

    Raises:
        AuditLogError: if the log is unreadable.
        AuditLogKeyError: if it is encrypted and the key is missing or wrong.
    """
    chain_ok, chain_message = log.check()
    entries = log.entries()
    report = MissionReport(
        title=title,
        audit_log=str(log.path),
        generated_at=dt.datetime.now(dt.timezone.utc).timestamp(),
        generated_on=socket.gethostname(),
        chain_ok=chain_ok,
        chain_message=chain_message,
        encrypted=any(e.get("encrypted") for e in entries),
        first_ts=entries[0]["ts"] if entries else None,
        last_ts=entries[-1]["ts"] if entries else None,
    )

    decisions: dict[int, str] = {}
    anomalies: dict[int, dict[str, Any]] = {}
    run: RunSummary | None = None
    phases: dict[str, None] = {}

    for entry in entries:
        event, payload, ts = entry.get("event"), entry.get("payload", {}), entry.get("ts")
        if run is not None:
            run.ended = ts
        if event == "run_started":
            run = RunSummary(started=ts, ended=ts, phase=payload.get("phase"),
                             collector=payload.get("collector"),
                             dry_run=payload.get("dry_run"))  # fmt: skip
            report.runs.append(run)
            if payload.get("phase"):
                phases[payload["phase"]] = None
        elif event == "heartbeat" and run is not None:
            run.samples = max(run.samples, int(payload.get("samples", 0)))
        elif event == "run_summary" and run is not None:
            run.samples = int(payload.get("samples", run.samples))
            run.samples_exact = True
            run.end_reason = payload.get("reason", "completed")
        elif event == "phase_change":
            phases[payload.get("to")] = None
        elif event == "cooldown_triggered":
            report.cooldowns += 1
        elif event == "anomaly":
            report.anomalies += 1
            if payload.get("mitre_id"):
                label = payload.get("mitre_label") or payload.get("mitre_name") or ""
                report.techniques[(payload["mitre_id"], label)] += 1
            report.anomalies_by_phase[payload.get("phase") or "?"] += 1
            if payload.get("method") == "threat_intel":
                report.intel_hits += 1
            if payload.get("method") == "behavior" or payload.get("behavior_findings"):
                report.behavior_hits += 1
            anomalies[entry["seq"]] = {
                "seq": entry["seq"],
                "ts": ts,
                "phase": payload.get("phase"),
                "score": payload.get("score"),
                "method": payload.get("method"),
                "summary": payload.get("summary"),
                "mitre_id": payload.get("mitre_id"),
                "mitre_label": payload.get("mitre_label") or payload.get("mitre_name"),
                "recommended_action": payload.get("recommended_action"),
            }
        elif event == "anomaly_suppressed":
            report.suppressed += 1
        elif event == "operator_decision":
            if payload.get("authorized"):
                report.authorized += 1
            else:
                report.declined += 1
            decisions[payload.get("anomaly_seq")] = payload.get("response")
        elif event == "whitelist_decision":
            report.whitelist_added += len(payload.get("added") or [])
        elif event == "action_executed":
            action = payload.get("action", "?")
            report.actions[action] += 1
            if not payload.get("success"):
                report.failed += 1
            elif payload.get("dry_run"):
                report.dry_run_actions += 1
            else:
                report.executed += 1
            if action in EVIDENCE_ACTIONS:
                report.evidence.append(
                    {
                        "ts": ts,
                        "anomaly_seq": payload.get("anomaly_seq"),
                        "action": action,
                        "artifact": payload.get("artifact"),
                        "sha256": payload.get("sha256"),
                        "dry_run": payload.get("dry_run"),
                        "success": payload.get("success"),
                        "detail": payload.get("detail"),
                        "encrypted_for": (payload.get("metadata") or {}).get("encrypted_for"),
                        "plaintext_sha256": (payload.get("metadata") or {}).get("plaintext_sha256"),
                    }
                )

    for run_ in report.runs:
        report.samples += run_.samples
        report.samples_exact = report.samples_exact and run_.samples_exact
    if not report.runs:
        report.samples_exact = False
    report.phases = [p for p in phases if p]
    for seq, row in anomalies.items():
        row["operator"] = decisions.get(seq)
    report.top_anomalies = sorted(anomalies.values(), key=lambda a: (-(a["score"] or 0), a["seq"]))[
        :MAX_ANOMALY_ROWS
    ]
    return report


def _fmt_time(ts: float | None) -> str:
    if ts is None:
        return "—"
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_duration(seconds: float) -> str:
    seconds = round(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes:02d} min"
    if minutes:
        return f"{minutes} min {secs:02d} s"
    return f"{secs} s"


def render_report(report: MissionReport) -> str:
    """Render the report as a standalone HTML document."""
    env = Environment(
        loader=PackageLoader("tems", "templates"),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["time"] = _fmt_time
    env.filters["duration"] = _fmt_duration
    return env.get_template("report.html").render(r=report, version=__version__)


def write_report(
    log: AuditLog, output: str | Path, title: str = "TEMS After-Action Report"
) -> Path:
    """Build, render and write the report; return the output path."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_report(build_report(log, title)), encoding="utf-8")
    return output
