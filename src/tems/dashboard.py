"""The Commander's Dashboard: a read-only web view of the audit log (FastAPI).

Endpoints:

``GET /``
    Single-page dashboard (self-contained CSS, vanilla JS, nothing loaded from outside) that polls
    ``/api/logs`` and shows the mission phase, recent anomalies and a large
    green/red audit-chain integrity indicator.
``GET /api/logs``
    Verifies the hash chain and returns the last events, recent anomalies
    (joined with the operator's decision and the actions run) and counters.
``GET /healthz``
    Liveness probe.

Security: the dashboard is read-only and has no login, so it binds to
localhost by default. All audit data (which can contain attacker-controlled
strings such as process or DNS names) is rendered with ``textContent``, never
as HTML, and pages carry a strict Content-Security-Policy with a per-request
nonce. The audit log is re-read only when its size or modification time changes.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, select_autoescape

from tems import __version__
from tems.logger import AuditLog, AuditLogError, AuditLogKeyError

#: Events returned by ``/api/logs``.
MAX_EVENTS = 50
#: Anomalies shown in the table.
MAX_ANOMALIES = 20


@dataclass
class _Snapshot:
    key: tuple[int, int]
    data: dict[str, Any]


class AuditView:
    """Reads and summarises an audit log, caching by file size and mtime.

    Args:
        path: The audit log to show.
        max_events: Number of recent events to return.
    """

    def __init__(self, path: str | Path, max_events: int = MAX_EVENTS) -> None:
        """Create a view; the file is read on the first :meth:`summary` call."""
        self.path = Path(path)
        self.max_events = max_events
        self._cache: _Snapshot | None = None
        self._lock = threading.Lock()

    def summary(self) -> dict[str, Any]:
        """Chain status, phase, counters, recent anomalies and events."""
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return self._empty("no audit log yet")
        key = (stat.st_size, stat.st_mtime_ns)
        with self._lock:
            if self._cache is None or self._cache.key != key:
                self._cache = _Snapshot(key, self._build())
            return self._cache.data

    def _empty(self, message: str) -> dict[str, Any]:
        return {
            "version": __version__,
            "audit_log": str(self.path),
            "chain": {"ok": None, "message": message},
            "phase": None,
            "cooldown": {"active": False},
            "stats": {},
            "anomalies": [],
            "events": [],
        }

    def _build(self) -> dict[str, Any]:
        try:
            log = AuditLog.reader(self.path)
            entries = log.entries()
        except AuditLogKeyError as exc:
            # Integrity is still verifiable without the key; content is not.
            data = self._empty(f"{exc}")
            ok, message = AuditLog.reader(self.path, key="").check()
            data["chain"] = {
                "ok": ok,
                "message": f"{message}; content encrypted, key not available",
            }
            return data
        except AuditLogError as exc:
            data = self._empty(str(exc))
            data["chain"] = {"ok": False, "message": str(exc)}
            return data
        ok, message = log.check()

        decisions: dict[int, dict[str, Any]] = {}
        executions: dict[int, list[dict[str, Any]]] = {}
        phase = None
        cooldown: dict[str, Any] = {"active": False}
        for entry in entries:
            event, payload = entry.get("event"), entry.get("payload", {})
            if event == "cooldown_triggered":
                cooldown = {
                    "active": True,
                    "since": entry.get("ts"),
                    "message": payload.get("message"),
                    "duration_seconds": payload.get("duration_seconds"),
                    "anomalies": payload.get("anomalies"),
                    "window_seconds": payload.get("window_seconds"),
                }
            elif event in {"cooldown_ended", "run_summary"} and cooldown.get("active"):
                cooldown = {"active": False, "last_ended": entry.get("ts")}
            if event == "phase_change":
                phase = payload.get("to")
            elif event in {"anomaly", "baseline_trained"} and phase is None:
                phase = payload.get("phase")
            elif event == "operator_decision":
                decisions[payload.get("anomaly_seq")] = payload
            elif event == "action_executed":
                executions.setdefault(payload.get("anomaly_seq"), []).append(
                    {
                        "action": payload.get("action"),
                        "success": payload.get("success"),
                        "dry_run": payload.get("dry_run"),
                        "detail": payload.get("detail"),
                    }
                )

        anomalies = []
        for entry in reversed(entries):
            if entry.get("event") != "anomaly":
                continue
            payload = entry.get("payload", {})
            decision = decisions.get(entry["seq"])
            anomalies.append(
                {
                    "seq": entry["seq"],
                    "ts": entry.get("ts"),
                    "phase": payload.get("phase"),
                    "score": payload.get("score"),
                    "method": payload.get("method"),
                    "summary": payload.get("summary"),
                    "mitre_id": payload.get("mitre_id"),
                    "mitre_name": payload.get("mitre_name"),
                    "mitre_label": payload.get("mitre_label"),
                    "recommended_action": payload.get("recommended_action"),
                    "operator": decision.get("response") if decision else None,
                    "actions": executions.get(entry["seq"], []),
                }
            )
            if len(anomalies) >= MAX_ANOMALIES:
                break

        counts = Counter(e.get("event") for e in entries)
        intel_hits = sum(
            1
            for e in entries
            if e.get("event") == "anomaly" and e.get("payload", {}).get("method") == "threat_intel"
        )
        behavior_hits = sum(
            1 for e in entries if e.get("event") == "anomaly" and _is_behavior(e.get("payload", {}))
        )
        return {
            "version": __version__,
            "audit_log": str(self.path),
            "chain": {"ok": ok, "message": message},
            "phase": phase,
            "cooldown": cooldown,
            "stats": {
                "cooldowns": counts["cooldown_triggered"],
                "events": len(entries),
                "anomalies": counts["anomaly"],
                "intel_hits": intel_hits,
                "behavior_hits": behavior_hits,
                "suppressed": counts["anomaly_suppressed"],
                "actions": counts["action_executed"],
                "declined": sum(1 for d in decisions.values() if not d.get("authorized")),
            },
            "anomalies": anomalies,
            "events": entries[-self.max_events :],
        }


def _is_behavior(payload: dict[str, Any]) -> bool:
    """Whether an anomaly payload came from (or carries) behavior findings."""
    return payload.get("method") == "behavior" or bool(payload.get("behavior_findings"))


SESSION_COOKIE = "tems_session"
#: Host names always accepted in the ``Host`` header.
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=()",
    "X-Permitted-Cross-Domain-Policies": "none",
}


def _bare_host(host: str) -> str:
    """``"[::1]:8080"`` -> ``"::1"``; ``"localhost:8080"`` -> ``"localhost"``."""
    host = host.strip().lower()
    if host.startswith("["):
        return host[1 : host.find("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _same_origin(origin: str, host_header: str) -> bool:
    """Whether the ``Origin`` header names this server (scheme ignored: HTTP only)."""
    parts = urlsplit(origin)
    return bool(parts.netloc) and parts.netloc.lower() == host_header.strip().lower()


class TokenBucket:
    """Thread-safe token bucket: ``rate`` requests/second, bursts of ``burst``."""

    def __init__(self, rate: float, burst: int) -> None:
        """Start full."""
        self.rate, self.burst = rate, float(burst)
        self._tokens = float(burst)
        self._stamp = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> bool:
        """Consume one token; False if the client must slow down."""
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self.burst, self._tokens + (now - self._stamp) * self.rate)
            self._stamp = now
            if self._tokens < 1:
                return False
            self._tokens -= 1
            return True


def create_app(
    audit_log: str | Path,
    refresh_seconds: float = 2.0,
    allowed_hosts: Iterable[str] = (),
    rate_per_second: float = 5.0,
    burst: int = 20,
    token: str | None = None,
    secure_cookie: bool = False,
) -> Any:
    """Build the FastAPI application for ``audit_log``.

    Args:
        audit_log: Audit log to display.
        refresh_seconds: How often the page polls ``/api/logs``.
        allowed_hosts: Extra host names accepted in the ``Host`` header (e.g.
            the address the server is bound to); localhost is always accepted.
        rate_per_second: Sustained request rate allowed on ``/api/*``.
        burst: Requests allowed in a burst on ``/api/*``.
        token: If set, every request (except ``/healthz``) must authenticate:
            ``/?token=…`` once (exchanged for an HttpOnly, SameSite=Strict
            session cookie), or ``Authorization: Bearer …``.
        secure_cookie: Mark the session cookie ``Secure`` (served over TLS).
    """
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

    view = AuditView(audit_log)
    templates = Environment(
        loader=PackageLoader("tems", "templates"),
        autoescape=select_autoescape(["html"]),
    )
    app = FastAPI(
        title="TEMS Commander's Dashboard",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    trusted_hosts = {h.lower() for h in LOCAL_HOSTS} | {_bare_host(h) for h in allowed_hosts}
    limiter = TokenBucket(rate_per_second, burst)

    def _harden(response: Any) -> Any:
        headers = response.headers
        for name, value in SECURITY_HEADERS.items():
            headers.setdefault(name, value)
        headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        # No CORS: never advertise cross-origin access, whatever produced the response.
        for name in [k for k in headers if k.lower().startswith("access-control-")]:
            del headers[name]
        return response

    @app.middleware("http")
    async def guard(request: Any, call_next: Any) -> Any:
        host = _bare_host(request.headers.get("host", ""))
        if host not in trusted_hosts:
            # DNS rebinding: a hostile site pointing its name at 127.0.0.1.
            return _harden(JSONResponse({"error": "untrusted Host header"}, status_code=400))
        origin = request.headers.get("origin")
        if origin is not None and not _same_origin(origin, request.headers.get("host", "")):
            return _harden(JSONResponse({"error": "cross-origin requests are not allowed"},
                                        status_code=403))  # fmt: skip
        if token is not None and request.url.path != "/healthz":
            offered = request.query_params.get("token")
            if offered is not None:
                if not hmac.compare_digest(offered.encode(), token.encode()):
                    limiter.take()  # failed logins also consume the rate budget
                    return _harden(JSONResponse({"error": "invalid token"}, status_code=401))
                # Swap the URL token for a cookie so it leaves the address bar/history.
                redirect = RedirectResponse(request.url.path, status_code=303)
                redirect.set_cookie(
                    SESSION_COOKIE, token, httponly=True, samesite="strict",
                    secure=secure_cookie, path="/",
                )  # fmt: skip
                return _harden(redirect)
            bearer = request.headers.get("authorization", "")
            presented = request.cookies.get(SESSION_COOKIE) or (
                bearer[7:] if bearer.lower().startswith("bearer ") else ""
            )
            if not presented or not hmac.compare_digest(presented.encode(), token.encode()):
                limiter.take()
                return _harden(
                    JSONResponse(
                        {"error": "authentication required: open the login URL TEMS printed"},
                        status_code=401,
                    )
                )
        if request.url.path.startswith("/api/") and not limiter.take():
            return _harden(
                JSONResponse(
                    {"error": "rate limited"}, status_code=429, headers={"Retry-After": "1"}
                )
            )
        return _harden(await call_next(request))

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        nonce = secrets.token_urlsafe(16)
        html = templates.get_template("dashboard.html").render(
            nonce=nonce,
            version=__version__,
            refresh_ms=int(refresh_seconds * 1000),
        )
        csp = (
            "default-src 'none'; "
            f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        return HTMLResponse(html, headers={"Content-Security-Policy": csp})

    @app.get("/api/logs")
    def logs() -> JSONResponse:
        return JSONResponse(view.summary())

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app
