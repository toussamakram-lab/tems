"""Store-and-forward audit log sync for DDIL links.

The audit log is the queue: entries are numbered, so :class:`AuditSyncer` only
has to remember the last sequence number the C2 acknowledged (in a small state
file next to the log) and send what came after it. When the link is down,
nothing is lost: the entries stay queued in the log until the next sync.

Transports:

:class:`MockC2Transport` (default)
    Simulates the C2 endpoint; **no audit data leaves the machine**. With
    ``link="auto"`` it decides whether the link is up by resolving the C2
    host name (a DNS lookup only); ``"up"``/``"down"`` force the outcome.
:class:`HttpTransport`
    Real HTTPS ``POST`` of JSON batches, with certificate verification and an
    optional bearer token. Plain ``http://`` is refused.

The syncer refuses to forward a log whose hash chain is broken.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from tems import __version__
from tems.logger import AuditLog
from tems.safeio import MAX_STATE_BYTES, InputError, load_json_limited, write_private
from tems.sanitize import clean

log = logging.getLogger(__name__)

DEFAULT_C2_URL = "https://c2.military.local/api/audit"
#: Exit status for "try again later" (BSD sysexits EX_TEMPFAIL).
EX_TEMPFAIL = 75
#: PEM file with the CA(s) of a private C2 PKI.
CA_FILE_ENV = "TEMS_SYNC_CA_FILE"
DDIL_MESSAGE = "DDIL detected, queuing logs"


class LinkDown(Exception):
    """The C2 is unreachable right now; retry later."""


class SyncError(Exception):
    """A problem retrying won't fix (broken chain, C2 rejected the data)."""


class Transport(Protocol):
    """Sends audit entries to the C2."""

    url: str
    #: True if nothing is actually transmitted (simulation).
    simulated: bool

    def check_link(self) -> None:
        """Raise :class:`LinkDown` if the C2 is known to be unreachable."""

    def send(self, entries: list[dict[str, Any]], agent_id: str) -> None:
        """Deliver one batch; return only once the C2 has accepted it.

        Raises:
            LinkDown: transient failure; the batch stays queued.
            SyncError: the C2 rejected the batch.
        """


class MockC2Transport:
    """Simulated C2 endpoint for demos, tests and offline exercises.

    Args:
        url: The C2 URL being simulated.
        link: ``"auto"`` (up if the host name resolves), ``"up"`` or ``"down"``.
        fail_after_batches: Simulate the link dropping after this many batches.
    """

    def __init__(
        self,
        url: str = DEFAULT_C2_URL,
        link: str = "auto",
        fail_after_batches: int | None = None,
    ) -> None:
        """Create the simulated endpoint; nothing is contacted here."""
        if link not in {"auto", "up", "down"}:
            raise ValueError("link must be 'auto', 'up' or 'down'")
        self.simulated = True
        self.url = url
        self.link = link
        self.fail_after_batches = fail_after_batches
        #: Batches "received" by the simulated C2.
        self.received: list[list[dict[str, Any]]] = []

    def check_link(self) -> None:
        """Decide whether the simulated link is up."""
        if self.link == "down":
            raise LinkDown("link down (simulated)")
        if self.link == "up":
            return
        host = urlsplit(self.url).hostname or ""
        try:
            socket.getaddrinfo(host, 443)
        except OSError as exc:
            raise LinkDown(f"cannot resolve {host}: {exc}") from exc

    def send(self, entries: list[dict[str, Any]], agent_id: str) -> None:
        """Accept the batch (in memory only)."""
        if self.fail_after_batches is not None and len(self.received) >= self.fail_after_batches:
            raise LinkDown("link dropped (simulated)")
        self.received.append(list(entries))


class HttpTransport:
    """HTTPS transport: ``POST`` ``{"agent_id", "entries"}`` as JSON.

    Args:
        url: C2 endpoint; must be ``https://``.
        token: Optional bearer token (e.g. from ``TEMS_SYNC_TOKEN``).
        timeout: Seconds per request; keep short on DDIL links.
        opener: ``urllib.request.urlopen``-compatible function (for tests).
        ca_file: PEM bundle of the CA(s) that issued the C2's certificate, for a
            private PKI; default: ``TEMS_SYNC_CA_FILE``, else the system store.

    Security: certificates and host names are always verified (TLS 1.2+);
    redirects are refused, because urllib would re-send the bearer token to
    the redirect target; credentials in the URL are rejected.
    """

    def __init__(
        self,
        url: str,
        token: str | None = None,
        timeout: float = 10.0,
        opener: Callable[..., Any] | None = None,
        ca_file: str | None = None,
    ) -> None:
        """Validate the URL and build the TLS context; nothing is contacted here."""
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("the C2 URL must be an https:// URL")
        if parts.username or parts.password:
            raise ValueError("credentials in the C2 URL are not allowed; use TEMS_SYNC_TOKEN")
        self.simulated = False
        self.url = url
        self.token = token
        self.timeout = timeout
        self.context = _tls_context(ca_file or os.environ.get(CA_FILE_ENV) or None)
        self._opener = (
            opener
            or urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=self.context), _NoRedirect()
            ).open
        )

    def check_link(self) -> None:
        """No separate probe: the first request tells us whether the link is up."""

    def send(self, entries: list[dict[str, Any]], agent_id: str) -> None:
        """POST one batch and wait for a 2xx answer."""
        body = json.dumps({"agent_id": agent_id, "entries": entries}).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": f"tems/{__version__}"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.url, data=body, headers=headers, method="POST")  # noqa: S310  # nosec B310 (https enforced)
        try:
            with self._opener(request, timeout=self.timeout) as response:
                status = getattr(response, "status", 200)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise SyncError(f"C2 answered with a redirect (HTTP {exc.code}); refused") from None
            if exc.code >= 500 or exc.code in (408, 429):
                raise LinkDown(f"C2 unavailable: HTTP {exc.code}") from None
            raise SyncError(f"C2 rejected the batch: HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLError):
                raise _tls_failure(exc.reason) from None
            raise LinkDown(f"cannot reach C2: {clean(exc.reason, 200)}") from None
        except ssl.SSLError as exc:
            raise _tls_failure(exc) from None
        except (TimeoutError, OSError) as exc:
            raise LinkDown(f"cannot reach C2: {clean(exc, 200)}") from None
        if not 200 <= status < 300:
            raise SyncError(f"C2 answered HTTP {status}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turn every redirect into an error instead of following it."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        """Refuse: the original request (with its token) is never re-sent elsewhere."""
        return None


def _tls_context(ca_file: str | None) -> ssl.SSLContext:
    """Strict client TLS: verified certificate and host name, TLS 1.2 or later."""
    try:
        context = ssl.create_default_context(cafile=ca_file)
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"cannot load C2 CA file {ca_file}: {clean(exc, 200)}") from None
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _tls_failure(exc: ssl.SSLError) -> SyncError:
    """A certificate/TLS failure: not a link problem, and retrying won't fix it."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        reason = exc.verify_message or exc.reason or "verification failed"
        return SyncError(
            f"C2 certificate rejected ({clean(reason, 200)}): expired, self-signed, wrong host "
            f"or untrusted CA. Possible interception; nothing was sent. For a private CA, "
            f"set {CA_FILE_ENV}."
        )
    return SyncError(f"TLS handshake with the C2 failed: {clean(exc.reason or exc, 200)}")


@dataclass(frozen=True)
class SyncResult:
    """Outcome of one sync attempt.

    Attributes:
        status: ``"synced"`` (everything sent), ``"up_to_date"`` (nothing to
            send), ``"queued"`` (link down, nothing sent) or ``"partial"``
            (link dropped part-way).
        sent: Entries delivered in this attempt.
        pending: Entries still waiting for the next sync.
        last_synced_seq: Highest ``seq`` the C2 has acknowledged.
        detail: Human-readable explanation.
    """

    status: str
    sent: int
    pending: int
    last_synced_seq: int
    detail: str = ""

    @property
    def link_down(self) -> bool:
        """True if entries are still queued because of the link."""
        return self.status in {"queued", "partial"}


class AuditSyncer:
    """Forwards new audit entries to the C2 when the link allows.

    Args:
        audit: The audit log to forward.
        transport: How to reach the C2.
        state_path: Where the last acknowledged ``seq`` is kept; defaults to
            ``<audit log>.sync.json``.
        batch_size: Entries per request; smaller suits poor links.
        agent_id: Identifies this device to the C2; defaults to the host name.
    """

    def __init__(
        self,
        audit: AuditLog,
        transport: Transport,
        state_path: str | Path | None = None,
        batch_size: int = 100,
        agent_id: str | None = None,
    ) -> None:
        """Create the syncer; nothing is sent until :meth:`sync`."""
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        self.audit = audit
        self.transport = transport
        self.state_path = (
            Path(state_path) if state_path else audit.path.with_name(audit.path.name + ".sync.json")
        )
        self.batch_size = batch_size
        self.agent_id = agent_id or socket.gethostname()

    @property
    def last_synced_seq(self) -> int:
        """Highest ``seq`` acknowledged by this transport's C2 (0 if none)."""
        try:
            state = load_json_limited(self.state_path, MAX_STATE_BYTES, "sync state")
        except InputError:
            return 0
        if not isinstance(state, dict) or state.get("url") != self.transport.url:
            return 0  # unreadable, or a different C2 has received nothing yet
        seq = state.get("last_synced_seq", 0)
        return seq if isinstance(seq, int) and not isinstance(seq, bool) and seq >= 0 else 0

    def _state(self) -> dict[str, Any]:
        try:
            state = load_json_limited(self.state_path, MAX_STATE_BYTES, "sync state")
        except InputError:
            return {}
        if not isinstance(state, dict) or state.get("url") != self.transport.url:
            return {}
        return state

    def check_history(self, entries: list[dict[str, Any]]) -> None:
        """Compare the local log with what the C2 already holds.

        The C2 acknowledged entry ``last_synced_seq`` with a specific hash. If
        that entry is now missing or different locally, the history was
        rewritten or truncated after it was synced: the C2 copy is the
        authoritative record and the operator must be told.

        Raises:
            SyncError: if the acknowledged history no longer matches.
        """
        state = self._state()
        seq, expected = state.get("last_synced_seq"), state.get("last_synced_hash")
        if not isinstance(seq, int) or seq <= 0 or not isinstance(expected, str):
            return
        local = next((e for e in entries if e.get("seq") == seq), None)
        if local is None or local.get("hash") != expected:
            raise SyncError(
                f"local audit log no longer matches the C2's copy at seq {seq} "
                "(rewritten or truncated after it was synced); the C2 copy is authoritative"
            )

    def pending(self) -> list[dict[str, Any]]:
        """Entries not yet acknowledged by the C2."""
        # Stored records are forwarded as-is: encrypted entries stay encrypted on
        # the link, and the C2 can verify the chain without the key.
        entries = self.audit.raw_entries()
        last = self.last_synced_seq
        if entries and last > entries[-1]["seq"]:
            log.warning("sync state is ahead of %s (log replaced?); resending", self.audit.path)
            last = 0
        return [e for e in entries if e["seq"] > last]

    def sync(self) -> SyncResult:
        """Send pending entries in batches, stopping cleanly if the link drops.

        Raises:
            SyncError: if the audit chain is broken or the C2 rejects data.
        """
        ok, message = self.audit.check()
        if not ok:
            raise SyncError(f"refusing to forward a broken audit log: {message}")

        self.check_history(self.audit.raw_entries())
        pending = self.pending()
        last = self.last_synced_seq if not pending else pending[0]["seq"] - 1
        if not pending:
            return SyncResult("up_to_date", 0, 0, last, "nothing to send")

        try:
            self.transport.check_link()
        except LinkDown as exc:
            log.warning("%s (%d pending): %s", DDIL_MESSAGE, len(pending), exc)
            return SyncResult("queued", 0, len(pending), last, f"{DDIL_MESSAGE}: {exc}")

        sent = 0
        for start in range(0, len(pending), self.batch_size):
            batch = pending[start : start + self.batch_size]
            try:
                self.transport.send(batch, self.agent_id)
            except LinkDown as exc:
                remaining = len(pending) - sent
                log.warning("%s (%d pending): %s", DDIL_MESSAGE, remaining, exc)
                status = "partial" if sent else "queued"
                return SyncResult(status, sent, remaining, last, f"{DDIL_MESSAGE}: {exc}")
            last = batch[-1]["seq"]
            sent += len(batch)
            self._save_state(last, str(batch[-1].get("hash", "")))
        target = "simulated C2 (nothing transmitted)" if self._simulated else self.transport.url
        return SyncResult("synced", sent, 0, last, f"delivered {sent} entries to {target}")

    @property
    def _simulated(self) -> bool:
        return bool(getattr(self.transport, "simulated", False))

    def _save_state(self, last_seq: int, last_hash: str) -> None:
        """Persist progress atomically, so a crash never loses or repeats a batch."""
        state = {
            "url": self.transport.url,
            "last_synced_seq": last_seq,
            "last_synced_hash": last_hash,  # lets the next sync detect a rewritten history
            "updated_at": time.time(),
        }
        write_private(self.state_path, json.dumps(state), what="sync state")
