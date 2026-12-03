"""Local threat intelligence and the operator's session whitelist.

**Indicators (IOC matching).** Before a sample reaches the ML detector, its
remote endpoints are checked against known-bad IP addresses and networks; a
match is treated as maximum threat (score 1.0) and recommends isolating the
network. Matching is entirely local: nothing is looked up online. Indicators
come from:

* a plain-text blocklist (one IP/CIDR per line, ``# notes``), and/or
* STIX 2.1 bundles (the threat-intel exchange standard): ``indicator``
  objects with ``pattern_type: stix`` whose patterns compare ``ipv4-addr``,
  ``ipv6-addr`` or ``network-traffic`` ``dst_ref``/``src_ref`` values.
  Revoked, expired and not-yet-valid indicators are skipped. The ATT&CK
  technique comes from the indicator's own ``mitre-attack`` reference or from
  an ``indicates`` relationship to an ``attack-pattern``.

**Whitelist.** When the operator declines an action, they may whitelist what
triggered it (a process and/or a remote IP) for the rest of the session.
Anomalies whose subjects are all whitelisted are then suppressed. Indicators
can never be whitelisted: threat intel always wins.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tems.collector import Sample
from tems.explainer import Explanation
from tems.mitre import C2_COMMUNICATION
from tems.safeio import (
    MAX_BLOCKLIST_BYTES,
    MAX_STIX_BYTES,
    InputError,
    load_json_limited,
    read_text_limited,
)
from tems.sanitize import clean, clean_optional

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

#: Features whose deviation points at network activity rather than a process.
NETWORK_FEATURES = frozenset(
    {
        "net_bytes_sent",
        "net_bytes_recv",
        "net_connections",
        "pkt_rate",
        "dns_query_length",
        "unique_dest_ips",
        "tcp_syn_count",
    }
)

#: STIX observable paths that hold an IP address or network.
_STIX_IP_PATHS = {
    ("ipv4-addr", ("value",)),
    ("ipv6-addr", ("value",)),
    ("network-traffic", ("dst_ref", "value")),
    ("network-traffic", ("src_ref", "value")),
}
_STIX_IP_OPERATORS = {"=", "ISSUBSET"}
#: STIX observable path holding a file's SHA-256.
_STIX_SHA256_PATH = ("file", ("hashes", "SHA-256"))
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def normalize_sha256(value: str) -> str | None:
    """Lower-case hex SHA-256, or None if ``value`` is not one."""
    value = value.strip().strip("'\"").lower()
    return value if _SHA256.match(value) else None


@dataclass(frozen=True)
class Indicator:
    """One known-bad IP address or network.

    Attributes:
        network: The address or network.
        note: Why it is bad (blocklist comment, STIX indicator name).
        line: Line number in a text blocklist (0 for STIX).
        source: Where it came from, e.g. ``"blocklist.txt:3"`` or ``"STIX indicator--…"``.
        mitre_id: ATT&CK technique the indicator is associated with, if known.
        mitre_name: That technique's name.
    """

    network: Network
    note: str = ""
    line: int = 0
    source: str = ""
    mitre_id: str | None = None
    mitre_name: str | None = None


@dataclass(frozen=True)
class FileHashIndicator:
    """One known-bad file, by SHA-256: matches a launched program however it is named."""

    sha256: str
    note: str = ""
    source: str = ""
    mitre_id: str | None = None
    mitre_name: str | None = None


@dataclass(frozen=True)
class IntelMatch:
    """A remote endpoint that matched an indicator."""

    ip: str
    indicator: str
    note: str = ""
    process: str | None = None
    port: int | None = None
    source: str = ""
    mitre_id: str | None = None
    mitre_name: str | None = None

    def describe(self) -> str:
        """One-line description for explanations and the audit log."""
        who = f" by {self.process}" if self.process else ""
        why = f" ({self.note})" if self.note else ""
        return f"connection to blocklisted {self.ip}{who}, matches {self.indicator}{why}"


@dataclass
class StixLoadStats:
    """What happened to the indicators of a STIX bundle."""

    indicators: int = 0
    loaded: int = 0
    revoked: int = 0
    expired: int = 0
    not_yet_valid: int = 0
    non_stix_pattern: int = 0
    file_hashes: int = 0
    unsupported_observables: Counter[str] = field(default_factory=Counter)

    def describe(self) -> str:
        """Short human-readable summary."""
        skipped = {
            "revoked": self.revoked,
            "expired": self.expired,
            "not yet valid": self.not_yet_valid,
            "non-STIX pattern": self.non_stix_pattern,
        }
        parts = [f"{n} {why}" for why, n in skipped.items() if n]
        if self.unsupported_observables:
            kinds = ", ".join(sorted(self.unsupported_observables))
            parts.append(f"observables ignored: {kinds}")
        extra = f" ({'; '.join(parts)})" if parts else ""
        hashes = f" and {self.file_hashes} file hashes" if self.file_hashes else ""
        return f"{self.loaded} IP indicators{hashes} from {self.indicators} STIX indicators{extra}"


class ThreatIntel:
    """An in-memory set of known-bad IP addresses and networks, and file hashes.

    File hashes are not matched here: the behavior engine checks them against
    the executables of launched processes (see :mod:`tems.behavior`).
    """

    def __init__(
        self,
        indicators: Iterable[Indicator] = (),
        source: str = "",
        file_hashes: Iterable[FileHashIndicator] = (),
    ) -> None:
        """Create a threat-intel set from parsed indicators.

        Single addresses go into a hash index (O(1) lookup); only real networks
        are scanned, so a large blocklist cannot slow every sample down.
        """
        self.indicators: tuple[Indicator, ...] = tuple(indicators)
        self.source = source
        #: Known-bad files by SHA-256 (first indicator wins).
        self.file_hashes: dict[str, FileHashIndicator] = {}
        for item in file_hashes:
            self.file_hashes.setdefault(item.sha256, item)
        self._exact: dict[tuple[int, int], Indicator] = {}
        self._networks: list[Indicator] = []
        for ind in self.indicators:
            net = ind.network
            if net.num_addresses == 1:
                self._exact.setdefault((net.version, int(net.network_address)), ind)
            else:
                self._networks.append(ind)
        #: Set by :meth:`from_stix`.
        self.stix_stats: StixLoadStats | None = None

    def __len__(self) -> int:
        """Number of indicators (addresses, networks and file hashes)."""
        return len(self.indicators) + len(self.file_hashes)

    @classmethod
    def merge(cls, *intels: ThreatIntel | None) -> ThreatIntel | None:
        """Combine several sets (None entries are ignored); None if all are None.

        Lookups return the first matching indicator, so pass the richer sources
        (STIX, with ATT&CK techniques) first.
        """
        present = [i for i in intels if i is not None]
        if not present:
            return None
        if len(present) == 1:
            return present[0]
        merged = cls(
            [ind for i in present for ind in i.indicators],
            source=" + ".join(i.source for i in present),
            file_hashes=[h for i in present for h in i.file_hashes.values()],
        )
        return merged

    @classmethod
    def from_file(cls, path: str | Path) -> ThreatIntel:
        """Load a plain-text blocklist file.

        Blank lines and ``#`` comments are ignored; text after ``#`` on an
        indicator line becomes its note. Invalid lines are logged and skipped
        so one typo cannot disable the whole blocklist.

        Raises:
            InputError: if the file is missing, not a regular file, too large
                (16 MiB) or not UTF-8 text.
        """
        path = Path(path)
        indicators = []
        hashes = []
        text = read_text_limited(path, MAX_BLOCKLIST_BYTES, "blocklist")
        for lineno, raw in enumerate(text.splitlines(), start=1):
            value, _, note = raw.partition("#")
            value = value.strip()
            if not value:
                continue
            if (digest := normalize_sha256(value)) is not None:
                hashes.append(
                    FileHashIndicator(digest, clean(note.strip(), 200), f"{path.name}:{lineno}")
                )
                continue
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                log.warning("%s:%d: ignoring invalid indicator %r", path, lineno, clean(value, 80))
                continue
            indicators.append(
                Indicator(network, clean(note.strip(), 200), lineno, f"{path.name}:{lineno}")
            )
        return cls(indicators, source=str(path), file_hashes=hashes)

    @classmethod
    def from_stix(cls, path: str | Path, now: dt.datetime | None = None) -> ThreatIntel:
        """Load IP indicators from a STIX 2.1 JSON bundle (or a single object).

        Args:
            path: The STIX JSON file.
            now: Reference time for validity windows (default: now, UTC).

        Raises:
            InputError: if the file is missing, too large (64 MiB), nested too
                deeply, or not valid JSON.
            ValueError: if it is not valid STIX 2.1.
        """
        import stix2
        from stix2.exceptions import STIXError
        from stix2patterns.v21.pattern import Pattern

        path = Path(path)
        now = now or dt.datetime.now(dt.timezone.utc)
        data = load_json_limited(path, MAX_STIX_BYTES, "STIX bundle")
        try:
            parsed = stix2.parse(data, allow_custom=True, version="2.1")
        except InputError:
            raise
        except (STIXError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            reason = clean(exc, 300)
            raise ValueError(f"{path} is not a valid STIX 2.1 document: {reason}") from None
        if isinstance(parsed, dict):  # unknown/custom type: stix2 returns a plain dict
            raise ValueError(f"{path} is not a STIX 2.1 bundle or object")
        # Found by fuzzing: custom objects inside a bundle are plain dicts, not
        # STIX objects; they carry no indicators TEMS can use, so skip them.
        # A bundle may also omit "objects" entirely (valid STIX, no attribute).
        members = list(getattr(parsed, "objects", ())) if parsed.type == "bundle" else [parsed]
        objects = [obj for obj in members if not isinstance(obj, dict)]

        techniques = {
            obj.id: ref
            for obj in objects
            if obj.type == "attack-pattern" and (ref := _mitre_reference(obj)) is not None
        }
        indicates: dict[str, str] = {}
        for obj in objects:
            if (
                obj.type == "relationship"
                and obj.relationship_type == "indicates"
                and obj.target_ref in techniques
            ):
                indicates.setdefault(obj.source_ref, obj.target_ref)

        stats = StixLoadStats()
        indicators: list[Indicator] = []
        hashes: list[FileHashIndicator] = []
        for obj in objects:
            if obj.type != "indicator":
                continue
            stats.indicators += 1
            if obj.get("revoked"):
                stats.revoked += 1
                continue
            if obj.get("valid_until") and obj.valid_until <= now:
                stats.expired += 1
                continue
            if obj.valid_from > now:
                stats.not_yet_valid += 1
                continue
            if obj.pattern_type != "stix":
                stats.non_stix_pattern += 1
                continue
            try:
                comparisons = Pattern(obj.pattern).inspect().comparisons
            except Exception as exc:  # malformed pattern: skip this indicator only
                log.warning("%s: %s has an invalid pattern: %s", path, obj.id, clean(exc, 200))
                continue
            technique = _mitre_reference(obj) or techniques.get(indicates.get(obj.id, ""))
            note = clean(obj.get("name") or (obj.get("description") or ""), 120)
            seen: set[Network] = set()
            for object_type, entries in comparisons.items():
                for obj_path, operator, raw_value in entries:
                    if (object_type, tuple(obj_path)) == _STIX_SHA256_PATH and operator == "=":
                        digest = normalize_sha256(str(raw_value))
                        if digest is not None:
                            hashes.append(
                                FileHashIndicator(
                                    digest,
                                    note,
                                    f"STIX {obj.id}",
                                    clean_optional(technique[0], 20) if technique else None,
                                    clean_optional(technique[1], 200) if technique else None,
                                )
                            )
                            stats.file_hashes += 1
                        continue
                    if (object_type, tuple(obj_path)) not in _STIX_IP_PATHS:
                        stats.unsupported_observables[object_type] += 1
                        continue
                    if operator not in _STIX_IP_OPERATORS:
                        continue
                    value = str(raw_value).strip("'\"")
                    try:
                        network = ipaddress.ip_network(value, strict=False)
                    except ValueError:
                        log.warning(
                            "%s: %s: ignoring invalid address %r", path, obj.id, clean(value, 80)
                        )
                        continue
                    if network in seen:  # same address named twice in one pattern
                        continue
                    seen.add(network)
                    indicators.append(
                        Indicator(
                            network=network,
                            note=note,
                            source=f"STIX {obj.id}",
                            mitre_id=clean_optional(technique[0], 20) if technique else None,
                            mitre_name=clean_optional(technique[1], 200) if technique else None,
                        )
                    )
                    stats.loaded += 1
        intel = cls(indicators, source=str(path), file_hashes=hashes)
        intel.stix_stats = stats
        log.info("%s: %s", path, stats.describe())
        return intel

    def lookup(self, ip: str) -> Indicator | None:
        """Return the first indicator containing ``ip``, or None."""
        try:
            address = ipaddress.ip_address(ip.split("%", 1)[0])  # strip IPv6 zone id
        except ValueError:
            return None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        exact = self._exact.get((address.version, int(address)))
        if exact is not None:
            return exact
        for indicator in self._networks:
            if address.version == indicator.network.version and address in indicator.network:
                return indicator
        return None

    def is_blocked(self, ip: str) -> bool:
        """Whether ``ip`` is covered by an indicator."""
        return self.lookup(ip) is not None

    def match(self, sample: Sample) -> list[IntelMatch]:
        """Indicator matches among the sample's remote endpoints (one per IP)."""
        matches: dict[str, IntelMatch] = {}
        for endpoint in sample.endpoints:
            if endpoint.ip in matches:
                continue
            indicator = self.lookup(endpoint.ip)
            if indicator is not None:
                matches[endpoint.ip] = IntelMatch(
                    ip=endpoint.ip,
                    indicator=str(indicator.network),
                    note=indicator.note,
                    process=clean_optional(endpoint.process, 128),
                    port=endpoint.port,
                    source=indicator.source,
                    mitre_id=indicator.mitre_id,
                    mitre_name=indicator.mitre_name,
                )
        return list(matches.values())

    @staticmethod
    def explain(matches: list[IntelMatch]) -> Explanation:
        """An explanation with the maximum score for an indicator match.

        The ATT&CK technique is the first match's own technique (from STIX), or
        C2 communication (T1071) for plain blocklist entries.
        """
        summary = "Threat intel match (score 1.00): " + "; ".join(m.describe() for m in matches)
        own = next((m for m in matches if m.mitre_id), None)
        if own is not None:
            mitre_id, mitre_name, label = own.mitre_id, own.mitre_name, own.mitre_name
        else:
            mitre_id = C2_COMMUNICATION.id
            mitre_name, label = C2_COMMUNICATION.name, C2_COMMUNICATION.label
        return Explanation(
            score=1.0,
            method="threat_intel",
            summary=summary + ".",
            intel_matches=tuple(matches),
            mitre_id=mitre_id,
            mitre_name=mitre_name,
            mitre_label=label,
        )


def _mitre_reference(obj: Any) -> tuple[str, str] | None:
    """``(technique id, name)`` from a STIX object's ``mitre-attack`` external reference."""
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            name = obj.get("name") if obj.type == "attack-pattern" else ref.get("description")
            return ref["external_id"], name or ref["external_id"]
    return None


#: At most this many new destinations are named as subjects of one anomaly.
MAX_SUBJECT_IPS = 5


def anomaly_subjects(
    sample: Sample, explanation: Explanation, known_ips: Iterable[str] = ()
) -> list[str]:
    """What an anomaly is "about", as whitelist keys like ``process:x`` or ``ip:1.2.3.4``.

    * Blocklist hits: the matched IPs and their processes.
    * Behavior findings: the processes (and, for beaconing, the IPs) involved.
    * Network-driven ML anomalies: remote IPs not seen while training the
      baseline (``known_ips``), with their processes. If every destination is
      known, the process with the most connections.
    * Otherwise: the busiest process.

    Returns an empty list if nothing identifiable is involved; such anomalies
    cannot be whitelisted.
    """
    subjects: list[str] = []
    if explanation.intel_matches:
        for match in explanation.intel_matches:
            subjects.append(f"ip:{match.ip}")
            if match.process:
                subjects.append(f"process:{match.process}")
        return list(dict.fromkeys(subjects))

    if explanation.behavior_findings:
        for finding in explanation.behavior_findings:
            if finding.ip:
                subjects.append(f"ip:{finding.ip}")
            if finding.process:
                subjects.append(f"process:{finding.process}")
        return list(dict.fromkeys(subjects))

    if NETWORK_FEATURES.intersection(explanation.top_features) and sample.endpoints:
        known = set(known_ips)
        new_ips = [ip for ip in sample.remote_ips if ip not in known][:MAX_SUBJECT_IPS]
        for ip in new_ips:
            subjects.append(f"ip:{ip}")
            subjects.extend(
                f"process:{e.process}" for e in sample.endpoints if e.ip == ip and e.process
            )
        if not new_ips:
            talkers = Counter(e.process for e in sample.endpoints if e.process)
            if talkers:
                subjects.append(f"process:{talkers.most_common(1)[0][0]}")
    if not subjects and sample.top_process:
        subjects.append(f"process:{sample.top_process}")
    return list(dict.fromkeys(subjects))


def describe_subject(subject: str) -> str:
    """Human-readable form of a whitelist key: ``process:x`` -> ``process x``."""
    kind, _, value = subject.partition(":")
    return f"{kind} {value}" if value else subject


class Whitelist:
    """Session-only set of operator-approved subjects (process names and IPs).

    Args:
        intel: Blocklist; its indicators are never accepted into the whitelist.
    """

    def __init__(self, intel: ThreatIntel | None = None) -> None:
        """Create an empty whitelist."""
        self.intel = intel
        self._items: set[str] = set()

    def __contains__(self, subject: object) -> bool:
        """Whether ``subject`` is whitelisted."""
        return subject in self._items

    def __len__(self) -> int:
        """Number of whitelisted subjects."""
        return len(self._items)

    @property
    def items(self) -> frozenset[str]:
        """The whitelisted subjects."""
        return frozenset(self._items)

    def allowed(self, subjects: Iterable[str]) -> list[str]:
        """The subjects that may be whitelisted (blocklisted IPs are removed)."""
        out = []
        for subject in subjects:
            kind, _, value = subject.partition(":")
            if kind == "ip" and self.intel is not None and self.intel.is_blocked(value):
                continue
            out.append(subject)
        return out

    def add(self, subjects: Iterable[str]) -> list[str]:
        """Whitelist the allowed subjects; return those actually added."""
        added = [s for s in self.allowed(subjects) if s not in self._items]
        self._items.update(added)
        return added

    def covers(self, subjects: Iterable[str]) -> bool:
        """True if there is at least one subject and every one is whitelisted."""
        subjects = list(subjects)
        return bool(subjects) and all(s in self._items for s in subjects)
