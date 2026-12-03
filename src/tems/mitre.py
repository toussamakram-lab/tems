"""MITRE ATT&CK mapping for TEMS detections.

Each detection feature is mapped to the ATT&CK (Enterprise) technique its
deviation most commonly indicates. This is a *heuristic*: an anomaly in a
feature is consistent with the technique, not proof of it, which is why the
UI calls it a "possible technique". Threat-intel matches use the technique
given by the indicator itself (e.g. a STIX ``indicates`` relationship) when
there is one.

Technique IDs and names follow ATT&CK Enterprise (https://attack.mitre.org);
``label`` is a short operator-facing description.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    """An ATT&CK technique as shown to operators."""

    id: str
    name: str
    label: str

    @property
    def url(self) -> str:
        """The technique's page on attack.mitre.org."""
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    def display(self) -> str:
        """Compact form, e.g. ``"[T1048.003] DNS tunneling"``."""
        return f"[{self.id}] {self.label}"


#: Technique for connections to known-bad infrastructure without a more specific mapping.
C2_COMMUNICATION = Technique("T1071", "Application Layer Protocol", "C2 communication")

#: Detection feature -> most likely ATT&CK technique.
FEATURE_TECHNIQUES: dict[str, Technique] = {
    # Host features (system / synthetic collectors)
    "net_bytes_sent": Technique(
        "T1041", "Exfiltration Over C2 Channel", "Data exfiltration (outbound volume)"
    ),
    "net_connections": Technique(
        "T1071", "Application Layer Protocol", "C2 beaconing (connection count)"
    ),
    "net_bytes_recv": Technique(
        "T1105", "Ingress Tool Transfer", "Tool or payload download (inbound volume)"
    ),
    "cpu_percent": Technique("T1496", "Resource Hijacking", "Resource hijacking (CPU)"),
    "disk_write_bytes": Technique("T1074", "Data Staged", "Data staging (disk writes)"),
    # Packet features (pcap collector)
    "dns_query_length": Technique(
        "T1048.003",
        "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol",
        "DNS tunneling",
    ),
    "tcp_syn_count": Technique("T1046", "Network Service Discovery", "Port scanning (SYNs)"),
    "unique_dest_ips": Technique(
        "T1046", "Network Service Discovery", "Network sweep (destination fan-out)"
    ),
    "pkt_rate": Technique("T1498", "Network Denial of Service", "Packet flood"),
}


def technique_for_feature(feature: str) -> Technique | None:
    """The technique mapped to ``feature``, or None."""
    return FEATURE_TECHNIQUES.get(feature)


def technique_for_features(features: Iterable[str]) -> Technique | None:
    """The technique of the first mapped feature, in order of importance.

    Features without a mapping (e.g. memory use) are skipped, so the most
    influential *mappable* factor decides.
    """
    for feature in features:
        technique = FEATURE_TECHNIQUES.get(feature)
        if technique is not None:
            return technique
    return None


def register_technique(feature: str, technique: Technique) -> None:
    """Map a plugin's feature to a technique (overrides any existing mapping)."""
    FEATURE_TECHNIQUES[feature] = technique
