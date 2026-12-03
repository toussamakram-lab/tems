"""MITRE ATT&CK mapping and its attachment to explanations."""

import pytest

from tems.collector import Sample
from tems.explainer import Contribution, Explainer, Explanation
from tems.mitre import (
    FEATURE_TECHNIQUES,
    Technique,
    register_technique,
    technique_for_feature,
    technique_for_features,
)
from tems.plugins.builtin import IsolationForestDetector, SyntheticCollector
from tems.plugins.pcap import PCAP_FEATURES


@pytest.mark.parametrize(
    ("feature", "technique_id"),
    [
        ("dns_query_length", "T1048.003"),
        ("tcp_syn_count", "T1046"),
        ("net_connections", "T1071"),
        ("net_bytes_sent", "T1041"),
        ("net_bytes_recv", "T1105"),
        ("cpu_percent", "T1496"),
    ],
)
def test_feature_mapping(feature, technique_id):
    assert technique_for_feature(feature).id == technique_id


def test_technique_ids_are_well_formed():
    import re

    for technique in FEATURE_TECHNIQUES.values():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique.id)
        assert technique.name and technique.label


def test_every_pcap_feature_is_mapped():
    assert set(PCAP_FEATURES) <= set(FEATURE_TECHNIQUES)


def test_first_mappable_feature_wins():
    assert technique_for_features(["mem_percent", "tcp_syn_count", "cpu_percent"]).id == "T1046"
    assert technique_for_features(["mem_percent", "process_count"]) is None


def test_display_and_url():
    t = technique_for_feature("dns_query_length")
    assert t.display() == "[T1048.003] DNS tunneling"
    assert t.url == "https://attack.mitre.org/techniques/T1048/003/"


def test_plugins_can_register_techniques(monkeypatch):
    monkeypatch.setitem(FEATURE_TECHNIQUES, "tx_bursts", FEATURE_TECHNIQUES["net_bytes_sent"])
    register_technique("tx_bursts", Technique("T1020", "Automated Exfiltration", "Radio burst"))
    assert technique_for_feature("tx_bursts").id == "T1020"


def test_explainer_attaches_technique(fitted_detector):
    normal = SyntheticCollector(seed=42).collect()
    attack = Sample(0.0, SyntheticCollector.inject_exfiltration(normal.features))
    explanation = Explainer(fitted_detector, method="zscore").explain(attack)
    expected = technique_for_features(explanation.top_features)
    assert explanation.mitre_id == expected.id
    assert explanation.mitre_id in {"T1041", "T1071", "T1496"}
    assert explanation.mitre_display == f"[{expected.id}] {expected.label}"


def test_dns_tunnel_explanation_is_t1048_003():
    baseline = [
        Sample(float(i), {"pkt_rate": 25.0 + i % 3, "dns_query_length": 16.0 + i % 4,
                          "unique_dest_ips": 3.0, "tcp_syn_count": 1.0 + i % 2})
        for i in range(60)
    ]  # fmt: skip
    detector = IsolationForestDetector(feature_names=PCAP_FEATURES).fit(baseline)
    tunnel = Sample(0.0, {"pkt_rate": 27.0, "dns_query_length": 70.0,
                          "unique_dest_ips": 3.0, "tcp_syn_count": 1.0})  # fmt: skip
    explanation = Explainer(detector, method="zscore").explain(tunnel)
    assert explanation.mitre_display == "[T1048.003] DNS tunneling"


def test_no_technique_without_mapped_features():
    explanation = Explanation(0.7, "zscore", [Contribution("mem_percent", 1, 0, 5, 5)])
    assert explanation.mitre_display is None
