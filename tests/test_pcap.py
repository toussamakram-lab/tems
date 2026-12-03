"""PCAP replay collector (DPI features) on small generated captures."""

import numpy as np
import pytest

from tems.agent import Agent
from tems.collector import CollectorExhausted
from tems.demo_pcap import write_demo_pcap
from tems.intel import ThreatIntel
from tems.logger import AuditLog
from tems.plugins import registry
from tems.plugins.builtin import IsolationForestDetector
from tems.plugins.pcap import PCAP_FEATURES, PcapReplayCollector, dns_query_lengths
from tems.policy_enforcer import PolicyEnforcer

scapy = pytest.importorskip("scapy")
from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

HOST = "10.0.0.15"
T0 = 1_700_000_000.0


def packet(pkt, t):
    pkt.time = T0 + t
    return pkt


def dns_query(name, t):
    return packet(IP(src=HOST, dst="10.0.0.53") / UDP(sport=40000, dport=53)
                  / DNS(rd=1, qd=DNSQR(qname=name)), t)  # fmt: skip


def write(tmp_path, packets, name="mock.pcap"):
    path = tmp_path / name
    wrpcap(str(path), packets)
    return path


@pytest.fixture
def mock_pcap(tmp_path):
    """Window 0: 2 DNS queries, a SYN, a SYN-ACK. Window 1: silence. Window 2: one packet."""
    return write(tmp_path, [
        dns_query("a.example.com", 0.1),
        dns_query("bb.example.com", 0.2),
        packet(IP(src=HOST, dst="10.0.0.9") / TCP(sport=50000, dport=443, flags="S"), 0.3),
        packet(IP(src="10.0.0.9", dst=HOST) / TCP(sport=443, dport=50000, flags="SA"), 0.4),
        packet(IP(src=HOST, dst="10.0.0.9") / TCP(sport=50000, dport=443, flags="PA"), 2.5),
    ])  # fmt: skip


def drain(collector):
    samples = []
    with pytest.raises(CollectorExhausted):
        while True:
            samples.append(collector.collect())
    return samples


def test_registered_as_plugin():
    assert registry.get_collector_class("pcap") is PcapReplayCollector
    assert PcapReplayCollector.feature_names == PCAP_FEATURES
    assert PcapReplayCollector.realtime is False


def test_window_features(mock_pcap):
    first, silent, last = drain(PcapReplayCollector(mock_pcap, window=1.0))
    assert first.features == {
        "pkt_rate": 4.0,
        "dns_query_length": 13.5,  # "a.example.com" (13) and "bb.example.com" (14)
        "unique_dest_ips": 3.0,  # resolver, server, and the host (SYN-ACK reply)
        "tcp_syn_count": 1.0,  # the SYN-ACK is not a new connection attempt
    }
    assert {(e.ip, e.port) for e in first.endpoints} == {
        ("10.0.0.53", 53), ("10.0.0.9", 443), (HOST, 50000),
    }  # fmt: skip
    assert silent.features == dict.fromkeys(PCAP_FEATURES, 0.0)
    assert last.features["pkt_rate"] == 1.0
    assert last.timestamp == pytest.approx(first.timestamp + 2.0)


def test_local_networks_exclude_replies(mock_pcap):
    with PcapReplayCollector(mock_pcap, local_networks=["10.0.0.15/32"]) as collector:
        first = collector.collect()
    assert first.features["unique_dest_ips"] == 2.0
    assert HOST not in {e.ip for e in first.endpoints}


def test_window_length_scales_rate(mock_pcap):
    [whole] = drain(PcapReplayCollector(mock_pcap, window=10.0))
    assert whole.features["pkt_rate"] == pytest.approx(0.5)


def test_long_silence_is_skipped(tmp_path):
    path = write(tmp_path, [dns_query("a.example.com", 0), dns_query("b.example.com", 5000)])
    samples = drain(PcapReplayCollector(path, window=1.0, max_gap_windows=60))
    assert len(samples) <= 62
    assert samples[-1].features["dns_query_length"] == 13.0


def test_missing_and_invalid_files(tmp_path):
    with pytest.raises(FileNotFoundError):
        PcapReplayCollector(tmp_path / "nope.pcap")
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a capture")
    with pytest.raises(ValueError, match="not a pcap"):
        PcapReplayCollector(bad)
    with pytest.raises(ValueError):
        PcapReplayCollector(write(tmp_path, [dns_query("a.b", 0)]), window=0)


def test_dns_query_lengths_handles_list_and_chain():
    dns = DNS(qd=[DNSQR(qname="abc.example."), DNSQR(qname="de.example")])
    assert dns_query_lengths(dns) == [11, 10]
    assert dns_query_lengths(DNS(qd=[])) == []


# -- DNS tunneling detection --------------------------------------------------------


@pytest.fixture(scope="module")
def demo_pcap(tmp_path_factory):
    path = tmp_path_factory.mktemp("pcap") / "demo.pcap"
    return write_demo_pcap(path, normal_seconds=100, tunnel_seconds=20)


def test_dns_tunneling_scores_higher_than_normal(demo_pcap):
    samples = drain(PcapReplayCollector(demo_pcap))
    baseline, normal, tunnel = samples[:80], samples[80:99], samples[101:]
    detector = IsolationForestDetector(feature_names=PCAP_FEATURES).fit(baseline)
    normal_scores = np.array([detector.score(s) for s in normal])
    tunnel_scores = np.array([detector.score(s) for s in tunnel])

    assert np.median(tunnel_scores) > np.percentile(normal_scores, 95)
    # Packet rate alone barely changes: the signal is in the query names.
    rate_ratio = np.mean([s.features["pkt_rate"] for s in tunnel]) / np.mean(
        [s.features["pkt_rate"] for s in normal]
    )
    assert rate_ratio < 1.6
    assert np.mean([s.features["dns_query_length"] for s in tunnel]) > 3 * np.mean(
        [s.features["dns_query_length"] for s in normal]
    )


def test_agent_on_pcap_flags_tunnel_and_ioc(demo_pcap, policy_path, tmp_path, mock_executor):
    blocklist = policy_path.parent / "blocklist.txt"
    agent = Agent(
        PcapReplayCollector(demo_pcap),
        PolicyEnforcer.from_yaml(policy_path),
        AuditLog(tmp_path / "audit.jsonl"),
        explain_method="zscore",
        executor=mock_executor,
        intel=ThreatIntel.from_file(blocklist),
    )
    agent.set_phase("transit")
    agent.train_baseline(80)
    with pytest.raises(CollectorExhausted):
        while True:
            agent.step()

    anomalies = [e["payload"] for e in agent.audit.entries() if e["event"] == "anomaly"]
    methods = [a["method"] for a in anomalies]
    assert "threat_intel" in methods  # the beacon to 198.51.100.42
    tunnel_flags = [a for a in anomalies if a["features"]["dns_query_length"] > 40]
    assert len(tunnel_flags) >= 15  # most of the 20 tunneling windows
    top = [a["summary"] for a in tunnel_flags if a["method"] != "threat_intel"]
    assert all("DNS query name length" in s for s in top)
