"""Generate a synthetic capture with normal traffic followed by DNS tunneling.

Used by the docs, the ``examples/`` script and the tests. The traffic is fully
synthetic and uses documentation/private address ranges only.

Timeline (``normal_seconds`` + ``tunnel_seconds``):

* normal: a few short DNS look-ups, HTTPS packets to a couple of servers,
  occasional new TCP connections;
* tunneling: the same background traffic plus a stream of DNS queries whose
  names carry base32-encoded data (``<chunk>.<chunk>.x.exfil.example.net``),
  the classic DNS-tunneling pattern that byte counters barely notice;
* optionally, one connection to a blocklisted address (``ioc_ip``).
"""

from __future__ import annotations

import base64
import random
from pathlib import Path
from typing import Any

HOST = "10.20.0.15"
RESOLVER = "10.20.0.53"
SERVERS = ("10.20.0.5", "10.20.0.9")
NORMAL_NAMES = ("time.example.org", "updates.example.com", "maps.example.com", "mail.example.org")
TUNNEL_DOMAIN = "x.exfil.example.net"


def build_demo_packets(
    normal_seconds: int = 120,
    tunnel_seconds: int = 30,
    seed: int = 7,
    start: float = 1_700_000_000.0,
    ioc_ip: str | None = "198.51.100.42",
) -> list[Any]:
    """Build the packets (with timestamps) for the demo capture."""
    from tems.plugins.pcap import _quiet_scapy

    _quiet_scapy()
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP

    # Reproducible synthetic traffic for demos/tests; never used for anything secret.
    rng = random.Random(seed)  # noqa: S311  # nosec B311
    packets: list[Any] = []

    def add(pkt: Any, t: float) -> None:
        pkt.time = t
        packets.append(pkt)

    for second in range(normal_seconds + tunnel_seconds):
        base = start + second
        for _ in range(rng.randint(0, 3)):  # routine DNS; some seconds have none
            name = rng.choice(NORMAL_NAMES)
            add(IP(src=HOST, dst=RESOLVER) / UDP(sport=rng.randint(40000, 60000), dport=53)
                / DNS(rd=1, qd=DNSQR(qname=name)), base + rng.random())  # fmt: skip
        for _ in range(rng.randint(15, 25)):  # HTTPS data on existing sessions
            add(IP(src=HOST, dst=rng.choice(SERVERS)) / TCP(sport=50000, dport=443, flags="PA"),
                base + rng.random())  # fmt: skip
        if rng.random() < 0.3:  # an occasional new connection
            add(IP(src=HOST, dst=rng.choice(SERVERS)) / TCP(sport=rng.randint(40000, 60000),
                dport=443, flags="S"), base + rng.random())  # fmt: skip

        if second >= normal_seconds:  # DNS tunneling burst
            for _ in range(rng.randint(8, 12)):
                chunk = base64.b32encode(rng.randbytes(35)).decode().rstrip("=").lower()
                name = f"{chunk[:30]}.{chunk[30:]}.{TUNNEL_DOMAIN}"
                add(IP(src=HOST, dst=RESOLVER) / UDP(sport=rng.randint(40000, 60000), dport=53)
                    / DNS(rd=1, qd=DNSQR(qname=name)), base + rng.random())  # fmt: skip
            if ioc_ip and second == normal_seconds + tunnel_seconds // 2:
                add(IP(src=HOST, dst=ioc_ip) / TCP(sport=51515, dport=443, flags="S"),
                    base + 0.5)  # fmt: skip

    packets.sort(key=lambda p: float(p.time))
    return packets


def write_demo_pcap(path: str | Path, **kwargs: Any) -> Path:
    """Write the demo capture to ``path`` and return it."""
    from scapy.utils import wrpcap

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), build_demo_packets(**kwargs))
    return path
