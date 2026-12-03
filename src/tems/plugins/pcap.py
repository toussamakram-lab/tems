"""PCAP replay collector: packet-level features for deep packet inspection.

Byte counters miss low-and-slow exfiltration. DNS tunneling, for example,
moves data in long, random-looking query names while total traffic stays tiny.
This collector replays a capture file (``.pcap``/``.pcapng``) and turns each
time window into a :class:`~tems.collector.Sample` with packet-level features:

``pkt_rate``
    Packets per second in the window.
``dns_query_length``
    Average length of the DNS query names asked in the window (0 if none).
    Tunneling pushes this far above normal look-ups.
``unique_dest_ips``
    Distinct destination IPs in the window (fan-out, scanning, C2 rotation).
``tcp_syn_count``
    TCP connection attempts (SYN without ACK): scans and connection storms.

Each sample also lists the destination endpoints, so blocklist matching and
whitelisting work on replayed traffic too. The capture is streamed, not
loaded into memory. When it ends, :class:`~tems.collector.CollectorExhausted`
is raised. Reading captures needs no libpcap/Npcap.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import struct
from collections.abc import Iterable
from pathlib import Path
from typing import Any, ClassVar

from tems.collector import BaseCollector, CollectorExhausted, Endpoint, Sample
from tems.plugins.registry import register_collector
from tems.sanitize import clean

log = logging.getLogger(__name__)

PCAP_FEATURES: tuple[str, ...] = (
    "pkt_rate",
    "dns_query_length",
    "unique_dest_ips",
    "tcp_syn_count",
)

#: At most this many endpoints are kept per sample.
MAX_ENDPOINTS = 256
_TCP_SYN, _TCP_ACK = 0x02, 0x10
#: pcap global header (24 bytes); pcapng section header block is at least 28.
_MIN_HEADER_BYTES = 24
#: Leading bytes of pcap (both byte orders, micro/nanosecond) and pcapng files.
_CAPTURE_MAGIC = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)


def _quiet_scapy() -> None:
    """Silence scapy's start-up warnings (e.g. no libpcap, irrelevant for reading files)."""
    for name in ("scapy.runtime", "scapy.loading", "scapy.interactive"):
        logging.getLogger(name).setLevel(logging.ERROR)


@register_collector("pcap")
class PcapReplayCollector(BaseCollector):
    """Replays a PCAP file as fixed-length time windows of packet features.

    Args:
        path: Capture file to replay.
        window: Window length in seconds (capture time, not wall-clock time).
        max_gap_windows: Silent stretches longer than this many windows are
            skipped rather than emitted as empty samples.
        local_networks: If given, only packets *from* these networks count
            towards ``unique_dest_ips`` and endpoints, so replies to the
            monitored host are not counted as destinations.

    Raises:
        FileNotFoundError: if the file does not exist.
        ValueError: if the file is not a readable capture.
    """

    feature_names: tuple[str, ...] = PCAP_FEATURES
    realtime: ClassVar[bool] = False

    def __init__(
        self,
        path: str | Path,
        window: float = 1.0,
        max_gap_windows: int = 60,
        local_networks: Iterable[str] = (),
    ) -> None:
        """Open the capture; packets are read lazily, one window at a time."""
        if window <= 0:
            raise ValueError("window must be positive")
        self.path = Path(path)
        if not self.path.is_file():
            raise FileNotFoundError(f"capture file not found: {self.path}")
        with self.path.open("rb") as fh:
            header = fh.read(_MIN_HEADER_BYTES)
        if header[:4] not in _CAPTURE_MAGIC:
            raise ValueError(f"{self.path} is not a pcap/pcapng capture")
        if len(header) < _MIN_HEADER_BYTES:
            raise ValueError(f"{self.path} is truncated (incomplete capture header)")
        self.window = float(window)
        self.max_gap_windows = max_gap_windows
        self.local_networks = tuple(ipaddress.ip_network(n, strict=False) for n in local_networks)

        _quiet_scapy()
        # Layers must be imported before the reader opens: scapy picks the
        # decoder for the file's link type at that moment, and falls back to
        # raw bytes for layers it doesn't know yet.
        import scapy.layers.dns
        import scapy.layers.inet
        import scapy.layers.inet6
        import scapy.layers.l2  # noqa: F401
        from scapy.error import Scapy_Exception
        from scapy.utils import PcapReader

        try:
            self._reader = PcapReader(str(self.path))
        except (Scapy_Exception, OSError, EOFError, ValueError, struct.error) as exc:
            reason = clean(exc, 200)
            raise ValueError(f"{self.path} is not a readable capture: {reason}") from None
        self._packets = iter(self._reader)
        self._pending: Any = None
        self._window_start: float | None = None
        self._eof = False
        #: Windows emitted so far.
        self.windows = 0
        #: Packets skipped because they could not be parsed or had invalid timestamps.
        self.malformed = 0

    # -- BaseCollector ---------------------------------------------------------------

    def collect(self) -> Sample:
        """Return the features of the next capture window."""
        if self._window_start is None:
            first = self._next_packet()
            if first is None:
                raise CollectorExhausted(f"{self.path} contains no packets")
            self._window_start = float(first.time)
            self._pending = first

        start = self._window_start
        end = start + self.window
        packets = []
        while True:
            if self._pending is None:
                self._pending = self._next_packet()
                if self._pending is None:
                    break
            if float(self._pending.time) >= end:
                break
            packets.append(self._pending)
            self._pending = None

        if not packets and self._pending is None:
            raise CollectorExhausted(f"end of {self.path} after {self.windows} windows")

        self._window_start = end
        if self._pending is not None:
            gap = float(self._pending.time) - end
            if gap > self.max_gap_windows * self.window:
                # Jump over long silences, staying aligned to the window grid.
                skipped = int(gap // self.window)
                self._window_start = end + skipped * self.window
        self.windows += 1
        return self.features(packets, start)

    def close(self) -> None:
        """Close the capture file (safe to call more than once)."""
        self._eof = True
        self._reader.close()

    # -- feature extraction ----------------------------------------------------------

    def features(self, packets: list[Any], timestamp: float) -> Sample:
        """Compute one window's features from its packets."""
        from scapy.layers.dns import DNS
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        destinations: dict[str, None] = {}
        endpoints: dict[tuple[str, int | None], Endpoint] = {}
        query_lengths: list[int] = []
        syns = 0

        for pkt in packets:
            try:
                ip_layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
                if ip_layer is not None and self._is_outbound(str(ip_layer.src)):
                    dst = _valid_ip(ip_layer.dst)
                    if dst is not None:
                        destinations[dst] = None
                        l4 = pkt.getlayer(TCP) or pkt.getlayer(UDP)
                        port = int(l4.dport) if l4 is not None else None
                        if len(endpoints) < MAX_ENDPOINTS:
                            endpoints.setdefault((dst, port), Endpoint(dst, port))

                tcp = pkt.getlayer(TCP)
                if tcp is not None:
                    flags = int(tcp.flags)
                    if flags & _TCP_SYN and not flags & _TCP_ACK:
                        syns += 1

                dns = pkt.getlayer(DNS)
                if dns is not None and int(dns.qr) == 0:
                    query_lengths.extend(dns_query_lengths(dns))
            except Exception:  # a malformed packet must not abort the window
                self.malformed += 1
                continue

        return Sample(
            timestamp=timestamp,
            features={
                "pkt_rate": len(packets) / self.window,
                "dns_query_length": (
                    sum(query_lengths) / len(query_lengths) if query_lengths else 0.0
                ),
                "unique_dest_ips": float(len(destinations)),
                "tcp_syn_count": float(syns),
            },
            endpoints=tuple(endpoints.values()),
        )

    def _is_outbound(self, src: str) -> bool:
        if not self.local_networks:
            return True
        try:
            address = ipaddress.ip_address(src)
        except ValueError:
            return False
        return any(address in net for net in self.local_networks if net.version == address.version)

    def _next_packet(self) -> Any:
        while not self._eof:
            try:
                pkt = next(self._packets)
            except StopIteration:
                break
            except Exception as exc:  # truncated/corrupted capture: keep what was read
                log.warning("stopping replay of %s: %s", self.path, clean(exc, 200))
                break
            try:
                ts = float(pkt.time)
            except (TypeError, ValueError, OverflowError):
                ts = math.nan
            if not math.isfinite(ts) or ts < 0:
                self.malformed += 1  # NaN/inf/negative timestamps would corrupt windowing
                continue
            return pkt
        self.close()  # release the file as soon as the capture is consumed
        return None


def _valid_ip(value: Any) -> str | None:
    """``value`` as a normalised IP string, or None if it is not an IP address."""
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def dns_query_lengths(dns: Any) -> list[int]:
    """Lengths of the query names in a DNS message (trailing dot excluded).

    Handles both scapy 2.5 (``qd`` is a chain of ``DNSQR``) and scapy 2.6+
    (``qd`` is a list).
    """
    from scapy.packet import Packet

    qd = dns.qd
    if qd is None:
        return []
    if isinstance(qd, Packet):
        questions = []
        while isinstance(qd, Packet) and hasattr(qd, "qname"):
            questions.append(qd)
            qd = qd.payload
    else:
        questions = list(qd)
    lengths = []
    for question in questions:
        name = question.qname
        if isinstance(name, bytes):
            name = name.decode("ascii", errors="replace")
        lengths.append(len(str(name).rstrip(".")))
    return lengths
