"""Write examples/demo_dns_tunnel.pcap: 2 minutes of normal traffic, then DNS tunneling.

Usage:
    python examples/generate_demo_pcap.py [output.pcap]
    tems run --pcap examples/demo_dns_tunnel.pcap --baseline 100 --phase transit
"""

import sys
from pathlib import Path

from tems.demo_pcap import write_demo_pcap

if __name__ == "__main__":
    out = (
        Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("demo_dns_tunnel.pcap")
    )
    write_demo_pcap(out)
    print(f"wrote {out}")
