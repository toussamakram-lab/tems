"""Red Team live attack simulator for TEMS demonstrations.

Run TEMS in one terminal and this script in another, and watch TEMS catch it:

    # terminal 1 (once): learn what "quiet" looks like for this machine in EMCON
    tems train --phase emcon --model-dir models --baseline 120
    # terminal 1: monitor
    tems run --phase emcon --model-dir models --interactive
    # terminal 2: attack
    python examples/live_attack_sim.py

What it does, on THIS machine only:

1. **C2 beaconing**: keeps several outbound TCP connection attempts open to a
   blocklisted IP (default 198.51.100.42, in config/blocklist.txt). TEMS sees
   them as connections to a known C2: THREAT INTEL MATCH, score 1.0,
   recommended action isolate_network.
2. **CPU spike**: busy-loops worker processes for a few seconds, so the ML
   model flags abnormal CPU load.

It is harmless by design: the default target is in a documentation range
(RFC 5737) that is never routed on the internet, so the connection attempts
just time out; nothing is sent beyond TCP SYN packets; the CPU load stops on
its own; and everything is cleaned up on exit or Ctrl-C. Targets outside the
documentation ranges are refused unless --allow-any-target is given.

TEMS is dry-run by default. Do not combine this demo with `tems run --execute`
unless you want the machine's network to really be isolated (undo with
`tems restore --execute`).
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import multiprocessing as mp
import os
import socket
import sys
import time
from collections.abc import Callable, Sequence

DEFAULT_TARGET = "198.51.100.42"
DEFAULT_PORTS = (443, 8443, 4444)
#: Documentation ranges (RFC 5737, RFC 3849): never routed on the internet.
SAFE_RANGES = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
#: Connection attempts are reopened this often, before the OS times them out.
REOPEN_SECONDS = 5.0


def say(message: str) -> None:
    """Print a Red Team status line immediately."""
    print(f"[RED TEAM] {message}", flush=True)


def validate_target(target: str, allow_any: bool = False) -> str:
    """Return ``target`` if it is an IP in a documentation range (or ``allow_any``).

    Raises:
        ValueError: for a non-IP, or a routable IP without ``allow_any``.
    """
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError(f"{target!r} is not an IP address") from exc
    if not allow_any and not any(address in net for net in SAFE_RANGES):
        raise ValueError(
            f"{target} is a routable address; this simulator only targets documentation "
            "ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) "
            "unless --allow-any-target is given"
        )
    return str(address)


def open_beacons(
    target: str,
    ports: Sequence[int],
    count: int,
    socket_factory: Callable[..., socket.socket] = socket.socket,
) -> list[socket.socket]:
    """Start ``count`` non-blocking connection attempts to ``target`` (round-robin ports).

    The sockets stay in SYN_SENT while the OS retries, which is exactly what a
    host monitor sees as an outbound connection to the target.
    """
    family = socket.AF_INET6 if ipaddress.ip_address(target).version == 6 else socket.AF_INET
    sockets = []
    for i in range(count):
        sock = socket_factory(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            sock.connect((target, ports[i % len(ports)]))
        except (BlockingIOError, InterruptedError):
            pass  # expected: the attempt continues in the background
        except OSError as exc:  # e.g. no route at all: still report, keep going
            say(f"  connection attempt failed immediately: {exc}")
        sockets.append(sock)
    return sockets


def close_all(sockets: list[socket.socket]) -> None:
    """Close sockets, ignoring errors."""
    for sock in sockets:
        with contextlib.suppress(OSError):
            sock.close()
    sockets.clear()


def beacon(target: str, ports: Sequence[int], count: int, seconds: float) -> None:
    """Keep ``count`` C2 connection attempts alive for ``seconds``."""
    say("Simulating C2 Beaconing to blocklisted IP...")
    say(f"  target {target}, ports {', '.join(map(str, ports))}, "
        f"{count} connections, {seconds:.0f}s")  # fmt: skip
    sockets: list[socket.socket] = []
    deadline = time.monotonic() + seconds
    rounds = 0
    try:
        while time.monotonic() < deadline:
            close_all(sockets)
            sockets.extend(open_beacons(target, ports, count))
            rounds += 1
            say(f"  beacon round {rounds}: {len(sockets)} connections to {target} in flight")
            time.sleep(min(REOPEN_SECONDS, max(0.0, deadline - time.monotonic())))
    finally:
        close_all(sockets)
    say("  beaconing stopped.")


def _burn(until: float) -> None:
    """Busy loop until the wall-clock time ``until`` (runs in a worker process)."""
    x = 0
    while time.time() < until:
        x = (x * 31 + 7) % 1_000_003


def cpu_spike(workers: int, seconds: float) -> None:
    """Load ``workers`` CPU cores for ``seconds``."""
    say(f"Spiking CPU: {workers} worker process(es) at 100% for {seconds:.0f}s...")
    until = time.time() + seconds
    procs = [mp.Process(target=_burn, args=(until,), daemon=True) for _ in range(workers)]
    try:
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=seconds + 5)
    finally:
        for proc in procs:
            if proc.is_alive():
                proc.terminate()
    say("  CPU load released.")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Command-line options."""
    cores = os.cpu_count() or 2
    p = argparse.ArgumentParser(description="Red Team live attack simulator for TEMS demos.")
    p.add_argument("--target", default=DEFAULT_TARGET, help="blocklisted IP to beacon to")
    p.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)), help="comma-separated")
    p.add_argument("--connections", type=int, default=6, help="parallel connection attempts")
    p.add_argument("--beacon-seconds", type=float, default=20.0)
    p.add_argument("--cpu-seconds", type=float, default=15.0)
    p.add_argument("--cpu-workers", type=int, default=max(1, cores // 2))
    p.add_argument("--no-beacon", action="store_true", help="skip the C2 beaconing stage")
    p.add_argument("--no-cpu", action="store_true", help="skip the CPU spike stage")
    p.add_argument("--countdown", type=int, default=3, help="seconds before the attack starts")
    p.add_argument("--allow-any-target", action="store_true",
                   help="allow targets outside documentation ranges (lab use only)")  # fmt: skip
    args = p.parse_args(argv)
    try:
        args.target = validate_target(args.target, args.allow_any_target)
        args.ports = [int(x) for x in str(args.ports).split(",") if x.strip()]
    except ValueError as exc:
        p.error(str(exc))
    if not args.ports or not all(0 < port < 65536 for port in args.ports):
        p.error("ports must be between 1 and 65535")
    if args.connections < 1 or args.cpu_workers < 1:
        p.error("--connections and --cpu-workers must be at least 1")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Run the simulated attack."""
    args = parse_args(argv)
    say("=" * 60)
    say("Live attack simulation against THIS machine (harmless, self-cleaning).")
    say(f"Stages: {'C2 beaconing' if not args.no_beacon else ''}"
        f"{' + ' if not (args.no_beacon or args.no_cpu) else ''}"
        f"{'CPU spike' if not args.no_cpu else ''}")  # fmt: skip
    say("=" * 60)
    try:
        for remaining in range(args.countdown, 0, -1):
            say(f"Attack starts in {remaining}...")
            time.sleep(1)
        if not args.no_beacon:
            beacon(args.target, args.ports, args.connections, args.beacon_seconds)
        if not args.no_cpu:
            cpu_spike(args.cpu_workers, args.cpu_seconds)
    except KeyboardInterrupt:
        say("Aborted; everything cleaned up.")
        return 130
    say("Attack complete. Check the TEMS terminal, then run `tems report` for the debrief.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
