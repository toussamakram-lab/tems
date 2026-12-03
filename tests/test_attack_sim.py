"""Red Team simulator: safety checks and mechanics, without touching the network."""

import importlib.util
import socket
from pathlib import Path
from typing import ClassVar

import pytest

SIM_PATH = Path(__file__).resolve().parents[1] / "examples" / "live_attack_sim.py"


@pytest.fixture(scope="module")
def sim():
    spec = importlib.util.spec_from_file_location("live_attack_sim", SIM_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("target", ["198.51.100.42", "192.0.2.1", "203.0.113.9", "2001:db8::1"])
def test_documentation_targets_allowed(sim, target):
    assert sim.validate_target(target) == target


@pytest.mark.parametrize("target", ["8.8.8.8", "10.0.0.1", "1.1.1.1"])
def test_routable_targets_refused_by_default(sim, target):
    with pytest.raises(ValueError, match="routable"):
        sim.validate_target(target)
    assert sim.validate_target(target, allow_any=True) == target


def test_not_an_ip(sim):
    with pytest.raises(ValueError, match="not an IP"):
        sim.validate_target("c2.example.com")


def test_default_target_is_in_the_blocklist(sim):
    from tems.intel import ThreatIntel

    blocklist = SIM_PATH.parents[1] / "config" / "blocklist.txt"
    assert ThreatIntel.from_file(blocklist).is_blocked(sim.DEFAULT_TARGET)


class FakeSocket:
    instances: ClassVar[list["FakeSocket"]] = []

    def __init__(self, family, kind):
        self.family, self.kind = family, kind
        self.blocking = True
        self.connected_to = None
        self.closed = False
        FakeSocket.instances.append(self)

    def setblocking(self, flag):
        self.blocking = flag

    def connect(self, address):
        self.connected_to = address
        raise BlockingIOError  # what a non-blocking connect does

    def close(self):
        self.closed = True


def test_open_beacons_round_robins_ports(sim):
    FakeSocket.instances.clear()
    sockets = sim.open_beacons("198.51.100.42", [443, 8443], 3, socket_factory=FakeSocket)
    assert [s.connected_to for s in sockets] == [
        ("198.51.100.42", 443), ("198.51.100.42", 8443), ("198.51.100.42", 443),
    ]  # fmt: skip
    assert all(not s.blocking and s.family == socket.AF_INET for s in sockets)
    sim.close_all(sockets)
    assert sockets == [] and all(s.closed for s in FakeSocket.instances)


def test_ipv6_target_uses_ipv6_sockets(sim):
    [sock] = sim.open_beacons("2001:db8::1", [443], 1, socket_factory=FakeSocket)
    assert sock.family == socket.AF_INET6


def test_parse_args_rejects_unsafe_input(sim):
    with pytest.raises(SystemExit):
        sim.parse_args(["--target", "8.8.8.8"])
    with pytest.raises(SystemExit):
        sim.parse_args(["--ports", "0"])
    args = sim.parse_args(["--ports", "443,4444", "--no-cpu"])
    assert args.ports == [443, 4444] and args.no_cpu


def test_cpu_spike_starts_and_stops_workers(sim, mocker):
    process = mocker.patch.object(sim.mp, "Process")
    process.return_value.is_alive.return_value = False
    sim.cpu_spike(workers=3, seconds=0.01)
    assert process.call_count == 3
    assert process.return_value.start.call_count == 3
    assert process.return_value.join.call_count == 3
