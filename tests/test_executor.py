"""Executor tests. Every command goes to a fake runner; nothing touches the host."""

import json

import psutil
import pytest

from conftest import FakeRunner
from tems.executor import (
    CHAIN_IN,
    CHAIN_OUT,
    MACOS_DUMMYNET_PIPE,
    MACOS_ISOLATE_ANCHOR,
    MACOS_THROTTLE_ANCHOR,
    PF_RULES_PLACEHOLDER,
    WINDOWS_RULE_OUT,
    ActionExecutor,
    complement_ranges,
)
from tems.policy_enforcer import Action


@pytest.fixture
def privileged(monkeypatch):
    monkeypatch.setattr(ActionExecutor, "has_privileges", staticmethod(lambda: True))


def live(platform, runner, **kwargs):
    """A non-dry-run executor wired to a fake runner."""
    return ActionExecutor(dry_run=False, platform=platform, runner=runner, **kwargs)


# -- safety defaults -----------------------------------------------------------------


def test_dry_run_is_the_default():
    assert ActionExecutor().dry_run is True


@pytest.mark.parametrize("action", [a.value for a in Action if a is not Action.KILL_PROCESS])
@pytest.mark.parametrize("platform", ["linux", "win32", "darwin"])
def test_dry_run_never_runs_commands(action, platform, fake_runner):
    result = ActionExecutor(platform=platform, runner=fake_runner, interface="eth0").execute(action)
    assert result.success and result.dry_run and not result.executed
    assert fake_runner.commands == []


def test_dry_run_isolation_lists_the_plan(fake_runner):
    result = ActionExecutor(platform="linux", runner=fake_runner).execute("isolate_network")
    assert any(f"-I INPUT 1 -j {CHAIN_IN}" in c for c in result.commands)
    assert "would" in result.detail


def test_unknown_action():
    result = ActionExecutor().execute("launch_missiles")
    assert not result.success
    assert "unknown action" in result.detail


def test_without_privileges_nothing_runs(fake_runner, monkeypatch):
    monkeypatch.setattr(ActionExecutor, "has_privileges", staticmethod(lambda: False))
    result = live("linux", fake_runner).isolate_network()
    assert not result.success
    assert "requires root" in result.detail
    assert fake_runner.commands == []


def test_executor_never_raises(fake_runner, privileged, monkeypatch):
    def explode():
        raise RuntimeError("bug")

    executor = live("linux", fake_runner)
    monkeypatch.setattr(executor, "isolate_network", explode)
    result = executor.execute(Action.ISOLATE_NETWORK)
    assert not result.success
    assert "unexpected error" in result.detail


@pytest.mark.parametrize("kwargs", [{"throttle_kbit": 0}, {"interface": "eth0; rm -rf /"}])
def test_invalid_settings_rejected(kwargs):
    with pytest.raises(ValueError):
        ActionExecutor(**kwargs)


# -- isolate_network -----------------------------------------------------------------


def test_linux_isolation_commands(fake_runner, privileged):
    result = live("linux", fake_runner, allowed_hosts=["10.0.0.5", "fd00::1"]).isolate_network()
    assert result.executed
    cmds = [" ".join(c) for c in fake_runner.commands]

    assert f"iptables -A {CHAIN_IN} -s 10.0.0.5/32 -j RETURN" in cmds
    assert f"iptables -A {CHAIN_OUT} -d 10.0.0.5/32 -j RETURN" in cmds
    assert f"ip6tables -A {CHAIN_OUT} -d fd00::1/128 -j RETURN" in cmds
    assert f"iptables -A {CHAIN_IN} -i lo -j RETURN" in cmds
    # The DROP chains are hooked in only after the allow-list is complete.
    assert cmds.index(f"iptables -I OUTPUT 1 -j {CHAIN_OUT}") > cmds.index(
        f"iptables -A {CHAIN_OUT} -j DROP"
    )
    assert all(not c.startswith("sh") for c in cmds)


def test_linux_isolation_rolls_back_on_failure(privileged):
    runner = FakeRunner(fail_on=[f"iptables -I OUTPUT 1 -j {CHAIN_OUT}"])
    result = live("linux", runner).isolate_network()
    assert not result.success
    last = " ".join(runner.commands[-1])
    assert last == f"iptables -X {CHAIN_OUT}"  # teardown ran after the failure
    assert not any(c[0] == "ip6tables" for c in runner.commands)


def test_linux_ipv6_failure_is_a_warning(privileged):
    runner = FakeRunner(fail_on=[f"ip6tables -N {CHAIN_IN}"])
    result = live("linux", runner).isolate_network()
    assert result.success
    assert "IPv6 not isolated" in result.detail


def test_windows_isolation_commands(fake_runner, privileged):
    result = live("win32", fake_runner).isolate_network()
    assert result.executed
    add_out = next(
        c for c in fake_runner.commands if "add" in c and f"name={WINDOWS_RULE_OUT}" in c
    )
    assert add_out[:3] == ["netsh", "advfirewall", "firewall"]
    assert "dir=out" in add_out and "action=block" in add_out and "remoteip=any" in add_out


def test_windows_allow_list_uses_complement(fake_runner, privileged):
    live("win32", fake_runner, allowed_hosts=["10.0.0.5"]).isolate_network()
    add_out = next(c for c in fake_runner.commands if "add" in c and "dir=out" in c)
    remote = next(arg for arg in add_out if arg.startswith("remoteip="))
    assert "0.0.0.0-10.0.0.4" in remote
    assert "10.0.0.6-255.255.255.255" in remote
    assert "10.0.0.5," not in remote


def test_complement_ranges():
    import ipaddress

    nets = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("192.168.1.1")]
    assert complement_ranges(nets, 4) == [
        "0.0.0.0-9.255.255.255",
        "11.0.0.0-192.168.1.0",
        "192.168.1.2-255.255.255.255",
    ]
    assert complement_ranges(nets, 6) == ["::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]


def test_unsupported_platform(fake_runner, privileged):
    result = live("freebsd14", fake_runner).isolate_network()
    assert not result.success and "not supported" in result.detail


def test_restore_linux(fake_runner, privileged):
    result = live("linux", fake_runner, interface="eth0").restore_network()
    assert result.executed
    cmds = [" ".join(c) for c in fake_runner.commands]
    assert f"iptables -X {CHAIN_IN}" in cmds
    assert "tc qdisc del dev eth0 root" in cmds


def test_restore_windows(fake_runner, privileged):
    live("win32", fake_runner).restore_network()
    flat = [" ".join(c) for c in fake_runner.commands]
    assert any("delete rule" in c for c in flat)
    assert any("Remove-NetQosPolicy" in c for c in flat)


# -- macOS (pf, dummynet) ------------------------------------------------------------


class PfRunner(FakeRunner):
    """Also records the rules file pfctl is given, read while it still exists."""

    def __init__(self, fail_on=()):
        super().__init__(fail_on)
        self.rules: list[str] = []
        self.rules_paths: list[str] = []

    def __call__(self, cmd):
        if cmd[0] == "pfctl" and "-f" in cmd:
            path = cmd[cmd.index("-f") + 1]
            self.rules_paths.append(path)
            with open(path, encoding="utf-8") as fh:
                self.rules.append(fh.read())
        return super().__call__(cmd)


def test_macos_isolation_loads_pf_rules_then_cuts_existing_connections(privileged):
    import os

    runner = PfRunner()
    result = live("darwin", runner, allowed_hosts=["10.0.0.5", "fd00::1"]).isolate_network()
    assert result.executed and result.success
    assert [c[:3] for c in runner.commands] == [
        ["pfctl", "-a", MACOS_ISOLATE_ANCHOR], ["pfctl", "-E"], ["pfctl", "-F", "states"],
    ]  # fmt: skip
    [rules] = runner.rules
    lines = rules.splitlines()
    assert lines[0] == "pass quick on lo0 all no state"
    assert "pass quick from any to 10.0.0.5/32 no state" in lines
    assert "pass quick from fd00::1/128 to any no state" in lines
    assert lines[-1] == "block drop quick all"  # everything else, IPv4 and IPv6
    assert not os.path.exists(runner.rules_paths[0])  # the private rules file is removed


def test_macos_isolation_rolls_back_on_failure(privileged):
    runner = PfRunner(fail_on=["-F states"])
    result = live("darwin", runner).isolate_network()
    assert not result.success and "failed" in result.detail
    assert runner.commands[-1] == ["pfctl", "-a", MACOS_ISOLATE_ANCHOR, "-F", "all"]


def test_macos_dry_run_shows_rules_and_writes_nothing(fake_runner):
    result = ActionExecutor(platform="darwin", runner=fake_runner).execute("isolate_network")
    assert result.success and not result.executed and fake_runner.commands == []
    assert f"pfctl -a {MACOS_ISOLATE_ANCHOR} -f '{PF_RULES_PLACEHOLDER}'" in result.commands
    assert "block drop quick all" in result.detail


def test_macos_throttle(privileged):
    runner = PfRunner()
    result = live("darwin", runner, throttle_kbit=128, interface="en0").throttle_network()
    assert result.executed and "128 kbit/s" in result.detail
    assert runner.commands[0] == ["dnctl", "pipe", str(MACOS_DUMMYNET_PIPE), "config",
                                  "bw", "128Kbit/s"]  # fmt: skip
    assert runner.commands[1][:3] == ["pfctl", "-a", MACOS_THROTTLE_ANCHOR]
    assert runner.rules == [f"dummynet out quick on en0 all pipe {MACOS_DUMMYNET_PIPE}\n"]


def test_restore_macos(fake_runner, privileged):
    result = live("darwin", fake_runner).restore_network()
    assert result.executed
    assert fake_runner.commands == [
        ["pfctl", "-a", MACOS_ISOLATE_ANCHOR, "-F", "all"],
        ["pfctl", "-a", MACOS_THROTTLE_ANCHOR, "-F", "all"],
        ["dnctl", "pipe", "delete", str(MACOS_DUMMYNET_PIPE)],
    ]


def test_macos_without_privileges_writes_nothing(fake_runner, monkeypatch):
    monkeypatch.setattr(ActionExecutor, "has_privileges", staticmethod(lambda: False))
    result = live("darwin", fake_runner).isolate_network()
    assert not result.success and "root" in result.detail and fake_runner.commands == []


# -- throttle_network ----------------------------------------------------------------


def test_linux_throttle(fake_runner, privileged):
    result = live("linux", fake_runner, interface="eth0", throttle_kbit=128).throttle_network()
    assert result.executed
    assert fake_runner.commands == [
        ["tc", "qdisc", "replace", "dev", "eth0", "root", "tbf",
         "rate", "128kbit", "burst", "32kbit", "latency", "400ms"],
    ]  # fmt: skip


def test_windows_throttle(fake_runner, privileged):
    result = live("win32", fake_runner, throttle_kbit=100).throttle_network()
    assert result.executed
    [cmd] = fake_runner.commands
    assert cmd[0] == "powershell"
    assert "-ThrottleRateActionBitsPerSecond 100000" in cmd[-1]


def test_throttle_failure_reported(privileged):
    runner = FakeRunner(fail_on=["tc"])
    result = live("linux", runner, interface="eth0").throttle_network()
    assert not result.success and "throttling failed" in result.detail


# -- kill_process --------------------------------------------------------------------


class FakeProcess:
    def __init__(self, pid=4242, name="miner", exits=True):
        self.pid = pid
        self._name = name
        self.exits = exits
        self.calls: list[str] = []

    def name(self):
        return self._name

    def terminate(self):
        self.calls.append("terminate")

    def kill(self):
        self.calls.append("kill")

    def wait(self, timeout=None):
        self.calls.append("wait")
        if not self.exits and self.calls.count("wait") == 1:
            raise psutil.TimeoutExpired(timeout)


def test_kill_dry_run_names_target(monkeypatch):
    proc = FakeProcess()
    executor = ActionExecutor()
    monkeypatch.setattr(executor, "find_suspect_process", lambda: proc)
    result = executor.execute(Action.KILL_PROCESS)
    assert result.success and "would terminate pid 4242 (miner)" in result.detail
    assert proc.calls == []


def test_kill_terminates_then_kills(monkeypatch):
    proc = FakeProcess(exits=False)
    monkeypatch.setattr("tems.executor.psutil.Process", lambda pid: proc)
    result = ActionExecutor(dry_run=False).kill_process(4242)
    assert result.executed
    assert proc.calls == ["terminate", "wait", "kill", "wait"]


@pytest.mark.parametrize("name", ["lsass.exe", "systemd", "sshd", "kworker/0:1"])
def test_protected_processes_are_never_killed(monkeypatch, name):
    proc = FakeProcess(name=name)
    monkeypatch.setattr("tems.executor.psutil.Process", lambda pid: proc)
    result = ActionExecutor(dry_run=False).kill_process(4242)
    assert not result.success and "protected" in result.detail
    assert proc.calls == []


def test_agent_itself_is_protected():
    import os

    assert ActionExecutor().is_protected(FakeProcess(pid=os.getpid(), name="python"))


# -- snapshot_evidence ---------------------------------------------------------------


def test_snapshot_writes_hashed_json(tmp_path):
    result = ActionExecutor(dry_run=False, evidence_dir=tmp_path / "ev").snapshot_evidence()
    assert result.executed and "sha256" in result.detail
    [snapshot] = (tmp_path / "ev").glob("snapshot-*.json")
    data = json.loads(snapshot.read_text(encoding="utf-8"))
    assert data["processes"]


def test_result_to_dict_is_json_serialisable(fake_runner):
    result = ActionExecutor(platform="linux", runner=fake_runner).execute("isolate_network")
    assert json.loads(json.dumps(result.to_dict()))["dry_run"] is True
