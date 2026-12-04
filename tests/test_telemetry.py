"""Process ancestry, persistence telemetry, discovery bursts and lost launches."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tems.agent import Agent
from tems.autostart import (
    CATEGORIES,
    MAX_CHANGES,
    AutostartWatcher,
    Location,
    custom_locations,
    default_locations,
)
from tems.behavior import BehaviorEngine, BehaviorError, DiscoveryModel, DiscoveryTracker
from tems.cli import app
from tems.collector import AutostartChange, ProcessEvent, Sample
from tems.launches import MAX_BUFFERED, LaunchWatcher
from tems.logger import AuditLog
from tems.plugins.builtin import SyntheticCollector, SystemCollector
from tems.policy_enforcer import PolicyEnforcer
from test_behavior import RULES_PATH, FakeProcess, fake_psutil, launch, rule_ids, sample

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture
def engine() -> BehaviorEngine:
    eng = BehaviorEngine.from_file(RULES_PATH)
    eng.evaluate(sample(0))  # start-up sample: defines the known listeners
    return eng


# -- process ancestry --------------------------------------------------------------------


def test_ancestor_name_sees_through_an_intermediate_shell(engine):
    # w3wp -> cmd -> powershell: the parent is only cmd.exe.
    chained = launch("powershell.exe", "powershell -c Get-LocalUser", parent_name="cmd.exe",
                     ancestors=("w3wp.exe", "svchost.exe"))  # fmt: skip
    assert "server-spawned-shell" in rule_ids(engine, chained)
    assert "office-spawned-script-host" in rule_ids(
        engine, launch("rundll32.exe", parent_name="cmd.exe", ancestors=("WINWORD.EXE",))
    )
    # The same command from an interactive console is not reported.
    plain = launch("powershell.exe", parent_name="cmd.exe", ancestors=("explorer.exe",))
    assert "server-spawned-shell" not in rule_ids(engine, plain)

    found = engine.evaluate(sample(1, processes_started=(chained,)))
    shell = next(f for f in found if f.rule_id == "server-spawned-shell")
    assert shell.ancestors == ("w3wp.exe", "svchost.exe")
    assert "started by cmd.exe < w3wp.exe < svchost.exe" in shell.describe()


def test_launch_watcher_records_ancestors_and_stops_at_reused_pids():
    table = [
        FakeProcess(1, 0.0, "init", ppid=0),
        FakeProcess(10, 1.0, "w3wp.exe", ppid=1),
        FakeProcess(20, 2.0, "cmd.exe", ppid=10),
    ]
    watcher = LaunchWatcher(fake_psutil(table), interval=0)
    table.append(FakeProcess(30, 3.0, "powershell.exe", ppid=20))
    (event,) = watcher.drain(64)
    assert event.parent_name == "cmd.exe" and event.ancestors == ("w3wp.exe", "init")

    # cmd.exe's parent PID now belongs to a process started *after* cmd.exe: not its parent.
    table[1] = FakeProcess(10, 2.5, "notepad.exe", ppid=1)
    table.append(FakeProcess(31, 4.0, "whoami.exe", ppid=20))
    (event,) = watcher.drain(64)
    assert event.parent_name == "cmd.exe" and event.ancestors == ()


def test_one_poll_catches_a_child_started_while_its_parent_is_read():
    table = [FakeProcess(1, 0.0, "init", ppid=0)]
    ps = fake_psutil(table)
    calls = {"n": 0}

    def pids():  # cmd.exe appears; by the next listing it has started whoami
        calls["n"] += 1
        if calls["n"] == 2:
            table.append(FakeProcess(20, 2.0, "cmd.exe", ppid=1))
        if calls["n"] == 3:
            table.append(FakeProcess(21, 2.01, "whoami.exe", ppid=20))
        return [p.pid for p in table]

    ps.pids = pids
    watcher = LaunchWatcher(ps, interval=0)
    watcher.poll()
    assert [e.name for e in watcher.drain(64)] == ["cmd.exe", "whoami.exe"]


def test_ancestors_survive_a_parent_that_already_exited():
    table = [FakeProcess(1, 0.0, "init", ppid=0), FakeProcess(10, 1.0, "implant.exe", ppid=1)]
    watcher = LaunchWatcher(fake_psutil(table), interval=0)
    shell = FakeProcess(20, 2.0, "cmd.exe", ppid=10)
    table.append(shell)
    assert [e.ancestors for e in watcher.drain(64)] == [("init",)]
    table.remove(shell)  # cmd.exe exits right after starting whoami
    table.append(FakeProcess(30, 2.5, "whoami.exe", ppid=20))
    (event,) = watcher.drain(64)
    assert event.parent_name == "cmd.exe" and event.ancestors == ("implant.exe", "init")


def test_lost_launches_are_counted_once_and_reported(engine):
    table = [FakeProcess(1, 1.0, "init")]
    watcher = LaunchWatcher(fake_psutil(table), interval=0)
    table += [FakeProcess(100 + i, 2.0, f"p{i}") for i in range(MAX_BUFFERED + 7)]
    watcher.poll()
    assert watcher.take_dropped() == 7 and watcher.take_dropped() == 0

    found = engine.evaluate(sample(1, launches_lost=7))
    assert [(f.rule_id, f.severity) for f in found] == [("lost-launches", "medium")]
    assert "7 launch events dropped" in found[0].detail


# -- discovery bursts --------------------------------------------------------------------


def recon(
    name: str, t: float, ppid: int = 500, parent: str = "python3",
    ancestors: tuple[str, ...] = ("sshd",),
) -> ProcessEvent:  # fmt: skip
    return ProcessEvent(pid=int(t * 10) + 1000, name=name, ppid=ppid, parent_name=parent,
                        create_time=t, ancestors=ancestors)  # fmt: skip


def burst(events: list[ProcessEvent], **settings: object) -> list:
    tracker = DiscoveryTracker(DiscoveryModel(**settings))  # type: ignore[arg-type]
    found = []
    for event in events:
        when = event.create_time or 0.0
        found += tracker.update(Sample(timestamp=when, processes_started=(event,)))
    return found


def test_discovery_burst_is_reported_once_per_burst():
    names = ["whoami.exe", "hostname.exe", "whoami.exe", "ipconfig.exe", "net.exe", "systeminfo"]
    found = burst([recon(n, i) for i, n in enumerate(names)])
    assert len(found) == 1
    (b,) = found
    assert b.rule_id == "discovery-burst" and b.mitre_id == "T1082"
    assert b.process == "python3" and b.pid == 500 and b.parent == "sshd"
    assert b.detail == "ran whoami, hostname, ipconfig, net within 120s"


def test_discovery_burst_groups_commands_run_through_fresh_shells():
    # A C2 implant runs every command in a new "cmd /c": each has a different parent.
    events = [
        recon(n, i, ppid=600 + i, parent="cmd.exe", ancestors=("implant.exe", "explorer.exe"))
        for i, n in enumerate(("whoami", "hostname", "ipconfig", "net"))
    ]
    (b,) = burst(events)
    assert b.process == "implant.exe" and b.pid is None and b.parent == "explorer.exe"
    assert b.detail == "ran whoami, hostname, ipconfig, net via cmd within 120s"
    assert "started by explorer.exe" in b.describe()


def test_discovery_burst_needs_one_parent_and_a_short_window():
    slow = [recon(n, t) for n, t in (("whoami", 0), ("hostname", 50), ("ipconfig", 200))]
    spread = [recon(n, 1, ppid=p) for n, p in (("whoami", 1), ("hostname", 2), ("ipconfig", 3))]
    benign = [recon(n, 1) for n in ("notepad", "calc", "mspaint")]
    for events in (slow, spread, benign):
        assert not burst(events, min_distinct=3, window_seconds=60)


# -- persistence -------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_autostart_watcher_reports_added_changed_and_removed_files(tmp_path):
    startup = tmp_path / "Startup"
    startup.mkdir()
    (startup / "old.lnk").write_text("x")
    keys = tmp_path / "authorized_keys"
    clock = Clock()
    watcher = AutostartWatcher(
        [Location("startup-folder", "dir", str(startup)), Location("ssh-keys", "file", str(keys))],
        interval=10, clock=clock,
    )  # fmt: skip
    assert watcher.poll() == ()  # baseline: nothing changed, and no scan is due yet

    (startup / "implant.lnk").write_text("payload")
    keys.write_text("ssh-ed25519 AAAA attacker\n")
    assert watcher.poll() == ()  # not due
    clock.now = 10
    changes = watcher.poll()
    assert {(c.kind, c.category, Path(c.location).name) for c in changes} == {
        ("added", "startup-folder", "implant.lnk"),
        ("added", "ssh-keys", "authorized_keys"),
    }

    keys.write_text("ssh-ed25519 AAAA attacker\nssh-rsa BBBB second\n")
    (startup / "old.lnk").unlink()
    changes = watcher.poll(force=True)
    assert {(c.kind, Path(c.location).name) for c in changes} == {
        ("modified", "authorized_keys"),
        ("removed", "old.lnk"),
    }
    assert watcher.poll(force=True) == ()


def test_autostart_watcher_walks_trees_without_following_links(tmp_path):
    tasks = tmp_path / "Tasks"
    (tasks / "Sub").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    watcher = AutostartWatcher([Location("scheduled-task", "tree", str(tasks))], interval=0)
    (tasks / "Sub" / "Updater").write_text("<Task/>")
    try:
        os.symlink(outside, tasks / "link", target_is_directory=True)
        (outside / "secret").write_text("x")
    except OSError:  # no symlink rights (Windows without developer mode)
        pass
    changes = watcher.poll()
    names = {Path(c.location).name for c in changes}
    assert "Updater" in names and "secret" not in names


def test_unreadable_locations_are_listed_and_never_flood(tmp_path):
    readable = {"now": False}

    def registry(location):
        if not readable["now"]:
            return None  # access denied
        return {f"{location.path}\\v{i}": "x" for i in range(3)}

    loc = Location("run-key", "regvalues", r"HKLM\Software\Run")
    watcher = AutostartWatcher([loc], interval=0, registry=registry)
    assert watcher.status() == [(loc, None)]
    readable["now"] = True
    assert watcher.poll() == ()  # readable for the first time: a baseline, not 3 additions
    assert watcher.status() == [(loc, 3)]
    readable["now"] = False
    assert watcher.poll() == ()  # unreadable again: its last state is kept
    readable["now"] = True
    assert watcher.poll() == ()


def test_autostart_changes_are_capped_and_sanitised(tmp_path):
    folder = tmp_path / "cron.d"
    folder.mkdir()
    watcher = AutostartWatcher([Location("cron", "dir", str(folder))], interval=0)
    for i in range(MAX_CHANGES + 5):
        (folder / f"job{i:03}").write_text("x")
    changes = watcher.poll()
    assert len(changes) == MAX_CHANGES and watcher.truncated == 5

    values = {"v": {r"HKCU\Run\evil": "C:\\x.exe \x1b[31m\u202e"}}
    reg = AutostartWatcher([Location("run-key", "regvalues", r"HKCU\Run")], interval=0,
                           registry=lambda loc: dict(values["v"]))  # fmt: skip
    values["v"][r"HKCU\Run\evil2"] = "calc.exe\x07"
    (change,) = reg.poll()
    assert change.location == r"HKCU\Run\evil2"
    assert change.detail.startswith("calc.exe") and "\x07" not in change.detail  # neutralised


def test_per_user_service_copies_are_ignored_but_lookalikes_are_not():
    services = r"HKLM\SYSTEM\CurrentControlSet\Services"
    keys = {f"{services}\\CDPUserSvc": "", f"{services}\\Spooler": ""}
    images = {
        f"{services}\\CDPUserSvc": r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup",
        f"{services}\\CDPUserSvc_3f2a1": r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup",
        f"{services}\\Spooler": r"C:\Windows\System32\spoolsv.exe",
        f"{services}\\Spooler_1234": r"C:\Users\Public\update.exe",
    }
    watcher = AutostartWatcher(
        [Location("service", "regkeys", services)], interval=0,
        registry=lambda loc: dict(keys), service_image=lambda key: images.get(key, ""),
    )  # fmt: skip
    keys[f"{services}\\CDPUserSvc_3f2a1"] = ""
    keys[f"{services}\\Spooler_1234"] = ""
    (change,) = watcher.poll()
    assert change.location.endswith("Spooler_1234")
    assert change.detail == r"runs C:\Users\Public\update.exe"


def test_default_locations_cover_each_platform(tmp_path):
    def categories(platform):
        return {loc.category for loc in default_locations(platform, tmp_path, {"APPDATA": "A"})}

    assert {"run-key", "service", "scheduled-task", "startup-folder", "winlogon"} <= categories(
        "win32"
    )
    assert {"cron", "systemd", "ssh-keys", "shell-profile", "preload"} <= categories("linux")
    assert {"launch-agent", "launch-daemon", "ssh-keys"} <= categories("darwin")
    assert all(loc.category in CATEGORIES for p in ("win32", "linux", "darwin")
               for loc in default_locations(p, tmp_path, {}))  # fmt: skip
    (tmp_path / "d").mkdir()
    assert [loc.kind for loc in custom_locations([tmp_path / "d", tmp_path / "f"])] == [
        "tree",
        "file",
    ]


def change(category: str, kind: str = "added", location: str = "/etc/cron.d/x", detail: str = ""):
    return AutostartChange(kind=kind, category=category, location=location, detail=detail)


def test_persistence_findings_carry_the_attack_technique(engine):
    found = engine.evaluate(sample(1, autostart_changes=(
        change("run-key", location=r"HKCU\...\Run\Updater", detail=r"C:\Users\Public\u.exe"),
        change("ssh-keys", "modified", "/root/.ssh/authorized_keys"),
        change("shell-profile", "modified", "/home/a/.bashrc"),
        change("cron", "removed"),
    )))  # fmt: skip
    summary = [(f.rule_id, f.severity, f.mitre_id) for f in found]
    assert summary == [
        ("persistence-run-key", "high", "T1547.001"),
        ("persistence-ssh-keys", "high", "T1098.004"),
        ("persistence-shell-profile", "medium", "T1546.004"),  # category_severity override
    ]
    assert found[0].title == "Autostart added: Autostart registry value"
    assert found[0].detail == r"HKCU\...\Run\Updater = C:\Users\Public\u.exe"
    assert found[1].title == "Autostart changed: SSH authorized keys"


def test_persistence_settings_ignore_and_modified():
    doc = {"version": 1, "persistence": {
        "ignore": ["\\Tasks\\Microsoft\\"], "report_modified": False}}  # fmt: skip
    eng = BehaviorEngine.from_dict(doc)
    changes = (
        change("scheduled-task", location=r"C:\Windows\System32\Tasks\Microsoft\Windows\X"),
        change("cron", "modified"),
        change("scheduled-task", location=r"C:\Windows\System32\Tasks\Evil"),
    )
    found = eng.evaluate(sample(1, autostart_changes=changes))
    assert [f.detail for f in found] == [r"C:\Windows\System32\Tasks\Evil"]

    with pytest.raises(BehaviorError, match="unknown category nope"):
        BehaviorEngine.from_dict({"persistence": {"category_severity": {"nope": "low"}}})
    off = BehaviorEngine.from_dict({"persistence": {"enabled": False},
                                    "discovery_burst": {"enabled": False},
                                    "lost_launches": {"enabled": False}})  # fmt: skip
    assert off.evaluate(sample(1, autostart_changes=changes, launches_lost=3)) == []


def test_system_collector_reports_changes_under_watch_paths(tmp_path):
    collector = SystemCollector(
        track_processes=False, track_launches=False, autostart_interval=0,
        watch_paths=[str(tmp_path)],
    )  # fmt: skip
    try:
        collector.collect()
        (tmp_path / "dropper.sh").write_text("#!/bin/sh\n")
        changes = [c for c in collector.collect().autostart_changes if c.category == "custom"]
    finally:
        collector.close()
    assert [(c.kind, Path(c.location).name) for c in changes] == [("added", "dropper.sh")]
    assert SystemCollector(track_launches=False, autostart_interval=None).autostarts is None


# -- demo, agent and CLI -------------------------------------------------------------------


def test_synthetic_demo_shows_ancestry_and_persistence(policy_path, tmp_path, mock_executor):
    collector = SyntheticCollector(seed=3)
    agent = Agent(
        collector=collector,
        enforcer=PolicyEnforcer.from_yaml(policy_path),
        audit=AuditLog(tmp_path / "a.jsonl"),
        explain_method="zscore",
        executor=mock_executor,
        behavior=BehaviorEngine.from_file(RULES_PATH),
    )
    agent.train_baseline(60)
    collector.behavior_rate = 0.2
    for _ in range(200):
        agent.step()
    findings = [
        f
        for e in agent.audit.entries()
        if e["event"] == "anomaly"
        for f in e["payload"]["behavior_findings"]
    ]
    rules = {f["rule_id"] for f in findings}
    assert "persistence-cron" in rules
    chained = [f for f in findings if f["rule_id"] == "server-spawned-shell" and f["ancestors"]]
    assert chained and chained[0]["ancestors"] == ["w3wp.exe", "svchost.exe"]
    assert agent.audit.verify()


def test_cli_list_autostarts_and_rules_summary(tmp_path):
    result = runner.invoke(app, ["list-autostarts", "--watch-path", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "Autostart locations" in result.output and "custom" in result.output
    expected = "T1547.001" if sys.platform == "win32" else "T1098.004"
    assert expected in result.output

    result = runner.invoke(app, ["check-behavior-rules", str(RULES_PATH)])
    text = " ".join(result.output.split())
    assert "Persistence: on, high (shell-profile medium, custom medium)." in text
    assert "Discovery bursts: on, medium (4 of 23 commands within 120s)." in text
