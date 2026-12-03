"""Windows service host: argument parsing and the supervisor loop (no SCM needed)."""

from pathlib import Path

import pytest

from tems.winservice import RESTART_BACKOFF, Supervisor, parse_host_args


def test_parse_host_args():
    args = parse_host_args(
        [
            "--venv",
            r"C:\tems\.venv",
            "--workdir",
            r"C:\ProgramData\TEMS",
            "--",
            "run",
            "-p",
            "emcon",
        ]
    )
    assert args.venv == Path(r"C:\tems\.venv")
    assert args.tems_args == ("run", "-p", "emcon")
    assert args.tems_exe == Path(r"C:\tems\.venv") / "Scripts" / "tems.exe"
    assert args.log_file == Path(r"C:\ProgramData\TEMS") / "logs" / "tems-service.log"


def test_parse_host_args_defaults_and_errors():
    assert parse_host_args(["--venv", "v", "--workdir", "w"]).tems_args[:2] == ("run", "--phase")
    with pytest.raises(ValueError, match="missing --workdir"):
        parse_host_args(["--venv", "v"])
    with pytest.raises(ValueError, match="unexpected"):
        parse_host_args(["--venv", "v", "--workdir", "w", "--oops"])
    with pytest.raises(ValueError, match="needs a value"):
        parse_host_args(["--venv"])


class FakeChild:
    def __init__(self, polls_before_exit, returncode=1):
        self.polls = polls_before_exit
        self.returncode = None
        self._code = returncode
        self.terminated = False

    def poll(self):
        if self.terminated:
            return self.returncode
        if self.polls <= 0:
            self.returncode = self._code
            return self.returncode
        self.polls -= 1
        return None

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass


def test_supervisor_restarts_with_backoff_then_stops(tmp_path):
    children = [FakeChild(0), FakeChild(0), FakeChild(10**6)]  # crash, crash, then healthy
    started = []

    def popen(cmd, **kwargs):
        started.append((cmd, kwargs["cwd"]))
        return children[len(started) - 1]

    waits = []

    def wait_for_stop(timeout):
        waits.append(timeout)
        return len(started) == 3 and timeout == 2.0  # stop once the third child runs

    supervisor = Supervisor(["tems.exe", "run"], tmp_path, tmp_path / "logs" / "svc.log",
                            popen=popen, clock=lambda: 0.0)  # fmt: skip
    supervisor.run(wait_for_stop)

    assert supervisor.starts == 3
    assert started[0] == (["tems.exe", "run"], str(tmp_path))
    assert [w for w in waits if w != 2.0] == [RESTART_BACKOFF[0], RESTART_BACKOFF[1]]
    assert children[2].terminated
    log = (tmp_path / "logs" / "svc.log").read_text()
    assert "exited with code 1; restarting in 5s" in log
    assert "service stop requested" in log


def test_supervisor_stop_during_backoff(tmp_path):
    supervisor = Supervisor(["tems.exe"], tmp_path, tmp_path / "svc.log",
                            popen=lambda *a, **k: FakeChild(0), clock=lambda: 0.0)  # fmt: skip
    supervisor.run(lambda timeout: timeout != 2.0)  # stop as soon as it backs off
    assert supervisor.starts == 1
