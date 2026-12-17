"""A machine made after the address service started must get its reserved address: the service has to be told to re-read its list, and if
the signal cannot be sent it has to be restarted (the old list must never stay in use)."""
import subprocess
from pathlib import Path

from vmos.fw.apply import Applier


class Fake:
    def __init__(self, fail=()):
        self.calls, self.fail = [], tuple(fail)

    def __call__(self, cmd, check=True, **kw):
        self.calls.append(list(cmd))
        bad = any(f in cmd for f in self.fail)
        return subprocess.CompletedProcess(cmd, 1 if bad else 0, "", "")


def service(tmp_path, fake):
    a = Applier(tmp_path / "in", tmp_path / "run", run=fake, systemd=True)
    a._service("main", "vmos-dns.service", Path("c"), Path("p"), "same", "same", True)
    return fake.calls


def test_the_list_is_re_read_with_the_option_systemd_really_has(tmp_path):
    calls = service(tmp_path, Fake())
    kill = [c for c in calls if c[:2] == ["systemctl", "kill"]]
    assert kill and "--kill-who=main" in kill[0] and not any("whom" in x for c in calls for x in c)
    assert not [c for c in calls if "restart" in c]


def test_when_the_signal_cannot_be_sent_the_service_is_restarted(tmp_path):
    calls = service(tmp_path, Fake(fail=["kill"]))
    assert ["systemctl", "restart", "vmos-dns.service"] in calls
