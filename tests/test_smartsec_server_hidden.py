"""Server-role hidden-sender detection (regression for the POC finding).

A rootkit / hidden sender — traffic the firewall sees that no program on the machine owns up to — must be
flagged on a RECEIVE-MOSTLY SERVER (a file server), not only on a workstation with a rich outbound picture.
The POC enterprise simulation found the file-server case returned only "watch"; this test pins the behaviour
down on a minimal two-machine setup (a workstation as the control) so the fix can be verified.
"""
import threading
import random
import zlib
import pytest
from conftest import ADM, VOL
from smartsim import GB, KB, MB, World
from test_console_api import Echo, EchoHandler, FakeRuntime
from vmos.config import Config
from vmos.core import VMOS


def ip_of(name):
    h = zlib.crc32(name.encode())
    return f"{(23,34,45,52,64,82,104,140,151,185)[h % 10]}.{(h >> 8) % 250 + 1}.{(h >> 16) % 250 + 1}.{(h >> 24) % 250 + 1}"


@pytest.fixture
def core(tmp_path):
    cfg = Config(vault_dir=tmp_path/"vault", run_dir=tmp_path/"run", ram_dir=tmp_path/"ram", backup_dir=tmp_path/"bk",
                 images_dir=tmp_path/"images", images_incoming_dir=tmp_path/"img-in", cache_dir=tmp_path/"cache",
                 catalog_extra=tmp_path/"none.json", net_mode="none", kdf_t=1, kdf_m=1024, kdf_p=1, vuln_auto=False)
    srv = Echo(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = VMOS(cfg, runtime=FakeRuntime(cfg, srv.server_address[1]))
    c.init(VOL, ADM)
    yield c
    c.lock(); srv.shutdown()


def _baseline(w, ws, sv, days=3):
    """A workstation that browses/mails, and a file server that mostly RECEIVES and sends little of its own."""
    rnd = random.Random(1)
    for _ in range(days):
        for step in range(288):
            hour = step * 300 // 3600
            if 8 <= hour < 18:
                nm = f"site{rnd.randrange(30)}.example"
                w.send(ws, "chrome.exe", ip_of(nm), 40 * KB, rnd.randrange(200 * KB, 4 * MB), host=nm)
                w.send(ws, "outlook.exe", ip_of("outlook.office365.com"), 200 * KB, 1 * MB, host="outlook.office365.com", key="mail")
                w.send(ws, "explorer.exe", "192.168.1.5", 2 * MB, rnd.randrange(10 * MB, 40 * MB), port=445, key="smb")   # client -> file server (server receives)
            # both machines' light Windows background chatter
            for vid in (ws, sv):
                w.send(vid, "svchost.exe", ip_of("settings-win.data.microsoft.com"), 30 * KB, 80 * KB, host="settings-win.data.microsoft.com")
            w.step(300)


def _fire(w, core, vid):
    w.send(vid, "ghost.exe", "198.51.100.90", 2 * GB, 9 * MB, hidden=True, key="g")
    w.step(300)
    st, rules = w.state(vid), w.rules(vid)
    w.close(vid, "g")
    if core.smart.is_quarantined(vid):
        core.smart.release(ADM, vid, learn=False)
    for f in [f for f in core.smart.flags() if f["vid"] == vid and not f["closed"]]:
        core.smart.dismiss(ADM, f["id"], learn=False)
    return st, rules


@pytest.mark.parametrize("learn_hours", [0, 48])
def test_hidden_sender_is_caught_on_a_receive_mostly_server_not_only_a_workstation(core, learn_hours):
    """A receive-mostly file server must flag a hidden sender just like a workstation — both with verdicts
    applying at once (learn_hours=0) and under the production 48h learning window (attack after it closes)."""
    w = World(core.smart, core, learn_hours=learn_hours)
    ws = w.machine("Workstation")
    sv = w.machine("FileServer")
    _baseline(w, ws, sv, days=3)                               # 3 days > 48h, so the learning window has closed by attack time

    ws_state, ws_rules = _fire(w, core, ws)
    sv_state, sv_rules = _fire(w, core, sv)
    print(f"\n  [learn_hours={learn_hours}] workstation: state={ws_state} rules={ws_rules}")
    print(f"  [learn_hours={learn_hours}] fileserver : state={sv_state} rules={sv_rules}")

    assert "pol:hidden-sender" in ws_rules, ("control (workstation) failed", ws_state, ws_rules)
    assert "pol:hidden-sender" in sv_rules, ("SERVER-ROLE GAP", sv_state, sv_rules)
    assert sv_state in ("suspicious", "critical", "quarantined")
