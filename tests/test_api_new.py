import os, time
import pytest
from fastapi.testclient import TestClient
from conftest import VOL, ADM
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}
post = lambda c, u, **j: c.post(u, json=j, headers=H)


@pytest.fixture
def app(cfg):
    core = VMOS(cfg); cl = TestClient(create_app(cfg, core)); return cl, core


@pytest.fixture
def ready(app):
    cl, core = app; assert post(cl, "/api/init", volume_password=VOL, admin_password=ADM).status_code == 200; return cl, core


def test_system_info_and_check_are_open_only_before_the_vault_exists(app):
    cl, core = app
    i = cl.get("/api/system/info").json(); assert i["initialised"] is False and i["setup_code_required"] is False
    sec = lambda host: cl.get("/api/system/info", headers={"host": host}).json()["secure"]
    assert sec("localhost:8443") and sec("127.0.0.1:8443") and not sec("192.168.1.50:8443")        # plain http across a network is flagged
    assert cl.get("/api/system/info", headers={"host": "vmos.lan"}).json()["secure"] is False
    chk = cl.get("/api/system/check").json()
    assert {"qemu", "ram", "kvm", "disk"} <= {c["id"] for c in chk["checks"]}
    assert all(set(c) >= {"id", "title", "status", "detail", "fix", "command", "blocking"} for c in chk["checks"])
    post(cl, "/api/init", volume_password=VOL, admin_password=ADM); cl.cookies.clear()
    assert cl.get("/api/system/check").status_code == 401                              # no information leak once it is set up
    assert cl.get("/api/system/info").json()["initialised"] is True


def test_setup_code_blocks_a_stranger_from_claiming_the_vault(cfg):
    cfg.setup_code = "ABCD-2345"; cl = TestClient(create_app(cfg, VMOS(cfg)))
    assert cl.get("/api/system/info").json()["setup_code_required"] is True
    assert post(cl, "/api/init", volume_password=VOL, admin_password=ADM).status_code == 401
    assert post(cl, "/api/init", volume_password=VOL, admin_password=ADM, setup_code="WRONG-CODE").status_code == 401
    assert post(cl, "/api/init", volume_password=VOL, admin_password=ADM, setup_code="abcd-2345").status_code == 200   # case-insensitive


def test_code_is_generated_automatically_when_exposed_to_the_network(cfg, capsys):
    cfg.host = "0.0.0.0"; create_app(cfg, VMOS(cfg))
    assert cfg.setup_code and len(cfg.setup_code) == 9 and cfg.setup_code in capsys.readouterr().err


def test_image_library_upload_list_delete(ready):
    cl, core = ready
    r = cl.put("/api/images/ubuntu-24.04.iso", content=os.urandom(200_000), headers=H); assert r.status_code == 200 and r.json()["size"] == 200_000
    lib = cl.get("/api/images").json(); assert lib["images"][0]["name"] == "ubuntu-24.04.iso" and lib["images"][0]["kind"] == "cd"
    assert not list(core.cfg.images_dir.glob(".*part"))                                  # no temp debris
    assert cl.delete("/api/images/ubuntu-24.04.iso", headers=H).status_code == 200 and cl.get("/api/images").json()["images"] == []


def test_image_library_reports_the_drop_folder_and_a_best_effort_lan_ip(ready, monkeypatch):           # the Image library dialog's "copy it in directly" hint needs both
    cl, core = ready
    monkeypatch.setattr(core, "lan_ip", lambda: "192.168.202.173")
    lib = cl.get("/api/images").json()
    assert lib["incoming"] == str(core.cfg.images_incoming_dir)
    assert lib["lan_ip"] == "192.168.202.173"


def test_qemu_log_tail_reads_this_machines_own_log_file(ready):          # a machine can run fine overall while one device QEMU was given silently
    cl, core = ready                                                     # never showed up inside it; that device's own complaint lands only here
    vm = post(cl, "/api/vms", name="X", size_gb=0.01).json()
    assert core.qemu_log_tail(vm["id"]) == ""                            # never started yet: no log file at all
    assert cl.get(f"/api/vms/{vm['id']}/qemu-log", headers=H).json() == {"log": ""}
    (core.cfg.ram_dir / vm["id"]).mkdir(parents=True, exist_ok=True)
    (core.cfg.ram_dir / vm["id"] / "qemu.log").write_text("qemu-system-x86_64: -device ide-cd,drive=cd2,bus=ide.3: Could not open 'x.iso'\n")
    assert "ide.3" in core.qemu_log_tail(vm["id"])
    assert "ide.3" in cl.get(f"/api/vms/{vm['id']}/qemu-log", headers=H).json()["log"]
    assert core.qemu_log_tail(vm["id"], n=5) == "iso'\n"                 # only the tail is kept
    with pytest.raises(Exception):
        core.qemu_log_tail("no-such-machine")                            # not a machine this account can see


def test_lan_ip_reads_the_src_address_from_the_default_route(app, monkeypatch):
    import vmos.core as core_mod

    class FakeRun:
        returncode, stdout, stderr = 0, "1.1.1.1 via 192.168.202.1 dev eth0 src 192.168.202.173 uid 1000\n", ""

    _, core = app
    monkeypatch.setattr(core_mod.subprocess, "run", lambda *a, **k: FakeRun())
    assert core.lan_ip() == "192.168.202.173"


def test_lan_ip_is_blank_on_failure(app, monkeypatch):
    import vmos.core as core_mod

    def boom(*a, **k):
        raise FileNotFoundError("no ip command")

    _, core = app
    monkeypatch.setattr(core_mod.subprocess, "run", boom)
    assert core.lan_ip() == ""


def test_the_upload_writes_and_hashes_off_the_event_loop_without_corrupting_the_bytes(ready):               # the write+hash per chunk moved to a worker thread so a big upload cannot stall other machines' screens
    import hashlib
    cl, core = ready
    data = os.urandom(3_000_000)                                                          # several times a typical ASGI read size, so this exercises more than one threaded chunk
    r = cl.put("/api/images/big-check.iso", content=data, headers=H)
    assert r.status_code == 200
    j = r.json()
    assert j["size"] == len(data) and j["sha256"] == hashlib.sha256(data).hexdigest()
    assert (core.cfg.images_dir / "big-check.iso").read_bytes() == data


@pytest.mark.parametrize("name", ["evil.sh", "..%2F..%2Fetc%2Fpasswd.iso", ".hidden.iso", "a b/c.iso", "x" * 200 + ".iso"])
def test_upload_rejects_bad_names(ready, name):
    cl, _ = ready; r = cl.put(f"/api/images/{name}", content=b"data", headers=H); assert r.status_code in (400, 404) and not list(cl.app.state.core.cfg.images_dir.glob("*"))


def test_upload_limits_and_auth(ready):
    cl, core = ready
    assert cl.put("/api/images/empty.iso", content=b"", headers=H).status_code == 400
    core.cfg.max_upload_gb = 0; assert cl.put("/api/images/big.iso", content=b"x" * 10, headers=H).status_code == 400    # over the cap
    assert cl.put("/api/images/x.iso", content=b"data").status_code == 403                                                # CSRF header required
    cl.cookies.clear(); assert cl.put("/api/images/x.iso", content=b"data", headers=H).status_code == 401


def test_vms_can_only_be_built_from_library_files(ready):
    cl, core = ready
    assert post(cl, "/api/vms", name="X", size_gb=0.01, iso_image="../../etc/passwd").status_code == 400
    assert post(cl, "/api/vms", name="X", size_gb=0.01, iso_image="missing.iso").status_code == 400
    assert post(cl, "/api/vms/import", image="/etc/passwd", name="X").status_code == 400
    cl.put("/api/images/a.iso", content=b"x" * 5000, headers=H)
    vm = post(cl, "/api/vms", name="Win", size_gb=0.01, iso_image="a.iso", profile="compat").json()
    assert vm["has_cdrom"] == 1 and vm["profile"] == "compat"
    assert post(cl, "/api/vms", name="Bad", size_gb=0.01, profile="hax").status_code == 422


def test_machine_settings_can_be_changed_when_stopped(ready):
    cl, core = ready; vm = post(cl, "/api/vms", name="Old", size_gb=0.01).json()
    r = cl.patch(f"/api/vms/{vm['id']}", json={"name": "New name", "mem_mb": 4096, "cpus": 4, "profile": "compat"}, headers=H).json()
    assert (r["name"], r["mem"], r["cpus"], r["profile"]) == ("New name", 4096, 4, "compat")
    assert cl.patch(f"/api/vms/{vm['id']}", json={"mem_mb": 1}, headers=H).status_code == 422
    assert cl.patch("/api/vms/nope", json={"name": "x"}, headers=H).status_code == 404


def test_journey_tracks_the_users_progress(ready):
    cl, core = ready
    assert cl.get("/api/journey").json() == {"machine": False, "started": False, "checked": False, "restore_point": False, "backup": False}
    vm = post(cl, "/api/vms", name="A", size_gb=0.01).json(); core.index.kv_set("ever_opened", 1)
    post(cl, f"/api/vms/{vm['id']}/snapshots"); post(cl, "/api/backup")
    j = cl.get("/api/journey").json(); assert j["machine"] and j["started"] and j["restore_point"] and j["backup"] and not j["checked"]
    ov = cl.get("/api/overview").json(); assert ov["machines"] == 1 and ov["disk_free"] > 0 and ov["last_backup"]
    assert cl.get("/api/backups").json()["backups"][0]["size"] > 0


def test_security_headers_and_static_assets(ready):
    cl, _ = ready; r = cl.get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-eval" not in csp and "frame-ancestors 'none'" in csp
    assert cl.get("/static/index.html").status_code in (200, 404)
    assert cl.get("/static/../vault.py").status_code in (400, 404)                       # no escaping the static folder


def test_hidden_selftest_machine_never_shows_in_the_list(ready):
    cl, core = ready
    from vmos import selftest
    core.create_vm(selftest.NAME, size_gb=0.01); post(cl, "/api/vms", name="Mine", size_gb=0.01)
    assert [v["name"] for v in cl.get("/api/vms").json()["vms"]] == ["Mine"]


def test_dr_runbook_email_route_needs_the_admin_password_and_a_real_address(ready):
    cl, core = ready
    r = post(cl, "/api/backup/dr-runbook/email", to="ops@example.com", admin_password="wrong")
    assert r.status_code == 401
    core.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    r = post(cl, "/api/backup/dr-runbook/email", to="not-an-address", admin_password=ADM)
    assert r.status_code == 400 and "e-mail address" in r.json()["error"]


def test_dr_runbook_email_route_sends_on_success(ready):
    cl, core = ready
    core.mail.save("smtp.example.net", 587, "starttls", "yado@yado.one", "mail-pass-secret", "yado@yado.one", "Yado One")
    sent = []
    core.mail.transport = lambda cfg, pw, msg: sent.append(msg)
    post(cl, "/api/backup")
    r = post(cl, "/api/backup/dr-runbook/email", to="ops@example.com", admin_password=ADM)
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert len(sent) == 1 and sent[0]["To"] == "ops@example.com"
