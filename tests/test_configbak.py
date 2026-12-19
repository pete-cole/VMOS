"""Backup Current Config and Restore Config from Backup: this server's setup in one file, put back on a new server.

What is promised: the file has the people, roles, passwords, paired phones, firewall/VPN/hub settings, the GitHub key and the certificate, and no machine, template, backup or restore point;
only the volume password of the server it came from opens it, and anything changed in it is noticed; a server that restores it can be unlocked with the OLD passwords and by the OLD
phones; and nothing is replaced until the person has seen what is in the file and agreed."""
import base64
import dataclasses
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_portal import FakeRuntime
from vmos import configbak
from vmos.api import create_app
from vmos.core import VMOS
from vmos.crypto import wrap
from vmos.dev import Dev, DevError
from vmos.vault import AuthError, Vault
from vmos.vuln.store import Store

H = {"X-VMOS": "1"}
NEW_VOL, NEW_ADM = "Temp-Volume-2026!q", "Temp-Admin-2026!w"
PEM_CERT = b"-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
PEM_KEY = b"-----BEGIN PRIVATE KEY-----\nMIIEfake\n-----END PRIVATE KEY-----\n"
TLS = {"ca.pem": PEM_CERT, "ca.key": PEM_KEY, "cert.pem": PEM_CERT + b"leaf\n", "key.pem": PEM_KEY + b"leaf\n"}
S_VOL, S_ADM = b"v" * 32, b"a" * 32


def server(cfg, root, name, vol, adm, helper=True):
    """A real vault and program, with the folders the installer would have made, and a Developers module on a clock of its own."""
    root = Path(root) / name
    ops, tls = root / "ops", root / "tls"
    for d in ((ops / "request"), tls):
        d.mkdir(parents=True)
    if helper:
        (ops / "conf.json").write_text(json.dumps({"checkout": "/nowhere"}))
    c = dataclasses.replace(cfg, vault_dir=root / "vault", run_dir=root / "run", ram_dir=root / "ram", backup_dir=root / "bk", images_dir=root / "images", cache_dir=root / "cache",
                            dev_dir=root / "dev", devops_dir=ops, tls_dir=tls, live_app=root / "live", staging_app=root / "stg")
    core = VMOS(c, runtime=FakeRuntime(c))
    core.init(vol, adm)
    clock = {"t": 2_000_000.0}
    s = type("S", (), {})()
    s.core, s.cfg, s.ops, s.tls, s.clock, s.root = core, c, ops, tls, clock, root
    s.dev = Dev(core, now=lambda: clock["t"])
    s.dev.sleep = lambda x: None
    return s


@pytest.fixture
def servers(cfg, tmp_path):
    made = []

    def make(name, vol=VOL, adm=ADM, **kw):
        s = server(cfg, tmp_path, name, vol, adm, **kw)
        made.append(s)
        return s
    yield make
    for s in made:
        try:
            s.core.lock()
        except Exception:
            pass


def populate(s):
    """What a server that has been in use has: two people, a role built from a template, a machine, a paired phone, the settings of the cloud hub, the firewall and the GitHub key."""
    core = s.core
    core.create_user("alice", "Alice-Pass-2026!z", "user", ADM)
    core.create_user("bob", "Bob-Pass-2026!zz", "user", ADM)
    vid = core.create_vm("Base", 1, 256, 1)["id"]
    tpl = core.make_template(vid, "Base template", "", ADM)["vm_id"]
    core.save_role("worker", {"label": "Worker", "template": tpl, "mem": 512, "cpus": 1}, ADM, True)
    other = core.create_vm("Desk", 1, 256, 1)["id"]
    core.index.kv_set(f"net:{other}", json.dumps({"zone": "lan", "ip": "10.77.0.5"}))
    core.index.kv_set("hub:conf", json.dumps({"host": "130.61.140.128", "port": 22, "hostkey": "ssh-ed25519 AAAA"}))
    core.index.kv_set("hub:lanes", json.dumps([{"id": "a" * 8, "phone_pub": "p" * 64, "vmos_pub": "v" * 64}]))
    core.index.kv_set("fw:policy", json.dumps({"v": 1, "zones": ["lan"], "rules": []}))
    core.index.kv_set("fw:vpn:keys", json.dumps({"private": "k" * 44}))
    core.index.kv_set("dev:key", json.dumps({"private": "PRIVATE", "public": "ssh-ed25519 AAAA vmos-hot-staging", "created": 1}))
    core.index.kv_set("last_backup", "1700000000")
    core.index.save()
    core.vault.add_phone_slot("phone1", S_VOL, S_ADM, core.vault.admin_key(ADM))
    vault = Path(s.cfg.vault_dir)
    (vault / "approvals.json").write_text(json.dumps({"v": 1, "phones": {"phone1": {"name": "My phone", "vp": "x" * 64, "VP": "y" * 64, "PP": "z" * 64, "wg_phone": "w" * 44, "host": "hub.example", "port": 51801}}}))
    Store(vault / "phoneapp", core.vault.subkey("phoneapp")).save("phone", {"signer": {"key": "SIGNING-KEY"}, "devices": {"phone1": {"pub": "q"}}})
    st = Store(vault / "vuln", core.vault.subkey("vuln"))
    st.save("settings", {"daily": True})
    st.save(f"m-{vid}", {"findings": ["CVE-1"]})
    for n, v in TLS.items():
        (s.tls / n).write_bytes(v)
    core.audit.log("test.marker", n=1)
    return {"template": tpl, "machine": other}


def helper_answers(s, files=TLS, fail=False):
    """Stands in for the root helper: answers whatever request the page left, the way deploy/devops.py would."""
    def sleep(_):
        p = s.ops / "request" / "req.json"
        if not p.exists():
            return
        req = json.loads(p.read_text())
        p.unlink()
        if req["action"] == "config-read" and not fail:
            d = s.ops / "request" / "config-read"
            d.mkdir()
            for n, v in files.items():
                (d / n).write_bytes(v)
        (s.ops / "status.json").write_text(json.dumps({"state": "failed" if fail else "done", "action": req["action"], "job": req["id"], "step": "", "message": "", "updated": s.clock["t"], "started": s.clock["t"]}))
    s.dev.sleep = sleep


def container(core, files, header=None):
    """A file as make() would build it, but with exactly these contents (to see what open_file refuses)."""
    import hashlib
    import zlib
    hdr = header or json.loads(Path(core.vault.hp).read_text())
    hb = json.dumps({"format": 1, "made": 1, "from": "x", "vault": hdr}, separators=(",", ":")).encode()
    payload = zlib.compress(json.dumps({"files": {k: base64.b64encode(v).decode() for k, v in files.items()}, "counts": {}, "head_sha": hashlib.sha256(hb).hexdigest()}).encode())
    return configbak.MAGIC + len(hb).to_bytes(4, "big") + hb + wrap(core.vault.subkey(configbak.LABEL), payload, configbak.AAD)


def the_index(blob, key):
    from vmos.crypto import unwrap
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    raw = unwrap(key, blob, b"index")
    if hasattr(db, "deserialize"):
        db.deserialize(raw)
    else:
        fd, name = tempfile.mkstemp()
        os.close(fd)
        Path(name).write_bytes(raw)
        src = sqlite3.connect(name)
        src.backup(db)
        src.close()
        os.unlink(name)
    return db


# ---- what is in the file --------------------------------------------------------------------------------------------------------------------------
def test_the_file_has_the_setup_and_no_machine_template_or_backup(servers):
    old = servers("old")
    ids = populate(old)
    data, info = configbak.make(old.core, TLS, "", 1_800_000_000)
    o = configbak.open_file(data, VOL)
    names = sorted(o["files"])
    assert names == ["tls/ca.key", "tls/ca.pem", "tls/cert.pem", "tls/key.pem", "vault/approvals.json", "vault/audit.log", "vault/index.enc", "vault/phoneapp/phone.enc", "vault/vuln/settings.enc"]
    assert not any("vms" in n or "m-" in n or "backup" in n for n in names)                                      # the machine's software list (vuln/m-<id>) stays behind too
    assert info["people"] == 2 and info["machines"] == 2 and info["templates"] == 1 and info["phones"] == 1 and info["certificate"] and info["ca_key"] and info["size"] < 200_000
    s = configbak.summary(o)
    assert s["people"] == 2 and s["phones"] == 1 and s["phone_pairings"] == 1 and s["certificate"] and s["ca_key"] and s["left_out"] == {"machines": 2, "templates": 1} and s["roles_with_template"] == 1 and s["from"]
    assert ids["template"] not in json.dumps(s)


def test_the_index_in_the_file_keeps_the_settings_and_drops_what_belongs_to_machines(servers):
    old = servers("old")
    ids = populate(old)
    blob, _ = configbak.stripped_index(old.core)
    db = the_index(blob, old.core.vault.subkey("index"))
    one = lambda q: db.execute(q).fetchone()[0]                                                                 # noqa: E731
    assert one("SELECT COUNT(*) FROM vms") == one("SELECT COUNT(*) FROM templates") == one("SELECT COUNT(*) FROM files") == one("SELECT COUNT(*) FROM keywraps") == 0
    assert one("SELECT COUNT(*) FROM users") == 2 and one("SELECT template FROM roles WHERE name='worker'") == "" and one("SELECT label FROM roles WHERE name='worker'") == "Worker"
    kv = {r["k"]: r["v"] for r in db.execute("SELECT k, v FROM kv")}
    assert {"hub:conf", "hub:lanes", "fw:policy", "fw:vpn:keys", "dev:key"} <= set(kv)
    assert f"net:{ids['machine']}" not in kv and "last_backup" not in kv
    assert json.loads(kv["hub:conf"])["host"] == "130.61.140.128"
    live = old.core.index                                                                                       # the running server itself was not changed
    assert len(live.vms()) == 3 and live.kv_get("last_backup") == "1700000000"


# ---- who can open it ------------------------------------------------------------------------------------------------------------------------------
def test_only_the_volume_password_of_the_server_it_came_from_opens_it(servers):
    old = servers("old")
    populate(old)
    data, _ = configbak.make(old.core)
    for wrong in (NEW_VOL, ADM, "", "x" * 40):
        with pytest.raises(configbak.ConfigError, match="not the volume password"):
            configbak.open_file(data, wrong)
    assert configbak.open_file(data, VOL)["mk"] == old.core.vault.mk


def test_a_file_that_was_changed_cut_short_or_is_not_one_is_refused(servers):
    old = servers("old")
    populate(old)
    data, _ = configbak.make(old.core)
    flipped = bytearray(data)
    flipped[-20] ^= 1
    for bad, why in ((bytes(flipped), "damaged"), (data[:-50], "damaged"), (data[:30], "not a Yado One"), (b"hello" * 100, "not a Yado One"), (b"", "not a Yado One")):
        with pytest.raises(configbak.ConfigError, match=why):
            configbak.open_file(bad, VOL)
    n = int.from_bytes(data[len(configbak.MAGIC):len(configbak.MAGIC) + 4], "big")
    start = len(configbak.MAGIC) + 4
    head = json.loads(data[start:start + n])
    head["from"] = "someone else"                                                                              # the plain part of the file is checked against the sealed part
    hb = json.dumps(head, separators=(",", ":")).encode()
    edited = configbak.MAGIC + len(hb).to_bytes(4, "big") + hb + data[start + n:]
    with pytest.raises(configbak.ConfigError, match="damaged|changed"):
        configbak.open_file(edited, VOL)


def test_a_file_cannot_ask_for_an_absurd_amount_of_memory_or_time(servers, monkeypatch):
    old = servers("old")
    data, _ = configbak.make(old.core)
    n = int.from_bytes(data[len(configbak.MAGIC):len(configbak.MAGIC) + 4], "big")
    start = len(configbak.MAGIC) + 4
    head = json.loads(data[start:start + n])
    head["vault"]["kdf"]["m"] = 1 << 30
    hb = json.dumps(head, separators=(",", ":")).encode()
    monkeypatch.setattr(configbak, "derive", lambda *a, **k: pytest.fail("the password was stretched with the file's own settings"))
    with pytest.raises(configbak.ConfigError, match="settings Yado One will not use"):
        configbak.open_file(configbak.MAGIC + len(hb).to_bytes(4, "big") + hb + data[start + n:], VOL)


def test_a_file_holding_anything_but_a_configuration_is_refused(servers):
    old = servers("old")
    for extra in ("vault/vms/abc/disk0/disk.xts", "vault/../../etc/passwd", "tls/../x", "vault/vuln/m-abc.enc", "etc/vmos/vmos.env", "vault/header.json"):
        data = container(old.core, {"vault/index.enc": b"x", extra: b"y"})
        with pytest.raises(configbak.ConfigError, match="never has"):
            configbak.open_file(data, VOL)
    with pytest.raises(configbak.ConfigError, match="never has"):
        configbak.open_file(container(old.core, {"vault/audit.log": b"y"}), VOL)                                 # no index at all


# ---- saving it from the Developers page -----------------------------------------------------------------------------------------------------------
def test_backup_reads_the_certificate_through_the_helper_and_leaves_nothing_behind(servers):
    old = servers("old")
    populate(old)
    (old.tls / "ca.key").unlink()                                                                                # (as on the server: only the helper can read it)
    helper_answers(old, TLS)
    data, info, name = old.dev.config_backup()
    assert name.startswith("vmos-config-") and name.endswith(".vmosconf") and info["certificate"] and info["ca_key"] and info["certificate_note"] == ""
    assert configbak.open_file(data, VOL)["files"]["tls/ca.key"] == PEM_KEY
    assert not (old.ops / "request" / "config-read").exists() and not (old.ops / "request" / "req.json").exists()
    ev = [e for e in old.core.audit.read(50) if e["event"] == "config.backup"]
    assert ev and ev[-1]["certificate"] is True and ev[-1]["files"] == info["files"]
    assert "PRIVATE" not in json.dumps(ev)


def test_backup_without_the_helper_still_works_and_says_what_is_missing(servers):
    old = servers("old", helper=False)
    populate(old)
    (old.tls / "ca.key").unlink()
    data, info, _ = old.dev.config_backup()
    assert info["certificate"] and not info["ca_key"] and "authority" in info["certificate_note"]
    assert sorted(n for n in configbak.open_file(data, VOL)["files"] if n.startswith("tls/")) == ["tls/ca.pem", "tls/cert.pem", "tls/key.pem"]
    for f in old.tls.iterdir():
        f.unlink()
    data, info, _ = old.dev.config_backup()
    assert not info["certificate"] and "certificate" in info["certificate_note"] and not any(n.startswith("tls/") for n in configbak.open_file(data, VOL)["files"])


def test_backup_does_not_wait_forever_for_a_helper_that_does_not_answer(servers):
    old = servers("old")
    for n, v in TLS.items():
        (old.tls / n).write_bytes(v)
    old.dev.CONFIG_WAIT_S = 0.05
    old.dev.sleep = lambda x: time.sleep(0.02)
    t = time.monotonic()
    data, info, _ = old.dev.config_backup()
    assert time.monotonic() - t < 3 and info["certificate"] and "did not answer" in info["certificate_note"] and configbak.open_file(data, VOL)


def test_backup_and_restore_only_work_on_the_live_site(servers):
    old = servers("old")
    old.core.cfg.staging = True
    with pytest.raises(DevError, match="only works on the live site"):
        old.dev.config_backup()
    with pytest.raises(DevError, match="only works on the live site"):
        old.dev.config_check(b"x", VOL)


# ---- restoring it on a new server -----------------------------------------------------------------------------------------------------------------
def restore_onto_new(servers, old, tls=TLS):
    data, _ = configbak.make(old.core, tls)
    new = servers("new", NEW_VOL, NEW_ADM)
    c = new.dev.config_check(data, VOL)
    r = new.dev.config_restore(c["token"], True)
    return new, data, c, r


def test_a_new_server_that_restores_the_file_is_a_copy_that_the_old_passwords_and_phones_open(servers):
    old = servers("old")
    ids = populate(old)
    old_mk, old_header = old.core.vault.mk, json.loads(Path(old.core.vault.hp).read_text())
    new, data, c, r = restore_onto_new(servers, old)
    assert c["summary"]["people"] == 2 and c["summary"]["certificate"] and r["job"] and r["kept_in"].startswith("config-before-restore-")
    req = json.loads((new.ops / "request" / "req.json").read_text())
    assert req["action"] == "config-write" and req["id"] == r["job"]
    staged = new.ops / "request" / "config-write" / "tls"
    assert {p.name: p.read_bytes() for p in staged.iterdir()} == TLS
    assert new.core.vault.mk is None and new.core.index is None                                                  # locked before anything was written, so nothing can save over it
    vault = Path(new.cfg.vault_dir)
    assert json.loads((vault / "header.json").read_text()) == old_header
    kept = vault / r["kept_in"]
    assert json.loads((kept / "header.json").read_text())["admin_pub"] != old_header["admin_pub"]               # the new server's own, kept in case it is wanted back
    new.core.audit.log("stray.event")                                                                            # something still running writes to the log in the moment before the restart
    # the helper restarts VMOS; this is the program that starts
    started = VMOS(new.cfg, runtime=FakeRuntime(new.cfg))
    with pytest.raises(AuthError):
        started.unlock(NEW_VOL)                                                                                  # the temporary password is gone
    started.unlock(VOL)
    try:
        assert started.vault.mk == old_mk
        assert sorted(u["name"] for u in started.accounts.list()) == ["alice", "bob"]
        assert started.accounts.role("worker")["label"] == "Worker" and started.accounts.role("worker")["template"] == ""
        assert started.index.vms() == [] and started.index.q("SELECT * FROM templates") == []
        assert json.loads(started.index.kv_get("hub:conf"))["host"] == "130.61.140.128" and started.index.kv_get("fw:policy") and started.index.kv_get("fw:vpn:keys") and started.index.kv_get("dev:key")
        assert started.index.kv_get("last_backup") is None and started.index.kv_get(f"net:{ids['machine']}") is None
        assert started.vault.phone_slots() == ["phone1"]
        assert json.loads((vault / "approvals.json").read_text())["phones"]["phone1"]["host"] == "hub.example"
        assert Store(vault / "phoneapp", started.vault.subkey("phoneapp")).load("phone")["signer"]["key"] == "SIGNING-KEY"
        assert Store(vault / "vuln", started.vault.subkey("vuln")).load("settings") == {"daily": True} and Store(vault / "vuln", started.vault.subkey("vuln")).names("m-") == []
        assert started.audit.verify() == (True, None)                                                            # the old server's log, carried over, still checks out
        events = [e["event"] for e in started.audit.read(200)]
        assert "test.marker" in events and events.index("config.restored") > events.index("test.marker") and "stray.event" in events
        started.vault.admin_key(ADM)                                                                              # the old admin password is the admin password here
        with pytest.raises(AuthError):
            started.vault.admin_key(NEW_ADM)
    finally:
        started.lock()
    phone = Vault(new.cfg)                                                                                       # the old phone's secret opens the new server's vault
    phone.unlock_phone("phone1", S_VOL)
    assert phone.mk == old_mk
    assert phone.admin_key_phone("phone1", S_ADM).public_key() is not None


def test_a_restore_without_a_certificate_in_the_file_stages_none(servers):
    old = servers("old")
    populate(old)
    new, _, c, _ = restore_onto_new(servers, old, tls={})
    assert not c["summary"]["certificate"] and not (new.ops / "request" / "config-write").exists()
    assert json.loads((new.ops / "request" / "req.json").read_text())["action"] == "config-write"


def test_nothing_is_replaced_until_the_file_is_opened_and_the_person_agrees(servers):
    old = servers("old")
    populate(old)
    data, _ = configbak.make(old.core, TLS)
    new = servers("new", NEW_VOL, NEW_ADM)
    before = (Path(new.cfg.vault_dir) / "header.json").read_text()
    with pytest.raises(DevError, match="not the volume password"):
        new.dev.config_check(data, NEW_VOL)
    c = new.dev.config_check(data, VOL)
    assert (Path(new.cfg.vault_dir) / "header.json").read_text() == before and new.core.vault.mk is not None and not (new.ops / "request" / "req.json").exists()
    with pytest.raises(DevError, match="Tick the box"):
        new.dev.config_restore(c["token"], False)
    with pytest.raises(DevError, match="opened too long ago"):
        new.dev.config_restore("0" * 32, True)
    c = new.dev.config_check(data, VOL)
    new.clock["t"] += 301
    with pytest.raises(DevError, match="opened too long ago"):
        new.dev.config_restore(c["token"], True)
    assert (Path(new.cfg.vault_dir) / "header.json").read_text() == before and new.core.vault.mk is not None
    c = new.dev.config_check(data, VOL)
    new.dev.config_restore(c["token"], True)
    with pytest.raises(DevError):
        new.dev.config_restore(c["token"], True)                                                                 # a token works once


def test_a_server_that_already_has_machines_is_not_restored_over(servers):
    old = servers("old")
    populate(old)
    data, _ = configbak.make(old.core)
    new = servers("new", NEW_VOL, NEW_ADM)
    new.core.create_vm("Mine", 1, 256, 1)
    with pytest.raises(DevError, match="already has 1 machine"):
        new.dev.config_check(data, VOL)
    assert new.dev.state()["config"]["machines"] == 1


def test_restoring_needs_the_helper_and_waits_for_a_running_update(servers):
    old = servers("old")
    populate(old)
    data, _ = configbak.make(old.core)
    bare = servers("bare", NEW_VOL, NEW_ADM, helper=False)
    with pytest.raises(DevError, match="helper is not installed"):
        bare.dev.config_check(data, VOL)
    busy = servers("busy", NEW_VOL, NEW_ADM)
    (busy.ops / "status.json").write_text(json.dumps({"state": "running", "action": "deploy", "job": "abc", "updated": busy.clock["t"]}))
    with pytest.raises(DevError, match="already running"):
        busy.dev.config_check(data, VOL)


# ---- the web API ----------------------------------------------------------------------------------------------------------------------------------
def test_the_api_saves_the_file_as_a_download_and_restores_it_in_two_steps(servers, cfg):
    old = servers("old")
    populate(old)
    app = create_app(old.cfg, old.core)
    c = TestClient(app, base_url="https://testserver")
    c.headers.update(H)
    assert c.post("/api/unlock", json={"volume_password": VOL}).status_code == 200
    assert c.post("/api/dev/config/backup").status_code == 403                                                   # the admin password first
    assert c.post("/api/dev/enter", json={"admin_password": ADM}).status_code == 200
    app.state.dev.sleep = lambda x: None
    (old.tls / "ca.key").unlink()
    r = c.post("/api/dev/config/backup")
    assert r.status_code == 200 and r.headers["content-disposition"].startswith('attachment; filename="vmos-config-') and r.headers["cache-control"] == "no-store"
    info = json.loads(r.headers["x-vmos-config"])
    assert info["people"] == 2 and info["certificate"] is True
    assert configbak.open_file(r.content, VOL)["files"]["tls/cert.pem"] == TLS["cert.pem"]
    old.core.lock()

    new = servers("new", NEW_VOL, NEW_ADM)
    app2 = create_app(new.cfg, new.core)
    c2 = TestClient(app2, base_url="https://testserver")
    c2.headers.update(H)
    assert c2.post("/api/unlock", json={"volume_password": NEW_VOL}).status_code == 200
    assert c2.post("/api/dev/enter", json={"admin_password": NEW_ADM}).status_code == 200
    b64 = base64.b64encode(r.content).decode()
    assert c2.post("/api/dev/config/check", json={"file": "!!not base64!!", "volume_password": VOL}).status_code == 400
    bad = c2.post("/api/dev/config/check", json={"file": b64, "volume_password": NEW_VOL})
    assert bad.status_code == 400 and "volume password" in bad.json()["error"]
    ok = c2.post("/api/dev/config/check", json={"file": b64, "volume_password": VOL})
    assert ok.status_code == 200 and ok.json()["summary"]["people"] == 2
    assert c2.post("/api/dev/config/restore", json={"token": ok.json()["token"], "approved": False}).status_code == 400
    done = c2.post("/api/dev/config/restore", json={"token": ok.json()["token"], "approved": True})
    assert done.status_code == 200 and done.json()["job"] and (new.ops / "request" / "req.json").exists()
    assert json.loads((Path(new.cfg.vault_dir) / "header.json").read_text())["admin_pub"] == json.loads(r.content[len(configbak.MAGIC) + 4:][:int.from_bytes(r.content[len(configbak.MAGIC):len(configbak.MAGIC) + 4], "big")])["vault"]["admin_pub"]
