"""The storage helper's sharing, NAS and cloud work (deploy/storhelper.py): what it writes, what it refuses, and that a password never lands anywhere but where it belongs. Nothing real is touched."""
import importlib.util
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

SPEC = importlib.util.spec_from_file_location("storhelper_net", Path(__file__).resolve().parent.parent / "deploy" / "storhelper.py")
H = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(H)


class Accounts:
    """A made-up /etc/passwd and /etc/group."""
    def __init__(self):
        self.users = {"root": NS(pw_uid=0, pw_gid=0, pw_shell="/bin/bash"), "bob": NS(pw_uid=1000, pw_gid=1000, pw_shell="/bin/bash"),
                      "vmos": NS(pw_uid=911, pw_gid=911, pw_shell="/usr/sbin/nologin")}      # the user Yado One runs as; the cloud mount's files must be owned by it
        self.groups = {}

    def getpwnam(self, n):
        if n not in self.users:
            raise KeyError(n)
        return self.users[n]

    def getgrnam(self, n):
        if n not in self.groups:
            raise KeyError(n)
        return self.groups[n]


class Sys:
    def __init__(self, acc):
        self.acc, self.calls, self.inputs, self.fail, self.mounted = acc, [], [], None, set()

    def __call__(self, argv, timeout=0, input_=None):
        self.calls.append(list(argv))
        if input_ is not None:
            self.inputs.append((list(argv), input_))
        a = argv[0]
        if self.fail and self.fail in " ".join(argv):
            return 1, "", f"{a}: that did not work"
        if a == "groupadd":
            self.acc.groups[argv[-1]] = NS(gr_gid=2000)
        elif a == "useradd":
            self.acc.users[argv[-1]] = NS(pw_uid=3000 + len(self.acc.users), pw_gid=2000, pw_shell=argv[argv.index("-s") + 1])
        elif a == "userdel":
            self.acc.users.pop(argv[-1], None)
        elif a == "rclone" and argv[1] == "obscure":
            return 0, f"OBSCURED({input_})\n", ""
        elif a == "rclone" and argv[1] == "lsf":
            return 0, "photos/\nreports/\nreadme.txt\n", ""
        elif a == "mount":
            self.mounted.add(argv[1])
        elif a == "umount":
            self.mounted.discard(argv[1])
        elif a == "systemctl" and argv[1:3] == ["enable", "--now"] and argv[3].startswith("yado-cloud-"):
            self.mounted.add(self.mount_of_unit(argv[3]))
        elif a == "journalctl":
            return 0, "rclone: Failed to create file system: bad credentials\n", ""
        return 0, "", ""

    def mount_of_unit(self, unit):
        return f"{H.N.NETDIR}/{unit[len('yado-cloud-'):-len('.service')]}"

    def ran(self, *words):
        return [c for c in self.calls if all(w in c for w in words)]


@pytest.fixture
def box(tmp_path, monkeypatch):
    acc = Accounts()
    sysm = Sys(acc)
    N, C = H.N, H.C
    for name, val in (("SMBCONF", tmp_path / "etc/samba/smb.conf"), ("SMBYADO", tmp_path / "etc/samba/yado.conf"), ("EXPORTS", tmp_path / "etc/exports.d/yado.exports"),
                      ("SECRETS", tmp_path / "etc/vmos-storage/secrets"), ("RCLONE_DIR", tmp_path / "etc/vmos-storage/rclone"), ("UNITDIR", tmp_path / "etc/systemd/system"),
                      ("CACHE", tmp_path / "cache"), ("NETDIR", tmp_path / "net"), ("SYSTEM_SHARES", tmp_path / "srv")):
        monkeypatch.setattr(N, name, str(val))
    monkeypatch.setattr(C, "POOLS", str(tmp_path / "pools"))
    monkeypatch.setattr(H, "BASE", tmp_path / "stor")
    monkeypatch.setattr(H, "FSTAB", tmp_path / "fstab")
    monkeypatch.setattr(H, "run", sysm)
    monkeypatch.setattr(H, "pwd", acc)
    monkeypatch.setattr(H, "grp", acc)
    monkeypatch.setattr(H, "have", lambda t: True)
    monkeypatch.setattr(H, "_chown", lambda p, u, g: None)
    monkeypatch.setattr(H, "is_mounted", lambda p: p in sysm.mounted or p.startswith(str(tmp_path / "pools")))
    (tmp_path / "stor" / "request").mkdir(parents=True)
    (tmp_path / "etc/samba").mkdir(parents=True)
    (tmp_path / "etc/samba/smb.conf").write_text("[global]\n   workgroup = WORKGROUP\n")
    (tmp_path / "fstab").write_text("UUID=root / ext4 defaults 0 1\n")
    return sysm, tmp_path


def ask(bx, op, args, jid="abcdef0123456789"):
    sysm, tmp = bx
    (tmp / "stor" / "request" / "req.json").write_text(json.dumps({"id": jid, "op": op, "args": args}))
    H.main_run()
    return json.loads((tmp / "stor" / "status" / "job.json").read_text())


def share(tmp, **kw):
    return {"id": "abc123", "name": "Photos", "path": str(tmp / "pools" / "abc123" / "shares" / "Photos"), "smb": True, "nfs": False, "users": [{"name": "anna", "rw": True}, {"name": "ben", "rw": False}],
            "guest": "no", **kw}


def test_a_share_is_written_whole_and_the_include_is_added_once(box):
    sysm, tmp = box
    state = {"shares": [share(tmp, nfs=True, nfs_clients=["192.168.1.0/24"])], "users": [{"name": "anna", "password": "Correct-Horse-1"}, {"name": "ben", "password": "Battery-Staple-2"}]}
    j = ask(box, "share.sync", state)
    assert j["state"] == "done", j
    smb = (tmp / "etc/samba/yado.conf").read_text()
    assert "[Photos]" in smb and "valid users = anna ben" in smb and "write list = anna" in smb and "force group = yadoshare" in smb
    assert "read only = yes" in smb and "guest ok = no" in smb
    assert (tmp / "etc/samba/smb.conf").read_text().count("yado.conf") == 1
    exp = (tmp / "etc/exports.d/yado.exports").read_text()
    assert f"{tmp}/pools/abc123/shares/Photos 192.168.1.0/24(rw,sync,no_subtree_check,all_squash,anonuid=" in exp
    assert os.path.isdir(tmp / "pools/abc123/shares/Photos")
    assert sysm.ran("testparm") and sysm.ran("exportfs", "-ra") and sysm.ran("systemctl", "reload-or-restart", "smbd")
    ask(box, "share.sync", state, jid="abcdef0123456780")                                  # again: the same result, the include not repeated
    assert (tmp / "etc/samba/smb.conf").read_text().count("yado.conf") == 1
    assert (tmp / "etc/samba/smb.conf.yado-bak").read_text() == "[global]\n   workgroup = WORKGROUP\n"


def test_a_password_goes_only_to_the_program_that_sets_it(box):
    sysm, tmp = box
    j = ask(box, "share.sync", {"shares": [share(tmp)], "users": [{"name": "anna", "password": "Correct-Horse-1"}, {"name": "ben", "password": "Battery-Staple-2"}]})
    assert j["state"] == "done"
    assert ("smbpasswd" in sysm.inputs[0][0]) and sysm.inputs[0][1] == "Correct-Horse-1\nCorrect-Horse-1\n"
    everything = json.dumps(sysm.calls) + (tmp / "stor/status/job.json").read_text() + json.dumps([str(p) for p in tmp.rglob("*")])
    assert "Correct-Horse-1" not in everything and "Battery-Staple-2" not in everything


def test_guests_need_no_people_and_an_open_share_is_read_only_when_asked(box):
    sysm, tmp = box
    j = ask(box, "share.sync", {"shares": [share(tmp, users=[], guest="ro")]})
    assert j["state"] == "done", j
    smb = (tmp / "etc/samba/yado.conf").read_text()
    assert "guest ok = yes" in smb and "read only = yes" in smb and "valid users" not in smb


def test_the_helper_refuses_places_that_must_not_be_shared(box):
    sysm, tmp = box
    for bad in ("/etc", "/", str(tmp / "pools" / "abc123" / "yado" / "x"), str(tmp / "pools" / "abc123"), str(tmp / "pools" / "abc123" / ".." / ".." / "etc")):
        j = ask(box, "share.sync", {"shares": [share(tmp, path=bad)]})
        assert j["state"] == "failed" and "cannot be shared" in j["error"], (bad, j)
    assert not (tmp / "etc/samba/yado.conf").exists()
    j = ask(box, "share.sync", {"shares": [share(tmp, name="x y")]})
    assert j["state"] == "failed" and "name" in j["error"]
    j = ask(box, "share.sync", {"shares": [share(tmp), share(tmp, id="def456", name="photos")]})
    assert j["state"] == "failed" and "two shares" in j["error"]
    j = ask(box, "share.sync", {"shares": [share(tmp, users=[])]})
    assert j["state"] == "failed" and "Say who" in j["error"]
    j = ask(box, "share.sync", {"shares": [share(tmp, nfs=True, nfs_clients=["a b"])]})
    assert j["state"] == "failed"


def test_nfs_is_not_offered_on_a_connected_nas_and_a_pool_that_is_down_is_refused(box, monkeypatch):
    sysm, tmp = box
    nas = str(tmp / "net" / "def456" / "Photos")
    j = ask(box, "share.sync", {"shares": [share(tmp, path=nas, nfs=True, nfs_clients=["10.0.0.0/8"])]})
    assert j["state"] == "failed" and "NFS" in j["error"]
    sysm.mounted.discard(str(tmp / "net" / "def456"))
    j = ask(box, "share.sync", {"shares": [share(tmp, path=nas)]})
    assert j["state"] == "failed" and "not connected" in j["error"]
    monkeypatch.setattr(H, "is_mounted", lambda p: False)
    j = ask(box, "share.sync", {"shares": [share(tmp)]})
    assert j["state"] == "failed" and "not connected" in j["error"]


def test_an_account_that_was_not_made_for_sharing_is_never_touched(box):
    sysm, tmp = box
    sysm.acc.users["carol"] = NS(pw_uid=1001, pw_gid=1001, pw_shell="/bin/bash")
    j = ask(box, "share.sync", {"shares": [share(tmp, users=[{"name": "carol", "rw": True}])], "users": [{"name": "carol", "password": "Correct-Horse-1"}]})
    assert j["state"] == "failed" and "did not make" in j["error"]
    assert not sysm.ran("smbpasswd")
    j = ask(box, "share.sync", {"shares": [share(tmp)], "users": [{"name": "root", "password": "Correct-Horse-1"}]})
    assert j["state"] == "failed" and "already uses" in j["error"]
    sysm.calls.clear()
    j = ask(box, "share.sync", {"shares": [], "drop_users": ["carol"]})
    assert j["state"] == "done" and not sysm.ran("userdel") and "carol" in sysm.acc.users


def test_a_sharing_user_who_is_dropped_goes_away_but_not_their_files(box):
    sysm, tmp = box
    ask(box, "share.sync", {"shares": [share(tmp)], "users": [{"name": "anna", "password": "Correct-Horse-1"}, {"name": "ben", "password": "Battery-Staple-2"}]})
    assert "anna" in sysm.acc.users
    j = ask(box, "share.sync", {"shares": [], "drop_users": ["anna"]}, jid="abcdef0123456781")
    assert j["state"] == "done" and "anna" not in sysm.acc.users and "ben" in sysm.acc.users
    assert os.path.isdir(tmp / "pools/abc123/shares/Photos")


def conn(kind="smb", **kw):
    base = {"id": "def456", "kind": kind, "host": "nas.local"}
    if kind == "smb":
        base.update(share="backup", user="me", password="Nas-Password-9", domain="")
    elif kind == "nfs":
        base.update(export="/volume1/shared")
    return {**base, **kw}


def test_a_smb_nas_is_mounted_with_a_login_only_root_can_read(box):
    sysm, tmp = box
    j = ask(box, "net.connect", {"conn": conn()})
    assert j["state"] == "done", j
    line = next(x for x in (tmp / "fstab").read_text().splitlines() if "nas.local" in x)
    assert line.startswith("//nas.local/backup ") and " cifs " in line and "_netdev,nofail" in line and "uid=" in line and "Nas-Password-9" not in line
    cred = tmp / "etc/vmos-storage/secrets/def456.cred"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600 and "password=Nas-Password-9" in cred.read_text()
    assert sysm.ran("mount", str(tmp / "net/def456"))
    assert "Nas-Password-9" not in (tmp / "stor/status/job.json").read_text() and "Nas-Password-9" not in json.dumps(sysm.calls)


def test_a_nas_that_will_not_connect_leaves_nothing_behind(box):
    sysm, tmp = box
    sysm.fail = "mount /"
    j = ask(box, "net.connect", {"conn": conn()})
    assert j["state"] == "failed" and "did not work" in j["error"]
    assert "nas.local" not in (tmp / "fstab").read_text() and not (tmp / "etc/vmos-storage/secrets/def456.cred").exists()


def test_an_nfs_nas_and_taking_it_away(box):
    sysm, tmp = box
    assert ask(box, "net.connect", {"conn": conn("nfs", vers="4.1")})["state"] == "done"
    line = next(x for x in (tmp / "fstab").read_text().splitlines() if "nas.local" in x)
    assert line.startswith("nas.local:/volume1/shared ") and " nfs " in line and "vers=4.1" in line
    j = ask(box, "net.disconnect", {"conn": conn("nfs", vers="4.1")}, jid="abcdef0123456781")
    assert j["state"] == "done" and "nas.local" not in (tmp / "fstab").read_text()


def test_nothing_odd_gets_into_fstab_or_the_helper(box):
    sysm, tmp = box
    for bad in ({"host": "nas; rm -rf /"}, {"host": "a b"}, {"share": "x y/../z"}, {"share": ""}):
        j = ask(box, "net.connect", {"conn": conn(**bad)})
        assert j["state"] == "failed", bad
    j = ask(box, "net.connect", {"conn": conn("nfs", export="/a/../etc")})
    assert j["state"] == "failed"
    assert (tmp / "fstab").read_text() == "UUID=root / ext4 defaults 0 1\n"


def test_an_iscsi_disk_is_logged_in_and_its_password_is_not_shown(box):
    sysm, tmp = box
    c = {"id": "def456", "kind": "iscsi", "host": "san.local", "iqn": "iqn.2005-10.org.freenas.ctl:backup", "chap_user": "me", "chap_password": "Chap-Password-123"}
    j = ask(box, "net.connect", {"conn": c})
    assert j["state"] == "done", j
    assert sysm.ran("iscsiadm", "--login") and sysm.ran("iscsiadm", "node.startup", "automatic")
    assert "Chap-Password-123" not in (tmp / "stor/status/job.json").read_text()
    shown = [H.N.show(s) for s in H.N.net_steps(H.N.net_check(c))]
    assert not any("Chap-Password-123" in x for x in shown)


def cloud(**kw):
    return {"id": "fed321", "name": "Photos bucket", "path": "my-bucket/photos", "cache": "writes", "cache_gb": 5,
            "section": {"type": "s3", "options": {"provider": "AWS", "access_key_id": "AKIAEXAMPLE", "secret_access_key": "s3cr3t-value", "region": "eu-west-1"}, "obscure": []}, **kw}


def test_cloud_storage_is_a_service_with_its_keys_in_a_private_file(box):
    sysm, tmp = box
    j = ask(box, "cloud.connect", {"conn": cloud()})
    assert j["state"] == "done", j
    conf = tmp / "etc/vmos-storage/rclone/fed321.conf"
    assert stat.S_IMODE(conf.stat().st_mode) == 0o600 and "secret_access_key = s3cr3t-value" in conf.read_text() and "type = s3" in conf.read_text()
    unit = (tmp / "etc/systemd/system/yado-cloud-fed321.service").read_text()
    assert "rclone mount yado:my-bucket/photos" in unit and "--gid 2000" in unit and "--uid 911" in unit and "--vfs-cache-mode writes" in unit and "Type=notify" in unit and "s3cr3t" not in unit
    assert "--uid 0" not in unit                                    # the files must be owned by vmos, not root, or it cannot write backups/archives to the mount (Errno 13)
    assert sysm.ran("systemctl", "enable", "--now", "yado-cloud-fed321.service")
    assert "s3cr3t-value" not in (tmp / "stor/status/job.json").read_text() and "s3cr3t-value" not in json.dumps(sysm.calls)


def test_a_cloud_password_is_obscured_the_way_rclone_wants(box):
    sysm, tmp = box
    c = cloud(section={"type": "sftp", "options": {"host": "box.example.com", "user": "u1", "pass": "plain-pass-77"}, "obscure": ["pass"]})
    assert ask(box, "cloud.connect", {"conn": c})["state"] == "done"
    text = (tmp / "etc/vmos-storage/rclone/fed321.conf").read_text()
    assert "pass = OBSCURED(plain-pass-77)" in text and "plain-pass-77\n" not in text.replace("OBSCURED(plain-pass-77)", "")


def test_a_cloud_that_will_not_answer_is_cleaned_up_and_says_why(box, monkeypatch):
    sysm, tmp = box
    monkeypatch.setattr(H, "is_mounted", lambda p: False)
    monkeypatch.setattr(H.time, "sleep", lambda s: None)
    t = iter(range(0, 10000, 20))
    monkeypatch.setattr(H.time, "time", lambda: next(t))
    j = ask(box, "cloud.connect", {"conn": cloud()})
    assert j["state"] == "failed" and "bad credentials" in j["error"]
    assert not (tmp / "etc/vmos-storage/rclone/fed321.conf").exists() and not (tmp / "etc/systemd/system/yado-cloud-fed321.service").exists()
    assert sysm.ran("systemctl", "disable", "--now", "yado-cloud-fed321.service")


def test_a_cloud_login_can_be_tried_first_and_leaves_no_file(box):
    sysm, tmp = box
    j = ask(box, "cloud.test", {"conn": cloud()})
    assert j["state"] == "done" and j["result"]["ok"] and j["result"]["listing"] == ["photos/", "reports/", "readme.txt"]
    assert not list((tmp / "stor" / "work").glob("*"))
    sysm.fail = "lsf"
    j = ask(box, "cloud.test", {"conn": cloud()}, jid="abcdef0123456781")
    assert j["state"] == "done" and j["result"]["ok"] is False and "did not work" in j["result"]["error"]


def test_the_cloud_settings_are_checked(box):
    sysm, tmp = box
    for bad in ({"section": {"type": "local", "options": {}}}, {"section": {"type": "s3", "options": {"Bad Key": "x"}}}, {"section": {"type": "s3", "options": {"region": "a\nb"}}}, {"path": "../x"}, {"id": "../x"}):
        j = ask(box, "cloud.connect", {"conn": cloud(**bad)})
        assert j["state"] == "failed", bad
    assert not list((tmp / "etc/systemd/system").glob("*")) if (tmp / "etc/systemd/system").exists() else True


def test_disconnecting_cloud_storage_takes_everything_away(box):
    sysm, tmp = box
    ask(box, "cloud.connect", {"conn": cloud()})
    j = ask(box, "cloud.disconnect", {"conn": cloud()}, jid="abcdef0123456781")
    assert j["state"] == "done"
    assert not (tmp / "etc/vmos-storage/rclone/fed321.conf").exists() and not (tmp / "etc/systemd/system/yado-cloud-fed321.service").exists()


def test_only_known_packages_are_installed(box):
    sysm, tmp = box
    j = ask(box, "pkg.install", {"packages": ["samba", "rclone"]})
    assert j["state"] == "done" and sysm.ran("apt-get", "install", "samba", "rclone")
    j = ask(box, "pkg.install", {"packages": ["samba", "evil-package"]}, jid="abcdef0123456781")
    assert j["state"] == "failed"
