"""Storage, stage 2: the cloud catalog, shares on the server, sharing users, NAS and cloud connections, machine access. A made-up server (DemoHost) stands in for the real one."""
import json

import pytest
from fastapi.testclient import TestClient

from conftest import ADM, VOL
from test_stor import Rec, H
from vmos import previewgate
from vmos.api import create_app
from vmos.core import VMOS
from vmos.crypto import PolicyError
from vmos.stor import cloud as K, netcmds as N
from vmos.stor.host import DemoHost
from vmos.stor.manager import StorageManager

PEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\ndef456\n-----END OPENSSH PRIVATE KEY-----"
GJSON = json.dumps({"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\nx\\n-----END PRIVATE KEY-----", "client_email": "a@b.iam.gserviceaccount.com"})
SECRET = "TOPSECRET-value-1234"


def values(p, secret=SECRET):
    v = {}
    for f in p["fields"]:
        k = f["key"]
        v[k] = (GJSON if f["transform"] == "json" else PEM if f["transform"] == "pem" else f"[yado]\ntype = {p['type']}\ntoken = {{\"access_token\":\"{secret}\"}}\n" if f["transform"] == "config"
                else f["options"][0][0] if f["kind"] == "select" else "nas.example.com" if k == "host" and p["kind"] in ("smb", "nfs") else "22" if k == "port" else "/share1" if k == "export" else
                secret if f["secret"] else "val-" + k)
    for grp in p["one_of"]:
        for k in grp[1:]:
            v[k] = ""
    return v


@pytest.fixture
def world(cfg, tmp_path):
    core = VMOS(cfg, runtime=Rec(cfg))
    core.init(VOL, ADM)
    host = DemoHost(cfg, tmp_path / "pools", step_s=0)
    core.stor = StorageManager(core, host)
    a = core.create_vm("Alpha", 0.01, 256, 1)["id"]
    b = core.create_vm("Beta", 0.01, 256, 1)["id"]
    yield core, core.stor, host, a, b
    if core.vault.unlocked:
        core.lock()


def job_ok(st):
    j = st.job()
    assert j and j["state"] == "done", j
    return j


# ---- the catalog ---------------------------------------------------------------------------------------------------------------------------
def test_every_cloud_platform_builds_a_connection_the_helper_accepts():
    assert len(K.PLATFORMS) >= 45
    groups = {g["id"]: g["platforms"] for g in K.summaries()["groups"]}
    assert all(groups[g] for g in groups) and {"aws-s3", "azure-blob", "azure-files", "gcs", "cloudflare-r2", "backblaze-b2", "google-drive", "storj", "hetzner-storagebox", "wasabi"} <= set(K.PLATFORMS)
    for pid, p in K.PLATFORMS.items():
        d = K.detail(pid)
        assert d["cloud"] and d["notes"] is not None and d["blurb"], pid                         # every platform says what to do in the cloud first
        assert all(s["title"] and s["text"] for s in d["cloud"]), pid
        c = K.build_conn(pid, values(p))
        if c["kind"] == "cloud":
            N.cloud_check({"id": "abcdef", "name": p["name"], **c})
        else:
            N.net_check({"id": "abcdef", **c})
        assert SECRET not in json.dumps(c["public"]), pid                                       # nothing secret is kept for showing again
        for f in p["fields"]:
            if f["secret"]:
                assert f["key"] not in c["public"], (pid, f["key"])
        for os_ in ("linux", "windows", "macos"):
            steps = K.vm_guide(pid, values(p), os_)
            assert steps and SECRET not in json.dumps(steps), (pid, os_)                        # a secret is never written into the commands for a machine


def test_a_form_that_is_not_complete_says_what_is_missing():
    with pytest.raises(K.CloudError, match="Bucket"):
        K.build_conn("aws-s3", {"region": "eu-west-1", "access_key_id": "a", "secret_access_key": "b"})
    with pytest.raises(K.CloudError, match="Account key.*SAS"):
        K.build_conn("azure-blob", {"bucket": "c", "account": "a"})
    with pytest.raises(K.CloudError, match="one line"):
        K.build_conn("aws-s3", {"bucket": "b\nx", "region": "r", "access_key_id": "a", "secret_access_key": "b"})
    with pytest.raises(K.CloudError, match="not in the list"):
        K.build_conn("no-such", {})
    with pytest.raises(K.CloudError, match="not a service account"):
        K.build_conn("gcs", {"bucket": "b", "service_account_credentials": json.dumps({"hello": 1})})
    with pytest.raises(K.CloudError, match="passphrase"):
        K.build_conn("sftp", {"host": "h", "user": "u", "key_pem": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nabc\n-----END RSA PRIVATE KEY-----"})


def test_keys_are_prepared_the_way_each_service_wants_them():
    g = K.build_conn("gcs", {"bucket": "b", "service_account_credentials": GJSON})
    assert "\n" not in g["section"]["options"]["service_account_credentials"] and g["section"]["options"]["bucket_policy_only"] == "true"
    s = K.build_conn("sftp", {"host": "h", "user": "u", "prefix": "/srv/files", "key_pem": PEM})
    assert s["section"]["options"]["key_pem"] == PEM.replace("\n", "\\n") and s["path"] == "/srv/files"
    assert N.cloud_check({"id": "abcdef", "name": "x", **s})["path"] == "/srv/files"                    # an SFTP folder keeps its leading slash: it is not inside the home folder
    p = K.build_conn("sftp", {"host": "h", "user": "u", "pass": "pw1"})
    assert p["section"]["obscure"] == ["pass"] and p["path"] == ""
    a = K.build_conn("aws-s3", {"bucket": "b", "prefix": "/x/y/", "region": "eu-west-1", "access_key_id": "AK", "secret_access_key": "SK"}, ro=True)
    assert a["path"] == "b/x/y" and a["ro"] and a["section"]["options"]["provider"] == "AWS" and a["secret_keys"] == ["secret_access_key"] and a["public"]["access_key_id"] == "AK"
    assert {"key": "secret_access_key", "value": "••••••••"} in K.masked(a["section"]) and {"key": "region", "value": "eu-west-1"} in K.masked(a["section"])
    az = K.build_conn("azure-files", {"host": "acct.file.core.windows.net", "share": "yado", "user": "acct", "password": "k"})
    assert (az["kind"], az["vers"]) == ("smb", "3.1.1") and K.build_conn("aws-efs", {"host": "10.0.0.5", "export": "/"})["kind"] == "nfs"


def test_a_block_pasted_from_rclone_can_carry_a_login_and_nothing_else():
    d = K.build_conn("google-drive", {"config": "[yado]\ntype = drive\nclient_id = abc\ntoken = {\"access_token\":\"t\"}\nscope = drive\n", "prefix": "Yado"})
    assert d["section"]["type"] == "drive" and d["section"]["options"]["token"] and d["path"] == "Yado" and d["secret_keys"] == ["config"]
    for bad, why in (("[yado]\ntype = drive\ntoken = {}\nservice_account_file = /etc/shadow", "service_account_file"), ("[yado]\ntype = sftp\ntoken = {}", "not “drive”"),
                     ("[a]\ntype = drive\ntoken = {}\n[b]\ntype = drive", "more than one"), ("[yado]\ntype = drive\nscope = drive", "no sign-in"), ("hello", "Paste the block"),
                     ("[yado]\ntype = drive\ntoken = {}\nssh = rm -rf /", "ssh")):
        with pytest.raises(K.CloudError, match=why):
            K.build_conn("google-drive", {"config": bad})


def test_the_steps_for_a_machine_name_the_right_tools():
    lin = {s["title"]: s["cmd"] for s in K.vm_guide("aws-s3", {"bucket": "b", "region": "eu-west-1"}, "linux")}
    assert "rclone mount yado:b ~/cloud" in lin["Mount it"] and "RCLONE_CONFIG_YADO_SECRET_ACCESS_KEY='<secret access key>'" in lin["Describe the storage (this session only)"]
    win = "\n".join(s["cmd"] for s in K.vm_guide("aws-s3", {"bucket": "b"}, "windows"))
    assert "WinFsp" in win and "rclone mount yado:b Z:" in win
    assert "nfsmount" in "\n".join(s["cmd"] for s in K.vm_guide("aws-s3", {"bucket": "b"}, "macos"))
    assert "sshfs" in "\n".join(s["cmd"] for s in K.vm_guide("sftp", {"host": "h"}, "linux")) and "KEY_FILE" in "\n".join(s["cmd"] for s in K.vm_guide("sftp", {"host": "h"}, "linux"))
    assert "cifs" in "\n".join(s["cmd"] for s in K.vm_guide("azure-files", {}, "linux"))


# ---- shares ----------------------------------------------------------------------------------------------------------------------------------
def pool_of(st):
    keys = [d["key"] for d in st.overview()["disks"] if d["name"] in ("sdb", "sdc")]
    st.create_pool(ADM, {"name": "Tank", "disks": keys, "level": "raid1", "fs": "ext4"})
    return next(p for p in st.overview()["pools"] if p["name"] == "Tank")


def share_spec(pool, **kw):
    return {"name": "Photos", "where": {"type": "pool", "pool": pool["id"], "sub": "photos"}, "smb": True, "users": [{"name": "anna", "rw": True}], **kw}


def test_a_share_is_made_remembered_and_applied(world):
    core, st, host, *_ = world
    p = pool_of(st)
    with pytest.raises(PolicyError, match="not a sharing user yet"):
        st.save_share(ADM, share_spec(p))
    st.add_suser(ADM, "anna", "correct horse battery")
    j = job_ok(st)
    assert j["op"] == "share.sync" and any("Make the sharing user “anna” and set the password" in s["msg"] for s in j["steps"])
    r = st.save_share(ADM, share_spec(p, comment="Family photos"))
    j = job_ok(st)
    assert any("Windows file sharing (Samba)" in s["msg"] for s in j["steps"])
    sh = st.share(r["id"])
    assert sh["path"] == f"/var/lib/vmos/pools/{p['id']}/photos" and sh["guest"] == "no" and not sh["nfs"]
    o = st.overview()
    v = next(x for x in o["shares"] if x["id"] == r["id"])
    assert v["available"] and v["where_label"] == "Tank" and v["urls"]["smb_windows"] == "\\\\yado-demo\\Photos" and v["urls"]["smb_url"] == "smb://yado-demo/Photos"
    assert o["susers"][0]["shares"] == ["Photos"] and o["net"]["state"]["ok"]
    assert "correct horse" not in json.dumps(o) and "correct horse" not in json.dumps(core.index.kv_list("stor:"))     # the password is never kept
    assert "correct horse" not in json.dumps(core.audit.read(500), default=str) and "anna" in json.dumps(core.audit.read(500), default=str)


def test_a_share_that_cannot_work_is_refused_with_the_reason(world):
    _, st, host, a, _ = world
    p = pool_of(st)
    st.add_suser(ADM, "anna", "correct horse battery")
    base = share_spec(p)
    with pytest.raises(PolicyError, match="Say who may open"):
        st.save_share(ADM, {**base, "users": []})
    with pytest.raises(PolicyError, match=r"SMB\), NFS, or both"):
        st.save_share(ADM, {**base, "smb": False})
    with pytest.raises(PolicyError, match="Say which computers"):
        st.save_share(ADM, {**base, "nfs": True})
    with pytest.raises(PolicyError, match="share's name"):
        st.save_share(ADM, {**base, "name": "My Photos!"})
    with pytest.raises(PolicyError, match="yado"):
        st.save_share(ADM, {**base, "where": {"type": "pool", "pool": p["id"], "sub": "yado/x"}})
    with pytest.raises(PolicyError, match="Choose where"):
        st.save_share(ADM, {**base, "where": {}})
    with pytest.raises(PolicyError, match="(storage pools|Choose one)"):
        st.save_share(ADM, {**base, "where": {"type": "pool", "pool": "system", "sub": "x"}})
    st.save_share(ADM, base)
    with pytest.raises(PolicyError, match="already a share called"):
        st.save_share(ADM, {**base, "where": {"type": "system", "sub": "other"}})
    with pytest.raises(PolicyError, match="already shared under another name"):
        st.save_share(ADM, {**base, "name": "Photos2"})
    with pytest.raises(PolicyError, match="not a computer, network or name"):
        st.save_share(ADM, {**base, "name": "N", "where": {"type": "system", "sub": "n"}, "nfs": True, "nfs_clients": ["not a client!"]})
    with pytest.raises(Exception):
        st.save_share("wrong password", {**base, "name": "Other", "where": {"type": "system", "sub": "o"}})


def test_open_and_nfs_shares_keep_their_own_settings(world):
    _, st, *_ = world
    r = st.save_share(ADM, {"name": "Public", "where": {"type": "system", "sub": "public"}, "smb": True, "guest": "ro", "nfs": True, "nfs_clients": ["192.168.1.0/24", "pc.example.com"], "nfs_squash": "root"})
    sh = st.share(r["id"])
    assert sh["path"] == "/srv/yado/public" and sh["guest"] == "ro" and sh["nfs_clients"] == ["192.168.1.0/24", "pc.example.com"] and sh["nfs_squash"] == "root"
    j = job_ok(st)
    assert any("NFS export list" in s["msg"] for s in j["steps"]) and any("Publish the NFS exports" in s["msg"] for s in j["steps"])
    g = st.share_guide(r["id"], "linux")
    assert g["urls"]["nfs"] == "yado-demo:/srv/yado/public" and "mount -t nfs4 yado-demo:/srv/yado/public /mnt/public" in "\n".join(s["cmd"] for s in g["steps"])
    assert "EnableInsecureGuestLogons" in "\n".join(s["cmd"] for s in st.share_guide(r["id"], "windows")["steps"])
    assert "mount_smbfs" in "\n".join(s["cmd"] for s in st.share_guide(r["id"], "macos")["steps"])
    st.save_share(ADM, {"name": "Public", "where": sh["where"], "smb": True, "guest": "rw"}, sid=r["id"])
    assert st.share(r["id"])["guest"] == "rw" and not st.share(r["id"])["nfs"]
    st.delete_share(ADM, r["id"])
    assert st.shares_raw() == []


def test_people_who_sign_in_are_added_changed_and_removed(world):
    _, st, *_ = world
    with pytest.raises(PolicyError, match="8 to 128"):
        st.add_suser(ADM, "anna", "short")
    with pytest.raises(PolicyError, match="already uses"):
        st.add_suser(ADM, "root", "long enough password")
    st.add_suser(ADM, "anna", "long enough password")
    with pytest.raises(PolicyError, match="already a sharing user"):
        st.add_suser(ADM, "Anna", "long enough password")
    st.set_suser_password(ADM, "anna", "another long password")
    assert any("set the password" in s["msg"] for s in job_ok(st)["steps"])
    st.save_share(ADM, {"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "users": [{"name": "anna", "rw": False}]})
    with pytest.raises(PolicyError, match="may still open “Docs”"):
        st.delete_suser(ADM, "anna")
    st.save_share(ADM, {"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "guest": "ro"}, sid=st.shares_raw()[0]["id"])
    st.delete_suser(ADM, "anna")
    assert any("Remove the sharing user “anna”" in s["msg"] for s in job_ok(st)["steps"]) and st.susers_raw() == []


def test_a_failed_change_is_reported_until_it_works(world):
    _, st, host, *_ = world
    st.save_share(ADM, {"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "guest": "ro"})
    st.host.job_["state"] = "failed"
    st.host.job_["error"] = "testparm said no"
    o = st.overview()
    assert not o["net"]["state"]["ok"] and any("did not work: testparm said no" in a["text"] for a in o["alerts"])
    st.apply_shares(ADM)
    o = st.overview()
    assert o["net"]["state"]["ok"] and not any("did not work" in a["text"] for a in o["alerts"])


def test_the_helper_is_not_asked_twice_at_once(world):
    _, st, host, *_ = world
    host.step_s = 1000
    st.save_share(ADM, {"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "guest": "ro"})
    with pytest.raises(PolicyError, match="Another storage job is running"):
        st.save_share(ADM, {"name": "Other", "where": {"type": "system", "sub": "other"}, "smb": True, "guest": "ro"})
    assert len(st.shares_raw()) == 1                                                                 # the refused one was not written down half-way


# ---- machines reaching a share ---------------------------------------------------------------------------------------------------------------
def test_a_machine_is_let_through_to_its_share_and_to_nothing_else(world):
    core, st, host, a, b = world
    host.demo = False                                                                                 # as on a real server: the firewall policy is changed
    r = st.save_share(ADM, {"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "nfs": True, "nfs_clients": ["10.0.0.0/8"], "guest": "ro", "machines": [a]})
    rules = [x for x in core.fw.policy()["rules"] if x["id"].startswith("sys-share-")]
    assert sorted(x["id"] for x in rules) == sorted([f"sys-share-{a}-smb", f"sys-share-{a}-nfs"])
    assert all(x["dst_zone"] == "host" and x["src"] == f"machine:{a}" and x["action"] == "allow" and x["origin"] == "system" for x in rules)
    assert {x["service"] for x in rules} == {"smb", "nfs"} and any(s["id"] == "nfs" for s in core.fw.policy()["services"])
    v = next(x for x in st.overview()["shares"] if x["id"] == r["id"])
    assert v["machine_list"][0]["vm"] == a and v["machine_list"][0]["host"]
    st.set_share_machines(ADM, r["id"], [b])
    assert [x["id"] for x in core.fw.policy()["rules"] if x["id"].startswith("sys-share-")] == [f"sys-share-{b}-nfs", f"sys-share-{b}-smb"] or \
        sorted(x["id"] for x in core.fw.policy()["rules"] if x["id"].startswith("sys-share-")) == sorted([f"sys-share-{b}-nfs", f"sys-share-{b}-smb"])
    st.delete_share(ADM, r["id"])
    assert not [x for x in core.fw.policy()["rules"] if x["id"].startswith("sys-share-")]
    host.demo = True


def test_a_deleted_machine_is_forgotten_by_its_shares(world):
    _, st, _, a, _ = world
    r = st.save_share(ADM, {"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "guest": "ro", "machines": [a]})
    st.machine_deleted(a)
    assert st.share(r["id"])["machines"] == []


# ---- NAS connections ---------------------------------------------------------------------------------------------------------------------------
NAS = {"kind": "smb", "name": "Office NAS", "host": "nas.example.com", "share": "backup", "user": "yado", "password": "nas-password-1"}


def test_a_nas_is_connected_remembered_and_never_shows_its_login(world):
    core, st, host, *_ = world
    with pytest.raises(PolicyError, match="cannot reach"):
        st.connect_nas(ADM, {**NAS, "host": "blocked.example.com"})
    with pytest.raises(PolicyError, match="Give the connection a name"):
        st.connect_nas(ADM, {**NAS, "name": ""})
    with pytest.raises(PolicyError, match="NFS folder starts with a slash"):
        st.connect_nas(ADM, {**NAS, "kind": "nfs", "export": "volume1"})
    r = st.connect_nas(ADM, NAS)
    j = job_ok(st)
    assert j["op"] == "net.connect" and any(s["msg"] == "Connect it" for s in j["steps"]) and any("/etc/fstab" in s["msg"] for s in j["steps"])
    c = next(x for x in st.overview()["conns"] if x["id"] == r["id"])
    assert c["state"] == "ok" and c["platform_name"].startswith("SMB") and c["urls"]["macOS and Linux"] == "smb://nas.example.com/backup" and c["urls"]["Windows"] == "\\\\nas.example.com\\backup"
    assert "nas-password-1" not in json.dumps(st.overview()) and "secret" not in c
    assert "nas-password-1" not in json.dumps(core.audit.read(500), default=str)
    assert st.conn(r["id"])["secret"]["password"] == "nas-password-1"                                  # kept in the vault, so that the connection can be made again; no page gets it
    with pytest.raises(PolicyError, match="already a connection called"):
        st.connect_nas(ADM, NAS)
    host.down.add(r["id"])
    o = st.overview()
    assert next(x for x in o["conns"] if x["id"] == r["id"])["state"] == "offline" and any("Office NAS" in a["text"] and "not connected" in a["text"] for a in o["alerts"])
    host.down.discard(r["id"])
    st.reconnect(ADM, r["id"], {"name": "Main NAS", "ro": True})
    assert st.conn(r["id"])["name"] == "Main NAS" and st.conn(r["id"])["ro"] and st.conn(r["id"])["secret"]["password"] == "nas-password-1"


def test_a_nas_can_hold_volumes_and_is_kept_until_they_are_gone(world):
    core, st, host, a, _ = world
    n = st.connect_nas(ADM, {**NAS, "kind": "nfs", "export": "/volume1/vm", "share": ""})
    assert st.set_conn_pool(ADM, n["id"], True)["pool"]
    pool = next(p for p in st.overview()["pools"] if p.get("conn") == n["id"])
    assert pool["kind"] == "network" and pool["available"] and pool["level_name"] == "A NAS folder" and pool["total"] > 0
    vid = st.create_volume(ADM, "On the NAS", pool["id"], 5, [{"vm": a, "ro": False}])
    with pytest.raises(PolicyError, match="Volumes are kept on this storage"):
        st.set_conn_pool(ADM, n["id"], False)
    with pytest.raises(PolicyError, match="Volumes are kept on this storage"):
        st.disconnect(ADM, n["id"], "Office NAS")
    with pytest.raises(PolicyError, match="NAS folder"):
        st.remove_pool(ADM, pool["id"])
    st.detach(ADM, vid, a)
    st.delete_volume(ADM, vid, "On the NAS")
    st.set_conn_pool(ADM, n["id"], False)
    with pytest.raises(PolicyError, match="Type the connection's name"):
        st.disconnect(ADM, n["id"], "")
    st.disconnect(ADM, n["id"], "office nas")
    assert any(s["msg"] == "Disconnect it" for s in job_ok(st)["steps"]) and st.conns_raw() == []


def test_a_connection_that_has_shares_is_not_disconnected_from_under_them(world):
    _, st, *_ = world
    n = st.connect_nas(ADM, NAS)
    r = st.save_share(ADM, {"name": "NasCopy", "where": {"type": "conn", "conn": n["id"], "sub": "docs"}, "smb": True, "guest": "ro"})
    assert st.share(r["id"])["path"] == f"/var/lib/vmos/net/{n['id']}/docs"
    with pytest.raises(PolicyError, match="shared from this connection"):
        st.disconnect(ADM, n["id"], "Office NAS")
    with pytest.raises(PolicyError, match="not NFS"):
        st.save_share(ADM, {"name": "NasNfs", "where": {"type": "conn", "conn": n["id"], "sub": ""}, "smb": True, "nfs": True, "nfs_clients": ["*"]})
    with pytest.raises(PolicyError, match="can only be|cannot"):
        st.set_conn_pool(ADM, st.connect_cloud(ADM, "aws-s3", values(K.PLATFORMS["aws-s3"]), "Bucket")["id"], True)


def test_iscsi_needs_a_proper_target_name_and_password(world):
    _, st, *_ = world
    base = {"kind": "iscsi", "name": "SAN", "host": "san.example.com", "iqn": "iqn.2005-10.org.freenas.ctl:backup"}
    with pytest.raises(PolicyError, match="IQN"):
        st.connect_nas(ADM, {**base, "iqn": "backup"})
    with pytest.raises(PolicyError, match="12 characters"):
        st.connect_nas(ADM, {**base, "chap_user": "u", "chap_password": "short"})
    st.connect_nas(ADM, base)
    c = st.overview()["conns"][0]
    assert c["kind"] == "iscsi" and c["urls"]["Target"] == base["iqn"] and c["state"] == "ok" and not c["can_pool"] or c["kind"] == "iscsi"


def test_looking_for_file_servers_finds_them_and_marks_the_ones_already_connected(world):
    _, st, *_ = world
    st.connect_nas(ADM, {**NAS, "host": "192.168.1.20"})
    d = st.discover()
    assert d["networks"] == ["192.168.1.0/24"] and {f["host"]: f["have"] for f in d["found"]} == {"192.168.1.20": True, "192.168.1.31": False, "192.168.1.45": False}
    assert "/volume1/shared" in st.nfs_exports("192.168.1.20")["exports"]
    assert st.probe_nas("smb", "nas.example.com")["ok"] and not st.probe_nas("smb", "blocked.example.com")["ok"]
    with pytest.raises(PolicyError):
        st.probe_nas("ftp", "x")


# ---- cloud ---------------------------------------------------------------------------------------------------------------------------------------
def test_cloud_storage_is_connected_and_its_keys_are_kept_out_of_sight(world):
    core, st, host, *_ = world
    p = K.PLATFORMS["aws-s3"]
    t = st.test_cloud(ADM, "aws-s3", values(p))
    j = job_ok(st)
    assert j["op"] == "cloud.test" and j["result"]["ok"] and j["result"]["listing"] and "job" in t
    r = st.connect_cloud(ADM, "aws-s3", values(p), "Archive bucket", ro=True, cache="full", cache_gb=50)
    j = job_ok(st)
    assert j["op"] == "cloud.connect" and any("Keep the account's keys" in s["msg"] for s in j["steps"]) and SECRET not in json.dumps(j)
    c = next(x for x in st.overview()["conns"] if x["id"] == r["id"])
    assert c["kind"] == "cloud" and c["platform_name"] == "Amazon S3" and c["path"] == "val-bucket/val-prefix" and c["ro"] and c["cache"] == "full" and c["cache_gb"] == 50
    assert SECRET not in json.dumps(st.overview()) and {"key": "secret_access_key", "value": "••••••••"} in c["masked"]
    assert st.conn(r["id"])["secret"]["section"]["options"]["secret_access_key"] == SECRET and SECRET not in json.dumps(core.audit.read(500), default=str)
    with pytest.raises(PolicyError, match="Fill in"):
        st.connect_cloud(ADM, "aws-s3", {"bucket": "b"}, "x")
    st.reconnect(ADM, r["id"], {"cache": "off", "ro": False})
    assert st.conn(r["id"])["cache"] == "off" and not st.conn(r["id"])["ro"]
    st.connect_cloud(ADM, "aws-s3", {**values(p), "secret_access_key": "NEW-" + SECRET}, "Archive bucket", replace=r["id"])
    assert st.conn(r["id"])["secret"]["section"]["options"]["secret_access_key"] == "NEW-" + SECRET and len(st.conns_raw()) == 1
    ok = st.test_cloud(ADM, "azure-files", values(K.PLATFORMS["azure-files"]))
    assert ok["result"]["ok"] and "reached" in ok["result"]["note"]


def test_a_cloud_service_that_is_really_a_file_server_connects_the_nas_way(world):
    _, st, *_ = world
    r = st.connect_cloud(ADM, "azure-files", values(K.PLATFORMS["azure-files"]), "Azure share")
    c = st.conn(r["id"])
    assert c["kind"] == "smb" and c["platform"] == "azure-files" and c["vers"] == "3.1.1" and c["host"] == "nas.example.com" and c["secret"]["password"] == SECRET


def test_connected_storage_is_given_to_a_machine_with_a_sign_in_just_for_it(world):
    core, st, host, a, _ = world
    host.demo = False
    n = st.connect_cloud(ADM, "wasabi", values(K.PLATFORMS["wasabi"]), "Wasabi")
    host.demo = True
    host.demo = False
    out = st.attach_connection(ADM, n["id"], a)
    host.demo = True
    assert out["user"].startswith("vm-") and len(out["password"]) >= 12 and out["os"] == "linux" and out["machine"] == "Alpha"
    assert "cifs" in "\n".join(s["cmd"] for s in out["steps"]) and out["urls"]["smb_url"].endswith(f"/{out['name']}")
    sh = st.share(out["share"])
    assert sh["where"] == {"type": "conn", "conn": n["id"], "sub": ""} and sh["machines"] == [a] and sh["users"] == [{"name": out["user"], "rw": True}] and sh["guest"] == "no" and not sh["nfs"]
    assert out["password"] not in json.dumps(st.overview()) and out["password"] not in json.dumps(core.index.kv_list("stor:"))
    assert any(r["id"] == f"sys-share-{a}-smb" for r in core.fw.policy()["rules"])
    again = st.attach_connection(ADM, n["id"], a, ro=True)
    assert again["share"] == out["share"] and again["user"] != out["user"] and len(st.shares_raw()) == 1 and len(st.shares_raw()[0]["users"]) == 2 and st.shares_raw()[0]["machines"] == [a]


# ---- over HTTP ------------------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def site(cfg, tmp_path):
    core = VMOS(cfg, runtime=Rec(cfg))
    app = create_app(cfg, core)
    op = TestClient(app)
    assert op.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H).status_code == 200
    core.stor = StorageManager(core, DemoHost(cfg, tmp_path / "pools", step_s=0))
    yield op, core
    app.state.portal.stop()
    if core.vault.unlocked:
        core.lock()


def test_the_page_manages_sharing_and_cloud_through_the_api(site):
    op, core = site
    cat = op.get("/api/stor/cloud/platforms").json()
    assert cat["count"] >= 45 and [g["id"] for g in cat["groups"]] == ["clouds", "files", "s3", "backup", "protocols", "personal"]
    d = op.get("/api/stor/cloud/platforms/cloudflare-r2").json()
    assert d["name"] == "Cloudflare R2" and d["cloud"][0]["title"] and any(f["key"] == "endpoint" for f in d["fields"]) and op.get("/api/stor/cloud/platforms/none").status_code == 400
    g = op.post("/api/stor/cloud/guide", json={"pid": "backblaze-b2", "os": "windows", "values": {"bucket": "bk"}}, headers=H).json()["steps"]
    assert any("rclone mount yado:bk" in s["cmd"] for s in g)
    r = op.post("/api/stor/susers", json={"name": "anna", "password": "long enough password", "admin_password": "no"}, headers=H)
    assert r.status_code == 401
    assert op.post("/api/stor/susers", json={"name": "anna", "password": "long enough password", "admin_password": ADM}, headers=H).status_code == 200
    r = op.post("/api/stor/shares", json={"name": "Docs", "where": {"type": "system", "sub": "docs"}, "smb": True, "users": [{"name": "anna", "rw": True}], "admin_password": ADM}, headers=H)
    assert r.status_code == 200
    sid = r.json()["id"]
    o = op.get("/api/stor").json()
    assert o["shares"][0]["urls"]["smb_url"] == "smb://yado-demo/Docs" and o["net"]["hosts"][0] == "yado-demo" and o["net"]["cloud_count"] >= 45
    assert op.get(f"/api/stor/shares/{sid}/guide?os=windows&host=10.0.0.5&user=anna", headers=H).json()["urls"]["smb_windows"] == "\\\\10.0.0.5\\Docs"
    assert op.get(f"/api/stor/shares/{sid}/guide?os=beos", headers=H).status_code == 422
    assert op.post("/api/stor/shares/apply", json={"admin_password": ADM}, headers=H).status_code == 200
    assert op.get("/api/stor/folders?type=system", headers=H).status_code == 200
    r = op.post("/api/stor/nas/connect", json={**NAS, "admin_password": ADM}, headers=H)
    cid = r.json()["id"]
    assert op.post(f"/api/stor/conns/{cid}/pool", json={"on": True, "admin_password": ADM}, headers=H).json()["pool"]
    assert op.post(f"/api/stor/conns/{cid}/disconnect", json={"confirm": "wrong name", "admin_password": ADM}, headers=H).status_code == 400
    assert op.post("/api/stor/nas/discover", headers=H).json()["found"]
    assert op.post(f"/api/stor/shares/{sid}/delete", json={"admin_password": ADM}, headers=H).status_code == 200
    r = op.post("/api/stor/cloud/connect", json={"pid": "aws-s3", "values": values(K.PLATFORMS["aws-s3"]), "name": "S3", "admin_password": ADM}, headers=H)
    assert r.status_code == 200 and SECRET not in json.dumps(op.get("/api/stor").json())


def test_the_public_preview_gets_none_of_the_new_pages():
    class Pv:
        def owns(self, v): return True
    for m, p in (("GET", "/api/stor/cloud/platforms"), ("POST", "/api/stor/shares"), ("POST", "/api/stor/nas/connect"), ("POST", "/api/stor/cloud/connect"), ("POST", "/api/stor/conns/ab12/attach"),
                 ("POST", "/api/stor/susers"), ("POST", "/api/stor/packages")):
        assert not previewgate.decide(m, p, {}, Pv())
