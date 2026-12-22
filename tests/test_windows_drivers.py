"""Windows drivers by default, and the question "does this machine need internet access?".

A new Windows machine gets the Windows drivers disc (virtio-win) as one more CD drive, and its setup disc copies the drivers into Windows while Windows sets up. The disc is fetched once
by the server and checked before it is kept. The display can be switched to one that lets Windows change its screen size, and a machine can be made with no network at all.
What is NOT tried here: a real Windows reading the answer file and installing the drivers, and a real download from Red Hat's server. Those need a real Windows disc and the internet."""
import hashlib
import io
import re
import xml.etree.ElementTree as ET

import pycdlib
import pytest

from test_console_api import site            # noqa: F401,F811  (fixture)
from test_windows_vm import make_iso
from vmos import drivers, unattend
from vmos.core import VMOSError
from vmos.runtime import Runtime, build_cmd

REAL_START = drivers.Drivers.start                      # the shared fixture replaces it with a do-nothing for every test; the download tests want the real one


def drivers_iso(path, folders=("NetKVM", "viogpudo", "viostor", "Balloon"), joliet=True):
    """`joliet=False` builds a disc with Rock Ridge only -- not every virtio-win release Red Hat publishes carries a Joliet volume descriptor, so this is what the
    installer-disc builder (driverdisc.py) has to cope with too."""
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3 if joliet else None, rock_ridge="1.09", vol_ident="virtio-win")
    jp = (lambda p: {"joliet_path": p}) if joliet else (lambda p: {})
    for f in folders:
        iso.add_directory("/" + f.upper(), rr_name=f, **jp("/" + f))
    data = b"guest tools" * 120000                                 # over a megabyte: a smaller file is never taken for the real disc
    iso.add_fp(io.BytesIO(data), len(data), "/GUEST.EXE;1", rr_name="virtio-win-guest-tools.exe", **jp("/virtio-win-guest-tools.exe"))
    iso.write(str(path))
    iso.close()
    return path


class Reply:
    def __init__(self, data):
        self.data, self.headers = io.BytesIO(data), {"Content-Length": str(len(data))}

    def read(self, n=-1):
        return self.data.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fetch(cfg, monkeypatch, data):
    d = drivers.Drivers(cfg)
    monkeypatch.setattr(drivers, "open_url", lambda url, timeout=30: Reply(data))
    d.start = lambda: REAL_START(d)
    d.start()
    for t in __import__("threading").enumerate():
        if t.name == "drivers-download":
            t.join(20)
    return d


# ---- the disc -----------------------------------------------------------------------------------------------------------------------------------------------
def test_the_drivers_disc_is_recognised_and_other_files_are_not(tmp_path):
    ok = drivers_iso(tmp_path / "virtio-win.iso")
    assert drivers.looks_like_drivers_disc(ok) == ""
    assert "viogpudo" in drivers.looks_like_drivers_disc(drivers_iso(tmp_path / "old.iso", ("NetKVM", "viostor")))              # missing the display driver folder
    junk = tmp_path / "junk.iso"
    junk.write_bytes(b"not a disc" * 5000)
    assert "not the Windows drivers disc" in drivers.looks_like_drivers_disc(junk)
    raw = tmp_path / "raw.iso"                                                      # a disc pycdlib cannot list, but whose directory holds the names: still accepted
    raw.write_bytes(b"\0" * 40000 + "NetKVM".encode("utf-16-be") + b"\0" * 100 + b"VIOGPUDO" + b"\0" * 100)
    assert drivers.looks_like_drivers_disc(raw) == ""


def test_the_download_is_checked_before_it_is_kept(cfg, tmp_path, monkeypatch):
    good = drivers_iso(tmp_path / "g.iso").read_bytes()
    d = fetch(cfg, monkeypatch, good)
    st = d.status()
    assert st["state"] == "ready" and d.ready() and d.path.read_bytes() == good and st["sha256"] == hashlib.sha256(good).hexdigest()
    assert d.path.parent == cfg.images_dir / "drivers"                                          # not in the image library's own folder, so it is not offered as an installer
    d2 = fetch(cfg.__class__(**{**cfg.__dict__, "images_dir": tmp_path / "other"}), monkeypatch, b"<html>blocked</html>" * 70000)
    assert d2.status()["state"] == "error" and "not the Windows drivers disc" in d2.status()["error"] and not d2.ready()
    assert not list((tmp_path / "other" / "drivers").glob("*"))                                 # nothing half-written is left


def test_a_failed_connection_is_reported_and_can_be_tried_again(cfg, monkeypatch):
    d = drivers.Drivers(cfg)

    def boom(url, timeout=30):
        raise drivers.NetError("Could not reach fedorapeople.org: no route")
    monkeypatch.setattr(drivers, "open_url", boom)
    d.start = lambda: REAL_START(d)
    d.start()
    for t in __import__("threading").enumerate():
        if t.name == "drivers-download":
            t.join(20)
    assert d.status()["state"] == "error" and "no route" in d.status()["error"]
    assert d.job["state"] == "error"
    d.start()                                                                      # an error never blocks another try
    for t in __import__("threading").enumerate():
        if t.name == "drivers-download":
            t.join(20)


# ---- what Windows is given ------------------------------------------------------------------------------------------------------------------------------------
def test_the_answer_file_adds_the_drivers_in_the_specialize_step_and_stays_valid_xml():
    xml = unattend.answer_file()
    root = ET.fromstring(xml)
    ns = {"u": "urn:schemas-microsoft-com:unattend"}
    passes = {s.get("pass"): s for s in root.findall("u:settings", ns)}
    assert list(passes) == ["windowsPE", "specialize"]
    comp = passes["specialize"].find("u:component", ns)
    assert comp.get("name") == "Microsoft-Windows-Deployment"
    path = comp.find("u:RunSynchronous/u:RunSynchronousCommand/u:Path", ns).text
    assert len(path) <= 259 and not re.search(r"[%&<>]", path) and "vmos-drivers.ps1" in path and path.endswith("exit 0\"")        # the limits Setup puts on a command
    assert len(passes["windowsPE"].findall(".//u:RunSynchronousCommand", ns)) == 4                  # the four hardware checks are still switched off
    plain = ET.fromstring(unattend.answer_file(False))
    assert [s.get("pass") for s in plain.findall("u:settings", ns)] == ["windowsPE"]


def test_the_setup_disc_carries_the_script_and_only_plain_ascii():
    iso = pycdlib.PyCdlib()
    iso.open_fp(io.BytesIO(unattend.build_iso()))
    out = io.BytesIO()
    iso.get_file_from_iso_fp(out, joliet_path="/vmos-drivers.ps1")
    iso.close()
    ps = out.getvalue()
    ps.decode("ascii")                                                              # Windows PowerShell would read anything else as the local code page
    text = ps.decode()
    assert "\r\n" in text and "pnputil.exe /add-driver" in text and "/install" in text
    for name in ("NetKVM", "viogpudo", "viostor", "Balloon"):
        assert name in text
    for folder in ("w11", "w10", "2k25", "2k22"):                                   # the folders of the virtio-win disc that Windows 11, 10 and Server 2022 / 2025 use
        assert f"'{folder}'" in text
    assert "exit 0" in text and "catch" in text                                     # whatever goes wrong, setup carries on
    assert "vgpusrv.exe" in text and "'-i'" not in text and "vgpusrv.exe') -i" in text      # the small service that makes the screen follow the window is installed too
    assert "HWCursor" in text and "{4d36e968-e325-11ce-bfc1-08002be10318}" in text and "-Value 1 -Type DWord" in text      # the display driver's hardware cursor is turned on, so the screen viewer draws the pointer itself
    assert not any("HWCursor" in line and "-Value 0" in line for line in text.splitlines())      # never turned back off (a different registry value, viostor's own boot-start flag, is legitimately set to 0 further down)
    assert text.index("HWCursor") < text.index("vgpusrv.exe")                        # after the drivers are added (that is what writes the setting), before the screen size service
    assert "param([switch]$Show)" in text and "-Verb RunAs" in text                  # run by hand it asks for administrator rights itself, and waits so the result can be read
    assert not re.search(r"https?:|invoke-webrequest|downloadfile|curl|wget", text, re.I)    # nothing is fetched from the internet by a script that runs as the system
    iso = pycdlib.PyCdlib()
    iso.open_fp(io.BytesIO(unattend.build_iso(False)))
    assert [c.file_identifier() for c in iso.list_children(iso_path="/") if c.file_identifier() not in (b".", b"..", b"\x00", b"\x01")] == [b"AUTOUNAT.XML;1"]
    iso.close()


def test_the_script_ejects_the_disc_and_restarts_only_when_run_from_the_card_not_during_setup():
    text = unattend.DRIVERS_SCRIPT
    assert "param([switch]$Show)" in text
    show_block = text[text.index("if ($Show) {", text.index("pnputil.exe /add-driver")):]           # the anti-BSOD + eject/reboot additions live after the driver-staging loop
    for svc in ("viostor", "vioscsi"):
        assert f"'{svc}'" in show_block
    assert "Start' -Value 0 -Type DWord" in show_block                                  # best-effort: let the boot-critical storage drivers load at boot
    assert "InvokeVerb('Eject')" in show_block and "shutdown.exe" in show_block and "/r" in show_block and "/t 15" in show_block
    assert text.index("InvokeVerb('Eject')") > text.index("Start' -Value 0 -Type DWord")            # eject comes after the drivers are staged, not before
    assert text.index("shutdown.exe") > text.index("InvokeVerb('Eject')")                           # and the restart is the very last thing, after the eject
    # every bit of this is wrapped so it never fires during unattended Windows Setup, which never passes -Show
    for marker in ("Start' -Value 0 -Type DWord", "InvokeVerb('Eject')", "shutdown.exe"):
        before = text[:text.index(marker)]
        assert before.count("if ($Show) {") > before.count("}", before.rindex("if ($Show) {"))      # still inside an open "if ($Show)" block


def test_the_script_text_is_balanced_so_a_slip_cannot_stop_windows_from_reading_it():
    """PowerShell is not available here, so this only counts brackets and quotes. It cannot tell whether Windows runs the script; it can tell that nothing was left open."""
    text = unattend.DRIVERS_SCRIPT
    depth = {"(": 0, "{": 0, "[": 0}
    closes = {")": "(", "}": "{", "]": "["}
    for line in text.splitlines():
        if line.strip().startswith("#"):
            continue
        quoted = False
        for ch in line:
            if ch == "'":
                quoted = not quoted
            elif not quoted and ch in depth:
                depth[ch] += 1
            elif not quoted and ch in closes:
                depth[closes[ch]] -= 1
                assert depth[closes[ch]] >= 0, line
        assert not quoted, line
    assert depth == {"(": 0, "{": 0, "[": 0}


def test_a_server_that_redirects_to_plain_http_is_asked_again_over_https():
    from vmos import catalog
    assert catalog.upgrade_https("http://fedorapeople.org/groups/x/virtio-win.iso?a=1") == "https://fedorapeople.org/groups/x/virtio-win.iso?a=1"
    assert catalog.upgrade_https("http://mirror.example:80/x.iso") == "https://mirror.example/x.iso"
    assert catalog.upgrade_https("https://already.example/x.iso") == "https://already.example/x.iso"
    assert catalog.upgrade_https("ftp://x.example/a") == "ftp://x.example/a"                     # anything else is left for check_url to refuse
    with pytest.raises(catalog.NetError, match=r"link was ftp://x.example/a"):
        catalog.check_url("ftp://x.example/a")
    with pytest.raises(catalog.NetError, match="Only https"):
        catalog.check_url("http://user:secret@x.example/a?token=1")
    try:
        catalog.check_url("http://user:secret@x.example/a?token=1")
    except catalog.NetError as e:
        assert "secret" not in str(e) and "token" not in str(e)                                  # the message never repeats a password or a query


def test_the_next_address_is_tried_when_one_fails_and_the_reasons_are_kept(cfg, tmp_path, monkeypatch):
    good = drivers_iso(tmp_path / "g.iso").read_bytes()
    asked = []

    def open_url(url, timeout=30):
        asked.append(url)
        if url == drivers.URLS[0]:
            raise drivers.NetError("fedorapeople.org answered \u201c404 Not Found\u201d.")
        if url == drivers.URLS[1]:
            raise drivers.NetError("Only https:// links are allowed (the link was http://example.org/virtio-win.iso).")
        return Reply(good)
    d = drivers.Drivers(cfg)
    monkeypatch.setattr(drivers, "open_url", open_url)
    d.start = lambda: REAL_START(d)
    d.start()
    for t in __import__("threading").enumerate():
        if t.name == "drivers-download":
            t.join(20)
    st = d.status()
    assert st["state"] == "ready" and asked == list(drivers.URLS) and st["source"] == drivers.URLS[2] and d.path.read_bytes() == good
    assert st["folder"] == str(cfg.images_dir / "drivers")
    # when every address fails, all the reasons are shown (so the real one is never hidden behind the last)
    d2 = drivers.Drivers(cfg.__class__(**{**cfg.__dict__, "images_dir": tmp_path / "none"}))
    monkeypatch.setattr(drivers, "open_url", lambda url, timeout=30: (_ for _ in ()).throw(drivers.NetError("404 for " + url[-12:] if "archive" in url else "Only https:// links are allowed (the link was http://x/).")))
    d2.start = lambda: REAL_START(d2)
    d2.start()
    for t in __import__("threading").enumerate():
        if t.name == "drivers-download":
            t.join(20)
    err = d2.status()["error"]
    assert d2.status()["state"] == "error" and "404" in err and "Only https:// links are allowed" in err and err.count("Only https") == 1


def test_the_drivers_disc_and_the_display_reach_qemu(cfg):
    vm = {"id": "v1", "mem": 4096, "cpus": 2, "profile": "compat", "has_cdrom": 1, "unattend": True, "uefi": True}
    plain = " ".join(build_cmd(cfg, vm, "/s", "/q", 0, "/r"))
    assert "cd2" not in plain and "-device VGA " in plain + " " and "virtio-vga" not in plain
    full = build_cmd(cfg, {**vm, "drivers": "/data/drivers/virtio-win.iso", "display": "virtio"}, "/s", "/q", 0, "/r")
    j = " ".join(full)
    assert "driver=file,node-name=cd2,filename=/data/drivers/virtio-win.iso,read-only=on" in j and "ide-cd,drive=cd2,bus=ide.3" in j
    assert "virtio-vga" in full and "VGA" not in full                               # the standard VGA card is replaced, not added
    ports = re.findall(r"bus=ide\.(\d)", j)
    assert len(ports) == len(set(ports))                                           # every drive has a SATA port of its own
    after = " ".join(build_cmd(cfg, {**vm, "has_cdrom": 0, "unattend": False, "drivers": "/d.iso"}, "/s", "/q", 0, "/r"))
    assert "bus=ide.3" in after                                                    # the same port once the installer is gone


def test_a_compat_machines_own_disk_can_be_switched_to_virtio_independently_of_its_nic(cfg):
    vm = {"id": "v1", "mem": 4096, "cpus": 2, "profile": "compat", "has_cdrom": 1, "unattend": True, "uefi": True}
    plain = " ".join(build_cmd(cfg, vm, "/s", "/q", 0, "/r"))
    assert "virtio-blk-pci,drive=d0" not in plain and "ide-hd,drive=d0,bus=ide.0" in plain and "e1000e" in plain
    switched = " ".join(build_cmd(cfg, {**vm, "disk": "virtio"}, "/s", "/q", 0, "/r"))
    assert "virtio-blk-pci,drive=d0,bootindex=1" in switched and "ide-hd,drive=d0" not in switched
    assert "e1000e" in switched and "virtio-net-pci" not in switched                # the NIC is untouched
    assert "ide-cd,drive=cd0,bus=ide.0" in switched                                  # the disk left SATA, so the install disc takes the port it freed
    assert build_cmd(cfg, {**vm, "disk": "std"}, "/s", "/q", 0, "/r") == build_cmd(cfg, vm, "/s", "/q", 0, "/r")  # "std" behaves exactly like no override


def test_a_volume_follows_the_disk_once_the_drivers_disc_is_attached_even_on_compat(cfg):
    vm = {"id": "v1", "mem": 4096, "cpus": 2, "profile": "compat", "volumes": [{"export": "vol-x", "serial": "YADO-x"}]}
    plain = " ".join(build_cmd(cfg, vm, "/s", "/q", 0, "/r"))
    assert "ide-hd,drive=v0,bus=ahci1.0" in plain and "virtio-blk-pci,drive=v0" not in plain          # untouched: no drivers disc, no override
    with_drivers = " ".join(build_cmd(cfg, {**vm, "drivers": "/data/drivers/virtio-win.iso"}, "/s", "/q", 0, "/r"))
    assert "virtio-blk-pci,drive=v0,serial=YADO-x" in with_drivers and "ahci1" not in with_drivers    # a disposable virtio volume is now possible, main disk still SATA
    assert "ide-hd,drive=d0,bus=ide.0" in with_drivers                                                # the main disk itself did not move
    with_override = " ".join(build_cmd(cfg, {**vm, "disk": "virtio"}, "/s", "/q", 0, "/r"))
    assert "virtio-blk-pci,drive=v0,serial=YADO-x" in with_override                                   # also virtio once the main disk itself is switched


def test_an_offline_machine_gets_no_network_and_no_zone_port(cfg, monkeypatch):
    seen = {}
    r = Runtime(cfg)
    cfg.net_mode = "tap"
    monkeypatch.setattr(Runtime, "_launch", lambda self, vm, sock, ram, key, vnc, rvm, net, netdev=None, export_prefix="": seen.update(net=net) or {"vnc": "x"})
    r.start({"id": "v1", "profile": "compat", "mem": 1024, "cpus": 1, "offline": True}, "/s")
    assert seen["net"] == "none"
    cmd = build_cmd(cfg, {"id": "v1", "profile": "compat", "mem": 1024, "cpus": 1}, "/s", "/q", 0, "/r", net="none")
    assert "user,id=n0,restrict=on" in " ".join(cmd)


# ---- the machine ---------------------------------------------------------------------------------------------------------------------------------------------
def test_a_new_windows_machine_is_given_the_drivers_disc_and_a_linux_machine_is_not(site, tmp_path):                       # noqa: F811
    app, op, core, g = site
    w = core.create_vm("Windows 11", 64, 4096, 2, str(make_iso(tmp_path / "Win11.iso")), "compat")
    assert w["drivers"] and core.index.kv_get(f"drivers:{w['id']}")
    other = core.create_vm("Mint", 20, 2048, 1, str(make_iso(tmp_path / "l.iso", "Linux Mint", wim=False, bootmgr=False)), "virtio")
    assert "drivers" not in other and not core.index.kv_get(f"drivers:{other['id']}")
    listed = {v["id"]: v for v in op.get("/api/vms").json()["vms"]}
    assert listed[w["id"]]["drivers"] is True and listed[w["id"]]["display"] == "std" and listed[w["id"]]["offline"] is False
    assert listed[other["id"]]["drivers"] is False


def test_the_internet_question_is_kept_and_can_be_changed_later(site, tmp_path):                                      # noqa: F811
    app, op, core, g = site
    iso = str(make_iso(tmp_path / "l.iso", "Linux Mint", wim=False, bootmgr=False))
    vm = core.create_vm("Offline", 20, 1024, 1, iso, "virtio", internet=False)
    assert core.index.kv_get(f"offline:{vm['id']}")
    assert {v["id"]: v for v in op.get("/api/vms").json()["vms"]}[vm["id"]]["offline"] is True
    r = op.patch(f"/api/vms/{vm['id']}", json={"internet": True}, headers={"X-VMOS": "1"})
    assert r.status_code == 200 and not core.index.kv_get(f"offline:{vm['id']}")
    online = core.create_vm("Online", 20, 1024, 1, iso, "virtio")
    assert not core.index.kv_get(f"offline:{online['id']}")


def test_settings_can_attach_the_drivers_and_switch_the_display(site, tmp_path):                                      # noqa: F811
    app, op, core, g = site
    vm = core.create_vm("Old Windows", 64, 4096, 2, None, "compat")
    core.update_vm(vm["id"], drivers=True, display="virtio")
    assert core.index.kv_get(f"drivers:{vm['id']}") and core.index.kv_get(f"display:{vm['id']}") == "virtio"
    core.update_vm(vm["id"], drivers=False, display="std")
    assert not core.index.kv_get(f"drivers:{vm['id']}") and not core.index.kv_get(f"display:{vm['id']}")
    with pytest.raises(VMOSError):
        core.update_vm(vm["id"], display="vga")
    core.index.set_state(vm["id"], "suspended")                                    # frozen: its hardware must not change under it
    with pytest.raises(VMOSError, match="suspended"):
        core.update_vm(vm["id"], display="virtio")
    core.update_vm(vm["id"], name="Still renamed")


def test_settings_can_switch_a_compat_machines_disk_to_virtio_on_its_own(site, tmp_path):                             # noqa: F811
    app, op, core, g = site
    vm = core.create_vm("Old Windows", 64, 4096, 2, None, "compat")
    assert core.index.kv_get(f"disk:{vm['id']}") is None
    extra, _ = core._machine_extras(vm["id"], False)
    assert "disk" not in extra
    core.update_vm(vm["id"], disk="virtio")
    assert core.index.kv_get(f"disk:{vm['id']}") == "virtio"
    extra, _ = core._machine_extras(vm["id"], False)
    assert extra["disk"] == "virtio"
    listed = {v["id"]: v for v in op.get("/api/vms").json()["vms"]}
    assert listed[vm["id"]]["disk"] == "virtio"
    core.update_vm(vm["id"], disk="std")
    assert not core.index.kv_get(f"disk:{vm['id']}")
    with pytest.raises(VMOSError):
        core.update_vm(vm["id"], disk="sata")
    core.index.set_state(vm["id"], "suspended")                                    # frozen: its hardware must not change under it
    with pytest.raises(VMOSError, match="suspended"):
        core.update_vm(vm["id"], disk="virtio")
    r = op.patch(f"/api/vms/{vm['id']}", json={"disk": "virtio"}, headers={"X-VMOS": "1"})
    assert r.status_code != 200                                                    # still suspended: the API rejects it the same way


def test_a_windows_machine_waits_for_the_drivers_disc_but_never_for_one_that_cannot_come(site, tmp_path):             # noqa: F811
    import threading
    app, op, core, g = site
    vm = core.create_vm("Windows 11", 64, 4096, 2, str(make_iso(tmp_path / "Win11.iso")), "compat")
    with pytest.raises(VMOSError, match="still fetching the Windows drivers"):
        core._machine_extras(vm["id"], False)                                     # not here yet: starting now would install Windows without them
    core.drivers.job.update(state="error", error="no route")
    extra, note = core._machine_extras(vm["id"], False)
    assert "drivers" not in extra and "no route" in note                          # it started without them, and said so
    core.drivers.start = lambda: core.drivers.job.update(state="downloading")      # a real download would flip the state to downloading and keep the machine waiting again
    extra, note = core._machine_extras(vm["id"], False)                           # so asking again must not start one after a failure
    assert "drivers" not in extra and core.drivers.job["state"] == "error"
    core.drivers.__dict__.pop("start")
    with pytest.raises(VMOSError, match="frozen with the Drivers Disk"):
        core._machine_extras(vm["id"], True)                                      # a frozen machine needs exactly the hardware it was frozen with
    core.drivers.dir.mkdir(parents=True, exist_ok=True)
    drivers_iso(core.drivers.path)
    with pytest.raises(VMOSError, match="still putting together the Drivers Disk"):
        core._machine_extras(vm["id"], False)                                     # the raw disc just appeared: the combined, self-installing one is built from it first
    for t in threading.enumerate():                                               # let the background build finish, the way a real download's completion would trigger and finish it
        if t.name == "drivers-install-build":
            t.join(20)
    assert core.drivers.installer_ready()
    extra, note = core._machine_extras(vm["id"], False)
    assert extra["drivers"] == str(core.drivers.installer_path) and not note
    core.update_vm(vm["id"], display="virtio", internet=False)
    extra, _ = core._machine_extras(vm["id"], False)
    assert extra["display"] == "virtio" and extra["offline"] is True


def test_deleting_a_machine_forgets_its_settings(site, tmp_path):                                                    # noqa: F811
    app, op, core, g = site
    vm = core.create_vm("Windows 11", 64, 4096, 2, str(make_iso(tmp_path / "Win11.iso")), "compat", internet=False)
    core.update_vm(vm["id"], display="virtio", disk="virtio")
    core._purge_vm(vm["id"])
    assert not [k for k in core.index.kv_list("") if vm["id"] in k and k.split(":")[0] in ("drivers", "display", "disk", "offline")]


def test_the_drivers_status_api(site):                                                                                 # noqa: F811
    app, op, core, g = site
    st = op.get("/api/drivers").json()
    assert st["state"] == "idle" and st["source"].startswith("https://fedorapeople.org/")
    assert st["installer"]["state"] == "idle"                                      # nothing to build yet: the raw download hasn't even started
    assert op.post("/api/drivers/download", json={}, headers={"X-VMOS": "1"}).status_code == 200


def test_the_installer_disc_is_built_from_the_raw_download_and_reused(cfg, tmp_path):
    d = drivers.Drivers(cfg)
    assert d.installer_status()["state"] == "idle" and not d.installer_ready()
    assert d.start_installer_build() == {"state": "idle", "error": ""}             # nothing to build from yet: a no-op, not an error
    d.dir.mkdir(parents=True, exist_ok=True)
    drivers_iso(d.path)
    d.start_installer_build()
    assert d.installer_status()["state"] == "building"
    for t in __import__("threading").enumerate():
        if t.name == "drivers-install-build":
            t.join(20)
    assert d.installer_ready() and d.installer_status()["state"] == "ready"
    iso = pycdlib.PyCdlib()
    iso.open(str(d.installer_path))
    names = sorted(n for _, dirs, files in iso.walk(joliet_path="/") for n in (*dirs, *files))
    iso.close()
    assert {"Install.bat", "vmos-drivers.ps1", "autorun.inf", "NetKVM", "viogpudo", "viostor", "Balloon"} <= set(names)
    again = d.installer_path.stat().st_mtime
    assert d.start_installer_build()["state"] == "done"                            # already built: does not rebuild (installer_status(), not this, is what turns "done" into "ready")
    assert d.installer_path.stat().st_mtime == again
    d.remove()
    assert not d.installer_path.exists() and d.installer_status()["state"] == "idle"


def test_the_installer_disc_still_builds_from_a_raw_disc_with_no_joliet(cfg):                 # not every virtio-win release Red Hat publishes has one -- reading it
    d = drivers.Drivers(cfg)                                                                  # unconditionally by Joliet names used to fail the whole build outright
    d.dir.mkdir(parents=True, exist_ok=True)
    drivers_iso(d.path, joliet=False)
    d.start_installer_build()
    for t in __import__("threading").enumerate():
        if t.name == "drivers-install-build":
            t.join(20)
    assert d.installer_status() == {"state": "ready", "error": "", "size": d.installer_path.stat().st_size}            # not "error" with a Joliet complaint
    iso = pycdlib.PyCdlib()
    iso.open(str(d.installer_path))
    names = sorted(n for _, dirs, files in iso.walk(joliet_path="/") for n in (*dirs, *files))             # the built disc is always Joliet, whatever the source was
    iso.close()
    assert {"Install.bat", "vmos-drivers.ps1", "autorun.inf", "NetKVM", "viogpudo", "viostor", "Balloon"} <= set(names)


def test_the_installer_disc_still_builds_when_a_folder_name_has_a_dot_in_it(cfg):          # the real disc names Windows 8.1's driver folder "w8.1", and a
    d = drivers.Drivers(cfg)                                                               # bare directory identifier cannot carry a dot in ISO9660
    d.dir.mkdir(parents=True, exist_ok=True)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, rock_ridge="1.09", vol_ident="virtio-win")                # no Joliet: the same real-world case the previous test covers
    iso.add_directory("/VIOSTOR", rr_name="viostor")
    iso.add_directory("/VIOSTOR/W8_1", rr_name="w8.1")
    data = b"driver content" * 120000                                      # over a megabyte: ready() never takes a smaller file for the real disc
    iso.add_fp(io.BytesIO(data), len(data), "/VIOSTOR/W8_1/VIOSTOR.INF;1", rr_name="viostor.inf")
    iso.write(str(d.path))
    iso.close()
    d.start_installer_build()
    for t in __import__("threading").enumerate():
        if t.name == "drivers-install-build":
            t.join(20)
    assert d.installer_status() == {"state": "ready", "error": "", "size": d.installer_path.stat().st_size}            # not "error" over the dot
    iso = pycdlib.PyCdlib()
    iso.open(str(d.installer_path))
    names = sorted(n for _, dirs, files in iso.walk(joliet_path="/") for n in (*dirs, *files))
    iso.close()
    assert {"viostor", "w8.1", "viostor.inf"} <= set(names)


def test_building_the_installer_disc_first_raises_its_own_open_file_limit(monkeypatch):        # _pack keeps every driver file open until the whole disc is
    from vmos import driverdisc                                                                 # written at the end, and the real disc holds well over a
    calls = []                                                                                  # thousand of them -- a bare 1024 limit runs out partway through
    monkeypatch.setattr(driverdisc.resource, "getrlimit", lambda which: (1024, 65536))
    monkeypatch.setattr(driverdisc.resource, "setrlimit", lambda which, limits: calls.append(limits))
    driverdisc._room_for_many_open_files()
    assert calls == [(65536, 65536)]


def test_building_the_installer_disc_leaves_an_already_generous_limit_alone(monkeypatch):
    from vmos import driverdisc
    monkeypatch.setattr(driverdisc.resource, "getrlimit", lambda which: (65536, 65536))
    monkeypatch.setattr(driverdisc.resource, "setrlimit", lambda *a: pytest.fail("should not have needed to raise it"))
    driverdisc._room_for_many_open_files()          # no exception raised means setrlimit was correctly never called
