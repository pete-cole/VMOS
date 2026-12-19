import json, os, shutil, sys
from pathlib import Path
from vmos.runtime import Runtime, build_cmd
from vmos.crypto import stream_decrypt


def test_freeze_thaw_roundtrip_encrypts_ram(cfg, tmp_path, monkeypatch):
    ram = os.urandom(3_500_000)                                   # spans several 1 MiB encrypted chunks
    (tmp_path / "ram.bin").write_bytes(ram)
    monkeypatch.setenv("FAKE_RAM", str(tmp_path / "ram.bin"))
    monkeypatch.setenv("FAKE_RECEIVED", str(tmp_path / "received.bin"))
    monkeypatch.setenv("FAKE_ARGS", str(tmp_path / "args.json"))
    cfg.qemu_bin = str(Path(__file__).with_name("fake_qemu.py"))
    cfg.run_dir.mkdir(parents=True); cfg.ram_dir.mkdir(parents=True)
    vm, key, out = {"id": "vmx", "mem": 512, "cpus": 1, "has_cdrom": 1}, b"K" * 32, tmp_path / "ram.state.enc"

    rt = Runtime(cfg)
    info = rt.start(vm, "/run/vmos/nbd.sock")
    assert rt.active == "vmx" and len(info["vnc_password"]) >= 8 and not info["resumed"]
    args = json.loads((tmp_path / "args.json").read_text())
    assert "-incoming" not in args and any("export=cdrom,read-only=on" in x for x in args)
    assert not any("vmosagent" in x or "virtserialport" in x or "virtfs" in x or "9p" in x for x in args)          # nothing connects the machine to the host but its screen, disk and network
    rt.freeze(out, key)
    assert rt.active is None and not (cfg.ram_dir / "vmx").exists()          # RAM staging purged
    blob = out.read_bytes()
    assert blob.startswith(b"VMOSRAM1") and ram[:64] not in blob              # ciphertext only
    import io; f = io.BytesIO(blob); f.read(8)
    assert b"".join(stream_decrypt(key, f.read)) == ram

    rt2 = Runtime(cfg)
    info = rt2.start(vm, "/run/vmos/nbd.sock", ram_state=out, key=key)
    assert info["resumed"] and (tmp_path / "received.bin").read_bytes() == ram  # thaw feeds QEMU the exact bytes
    assert "-incoming" in json.loads((tmp_path / "args.json").read_text())
    rt2.stop(); assert rt2.active is None


def test_tampered_ram_image_is_rejected(cfg, tmp_path, monkeypatch):
    import io, pytest
    key = b"K" * 32
    from vmos.crypto import StreamEnc
    e = StreamEnc(key); good = b"VMOSRAM1" + e.seal(b"a" * 100) + e.seal(b"", final=True)
    bad = bytearray(good); bad[40] ^= 1
    f = io.BytesIO(bytes(bad)); f.read(8)
    with pytest.raises(ValueError): list(stream_decrypt(key, f.read))


def test_command_line_has_no_secrets_and_isolates_net(cfg):
    cfg.net_mode = "none"
    c = build_cmd(cfg, {"id": "a", "mem": 1024, "cpus": 2, "has_cdrom": 0}, "/s", "/q", 0, "/ram/a")
    assert "user,id=n0,restrict=on" in c and any(x.startswith("virtio-net-pci") for x in c) and all(x.split("password=")[-1].split(",")[0] == "on" for x in c if "password=" in x)  # VNC password goes via QMP, never argv
    assert "127.0.0.1:0,password=on,lossy=on" in c                  # the screen is sent lossy while it is moving (windows being dragged) and sharp again once it stops
    cfg.net_mode = "tap"
    assert any(x.startswith("tap,") and "script=no" in x for x in build_cmd(cfg, {"id": "a", "mem": 1, "cpus": 1}, "/s", "/q", 0, "/r"))
