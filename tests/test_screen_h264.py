"""Screen stream: the optional Open H.264 VNC encoding.

The encoder itself is a build-time feature of QEMU (out-of-tree at the time of writing), so these
tests exercise the Yado One side only: the capability probe, and that build_cmd adds the h264 option
ONLY when it is switched on AND the qemu binary actually advertises it - never otherwise, so a stock
qemu is untouched and no machine can be stopped from starting.
"""
import shutil

from vmos import runtime
from vmos.runtime import build_cmd, vnc_extra, vnc_h264_opts, _parse_vnc_help


def test_parse_vnc_help_stock_has_no_h264():
    # what a stock qemu's `-vnc help` looks like: lossy, but nothing about h264
    assert _parse_vnc_help("  password=<bool>\n  lossy=<bool (on/off)>\n") == set()


def test_parse_vnc_help_patched_build():
    txt = "  lossy=<bool>\n  h264=<string>\n  h264-encoders=<string>\n"
    assert _parse_vnc_help(txt) == {"h264", "h264-encoders"}


def test_off_by_default(cfg):
    assert vnc_extra(cfg) == ""


def test_wanted_but_qemu_cannot_do_it_stays_on_standard_path(cfg, monkeypatch):
    cfg.vnc_h264 = True
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset())   # stock qemu
    assert vnc_extra(cfg) == ""


def test_wanted_and_supported(cfg, monkeypatch):
    cfg.vnc_h264 = True
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset({"h264"}))
    assert vnc_extra(cfg) == ",h264=on"


def test_encoder_list_added_when_supported(cfg, monkeypatch):
    cfg.vnc_h264 = True
    cfg.vnc_h264_encoders = "vah264enc"
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset({"h264", "h264-encoders"}))
    assert vnc_extra(cfg) == ",h264=on,h264-encoders=vah264enc"


def test_encoder_list_ignored_when_build_lacks_that_option(cfg, monkeypatch):
    cfg.vnc_h264 = True
    cfg.vnc_h264_encoders = "vah264enc"
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset({"h264"}))
    assert vnc_extra(cfg) == ",h264=on"


def test_env_flag_also_enables(cfg, monkeypatch):
    monkeypatch.setenv("VMOS_VNC_H264", "1")
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset({"h264"}))
    assert vnc_extra(cfg) == ",h264=on"


def test_build_cmd_unchanged_by_default(cfg):
    c = build_cmd(cfg, {"id": "a", "mem": 512, "cpus": 1, "has_cdrom": 0}, "/s", "/q", 0, "/r")
    assert "127.0.0.1:0,password=on,lossy=on" in c          # exact classic line, no h264 suffix


def test_build_cmd_adds_h264_when_on_and_supported(cfg, monkeypatch):
    cfg.vnc_h264 = True
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset({"h264"}))
    c = build_cmd(cfg, {"id": "a", "mem": 512, "cpus": 1, "has_cdrom": 0}, "/s", "/q", 0, "/r")
    assert c[c.index("-vnc") + 1] == "127.0.0.1:0,password=on,lossy=on,h264=on"


def test_build_cmd_stays_classic_when_build_cannot(cfg, monkeypatch):
    cfg.vnc_h264 = True
    monkeypatch.setattr(runtime, "vnc_h264_opts", lambda b: frozenset())
    c = build_cmd(cfg, {"id": "a", "mem": 512, "cpus": 1, "has_cdrom": 0}, "/s", "/q", 0, "/r")
    assert c[c.index("-vnc") + 1] == "127.0.0.1:0,password=on,lossy=on"


def test_real_stock_qemu_never_advertises_h264():
    # guards the safety gate against the actual binary: a stock qemu must report no h264 support
    if shutil.which("qemu-system-x86_64"):
        assert "h264" not in vnc_h264_opts("qemu-system-x86_64")
