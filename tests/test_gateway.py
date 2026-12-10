import pytest
from types import SimpleNamespace as R
from vmos import gateway
from vmos.cli import _on_tmpfs


def test_default_ruleset_is_valid_and_keeps_the_old_promises(cfg):
    from vmos.fw import compile as C, model as M
    r = C.build({"policy": M.default_policy(cfg.vm_subnet), "machines": [], "roles": [], "fqdn": {}, "uplink": {"vpn_if": "wg0"}})["nft"]
    assert 'iifname "vmz-machines" jump hin_machines' in r and "udp dport 53" in r and "default-deny-host" in r        # the server answers machines on DHCP/DNS (and ping), nothing else
    assert "meta nfproto ipv6" in r and "192.168.0.0/16" in r                                                          # no IPv6; private ranges are their own zone, closed by default
    assert 'oifname != @zone_ifs oifname != "wg0"' in r and "flags timeout" in r                                       # VPN kill-switch; port windows


def test_window_is_time_limited_and_validated(cfg):
    calls = []
    run = lambda a, s=None: calls.append(a) or R(returncode=0, stderr="")
    out = gateway.open_window(cfg, "192.168.1.20", 445, "tcp", run=run)
    assert out["expires_in_s"] == 10 and "timeout 10s" in calls[0][-1] and "vmosfw" in calls[0]
    assert gateway.open_window(cfg, "192.168.1.20", 22, ttl=9999, run=run)["expires_in_s"] == 60   # hard cap
    for bad in (("::1", 80, "tcp"), ("10.0.0.1", 0, "tcp"), ("10.0.0.1", 80, "icmp"), ("1.2.3.4; reboot", 80, "tcp")):
        with pytest.raises(ValueError): gateway.open_window(cfg, *bad, run=run)
    with pytest.raises(RuntimeError): gateway.open_window(cfg, "10.0.0.1", 80, run=lambda *a, **k: R(returncode=1, stderr="no"))


def test_tmpfs_detection():
    assert _on_tmpfs("/dev/shm/vmos") and not _on_tmpfs("/home/definitely/disk")


def test_cli_init_needs_no_runtime_dirs(tmp_path, monkeypatch, capsys):
    import sys, vmos.cli as cli
    answers = iter(["Volume-Pass-2026!x", "Admin-Pass-2026!y", "Volume-Pass-2026!x"])
    monkeypatch.setattr("getpass.getpass", lambda *_: next(answers))
    monkeypatch.setenv("VMOS_VAULT", str(tmp_path / "v")); monkeypatch.setenv("VMOS_RUN", "/proc/forbidden")
    monkeypatch.setenv("VMOS_KDF_M", "1024"); monkeypatch.setenv("VMOS_KDF_T", "1"); monkeypatch.setenv("VMOS_KDF_P", "1")
    import importlib, vmos.config; importlib.reload(vmos.config)
    monkeypatch.setattr(sys, "argv", ["vmos", "init"]); cli.main()
    assert (tmp_path / "v" / "header.json").exists() and "Vault created" in capsys.readouterr().out
