"""Threat blocking without a network lab: the lists of addresses (downloading, cleaning, reading as root), the settings, what the compiler and the root helper make of
them, and the screens' API. The real-packet tests are in test_fw_threat_lab.py."""
import hashlib
import json
import os
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

from test_fw_api import web, call, ok, H      # noqa: F401  (fixture and helpers)
from test_fw_filter import Serve
from vmos.crypto import PolicyError
from vmos.fw import apply as A, compile as C, model as M, threat as T


# ---- lines of a list ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [
    ("1.2.3.4", "1.2.3.4/32"), ("1.2.3.0/24", "1.2.3.0/24"), (b"93.184.216.0/24\r\n", "93.184.216.0/24"), ("1.2.3.4   # a scanner", "1.2.3.4/32"), ("1.2.3.0/24 ; SBL12345", "1.2.3.0/24"),
    ("12.0.0.0/6", "12.0.0.0/6"), ("32.0.0.0/5", "32.0.0.0/5"), ("8.0.0.0/6", None),
    ("# a comment", None), ("", None), ("1.2.3.4 5", None), ("1.2.3.4\t5", None), ("example.com", None), ("::1", None), ("2001:db8::/32", None), ("1.2.3.5/24", None),
    ("256.1.1.1", None), ("1.2.3", None), ("1.2.3.4/33", None), ("1.2.3.4/-1", None), ("01.2.3.4.5", None), ("1.2.3.4;rm", "1.2.3.4/32"), ("x" * 300, None), (b"1.2.3.\xff4", None),
    # nothing a list says may reach the local network, this server or a large part of the Internet
    ("0.0.0.0/0", None), ("0.0.0.0/1", None), ("128.0.0.0/1", None), ("8.0.0.0/4", None), ("10.0.0.0/8", None), ("10.1.2.3", None), ("192.168.1.0/24", None), ("172.16.0.0/12", None),
    ("172.31.255.255", None), ("127.0.0.1", None), ("169.254.1.1", None), ("100.64.0.1", None), ("224.0.0.1", None), ("255.255.255.255", None), ("198.51.100.1", None), ("192.0.2.0/24", None),
    ("8.0.0.0/5", None),             # 8.0.0.0-15.255.255.255 contains 10.0.0.0/8
    ("16.0.0.0/4", None), ("32.0.0.0/4", None), ("64.0.0.0/2", None),     # too big on size alone: no private range inside, yet a list may not cover 1/16 of the Internet
    ("16.0.0.0/5", "16.0.0.0/5"),
])
def test_a_line_of_a_list_is_a_public_address_or_nothing(raw, want):
    assert T.clean_net(raw) == want


def test_neighbours_and_overlaps_are_merged():
    assert T.collapse(["1.2.3.0/25", "1.2.3.128/25", "5.0.0.0/8", "5.1.0.0/16", "5.0.0.0/8"]) == ["1.2.3.0/24", "5.0.0.0/8"]
    assert T.collapse([]) == []


def test_only_known_lists_have_files():
    assert T.file_ok("ipsum5") and T.file_ok("cc-nz") and not T.file_ok("cc-zz") and not T.file_ok("../x") and not T.file_ok("CC-NZ") and not T.file_ok("nope")


def test_the_root_helper_reads_only_what_is_safe_to_read(tmp_path, monkeypatch):
    d = tmp_path / "t"
    d.mkdir()
    (d / "ipsum5.net").write_text("1.2.3.4\nnot an address\n10.0.0.1\n5.6.0.0/16\n\n; x\n0.0.0.0/0\n")
    assert list(T.read_nets(d, "ipsum5")) == ["1.2.3.4/32", "5.6.0.0/16"]
    assert list(T.read_nets(d, "missing")) == [] and list(T.read_nets(d, "../ipsum5")) == [] and list(T.read_nets(d, "IPSUM5")) == []
    secret = tmp_path / "secret.txt"
    secret.write_text("9.9.9.9\n")
    (d / "link.net").symlink_to(secret)                                       # a link planted by the service is not followed
    assert list(T.read_nets(d, "link")) == []
    other = tmp_path / "other"
    other.mkdir()
    (other / "ipsum5.net").write_text("9.9.9.9\n")
    (tmp_path / "linked").symlink_to(other)
    assert list(T.read_nets(tmp_path / "linked", "ipsum5")) == []             # nor is the directory
    os.mkfifo(d / "pipe.net")
    assert list(T.read_nets(d, "pipe")) == []                                 # nor is something that is not a plain file (and nothing blocks on it)
    (d / "folder.net").mkdir()
    assert list(T.read_nets(d, "folder")) == []                               # a folder in a list's place is not read (and does not crash the helper)
    monkeypatch.setattr(T, "MAX_FILE_BYTES", 10)
    assert list(T.read_nets(d, "ipsum5")) == []                               # an enormous file is not read
    monkeypatch.setattr(T, "MAX_FILE_BYTES", 1 << 20)
    monkeypatch.setattr(T, "MAX_FILE_ENTRIES", 1)
    assert list(T.read_nets(d, "ipsum5")) == ["1.2.3.4/32"] or list(T.read_nets(d, "ipsum5")) == []      # never more than the cap is handed on
    assert T.file_stamp(d, "ipsum5") != (0, 0) and T.file_stamp(d, "missing") == (0, 0) and T.file_stamp(d, "link") == (0, 0)


# ---- downloading ---------------------------------------------------------------------------------------------------------------

@pytest.fixture
def source():
    s = Serve({
        "ipsum5.txt": b"# header\n1.2.3.4\n5.6.7.0/24\n10.0.0.1\nnot-an-address\n0.0.0.0/0\n93.184.216.34\n",
        "feodo.txt": b"# Feodo\n203.0.113.9\n8.8.4.4",
        "tor.txt": b"# only comments\n",
        "cc-nz.txt": b"# Country: New Zealand (NZ)\n14.1.32.0/19\n27.96.64.0/22\n",
        "cc-aq.txt": b"# Country: Antarctica\n",
    })
    yield s
    s.close()


def test_a_download_keeps_only_clean_networks_and_remembers_what_it_got(tmp_path, source):
    lists = T.ThreatLists(tmp_path / "t", source.url)
    info = lists.fetch_one("ipsum5")
    assert info["entries"] == 3 and (tmp_path / "t" / "ipsum5.net").read_text() == "1.2.3.4/32\n5.6.7.0/24\n93.184.216.34/32\n"
    assert not (tmp_path / "t" / "ipsum5.net.part").exists()
    lists.fetch_one("feodo")                                                     # a last line without a newline still counts; the documentation range is dropped
    assert (tmp_path / "t" / "feodo.net").read_text() == "8.8.4.4/32\n"
    lists.update(["ipsum5", "feodo", "tor", "cc-nz", "cc-xx", "../x"])
    assert lists.job["running"] is False and lists.job["done"] == 4                # unknown names are not even tried
    assert "no usable addresses" in lists.job["errors"]["tor"]                     # an empty list of attackers means the download is broken
    st = lists.status(["ipsum5", "tor", "cc-nz", "feodo"])["files"]
    assert st["ipsum5"]["ready"] and st["ipsum5"]["entries"] == 3 and st["cc-nz"]["entries"] == 2 and st["tor"]["ready"] is False


class RawServe:
    """A server that answers every request the same way, with or without a (true) Content-Length."""

    def __init__(self, body: bytes, length=None):
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                if length is not None:
                    self.send_header("Content-Length", str(length))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


def test_a_list_that_is_too_big_is_refused_whether_or_not_the_server_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "MAX_FILE_BYTES", 1000)
    body = b"".join(f"20.{i}.0.0/16\n".encode() for i in range(200))             # about 2.8 KB
    for srv, why in ((RawServe(body), "no length announced"), (RawServe(body, len(body)), "length announced"), (RawServe(b"1.2.3.4\n", 5000), "length announced and untrue")):
        try:
            lists = T.ThreatLists(tmp_path / "t", srv.url)
            with pytest.raises(PolicyError, match="bigger than Yado One is willing to load"):
                lists.fetch_one("ipsum5")
            assert not (tmp_path / "t" / "ipsum5.net").exists(), why
        finally:
            srv.close()


def test_a_country_without_address_blocks_is_an_empty_list_not_an_error(tmp_path, source):
    lists = T.ThreatLists(tmp_path / "t", source.url)
    assert lists.fetch_one("cc-aq")["entries"] == 0                              # the page exists but holds nothing
    assert lists.fetch_one("cc-bv")["entries"] == 0                              # the page does not exist at all (404)
    assert (tmp_path / "t" / "cc-bv.net").read_text() == ""
    assert T.file_stamp(tmp_path / "t", "cc-bv") != (0, 0)                       # and it counts as "downloaded", so a "only these countries" rule can rely on it
    with pytest.raises(PolicyError, match="404"):
        lists.fetch_one("ipsum3")                                                # but a missing list of attackers is an error


def test_a_failed_download_leaves_the_old_copy_alone(tmp_path, source):
    lists = T.ThreatLists(tmp_path / "t", source.url)
    lists.update(["ipsum5"])
    before = (tmp_path / "t" / "ipsum5.net").read_text()
    stamp = lists.stamp(["ipsum5"])
    source.files["ipsum5.txt"] = b"# now empty\n"
    lists.update(["ipsum5"])
    assert (tmp_path / "t" / "ipsum5.net").read_text() == before and "ipsum5" in lists.job["errors"] and lists.stamp(["ipsum5"]) == stamp
    source.files["ipsum5.txt"] = b"7.7.7.7\n"
    lists.update(["ipsum5"])
    assert (tmp_path / "t" / "ipsum5.net").read_text() == "7.7.7.7/32\n" and lists.stamp(["ipsum5"]) != stamp


def test_a_list_that_is_too_big_is_refused(tmp_path, source, monkeypatch):
    lists = T.ThreatLists(tmp_path / "t", source.url)
    monkeypatch.setattr(T, "MAX_FILE_BYTES", 20)
    with pytest.raises(PolicyError, match="bigger than Yado One is willing to load"):
        lists.fetch_one("ipsum5")
    assert not list((tmp_path / "t").glob("ipsum5.net*"))
    monkeypatch.setattr(T, "MAX_FILE_BYTES", 1 << 20)
    monkeypatch.setattr(M, "MAX_THREAT_ENTRIES", 1)
    with pytest.raises(PolicyError, match="bigger than Yado One is willing to load"):
        lists.fetch_one("ipsum5")


def test_lists_are_only_fetched_over_https(tmp_path, monkeypatch):
    for bad in ("http://example.com/", "ftp://example.com/", "file:///etc/"):
        with pytest.raises(PolicyError):
            T.ThreatLists(tmp_path, bad)
    T.ThreatLists(tmp_path, "https://example.com/lists/")
    T.ThreatLists(tmp_path, "http://127.0.0.1:8000/")
    monkeypatch.delenv("VMOS_THREAT_SOURCE", raising=False)
    lists = T.ThreatLists(tmp_path)
    assert lists.url("ipsum5") == "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt"          # each list has its own public address
    assert lists.url("cc-nz") == "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/nz/ipv4-aggregated.txt"
    assert all(c["url"].startswith("https://") for c in M.THREAT_LISTS.values())


def test_each_kind_of_list_is_refreshed_at_its_own_pace(tmp_path):
    lists = T.ThreatLists(tmp_path / "t", "http://127.0.0.1:1/")
    now = time.time()
    lists._save_meta({"ipsum5": {"entries": 1, "at": now - 7 * 3600, "sha": "a"}, "cc-nz": {"entries": 1, "at": now - 7 * 3600, "sha": "b"}, "tor": {"entries": 1, "at": now - 7 * 3600, "sha": "c"}})
    assert lists.stale(["ipsum5"]) is True                                       # attackers: every six hours
    assert lists.stale(["cc-nz"]) is False                                        # countries change slowly: weekly
    assert lists.stale(["tor"]) is False                                          # exit nodes: twice a day
    lists._save_meta({"cc-nz": {"entries": 1, "at": now - 8 * 86400, "sha": "b"}})
    assert lists.stale(["cc-nz"]) is True


def test_looking_an_address_up_in_the_downloaded_lists(tmp_path, source):
    lists = T.ThreatLists(tmp_path / "t", source.url)
    lists.update(["ipsum5", "cc-nz", "feodo"])
    assert lists.check(["ipsum5", "feodo", "cc-nz"], "5.6.7.99") == ["ipsum5"]
    assert lists.check(["ipsum5", "feodo", "cc-nz"], "14.1.40.1") == ["cc-nz"]
    assert lists.check(["ipsum5", "feodo", "cc-nz"], "14.1.64.1") == []
    assert lists.check(["ipsum5", "tor", "../x"], "1.2.3.4") == ["ipsum5"]        # missing lists and bad names are ignored
    with pytest.raises(PolicyError):
        lists.check(["ipsum5"], "not an address")


# ---- the settings -------------------------------------------------------------------------------------------------------------------

def pol_with(**threat):
    p = M.default_policy()
    p["addresses"].append({"id": "partner", "name": "Partner", "type": "host", "value": "93.184.216.40", "members": [], "system": False, "note": ""})
    p["threat"] = {**M.default_threat(), **threat}
    return p


def test_a_fresh_policy_blocks_nothing():
    t = M.clean(M.default_policy())["threat"]
    assert t["known"]["lists"] == [] and t["geo"]["codes"] == [] and t["exempt"] == [] and t["flood"]["level"] == "off"
    assert M.clean({"zones": []})["threat"] == M.clean(M.default_policy())["threat"]                   # an older policy without the section gets the defaults
    assert M.threat_files(M.clean(M.default_policy())) == []


def test_threat_settings_are_checked_with_sentences():
    ok_ = lambda **t: M.clean(pol_with(**t))["threat"]
    t = ok_(known={"lists": ["ipsum5", "tor", "ipsum5"], "out": True, "in": False}, geo={"mode": "only", "codes": ["nz", "AU", "au"], "out": False, "in": True}, exempt=["partner", "1.2.3.4", "10.9.0.0/16", "1.1.1.1-1.1.1.9"])
    assert t["known"] == {"lists": ["ipsum5", "tor"], "out": True, "in": False} and t["geo"]["codes"] == ["AU", "NZ"] and t["geo"]["mode"] == "only" and t["exempt"] == ["partner", "1.2.3.4", "10.9.0.0/16", "1.1.1.1-1.1.1.9"]
    assert M.threat_files(M.clean(pol_with(known={"lists": ["tor"]}, geo={"codes": ["NZ"]}))) == ["cc-nz", "tor"]
    for bad, msg in [(dict(known={"lists": ["spamhaus"]}), "not a list of known-bad"), (dict(geo={"codes": ["ZZ"]}), "not a country"), (dict(geo={"mode": "maybe"}), "blocked, or the only"),
                     (dict(flood={"level": "extreme"}), "off, standard, strict or custom"), (dict(flood={"level": "custom", "icmp": 0}), "“Pings per address” must be between 1 and 10,000"),
                     (dict(flood={"level": "custom", "machine_new": "lots"}), "whole numbers"), (dict(flood={"level": "custom", "ban_min": 5000}), "“Quarantine minutes” must be between 0 and 1,440"),
                     (dict(exempt=["nonexistent"]), "neither a saved address"), (dict(exempt=["999.1.1.1"]), "not an IP address"), (dict(exempt=["1.2.3.4/99"]), "not a network"),
                     (dict(exempt=["2.2.2.2-1.1.1.1"]), "runs backwards"), (dict(exempt=[f"1.1.{i // 250}.{i % 250 + 1}" for i in range(101)]), "Up to 100")]:
        with pytest.raises(PolicyError, match=msg):
            M.clean(pol_with(**bad))


def test_flood_levels_are_fixed_sets_of_numbers_and_custom_takes_yours():
    f = M.clean(pol_with(flood={"level": "strict", "machine_new": 9999}))["threat"]["flood"]
    assert f["level"] == "strict" and f["machine_new"] == 60 and f["ban_min"] == 15                    # a named level is exactly that level
    f = M.clean(pol_with(flood={"level": "custom", "machine_new": 77, "ban_min": 0}))["threat"]["flood"]
    assert f["machine_new"] == 77 and f["ban_min"] == 0 and f["icmp"] == M.FLOOD_LEVELS["standard"]["icmp"]


def test_every_country_has_a_name_and_a_file_name():
    assert len(M.COUNTRIES) > 230 and all(len(c) == 2 and c.isupper() and n for c, n in M.COUNTRIES.items())
    assert M.geo_file("NZ") == "cc-nz" and all(T.file_ok(M.geo_file(c)) for c in M.COUNTRIES)


# ---- what the compiler makes of it --------------------------------------------------------------------------------------------------

def plan_for(**threat):
    pol = M.clean(pol_with(**threat))
    return C.threat_plan(pol, [], {"x.example.com": ["1.1.1.1"]})


def test_the_plan_names_the_lists_the_directions_and_who_is_never_blocked():
    p = plan_for(known={"lists": ["ipsum5"], "out": True, "in": False}, geo={"mode": "block", "codes": ["CN", "RU"], "out": False, "in": True}, exempt=["partner", "1.2.3.4"],
                 flood={"level": "standard"})
    assert p["active"] and p["known"] == {"files": ["ipsum5"], "out": True, "in": False} and p["geo"] == {"mode": "block", "files": ["cc-cn", "cc-ru"], "out": False, "in": True}
    assert "93.184.216.40/32" in p["exempt"] and "1.2.3.4/32" in p["exempt"]
    assert {"9.9.9.9/32", "149.112.112.112/32"} <= set(p["exempt"])                                 # the name servers machines use can never be blocked
    assert p["zone_ifs"] == ["vmz-machines"] and p["flood"]["machine_new"] == 200
    assert plan_for()["active"] is False
    assert plan_for(known={"lists": ["ipsum5"], "out": False, "in": False})["known"] is None        # a list switched off in both directions does nothing
    assert plan_for(geo={"codes": ["CN"], "out": False, "in": False})["geo"] is None
    assert plan_for(geo={"codes": []})["geo"] is None
    q = plan_for(exempt=["1.1.1.1-1.1.1.4"])
    assert {"1.1.1.0/30"} & set(q["exempt"]) or "1.1.1.1/32" in q["exempt"]


def script(plan, known=("1.2.3.0/24",), geo=("5.0.0.0/8",), bans=()):
    return C.threat_script(plan, list(known), list(geo), bans)


def nft_accepts(text):
    """Ask the real nft to check the text (skipped where there is no nft or it may not talk to the kernel)."""
    if not shutil.which("nft") or os.geteuid() != 0:
        pytest.skip("needs nft and root")
    r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, text=True, capture_output=True)
    if r.returncode and ("Operation not permitted" in r.stderr or "unshare" in r.stderr):
        pytest.skip("cannot check rules here")
    assert r.returncode == 0, r.stderr


def test_the_script_blocks_in_the_directions_chosen_and_never_judges_the_local_network():
    p = plan_for(known={"lists": ["ipsum5"], "out": True, "in": False}, geo={"mode": "block", "codes": ["CN"], "out": False, "in": True}, exempt=["1.2.3.4"])
    s = script(p)
    nft_accepts(s)
    out_chain = s.split("chain block_out {")[1].split("}")[0]
    in_chain = s.split("chain block_in {")[1].split("}")[0]
    assert "ip daddr @exempt return" in out_chain and "ip daddr @reserved return" in out_chain                   # exceptions and the local network come first
    assert 'ip daddr @bad counter drop comment "known-bad-out"' in out_chain and "@geo" not in out_chain
    assert 'ip saddr @geo counter drop comment "country-in"' in in_chain and "@bad" not in in_chain
    assert "iifname @zone_ifs oifname != @zone_ifs ct direction original jump block_out" in s                   # replies of machines' own connections are never judged
    assert "iifname != @zone_ifs oifname @zone_ifs ct direction original jump block_in" in s
    assert "flood" not in s and "set ban" not in s and "hook forward priority -30" in s
    assert "add element inet vmosthreat exempt" in s and "1.2.3.4/32" in s and "add element inet vmosthreat bad { 1.2.3.0/24 }" in s


def test_only_these_countries_drops_everything_else_and_needs_the_lists():
    p = plan_for(geo={"mode": "only", "codes": ["NZ"], "out": True, "in": True})
    s = script(p, known=())
    nft_accepts(s)
    assert 'ip daddr != @geo counter drop comment "country-out"' in s and 'ip saddr != @geo counter drop comment "country-in"' in s
    s = script(p, known=(), geo=())                                                         # the helper hands over no networks when a list is missing: then there is no rule at all
    assert "@geo" not in s and "block_out" not in s and "block_in" not in s


def test_flood_protection_limits_machines_and_outside_sources_and_keeps_quarantines_across_a_rebuild():
    p = plan_for(flood={"level": "custom", "machine_new": 50, "machine_conns": 300, "source_new": 20, "icmp": 5, "ban_min": 3})
    s = script(p, known=(), geo=(), bans=[("10.77.0.12", 90.4), ("not-an-address", 5), ("7.7.7.7", 0)])
    nft_accepts(s)
    assert "limit rate over 50/second burst 100 packets } add @ban { ip saddr timeout 3m } counter drop comment \"flood-machine-new\"" in s
    assert "ct count over 300" in s and "limit rate over 20/second burst 40 packets" in s and "limit rate over 5/second burst 10 packets" in s
    assert "add element inet vmosthreat ban { 10.77.0.12 timeout 90s }" in s and "not-an-address" not in s and "7.7.7.7 timeout 1s" in s
    assert 'ip saddr @ban counter drop comment "flood-quarantine"' in s and "ip saddr @exempt return" in s.split("chain flood_in {")[1].split("}")[0]
    assert "iifname @zone_ifs ip saddr != 0.0.0.0" in s.split("chain t_input {")[1]                    # the address "nobody yet" (a machine asking for DHCP) is never counted or banned
    q = script(plan_for(flood={"level": "custom", "ban_min": 0}), known=(), geo=())
    nft_accepts(q)
    assert "add @ban" not in q and "flood-machine-new" in q                                         # 0 minutes: excess is dropped, nobody is quarantined
    assert "flood" not in script(plan_for(known={"lists": ["tor"]}), known=("1.2.3.4/32",), geo=())


def test_a_huge_list_is_loaded_in_pieces():
    p = plan_for(known={"lists": ["ipsum3"]})
    nets = [f"{a}.{b}.0.0/16" for a in range(11, 20) for b in range(0, 250)]
    s = script(p, known=nets, geo=())
    assert s.count("add element inet vmosthreat bad") == -(-len(nets) // 4000) and max(len(x) for x in s.splitlines()) < 100_000
    nft_accepts(s)


# ---- the root helper ------------------------------------------------------------------------------------------------------------------

class FakeRun:
    def __init__(self, table_exists=False, bans=()):
        self.calls, self.exists, self.bans = [], table_exists, list(bans)

    def __call__(self, args, inp=None, check=True):
        self.calls.append((list(args), inp))
        if args[:3] == ["nft", "list", "table"]:
            return SimpleNamespace(returncode=0 if self.exists else 1, stdout="", stderr="")
        if args[:4] == ["nft", "-j", "list", "set"]:
            elems = [{"elem": {"val": ip, "timeout": 300, "expires": left}} for ip, left in self.bans]
            return SimpleNamespace(returncode=0, stdout=json.dumps({"nftables": [{"set": {"name": "ban", "elem": elems}}]}), stderr="")
        if args[:2] == ["nft", "-f"]:
            self.exists = True
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def loaded(self):
        return [inp for a, inp in self.calls if a[:2] == ["nft", "-f"]]


def helper(tmp_path, run, threat, files=None, **state_kw):
    d = tmp_path / "filter" / "threat"
    d.mkdir(parents=True, exist_ok=True)
    for name, text in (files or {}).items():
        (d / f"{name}.net").write_text(text)
    st = {"policy": M.clean(pol_with(**threat)), "machines": [], "roles": [], "fqdn": {}, "safe": {}, "uplink": {}, "now": "2026-12-10T10:00:00"}
    built = C.build(st)
    ap = A.Applier(tmp_path / "in", tmp_path / "run", run=run, systemd=False, filterdir=tmp_path / "filter")
    ap.rundir.mkdir(parents=True, exist_ok=True)
    return ap, built


def test_the_helper_builds_the_table_from_the_downloaded_files_and_skips_it_when_nothing_changed(tmp_path):
    run = FakeRun()
    ap, built = helper(tmp_path, run, dict(known={"lists": ["ipsum5"]}, geo={"codes": ["NZ", "AU"]}), {"ipsum5": "1.2.3.4\n5.6.0.0/16\n10.1.1.1\n", "cc-nz": "14.1.64.0/19\n14.1.96.0/19\n", "cc-au": "1.0.0.0/24\n"})
    info = ap.threat(built)
    assert info == {"active": True, "known": 2, "geo": 3, "waiting": []} or info["known"] == 2
    text = run.loaded()[0]
    assert "1.2.3.4/32, 5.6.0.0/16" in text and "10.1.1.1" not in text and "14.1.64.0/18" in text           # checked, merged
    n = len(run.loaded())
    ap.threat(built)
    assert len(run.loaded()) == n                                                                         # same lists, same settings: the kernel is left alone
    (tmp_path / "filter" / "threat" / "ipsum5.net").write_text("1.2.3.4\n5.6.0.0/16\n7.7.7.7\n")
    ap.threat(built)
    assert len(run.loaded()) == n + 1 and "7.7.7.7/32" in run.loaded()[-1]                                  # a new download: rebuilt
    run.exists = False
    ap.threat(built)
    assert len(run.loaded()) == n + 2                                                                     # the table was removed behind our back: put back


def test_lists_that_have_not_arrived_are_reported_and_never_turn_into_a_block_of_everything(tmp_path):
    run = FakeRun()
    ap, built = helper(tmp_path, run, dict(geo={"mode": "only", "codes": ["NZ", "AU"]}), {"cc-nz": "14.1.32.0/19\n"})
    info = ap.threat(built)
    assert info["waiting"] == ["cc-au"] and info["geo"] == 0 and "@geo" not in run.loaded()[0]            # "only NZ and AU" with AU missing would shut out the world
    ap2, built2 = helper(tmp_path, FakeRun(), dict(geo={"mode": "block", "codes": ["NZ", "AU"]}), {"cc-nz": "14.1.32.0/19\n"})
    info = ap2.threat(built2)
    assert info["waiting"] == ["cc-au"] and info["geo"] == 1                                              # blocking what is known is fine while the rest arrives


def test_turning_everything_off_removes_the_table(tmp_path):
    run = FakeRun(table_exists=True)
    ap, built = helper(tmp_path, run, dict())
    (tmp_path / "run" / "threat.digest").write_text("x")
    assert ap.threat(built)["active"] is False
    assert (["nft", "delete", "table", "inet", "vmosthreat"], None) in run.calls and not (tmp_path / "run" / "threat.digest").exists() and run.loaded() == []


def test_a_rebuild_does_not_release_quarantined_addresses(tmp_path):
    run = FakeRun(table_exists=True, bans=[("10.77.0.12", 120), ("93.184.216.99", 30)])
    ap, built = helper(tmp_path, run, dict(flood={"level": "standard"}))
    ap.threat(built)
    t = run.loaded()[0]
    assert "ban { 10.77.0.12 timeout 120s }" in t and "ban { 93.184.216.99 timeout 30s }" in t
    run2 = FakeRun(table_exists=True, bans=[("10.77.0.12", 120)])
    ap2, built2 = helper(tmp_path / "two", run2, dict(known={"lists": ["tor"]}), {"tor": "1.2.3.4\n"})
    ap2.threat(built2)
    assert "ban" not in run2.loaded()[0]                                                                   # no flood protection, nothing to carry over


def test_too_many_networks_are_refused_with_a_sentence(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "MAX_THREAT_ENTRIES", 3)
    ap, built = helper(tmp_path, FakeRun(), dict(known={"lists": ["ipsum5"]}), {"ipsum5": "1.1.0.0/16\n2.2.0.0/16\n3.3.0.0/16\n4.4.0.0/16\n"})
    with pytest.raises(RuntimeError, match="loads at most 3"):
        ap.threat(built)


def test_applying_reports_what_threat_blocking_loaded(tmp_path):
    run = FakeRun()
    ap, built = helper(tmp_path, run, dict(known={"lists": ["ipsum5"]}), {"ipsum5": "1.2.3.4\n"})
    d = {"version": 7, "state": {"policy": built["policy"], "machines": [], "roles": [], "fqdn": {}, "safe": {}, "uplink": {}, "now": "2026-12-10T10:00:00"}, "dns": ""}
    (tmp_path / "in").mkdir(exist_ok=True)
    (tmp_path / "in" / "desired.json").write_text(json.dumps(d))
    res = ap.apply()
    assert res["ok"] and res["threat"]["known"] == 1 and res["threat"]["active"]


# ---- the screens' API -----------------------------------------------------------------------------------------------------------------

def test_the_threat_screen_data_and_saving(web, source):
    c, core = web
    fw = core.fw
    fw.threat = T.ThreatLists(fw.threat.dir, source.url)
    d = ok(c.get("/api/fw/threat", headers=H))
    assert d["settings"]["flood"]["level"] == "off" and len(d["countries"]) > 230 and {x["id"] for x in d["lists"]} == set(M.THREAT_LISTS)
    assert d["countries"][0]["name"] == "Afghanistan" and d["bans"] == [] and d["levels"]["strict"]["machine_new"] == 60 and d["bounds"]["icmp"] == [1, 10000]
    body = {"known": {"lists": ["ipsum5"], "out": True, "in": True}, "geo": {"mode": "block", "codes": ["NZ"], "out": True, "in": False}, "exempt": ["1.2.3.4"], "flood": {"level": "strict"}}
    r = call(c, "POST", "/api/fw/threat", admin_password="wrong-password", **body)
    assert r.status_code == 401
    ok(call(c, "POST", "/api/fw/threat", **body))
    t = ok(c.get("/api/fw/threat", headers=H))["settings"]
    assert t["known"]["lists"] == ["ipsum5"] and t["geo"]["codes"] == ["NZ"] and t["geo"]["in"] is False and t["exempt"] == ["1.2.3.4"] and t["flood"]["machine_new"] == 60
    r = call(c, "POST", "/api/fw/threat", **{**body, "geo": {"mode": "block", "codes": ["XX"]}})
    assert r.status_code == 400 and "not a country" in r.json()["error"]
    assert ok(c.get("/api/fw/threat", headers=H))["settings"]["geo"]["codes"] == ["NZ"]                    # a refused change changes nothing
    for _ in range(100):                                                                                   # saving started the downloads the new settings need
        if not fw.threat.job["running"] and fw.threat.job["done"] == 2:
            break
        time.sleep(0.05)
    d = ok(c.get("/api/fw/threat", headers=H))
    by = {x["id"]: x for x in d["lists"]}
    assert by["ipsum5"]["ready"] and by["ipsum5"]["entries"] == 3 and not by["tor"]["ready"]
    assert next(x for x in d["countries"] if x["code"] == "NZ")["entries"] == 2
    r = call(c, "POST", "/api/fw/threat/update", which="used", admin_password="wrong-password")
    assert r.status_code == 401
    ok(call(c, "POST", "/api/fw/threat/update", which="used"))
    ok(call(c, "POST", "/api/fw/threat", known={"lists": []}, geo={"codes": []}, exempt=[], flood={"level": "off"}))
    r = call(c, "POST", "/api/fw/threat/update", which="used")
    assert r.status_code == 400 and "Nothing is switched on" in r.json()["error"]


def test_saved_threat_settings_start_the_downloads_they_need_and_keep_them_fresh(web, monkeypatch):
    c, core = web
    fw = core.fw
    started = []
    monkeypatch.setattr(fw.threat, "start_update", lambda files: started.append(list(files)) or True)
    fw.keep_threat_fresh()
    assert started == []                                                              # nothing switched on, nothing to fetch
    ok(call(c, "POST", "/api/fw/threat", known={"lists": ["tor"]}, geo={"codes": ["NZ", "AU"]}, exempt=[], flood={"level": "off"}))
    assert started == [["cc-au", "cc-nz", "tor"]]
    fw.keep_threat_fresh()
    assert len(started) == 1                                                          # but only once an hour
    fw.threat_try = 0
    fw.threat.dir.mkdir(parents=True, exist_ok=True)
    fw.threat._save_meta({f: {"entries": 1, "at": 0, "sha": "x"} for f in ("cc-au", "cc-nz", "tor")})
    fw.keep_threat_fresh()
    assert len(started) == 2                                                          # downloaded long ago: again
    fw.threat_try = 0
    fw.threat._save_meta({f: {"entries": 1, "at": time.time(), "sha": "x"} for f in ("cc-au", "cc-nz", "tor")})
    fw.keep_threat_fresh()
    assert len(started) == 2


def test_an_address_in_the_never_block_list_cannot_be_removed(web):
    c, _ = web
    aid = ok(call(c, "POST", "/api/fw/objects/address", name="Partner", type="host", value="93.184.216.40", note=""))["id"]
    ok(call(c, "POST", "/api/fw/threat", known={"lists": []}, geo={"codes": []}, exempt=[aid], flood={"level": "off"}))
    r = call(c, "POST", f"/api/fw/objects/address/{aid}/delete")
    assert r.status_code == 400 and "never block" in r.json()["error"]
    ok(call(c, "POST", "/api/fw/threat", known={"lists": []}, geo={"codes": []}, exempt=[], flood={"level": "off"}))
    ok(call(c, "POST", f"/api/fw/objects/address/{aid}/delete"))


def test_the_address_checker_says_what_would_happen_and_why(web):
    c, core = web
    fw = core.fw
    fw.threat.dir.mkdir(parents=True, exist_ok=True)
    (fw.threat.dir / "ipsum5.net").write_text("5.6.7.0/24\n93.184.216.0/24\n")
    (fw.threat.dir / "cc-nz.net").write_text("14.1.32.0/19\n")
    (fw.threat.dir / "cc-au.net").write_text("1.0.0.0/24\n")
    fw.threat._save_meta({f: {"entries": 1, "at": time.time(), "sha": "x"} for f in ("ipsum5", "cc-nz", "cc-au")})
    ok(call(c, "POST", "/api/fw/threat", known={"lists": ["ipsum5"], "out": True, "in": False}, geo={"mode": "block", "codes": ["NZ"], "out": False, "in": True}, exempt=["93.184.216.7"], flood={"level": "off"}))
    chk = lambda a: ok(c.post("/api/fw/threat/check", json={"address": a}, headers=H))
    r = chk("5.6.7.8")
    assert r["out"] is True and r["in"] is False and r["why_out"] == ["Most-reported attackers"] and r["countries"] == []
    r = chk("14.1.40.1")
    assert r["out"] is False and r["in"] is True and r["why_in"] == ["New Zealand"] and r["countries"][0]["code"] == "NZ" and r["countries"][0]["on"]
    r = chk("1.0.0.9")
    assert r["out"] is False and r["in"] is False and r["countries"][0]["code"] == "AU" and not r["countries"][0]["on"]          # a country that is not blocked
    r = chk("93.184.216.7")
    assert r["exempt"] is True and r["out"] is False and r["in_lists"][0]["id"] == "ipsum5"                                 # on a list, but never blocked
    r = chk("93.184.216.8")
    assert r["out"] is True and r["exempt"] is False
    r = chk("192.168.1.5")
    assert r["kind"] == "local" and "never judges" in r["verdict"]
    ok(call(c, "POST", "/api/fw/threat", known={"lists": []}, geo={"mode": "only", "codes": ["NZ"], "out": True, "in": True}, exempt=[], flood={"level": "off"}))
    assert chk("1.0.0.9")["out"] is True and chk("14.1.40.1")["out"] is False                                              # only New Zealand: Australia is out
    assert c.post("/api/fw/threat/check", json={"address": "nonsense"}, headers=H).status_code == 400


def test_releasing_a_quarantine_needs_the_password_and_a_real_address(web):
    c, _ = web
    assert call(c, "POST", "/api/fw/threat/release", ip="10.77.0.12", admin_password="wrong-password").status_code == 401
    assert call(c, "POST", "/api/fw/threat/release", ip="nonsense").status_code == 400
    ok(call(c, "POST", "/api/fw/threat/release", ip="10.77.0.12"))


def test_a_new_download_of_a_threat_list_is_put_into_effect(web, monkeypatch):
    c, core = web
    fw = core.fw
    pushed = []
    monkeypatch.setattr(type(fw), "live", property(lambda s: True))
    monkeypatch.setattr(fw, "_push", lambda state: pushed.append(1) or {"ok": True, "version": len(pushed)})
    monkeypatch.setattr(fw, "keep_threat_fresh", lambda pol=None: None)
    ok(call(c, "POST", "/api/fw/threat", known={"lists": ["ipsum5"]}, geo={"codes": []}, exempt=[], flood={"level": "off"}))
    fw.reconcile(force=True)
    n = len(pushed)
    fw.reconcile()
    assert len(pushed) == n                                    # nothing changed: nothing sent to the helper
    fw.threat._save_meta({"ipsum5": {"entries": 5, "bytes": 90, "at": time.time(), "sha": "aaaa"}})
    fw.reconcile()
    assert len(pushed) == n + 1                                # the list changed on disk: the helper rebuilds the table
    fw.reconcile()
    assert len(pushed) == n + 1
