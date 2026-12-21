"""Web filtering without a network lab: the lists (downloading, cleaning, reading as root), the profiles, what the compiler and the name-service settings
make of them, and the screens' API."""
import http.server
import json
import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from test_fw_api import web, call, ok, overview      # noqa: F401  (fixture and helpers)
from vmos.crypto import PolicyError
from vmos.fw import apply as A, compile as C, model as M, weblists as W


# ---- lines of a list ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [
    ("0.0.0.0 ads.example.com", "ads.example.com"), ("127.0.0.1 Ads.Example.COM", "ads.example.com"), ("ads.example.com", "ads.example.com"), ("ads.example.com.", "ads.example.com"),
    ("0.0.0.0 ads.example.com   # tracker", "ads.example.com"), (b"0.0.0.0 xn--e1afmkfd.xn--p1ai\n", "xn--e1afmkfd.xn--p1ai"),
    ("# a comment", None), ("", None), ("0.0.0.0 localhost", None), ("0.0.0.0 0.0.0.0", None), ("0.0.0.0", None), ("127.0.0.1 10.0.0.1", None),
    ("0.0.0.0 evil.com port=53", None), ("0.0.0.0 evil.com;rm", None), ("0.0.0.0 -bad.example.com", None), ("0.0.0.0 bad_name.example.com", None),
    ("evil.com\nport=53", None), ("0.0.0.0 a b.example.com", None), ("0.0.0.0 " + "a" * 64 + ".example.com", None), ("0.0.0.0 " + "a." * 130 + "com", None),
    ("0.0.0.0 example.123", None), ("0.0.0.0 com", None), (b"0.0.0.0 caf\xc3\xa9.example.com", None), ("x" * 400, None),
])
def test_a_line_of_a_list_is_a_plain_domain_or_nothing(raw, want):
    assert W.clean_line(raw) == want


def test_parents_stop_before_the_last_label():
    assert W.parents("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert W.parents("example.com") == ["example.com"]


def test_the_root_helper_reads_only_what_is_safe_to_read(tmp_path, monkeypatch):
    d = tmp_path / "filter"
    d.mkdir()
    (d / "ads.lst").write_text("good.example.com\nbad line here\n0.0.0.0 also.example.org\nport=53\n\n; x\nthird.example.net\n")
    assert list(W.read_domains(d, "ads")) == ["good.example.com", "also.example.org", "third.example.net"]
    assert list(W.read_domains(d, "missing")) == [] and list(W.read_domains(d, "../ads")) == [] and list(W.read_domains(d, "ADS")) == []
    secret = tmp_path / "secret.txt"
    secret.write_text("looks.like.a.domain.com\n")
    (d / "link.lst").symlink_to(secret)                                       # a link planted by the service is not followed
    assert list(W.read_domains(d, "link")) == []
    other = tmp_path / "other"
    other.mkdir()
    (other / "ads.lst").write_text("elsewhere.example.com\n")
    (tmp_path / "linked").symlink_to(other)
    assert list(W.read_domains(tmp_path / "linked", "ads")) == []             # nor is the directory
    monkeypatch.setattr(W, "MAX_FILE_BYTES", 10)
    assert list(W.read_domains(d, "ads")) == []                               # an enormous file is not read
    os.mkfifo(d / "pipe.lst")
    assert list(W.read_domains(d, "pipe")) == []                              # nor is something that is not a plain file (and nothing blocks on it)


# ---- downloading ---------------------------------------------------------------------------------------------------------------

class Serve:
    """A tiny web server standing in for the list source."""

    def __init__(self, files):
        self.files = files
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = outer.files.get(self.path.strip("/"))
                if body is None:
                    self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@pytest.fixture
def source():
    s = Serve({
        "malware.txt": b"# Malware\n0.0.0.0 bad.example.com\n0.0.0.0 worse.example.net\r\n0.0.0.0 evil.test\n0.0.0.0 not a name\n127.0.0.1 localhost\n" + b"0.0.0.0 " + b"a" * 500 + b".com\n",
        "ads.txt": b"adserver.example.org\ntracker.example.org",
        "ransomware.txt": b"# only comments\n",
    })
    yield s
    s.close()


def test_a_download_keeps_only_clean_names_and_remembers_what_it_got(tmp_path, source):
    lists = W.Lists(tmp_path / "f", source.url)
    info = lists.fetch_one("malware")
    assert info["entries"] == 3 and (tmp_path / "f" / "malware.lst").read_text() == "bad.example.com\nworse.example.net\nevil.test\n"
    assert not (tmp_path / "f" / "malware.lst.part").exists()
    lists.fetch_one("ads")                                                       # a last line without a newline still counts
    assert (tmp_path / "f" / "ads.lst").read_text().splitlines() == ["adserver.example.org", "tracker.example.org"]
    lists.update(["malware", "ads", "ransomware", "piracy"])
    assert lists.job["running"] is False and lists.job["done"] == 4
    assert "no usable names" in lists.job["errors"]["ransomware"] and "piracy" in lists.job["errors"]
    st = lists.status()["categories"]
    assert st["malware"]["ready"] and st["malware"]["entries"] == 3 and st["adult"]["ready"] is False and st["ransomware"]["ready"] is False


def test_a_failed_download_leaves_the_old_copy_alone(tmp_path, source):
    lists = W.Lists(tmp_path / "f", source.url)
    lists.update(["malware"])
    before = (tmp_path / "f" / "malware.lst").read_text()
    stamp = lists.stamp(["malware"])
    source.files["malware.txt"] = b"# now empty\n"
    lists.update(["malware"])
    assert (tmp_path / "f" / "malware.lst").read_text() == before and "malware" in lists.job["errors"] and lists.stamp(["malware"]) == stamp
    source.files["malware.txt"] = b"new.example.com\n"
    lists.update(["malware"])
    assert (tmp_path / "f" / "malware.lst").read_text() == "new.example.com\n" and lists.stamp(["malware"]) != stamp


def test_a_list_that_is_too_big_is_refused(tmp_path, source, monkeypatch):
    lists = W.Lists(tmp_path / "f", source.url)
    monkeypatch.setattr(W, "MAX_FILE_BYTES", 40)
    with pytest.raises(PolicyError, match="bigger than Yado One is willing to load"):
        lists.fetch_one("malware")
    assert not list((tmp_path / "f").glob("malware.lst*"))


def test_lists_are_only_fetched_over_https(tmp_path):
    for bad in ("http://example.com/", "ftp://example.com/", "file:///etc/"):
        with pytest.raises(PolicyError):
            W.Lists(tmp_path, bad)
    W.Lists(tmp_path, "https://example.com/lists/")
    W.Lists(tmp_path, "http://127.0.0.1:8000/")


def test_looking_a_website_up_tells_exact_names_from_parent_names(tmp_path, source):
    lists = W.Lists(tmp_path / "f", source.url)
    lists.update(["malware", "ads"])
    d, hits = lists.check("https://BAD.example.com/path?x=1")
    assert d == "bad.example.com" and hits == [{"file": "malware", "names": ["bad.example.com"]}]
    d, hits = lists.check("www.bad.example.com")
    assert hits == [{"file": "malware", "names": ["bad.example.com"]}] and d not in hits[0]["names"]      # only the parent is listed: lists block exact names
    assert lists.check("fine.example.org")[1] == []
    with pytest.raises(PolicyError):
        lists.check("not a site")


def test_lists_are_downloaded_when_missing_and_weekly(web, tmp_path, monkeypatch):
    c, core = web
    fw = core.fw
    started = []
    monkeypatch.setattr(fw.lists, "start_update", lambda files: started.append(list(files)) or True)
    fw.keep_lists_fresh()
    assert started == []                                                              # no profile, nothing to fetch
    ok(call(c, "POST", "/api/fw/items/webprofile", name="School", cats=["malware", "fraud"], who=["any"]))
    assert started and started[-1] == ["fraud", "malware", "scam"]                    # saving a profile fetches what it needs at once
    n = len(started)
    fw.keep_lists_fresh()
    assert len(started) == n                                                          # but only once an hour
    fw.lists_try = 0
    (fw.lists.dir).mkdir(parents=True, exist_ok=True)
    fw.lists._save_meta({f: {"entries": 1, "bytes": 1, "at": 0, "sha": "x"} for f in ("fraud", "malware", "scam")})
    fw.keep_lists_fresh()
    assert len(started) == n + 1                                                      # downloaded long ago: again
    fw.lists_try = 0
    fw.lists._save_meta({f: {"entries": 1, "bytes": 1, "at": __import__("time").time(), "sha": "x"} for f in ("fraud", "malware", "scam")})
    fw.keep_lists_fresh()
    assert len(started) == n + 1


# ---- profiles ------------------------------------------------------------------------------------------------------------------------

def test_profiles_are_checked_with_sentences(web):
    c, core = web
    good = dict(name="School", cats=["malware"], who=["any"])
    for body, why in (({**good, "cats": ["nope"]}, "is not a category"), ({**good, "who": []}, "Choose who"), ({**good, "who": ["zone:nowhere"]}, "applies to everyone"),
                      ({**good, "allow": ["a.example.com"], "block": ["a.example.com"]}, "both the allowed and the blocked"), ({**good, "allow": ["two words"]}, "is not a name"),
                      ({**good, "schedule": "nope"}, "schedule"), ({**good, "name": ""}, "name")):
        r = call(c, "POST", "/api/fw/items/webprofile", **body)
        assert r.status_code == 400 and why in r.json()["error"], (body, r.text)
    a = ok(call(c, "POST", "/api/fw/items/webprofile", **good))["id"]
    r = call(c, "POST", "/api/fw/items/webprofile", name="Other", cats=[], who=["any"])
    assert r.status_code == 400 and "only one web-filter profile" in r.json()["error"]
    r = call(c, "POST", "/api/fw/items/webprofile", **{**good, "who": ["role:kiosk"]})
    assert r.status_code == 400 and "called “School”" in r.json()["error"]
    for i in range(3):
        ok(call(c, "POST", "/api/fw/items/webprofile", name=f"P{i}", cats=[], who=[f"role:r{i}x"]))
    r = call(c, "POST", "/api/fw/items/webprofile", name="Fifth", cats=[], who=["role:fifth"])
    assert r.status_code == 400 and "Up to 4" in r.json()["error"]
    ok(call(c, "PATCH", f"/api/fw/items/webprofile/{a}", **{**good, "block": ["Bad.Example.com"], "safe": True}))
    p = overview(c)["policy"]["web_profiles"][0]
    assert p["block"] == ["bad.example.com"] and p["safe"] is True and p["force"] is True
    ok(call(c, "POST", f"/api/fw/items/webprofile/{a}/delete"))


def test_a_schedule_or_zone_a_profile_uses_cannot_be_removed(web):
    c, core = web
    sid = ok(call(c, "POST", "/api/fw/objects/schedule", name="School hours", windows=[{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "15:00"}]))["id"]
    ok(call(c, "POST", "/api/fw/zones", id="kids", name="Kids", subnet="10.50.0.0/24", intra="allow", internet=True))
    pid = ok(call(c, "POST", "/api/fw/items/webprofile", name="School", cats=[], who=["zone:kids"], schedule=sid))["id"]
    r = call(c, "POST", f"/api/fw/objects/schedule/{sid}/delete")
    assert r.status_code == 400 and "web-filter profile “School”" in r.json()["error"]
    r = call(c, "POST", "/api/fw/zones/kids/delete")
    assert r.status_code == 400 and "web-filter profile “School”" in r.json()["error"]
    ok(call(c, "POST", f"/api/fw/items/webprofile/{pid}/delete"))
    ok(call(c, "POST", "/api/fw/zones/kids/delete"))
    ok(call(c, "POST", f"/api/fw/objects/schedule/{sid}/delete"))


def test_the_filter_screen_data_and_the_website_checker(web, source):
    c, core = web
    fw = core.fw
    fw.lists = W.Lists(fw.lists.dir, source.url)
    fw.lists.update(["malware", "ads"])
    pid = ok(call(c, "POST", "/api/fw/items/webprofile", name="Kids", cats=["malware", "adult"], allow=["worse.example.net"], block=["games.example.com"], who=["any"]))["id"]
    d = ok(c.get("/api/fw/filter", headers={"X-VMOS": "1"}))
    cats = {x["id"]: x for x in d["categories"]}
    assert cats["malware"]["ready"] and cats["malware"]["entries"] == 3 and not cats["adult"]["ready"] and cats["ads"]["ready"]
    p = d["profiles"][0]
    assert p["id"] == pid and p["waiting"] == ["Adult content"] and p["entries"] == 3 and p["machines"] == 0 and p["too_big"] is False
    chk = lambda dom: ok(c.post("/api/fw/filter/check", json={"domain": dom}, headers={"X-VMOS": "1"}))
    r = chk("bad.example.com")["profiles"][0]
    assert r["blocked"] and "category Malware" in r["why"]
    r = chk("worse.example.net")["profiles"][0]
    assert not r["blocked"] and "allowed list" in r["why"]                            # allowed beats the category
    r = chk("www.games.example.com")["profiles"][0]
    assert r["blocked"] and "block list contains games.example.com" in r["why"]       # your own list covers every name under it
    r = chk("www.bad.example.com")
    assert not r["profiles"][0]["blocked"] and r["found"][0]["exact"] is False        # the category list holds exact names only
    assert not chk("fine.example.org")["profiles"][0]["blocked"]
    assert c.post("/api/fw/filter/check", json={"domain": "not a site"}, headers={"X-VMOS": "1"}).status_code == 400
    r = call(c, "POST", "/api/fw/filter/update", which="used", admin_password="wrong-password")
    assert r.status_code == 401
    ok(call(c, "POST", f"/api/fw/items/webprofile/{pid}/delete"))
    r = call(c, "POST", "/api/fw/filter/update", which="used")
    assert r.status_code == 400 and "nothing to download" in r.json()["error"]


# ---- what the compiler makes of it ---------------------------------------------------------------------------------------------------------

def base_state(profiles, machines=None, safe=None, now="2026-12-10T10:00:00", edit=None):
    pol = M.default_policy()
    pol["zones"].append({"id": "dmz", "name": "DMZ", "subnet": "10.50.0.0/24", "intra": "allow"})
    pol["schedules"] = [{"id": "office", "name": "Office", "windows": [{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "17:00"}]}]
    pol["web_profiles"] = profiles
    if edit:
        edit(pol)
    pol = M.clean(pol)
    ms = machines or [{"vid": "a1a1a1a1a1", "name": "m1", "zone": "machines", "ip": "10.77.0.11", "role": "staff"}, {"vid": "b2b2b2b2b2", "name": "m2", "zone": "machines", "ip": "10.77.0.12", "role": ""},
                      {"vid": "c3c3c3c3c3", "name": "d1", "zone": "dmz", "ip": "10.50.0.11", "role": ""}]
    for m in ms:
        m["mac"] = C.mac_for(m["vid"])
    return {"policy": pol, "machines": ms, "roles": [], "fqdn": {}, "safe": safe or {}, "uplink": {}, "now": now}


def prof(pid, name, who, **kw):
    return {"id": pid, "name": name, "cats": kw.pop("cats", ["malware"]), "who": who, **kw}


def test_each_machine_uses_its_most_specific_profile():
    st = base_state([prof("p1", "All", ["any"]), prof("p2", "Zone", ["zone:dmz"]), prof("p3", "Staff", ["role:staff"]), prof("p4", "One", ["machine:b2b2b2b2b2"])])
    plan = C.filter_plan(st["policy"], C.check_state(st)["machines"], {}, C.dt.datetime.fromisoformat(st["now"]))
    assert plan["slot_of"] == {"a1a1a1a1a1": 3, "b2b2b2b2b2": 4, "c3c3c3c3c3": 2}                  # role beats zone beats everyone; a machine's own beats all
    assert {p["slot"]: p["machines"] for p in plan["profiles"]} == {2: ["c3c3c3c3c3"], 3: ["a1a1a1a1a1"], 4: ["b2b2b2b2b2"]}      # a profile nobody uses gets no name server
    assert plan["zone_res"]["machines"] == {3: "10.77.0.253", 4: "10.77.0.254"} and plan["zone_res"]["dmz"] == {2: "10.50.0.252"}


def test_a_profile_only_filters_while_its_schedule_is_on_and_only_where_the_server_answers_names():
    ps = [prof("p1", "Office only", ["any"], schedule="office")]
    on = C.build(base_state(ps, now="2026-12-10T10:00:00"))["filter"][0]
    off = C.build(base_state(ps, now="2026-12-12T10:00:00"))["filter"][0]                          # a Saturday
    assert on["active"] and not off["active"]
    st = base_state([prof("p1", "All", ["any"])], edit=lambda p: p["zones"][1].update(host={"dhcp": True, "dns": False, "ping": True}))
    b = C.build(st)
    assert sorted(b["filter"][0]["machines"]) == ["a1a1a1a1a1", "b2b2b2b2b2"]                      # the DMZ does not offer name lookups, so its machine is left out
    assert "dmz" not in b["filter"][0]["resolvers"]


def test_safe_search_needs_an_address_and_a_profile_asking_for_it():
    safe = {"forcesafesearch.google.com": ["216.239.38.120"], "strict.bing.com": ["204.79.197.220"]}
    b = C.build(base_state([prof("p1", "S", ["any"], safe=True)], safe=safe))["filter"][0]
    assert {r["target"] for r in b["safe"]} == {"forcesafesearch.google.com", "strict.bing.com"} and "www.google.com" in b["safe"][0]["names"]
    assert C.build(base_state([prof("p1", "S", ["any"], safe=False)], safe=safe))["filter"][0]["safe"] == []
    assert C.build(base_state([prof("p1", "S", ["any"], safe=True)], safe={}))["filter"][0]["safe"] == []          # lookup failed: nothing is made up
    for bad in ({"evil.example.com": ["1.2.3.4"]}, {"strict.bing.com": ["10.0.0.5"]}, {"strict.bing.com": ["127.0.0.1"]}, {"strict.bing.com": ["not-an-ip"]}):
        with pytest.raises(PolicyError):
            C.build(base_state([prof("p1", "S", ["any"], safe=True)], safe=bad))


def test_forcing_profiles_redirect_name_lookups_and_stop_encrypted_dns_and_others_do_not():
    b = C.build(base_state([prof("p1", "Strict", ["role:staff"], force=True), prof("p2", "Gentle", ["machine:b2b2b2b2b2"], force=False)]))
    lines = b["nft"].splitlines()
    dnat = [ln for ln in lines if "filter-dns" in ln]
    assert len(dnat) == 1 and 'ip saddr 10.77.0.11' in dnat[0] and "ip daddr != 10.77.0.251" in dnat[0] and "dnat ip to 10.77.0.251" in dnat[0] and "th dport 53" in dnat[0]
    dot = [ln for ln in lines if "filter-dot" in ln]
    assert len(dot) == 1 and "ip saddr 10.77.0.11" in dot[0] and "th dport 853" in dot[0] and "drop" in dot[0]
    host = [ln for ln in lines if '"host-dns"' in ln and "udp" in ln][0]
    assert "10.77.0.1, 10.77.0.251, 10.77.0.252" in host                                            # the profiles' servers may be asked, like the server itself
    z = b["zones"][0]
    assert z["resolvers"] == {"1": "10.77.0.251", "2": "10.77.0.252"} and {r["ip"]: r["slot"] for r in z["reservations"]} == {"10.77.0.11": 1, "10.77.0.12": 2}
    if shutil.which("nft"):
        r = subprocess.run(["nft", "-c", "-f", "-"], input=b["nft"], text=True, capture_output=True)
        assert r.returncode == 0 or "ermitted" in r.stderr or "etlink" in r.stderr, r.stderr


# ---- the name-service settings ------------------------------------------------------------------------------------------------------------

def test_main_name_service_listens_on_the_server_address_only_and_tells_each_machine_its_resolver():
    b = C.build(base_state([prof("p1", "Strict", ["role:staff"])]))
    conf = A.dnsmasq_conf(b, "/h", "/p", "/l", ["9.9.9.9"]).splitlines()
    assert "listen-address=10.77.0.1" in conf and "listen-address=10.50.0.1" in conf and not any(ln.startswith("interface=") for ln in conf)
    assert "dhcp-option=tag:zmachines,tag:f0,option:dns-server,10.77.0.1" in conf and "dhcp-option=tag:zmachines,tag:f1,option:dns-server,10.77.0.251" in conf
    assert not any("10.77.0.251" in ln and "listen-address" in ln for ln in conf)                  # the filter's own address belongs to its own instance
    hosts = A.dnsmasq_hosts(b).splitlines()
    assert any(ln.endswith(",set:f1,10.77.0.11,m1") for ln in hosts) and any(ln.endswith(",set:f0,10.77.0.12,m2") for ln in hosts)


def test_a_profile_name_service_blocks_allows_and_forwards():
    st = base_state([prof("p1", "Kids", ["any"], block=["games.example.com", "tube.example"], allow=["ok.games.example.com", "elsewhere.example.org"], safe=True)],
                    safe={"forcesafesearch.google.com": ["216.239.38.120"], "restrict.youtube.com": ["216.239.38.119"]},
                    edit=lambda p: (p["names_local"].append({"id": "n1", "name": "files", "ip": "192.168.1.20"}), p["names_forward"].append({"id": "f1", "domain": "corp.example", "server": "192.168.1.2"})))
    b = C.build(st)
    conf = A.filter_conf(b["filter"][0], b, "/run/f1.hosts", "/run/f1.pid", ["9.9.9.9"]).splitlines()
    assert "listen-address=10.77.0.251" in conf and "listen-address=10.50.0.251" in conf and "addn-hosts=/run/f1.hosts" in conf
    assert "address=/games.example.com/0.0.0.0" in conf and "address=/tube.example/0.0.0.0" in conf
    assert "server=/ok.games.example.com/#" in conf and "server=/elsewhere.example.org/#" not in conf                   # carved out of a blocked parent only
    assert "host-record=forcesafesearch.google.com,216.239.38.120" in conf and any(ln.startswith("cname=www.google.com,") and ln.endswith(",forcesafesearch.google.com") for ln in conf)
    assert all(len(ln.split(",")) <= 10 for ln in conf if ln.startswith("cname="))
    assert "host-record=files,192.168.1.20" in conf and "server=/corp.example/192.168.1.2" in conf and conf.index("server=9.9.9.9") > conf.index("server=/corp.example/192.168.1.2")
    off = C.build(base_state([prof("p1", "Kids", ["any"], schedule="office", block=["games.example.com"], safe=True)], safe={"forcesafesearch.google.com": ["216.239.38.120"]}, now="2026-12-12T10:00:00"))
    quiet = A.filter_conf(off["filter"][0], off, "/h", "/p", []).splitlines()
    assert not any(ln.startswith(("address=", "addn-hosts", "cname=", "host-record=forcesafesearch")) for ln in quiet)       # outside its schedule it answers everything normally
    assert not any(c in "\n\r" for ln in conf for c in ln)
    for ln in conf:                                                                                   # nothing but known settings
        assert ln.startswith(("# ", "no-resolv", "no-hosts", "bind-interfaces", "pid-file=", "cache-size=", "domain-needed", "bogus-priv", "listen-address=", "addn-hosts=", "address=/", "server=",
                              "host-record=", "cname="))


def test_a_new_download_of_a_list_is_put_into_effect(web, monkeypatch):
    c, core = web
    fw = core.fw
    pushed = []
    monkeypatch.setattr(type(fw), "live", property(lambda s: True))
    monkeypatch.setattr(fw, "_push", lambda state: pushed.append(1) or {"ok": True, "version": len(pushed)})
    monkeypatch.setattr(fw, "keep_lists_fresh", lambda pol=None: None)
    ok(call(c, "POST", "/api/fw/items/webprofile", name="School", cats=["malware"], who=["any"]))
    core.create_vm("Other", 0.01, 64, 1)                       # a machine under the profile, so its name service exists
    fw.sync_machines()
    fw.reconcile(force=True)
    n = len(pushed)
    fw.reconcile()
    assert len(pushed) == n                                    # nothing changed: nothing sent to the helper
    fw.lists._save_meta({"malware": {"entries": 5, "bytes": 90, "at": __import__("time").time(), "sha": "aaaa"}})
    fw.reconcile()
    assert len(pushed) == n + 1                                # the list changed on disk: the helper rebuilds the filter
    fw.reconcile()
    assert len(pushed) == n + 1
