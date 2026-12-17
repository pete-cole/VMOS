"""Which Ubuntu archive the server can reach and why not (vmos/aptnet.py), and how the directory page tells it. Names, files and answers are played by fakes: no network is used."""
import socket
import urllib.error
from pathlib import Path

import pytest

from vmos import aptnet as A

HERE = Path(__file__).resolve().parent.parent
NEW_FORMAT = """Types: deb
URIs: http://ua.archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main restricted universe multiverse

Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
"""


def apt(tmp_path, sources=None, lists=None, conf=None):
    root = tmp_path / "apt"
    (root / "sources.list.d").mkdir(parents=True)
    (root / "apt.conf.d").mkdir()
    for name, text in (sources or {}).items():
        (root / "sources.list.d" / name).write_text(text)
    for name, text in (lists or {}).items():
        (root / name if name == "sources.list" else root / "sources.list.d" / name).write_text(text)
    for name, text in (conf or {}).items():
        (root / "apt.conf.d" / name).write_text(text)
    return str(root)


def test_the_servers_own_mirror_comes_first_and_other_repositories_and_security_only_entries_are_left_out(tmp_path):
    root = apt(tmp_path, {"ubuntu.sources": NEW_FORMAT})
    assert A.configured_mirrors(root) == ["http://ua.archive.ubuntu.com/ubuntu"]
    assert A.candidates(root) == ["http://ua.archive.ubuntu.com/ubuntu", A.DEFAULT]


def test_the_older_one_line_format_and_its_options_are_read_too(tmp_path):
    root = apt(tmp_path, lists={"sources.list": "# comment\ndeb [arch=amd64 signed-by=/x.gpg] http://mirror.corp.example/ubuntu noble main restricted universe multiverse\n"
                                                "deb http://mirror.corp.example/ubuntu noble-security main universe\ndeb https://ppa.example/ubuntu noble main\n"})
    assert A.configured_mirrors(root) == ["http://mirror.corp.example/ubuntu"]


def test_with_nothing_configured_the_standard_address_is_used(tmp_path):
    assert A.candidates(apt(tmp_path)) == [A.DEFAULT]
    assert A.candidates(str(tmp_path / "missing")) == [A.DEFAULT]


def test_a_mirror_that_is_not_a_plain_web_address_is_ignored(tmp_path):
    root = apt(tmp_path, {"u.sources": "Types: deb\nURIs: mirror+file:/etc/apt/mirrors.txt http://ok.example/ubuntu\nSuites: noble\nComponents: main universe\n"})
    assert A.configured_mirrors(root) == ["http://ok.example/ubuntu"]


def test_the_proxy_comes_from_the_environment_then_from_apt_and_direct_means_none(tmp_path):
    root = apt(tmp_path, conf={"10proxy": 'Acquire::http::Proxy "http://proxy.corp:3128";\n', "20proxy": 'Acquire::https::Proxy "DIRECT";\n'})
    assert A.proxy(root, env={}) == "http://proxy.corp:3128"
    assert A.proxy(root, env={"http_proxy": "http://env.example:8080/"}) == "http://env.example:8080"
    assert A.proxy(apt(tmp_path / "b", conf={"10": 'Acquire::http::Proxy "http://p:1";\n', "20": 'Acquire::http::Proxy "DIRECT";\n'}), env={}) == ""
    assert A.proxy(apt(tmp_path / "c"), env={}) == ""
    assert A.proxy(apt(tmp_path / "d", conf={"10": 'Acquire::http::Proxy "http://p q;rm -rf";\n'}), env={}) == ""         # not a web address: ignored


class FakeOpener:
    def __init__(self, exc=None):
        self.exc, self.seen = exc, []

    def open(self, req, timeout=0):
        self.seen.append((req.full_url, dict(req.header_items())))
        if self.exc:
            raise self.exc
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n):
        return b"-----BEGIN PGP"


def probe_with(monkeypatch, exc=None, dns=None, proxy_url=""):
    op = FakeOpener(exc)
    monkeypatch.setattr(A.urllib.request, "build_opener", lambda *a: op)

    def gai(host, port):
        if dns:
            raise socket.gaierror(-2, "Name or service not known")
        return [(2, 1, 6, "", ("1.2.3.4", 80))]
    monkeypatch.setattr(A.socket, "getaddrinfo", gai)
    return A.probe("http://ua.archive.ubuntu.com/ubuntu", proxy_url), op


def test_a_mirror_that_answers_is_reachable_and_the_request_is_a_small_one(monkeypatch):
    (ok, why), op = probe_with(monkeypatch)
    assert ok and why == "" and op.seen[0][0] == "http://ua.archive.ubuntu.com/ubuntu/dists/noble/InRelease" and op.seen[0][1]["Range"] == "bytes=0-63"


@pytest.mark.parametrize("exc,dns,words", [
    (None, True, "cannot look up the name ua.archive.ubuntu.com"),
    (urllib.error.URLError(socket.timeout("timed out")), False, "did not answer within 8 seconds"),
    (urllib.error.URLError(ConnectionRefusedError(111, "refused")), False, "refused the connection"),
    (urllib.error.URLError(OSError(101, "Network is unreachable")), False, "no route to ua.archive.ubuntu.com"),
    (urllib.error.HTTPError("u", 403, "Forbidden", {}, None), False, "refused it (403)"),
    (urllib.error.HTTPError("u", 407, "Proxy", {}, None), False, "needs a user name and password"),
    (urllib.error.HTTPError("u", 404, "NF", {}, None), False, "does not have the Ubuntu files"),
    (urllib.error.HTTPError("u", 502, "Bad", {}, None), False, "error (502)"),
])
def test_each_way_it_can_fail_is_told_in_plain_words(monkeypatch, exc, dns, words):
    (ok, why), _ = probe_with(monkeypatch, exc, dns)
    assert not ok and words in why


def test_a_server_that_says_the_range_is_wrong_is_still_a_server_that_answered(monkeypatch):
    (ok, _), _ = probe_with(monkeypatch, urllib.error.HTTPError("u", 416, "Range", {}, None))
    assert ok


def test_through_a_proxy_the_name_is_not_looked_up_here(monkeypatch):
    (ok, _), _ = probe_with(monkeypatch, dns=True, proxy_url="http://proxy.corp:3128")
    assert ok                                                           # the proxy looks it up; this server only needs the proxy


def test_reach_falls_back_to_the_standard_address_and_remembers_the_proxy(tmp_path):
    root = apt(tmp_path, {"ubuntu.sources": NEW_FORMAT}, conf={"p": 'Acquire::http::Proxy "http://proxy.corp:3128";\n'})
    calls = []

    def fake(m, px, timeout):
        calls.append((m, px))
        return (m == A.DEFAULT, "" if m == A.DEFAULT else "no")
    r = A.reach(root, env={}, probe_fn=fake)
    assert r["ok"] and r["mirror"] == A.DEFAULT and r["proxy"] == "http://proxy.corp:3128" and [c[0] for c in calls] == ["http://ua.archive.ubuntu.com/ubuntu", A.DEFAULT]


def test_when_nothing_answers_the_reason_is_about_the_servers_own_mirror(tmp_path):
    root = apt(tmp_path, {"ubuntu.sources": NEW_FORMAT})
    r = A.reach(root, env={}, probe_fn=lambda m, px, t: (False, "reason for " + m))
    assert not r["ok"] and r["mirror"] == "http://ua.archive.ubuntu.com/ubuntu" and r["why"] == "reason for http://ua.archive.ubuntu.com/ubuntu" and len(r["tried"]) == 2


def test_the_copy_the_build_script_runs_is_the_same_file():
    assert (HERE / "vmos" / "aptnet.py").read_bytes() == (HERE / "tools" / "directory" / "aptnet.py").read_bytes()


def test_the_build_script_uses_it_and_passes_the_proxy_on():
    sh = (HERE / "tools" / "directory" / "build.sh").read_text()
    assert 'aptnet.py" pick' in sh and 'export http_proxy="$PROXY"' in sh and "Acquire::http::Proxy" in sh and "VMOS_DIR_MIRROR:-}" in sh
