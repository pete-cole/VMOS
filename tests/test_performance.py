"""The Performance page: how busy each processor core is, how much memory is in use and by whom, and a short history of both.

The readings come from /proc; the tests give the code a /proc of their own (a folder of small files), so the numbers can be checked to the digit."""
import functools
import http.server
import os
import re
import threading
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import VOL, ADM
from vmos import perf
from vmos.api import create_app
from vmos.core import VMOS

H = {"X-VMOS": "1"}
STATIC = Path(__file__).resolve().parents[1] / "vmos" / "static"
JS = Path(__file__).parent / "js"
MB = 1 << 20


# ---- a /proc of our own ----------------------------------------------------------------------------------------------------------
def write_stat(root, cores):
    """cores: [(user, nice, system, idle, iowait, irq, softirq, steal)] per logical core."""
    lines = ["cpu  " + " ".join(str(sum(c[i] for c in cores)) for i in range(8)) + " 0 0"]
    lines += [f"cpu{i} " + " ".join(map(str, c)) + " 0 0" for i, c in enumerate(cores)]
    (root / "stat").write_text("\n".join(lines + ["intr 1 2 3", "ctxt 5", "processes 7"]) + "\n")


def write_mem(root, total=8000, free=900, cached=2000, buffers=100, avail=3200, swap=0, swapfree=0):
    (root / "meminfo").write_text("\n".join(f"{k}: {v} kB" for k, v in [("MemTotal", total * 1024), ("MemFree", free * 1024), ("MemAvailable", avail * 1024),
                                                                         ("Buffers", buffers * 1024), ("Cached", cached * 1024), ("SwapTotal", swap * 1024), ("SwapFree", swapfree * 1024)]) + "\n")


def add_proc(root, pid, name, anon_mb=None, ppid=1, shmem_mb=0):
    d = root / str(pid)
    d.mkdir()
    lines = [f"Name:\t{name}", f"PPid:\t{ppid}"]
    if anon_mb is not None:                            # a kernel thread has no memory lines at all
        lines += [f"VmRSS:\t{(anon_mb + shmem_mb + 50) * 1024} kB", f"RssAnon:\t{anon_mb * 1024} kB", f"RssFile:\t{50 * 1024} kB", f"RssShmem:\t{shmem_mb * 1024} kB"]
    (d / "status").write_text("\n".join(lines) + "\n")


@pytest.fixture
def proc(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    write_stat(root, [(100, 0, 50, 800, 50, 0, 0, 0), (200, 0, 100, 600, 100, 0, 0, 0)])
    write_mem(root)
    (root / "cpuinfo").write_text("processor\t: 0\nmodel name\t: Fake  Core(TM)   i9\n")
    return root


# ---- reading ---------------------------------------------------------------------------------------------------------------------
def test_every_logical_core_is_read_on_its_own_and_waiting_for_the_disk_is_not_work(proc):
    cores = perf.read_cpu(str(proc))
    assert cores == [(150, 1000), (300, 1000)]          # busy = everything but idle and iowait; the line for all cores together is not a core


def test_time_stolen_by_the_host_is_not_this_cores_own_work_either(proc):
    write_stat(proc, [(100, 0, 50, 800, 50, 0, 0, 60)])             # the same core as the fixture's first one, plus 60 ticks the host kept for itself
    assert perf.read_cpu(str(proc)) == [(150, 1060)]                # busy is unchanged at 150; only the total grew, by the stolen ticks


def test_memory_in_use_is_what_cannot_be_given_back(proc):
    m = perf.read_mem(str(proc))
    assert m["total"] == 8000 * MB and m["available"] == 3200 * MB and m["used"] == 4800 * MB
    assert m["free"] == 900 * MB and m["cache"] == 2100 * MB and m["swap_total"] == 0 and m["swap_used"] == 0
    write_mem(proc, swap=2048, swapfree=1500)
    m = perf.read_mem(str(proc))
    assert m["swap_total"] == 2048 * MB and m["swap_used"] == 548 * MB


def test_a_program_counts_its_own_pages_and_shared_memory_but_not_files_it_merely_has_open(proc):
    add_proc(proc, 10, "worker", anon_mb=300, shmem_mb=20)
    add_proc(proc, 11, "kthreadd", anon_mb=None)
    (proc / "self").mkdir()
    (proc / "12").mkdir()                              # vanished: no status file
    got = perf.read_procs(str(proc))
    assert got == {10: ("worker", 1, 320 * MB)}


def test_an_old_kernel_without_the_split_falls_back_to_the_whole_resident_size(proc):
    d = proc / "20"
    d.mkdir()
    (d / "status").write_text("Name:\told\nPPid:\t1\nVmRSS:\t2048 kB\n")
    assert perf.read_procs(str(proc))[20] == ("old", 1, 2 * MB)


# ---- who holds the memory --------------------------------------------------------------------------------------------------------
def test_the_list_names_the_machine_vmos_its_helpers_and_the_biggest_programs_and_adds_up_the_rest(proc):
    me = 500
    add_proc(proc, me, "python3", anon_mb=400, ppid=1)
    add_proc(proc, 501, "maint_worker", anon_mb=150, ppid=me)               # started by VMOS
    add_proc(proc, 502, "virt-v2v", anon_mb=100, ppid=501)                  # started by a helper of VMOS
    add_proc(proc, 600, "qemu-system-x86", anon_mb=3900, ppid=me)           # the awake machine, also started by VMOS: it is the machine, not a helper
    add_proc(proc, 700, "gnome-shell", anon_mb=500)
    add_proc(proc, 701, "firefox", anon_mb=300)
    add_proc(proc, 702, "firefox", anon_mb=250)
    add_proc(proc, 703, "tiny", anon_mb=5)
    add_proc(proc, 704, "tinier", anon_mb=6)
    rows = perf.breakdown(perf.read_procs(str(proc)), 6000 * MB, me, {600: {"name": "Windows Server", "given": 4096 * MB}})
    by = {r["key"]: r for r in rows}
    assert rows[0]["label"] == "Windows Server" and rows[0]["kind"] == "machine" and rows[0]["bytes"] == 3900 * MB and rows[0]["given"] == 4096 * MB
    assert by["vmos"]["label"] == "Yado One" and by["vmos"]["bytes"] == 400 * MB
    assert by["helpers"]["bytes"] == 250 * MB and by["helpers"]["count"] == 2           # the helper and what it started
    assert by["p:firefox"]["bytes"] == 550 * MB and by["p:firefox"]["count"] == 2        # one line for all of a program's processes
    assert by["p:gnome-shell"]["bytes"] == 500 * MB
    assert "p:tiny" not in by and by["others"]["bytes"] == 11 * MB and by["others"]["count"] == 2        # small programs are added up
    assert by["system"]["bytes"] == 6000 * MB - sum(r["bytes"] for r in rows if r["key"] != "system")    # whatever no program owns
    assert [r["key"] for r in rows[-2:]] == ["others", "system"]                           # the small print last
    assert [r["bytes"] for r in rows[:6]] == sorted((r["bytes"] for r in rows[:6]), reverse=True)


def test_no_system_line_when_the_programs_already_account_for_everything(proc):
    add_proc(proc, 700, "big", anon_mb=900)
    rows = perf.breakdown(perf.read_procs(str(proc)), 920 * MB, 9999, {})
    assert [r["key"] for r in rows] == ["p:big"]


def test_yado_ones_own_row_carries_the_file_indexs_footprint_when_there_is_one(proc):
    """/proc can say how big the Yado One process itself is, but nothing about what is inside it -- that comes from index.stats(), passed
    through as the "index" field of its own row, and only its own row."""
    me = 500
    add_proc(proc, me, "python3", anon_mb=400, ppid=1)
    add_proc(proc, 700, "gnome-shell", anon_mb=500)
    stats = {"db_bytes": 150 * MB, "tables": {"files": 9000}, "overlay_prunable": 42, "overlay_prunable_bytes": 3 * MB}
    by = {r["key"]: r for r in perf.breakdown(perf.read_procs(str(proc)), 1000 * MB, me, {}, index=stats)}
    assert by["vmos"]["index"] == stats
    assert "index" not in by["p:gnome-shell"]                                       # nobody else's row gets it

    without = {r["key"]: r for r in perf.breakdown(perf.read_procs(str(proc)), 1000 * MB, me, {})}
    assert "index" not in without["vmos"]                                          # and it's left out entirely when there is nothing to show


def test_the_view_passes_the_file_indexs_stats_through_to_vmos_own_row(proc, monkeypatch):
    monkeypatch.setattr(perf.time, "sleep", lambda s: None)
    add_proc(proc, 9999, "python3", anon_mb=400)
    stats = {"db_bytes": 1024, "tables": {}, "overlay_prunable": 0, "overlay_prunable_bytes": 0}
    v = perf.Perf(str(proc)).view(9999, {}, now=1000.0, index=stats)
    assert v["uses"][0]["index"] == stats


# ---- sampling --------------------------------------------------------------------------------------------------------------------
def test_a_core_is_as_busy_as_it_was_between_two_readings(proc, monkeypatch):
    monkeypatch.setattr(perf.time, "sleep", lambda s: write_stat(proc, [(150, 0, 100, 900, 50, 0, 0, 0), (300, 0, 150, 650, 100, 0, 0, 0)]))   # the first look needs a second reading
    p = perf.Perf(str(proc))
    first = p.sample(now=1000.0)
    assert first["cores"] == [50.0, 75.0] and first["cpu"] == 62.5                       # 100 of 200 ticks, and 150 of 200
    assert first["total"] == 8000 * MB and first["used"] == 4800 * MB
    write_stat(proc, [(150, 0, 100, 1000, 50, 0, 0, 0), (400, 0, 150, 650, 100, 0, 0, 0)])           # core 0 idle for 100 ticks, core 1 busy for 100
    row = p.sample(now=1003.0)
    assert row["cores"] == [0.0, 100.0] and row["cpu"] == 50.0


def test_time_the_host_steals_from_a_vcpu_is_not_counted_as_this_servers_own_work(proc, monkeypatch):
    # a host that is itself busy with something else (this server usually runs inside a VM) can "steal" a vCPU's ticks instead of giving them
    # to this guest. That must not look like a spike of 100% busy the moment the HOST, not this server, gets busy (see read_cpu's own docstring)
    monkeypatch.setattr(perf.time, "sleep", lambda s: write_stat(proc, [(150, 0, 100, 900, 50, 0, 0, 0), (300, 0, 150, 650, 100, 0, 0, 0)]))
    p = perf.Perf(str(proc))
    first = p.sample(now=1000.0)
    assert first["cores"] == [50.0, 75.0]
    # core 1: nothing of its own happened at all -- the host just stole 100 ticks from it instead of running it
    write_stat(proc, [(150, 0, 100, 1000, 50, 0, 0, 0), (300, 0, 150, 650, 100, 0, 0, 100)])
    row = p.sample(now=1003.0)
    assert row["cores"] == [0.0, 0.0]            # not [0.0, 100.0], which core 1 would show if stolen time were counted as this server's own work


def test_cores_now_reads_fresh_every_call_and_never_feeds_the_history(proc, monkeypatch):
    monkeypatch.setattr(perf.time, "sleep", lambda s: write_stat(proc, [(150, 0, 100, 900, 50, 0, 0, 0), (300, 0, 150, 650, 100, 0, 0, 0)]))
    p = perf.Perf(str(proc))
    assert p.cores_now() == [50.0, 75.0]                                    # the very first look still needs a second reading, just like sample()'s
    write_stat(proc, [(200, 0, 100, 1000, 50, 0, 0, 0), (450, 0, 150, 650, 100, 0, 0, 0)])    # since the reading just above: core 0 did 50 more ticks of work out of 150 elapsed, core 1 150 more out of 150
    assert p.cores_now() == [33.3, 100.0]
    assert len(p.hist) == 0 and p._last == 0.0                             # unlike sample(), it never writes a reading into the history the memory graph reads


def test_readings_come_no_faster_than_every_couple_of_seconds_however_many_pages_ask(proc, monkeypatch):
    monkeypatch.setattr(perf.time, "sleep", lambda s: None)
    p = perf.Perf(str(proc))
    a = p.sample(now=1000.0)
    assert p.sample(now=1000.5) is a and p.sample(now=1001.8) is a and len(p.hist) == 1
    b = p.sample(now=1002.0)
    assert b is not a and len(p.hist) == 2
    assert p.sample(now=1002.1, force=True) is not b and len(p.hist) == 3


def test_the_history_gives_only_what_the_page_does_not_have_yet_and_forgets_the_oldest(proc, monkeypatch):
    monkeypatch.setattr(perf.time, "sleep", lambda s: None)
    p = perf.Perf(str(proc), keep=5)
    for i in range(8):
        write_mem(proc, avail=3000 + i)
        p.sample(now=1000.0 + i * 3)
    assert len(p.hist) == 5
    h = p.history()
    assert [r[0] for r in h] == [1009.0, 1012.0, 1015.0, 1018.0, 1021.0]
    assert p.history(since=1015.0) == [[1018.0, h[3][1], (8000 - 3006) * MB, 3006 * MB], [1021.0, h[4][1], (8000 - 3007) * MB, 3007 * MB]]
    assert p.history(since=2000.0) == []


def test_the_view_has_everything_the_page_draws(proc, monkeypatch):
    monkeypatch.setattr(perf.time, "sleep", lambda s: None)
    add_proc(proc, 700, "gnome-shell", anon_mb=500)
    v = perf.Perf(str(proc)).view(9999, {}, now=1000.0)
    assert v["cpu"]["count"] == 2 and len(v["cpu"]["cores"]) == 2 and v["cpu"]["model"] == "Fake Core(TM) i9" and len(v["cpu"]["load"]) in (0, 3)
    assert v["memory"]["total"] == 8000 * MB and v["uses"][0]["label"] == "gnome-shell" and v["history"][0][0] == 1000.0 and v["interval"] > 0


# ---- the web API and the awake machine -------------------------------------------------------------------------------------------
@pytest.fixture
def site(cfg):
    core = VMOS(cfg)
    c = TestClient(create_app(cfg, core))
    yield c, core
    if core.vault.unlocked:
        core.lock()


def test_only_a_signed_in_console_can_see_it_and_it_reads_the_real_server(site):
    c, core = site
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    ok = c.get("/api/performance")
    assert ok.status_code == 200
    j = ok.json()
    assert j["cpu"]["count"] == len(j["cpu"]["cores"]) >= 1 and all(0 <= x <= 100 for x in j["cpu"]["cores"])
    assert j["memory"]["total"] > 0 and 0 <= j["memory"]["used"] <= j["memory"]["total"] and j["history"] and len(j["history"][0]) == 4
    assert any(r["kind"] == "vmos" and r["bytes"] > 0 for r in j["uses"])
    # the processor grid draws in mCores, not logical cores: MCORES_PER_CORE squares (one real core's worth) per logical core, each exactly as busy as its own real core
    per_core = perf.MCORES_PER_CORE
    assert len(j["cpu"]["mcores"]) == len(j["cpu"]["cores"]) * per_core
    for i, v in enumerate(j["cpu"]["cores"]):
        assert j["cpu"]["mcores"][i * per_core:(i + 1) * per_core] == [v] * per_core
    newer = c.get(f"/api/performance?since={j['time']}").json()
    assert all(p[0] > j["time"] for p in newer["history"])
    cores = c.get("/api/performance/cores").json()                         # the page's own fast poll of just the grid
    assert len(cores["mcores"]) == len(j["cpu"]["mcores"]) and all(0 <= x <= 100 for x in cores["mcores"])
    c.cookies.clear()
    assert c.get("/api/performance").status_code == 401
    assert c.get("/api/performance/cores").status_code == 401


def test_the_awake_machine_is_named_in_the_list_with_what_it_was_given(site, monkeypatch):
    c, core = site
    c.post("/api/init", json={"volume_password": VOL, "admin_password": ADM}, headers=H)
    vm = core.create_vm("Windows Server", 20, 4096, 2)
    vid = vm["id"] if isinstance(vm, dict) else vm
    core.runtime = types.SimpleNamespace(active=vid, proc=types.SimpleNamespace(pid=os.getpid()))
    got = core._perf_machines()
    assert got == {os.getpid(): {"name": "Windows Server", "given": 4096 * MB, "cpus": 2}}
    core.runtime = types.SimpleNamespace(active=None, proc=None)
    assert core._perf_machines() == {}


def test_the_scheduler_keeps_the_history_going_when_nobody_is_looking():
    src = (Path(__file__).resolve().parents[1] / "vmos" / "core.py").read_text()
    assert re.search(r"def _scheduler\(self\):.*?self\.perf\.sample\(\)", src, re.S)


# ---- the page --------------------------------------------------------------------------------------------------------------------
def js(name):
    return (STATIC / "js" / name).read_text(encoding="utf-8")


def test_the_page_is_in_the_menu_and_has_its_own_guide_page():
    main = js("main.js")
    assert '["performance", "Performance"' in main and main.index('"performance"') < main.index('["system"')
    guide = js("guide.js")
    assert "performance: \"performance\"" in guide
    assert (STATIC / "guide" / "performance.html").exists()
    assert (STATIC / "js" / "views" / "performance.js").exists()


def test_the_style_is_a_black_graph_with_yellow_grid_lines_and_squares_that_light_up():
    v = js("views/performance.js")
    css = (STATIC / "css" / "app.css").read_text()
    assert "rgba(255,194,75" in v and "#ffc24b" in v                                  # yellow grid and line
    assert ".pbox{background:#000" in css                                               # on black, whatever the theme
    assert ".core{" in css and "color-mix(in srgb,var(--lit) var(--p)," in css and "var(--line) var(--q)" in css      # idle: the colour of the dark windows of the logo


# ---- the page in a real browser, with a made-up answer from the server ---------------------------------------------------------------
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/test/perf.html":
            body = (JS / "perf_page.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


@pytest.fixture(scope="module")
def static_site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(STATIC)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture()
def page(static_site):
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:                              # pragma: no cover
            pytest.skip(f"no browser: {e}")
        pg = b.new_context(viewport={"width": 1200, "height": 1000}).new_page()
        errors = []
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.goto(static_site + "/test/perf.html")
        pg.wait_for_function("window.ready === true")
        pg.wait_for_selector(".pgraph path")
        yield pg
        assert errors == []
        b.close()


def test_the_squares_are_laid_out_to_suit_the_number_of_cores_and_glow_with_their_load(page):
    got = page.evaluate("""() => { const m = window.mod; return { cols: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 32, 64].map(m.gridCols), glow: [0, 25, 100, -5, 250, undefined].map(m.glow) }; }""")
    assert got["cols"] == [1, 2, 3, 2, 3, 3, 4, 4, 3, 4, 4, 4, 8, 8, 8]
    assert got["glow"] == [0, 0.5, 1, 0, 1, 0]


def test_sixteen_cores_make_sixty_four_mcore_squares_scattered_around_an_eight_by_eight_grid(page):
    r = page.evaluate("""() => { const cv = document.createElement('canvas').getContext('2d', { willReadFrequently: true }); const rgb = (col) => { cv.clearRect(0, 0, 1, 1); cv.fillStyle = col; cv.fillRect(0, 0, 1, 1); return 'rgb(' + [...cv.getImageData(0, 0, 1, 1).data.slice(0, 3)].join(', ') + ')'; };
      const c = [...document.querySelectorAll('.core')]; return { n: c.length, cols: getComputedStyle(document.querySelector('.cores')).gridTemplateColumns.split(' ').length,
      order: window.mod.scatterOrder(64), text: c.map((x) => x.textContent), p: c.map((x) => x.style.getPropertyValue('--p')), q: c.map((x) => x.style.getPropertyValue('--q')),
      hot: c.map((x) => x.classList.contains('hot')), label: c.map((x) => x.getAttribute('aria-label')), bg: c.map((x) => rgb(getComputedStyle(x).backgroundColor)),
      w: c.map((x) => Math.round(x.getBoundingClientRect().width)) }; }""")
    # 16 real cores, each drawn as 4 mCore squares: 64 squares in all, every group of 4 glowing identically -- but, unlike before, scattered
    # around the grid by scatterOrder() rather than sitting together as one obvious block of four
    real = [100, 0, 12, 31, 55, 3, 80, 25, 0, 0, 64, 99, 7, 1, 45, 18]
    expanded = [v for v in real for _ in range(4)]             # logical order: mCore i belongs to real core i // 4
    order = r["order"]                                         # order[i] = the grid position (DOM index) scatterOrder put logical mCore i at
    assert sorted(order) == list(range(64))                    # a true rearrangement of the 64 cells, not a lossy one
    expected_text, expected_label = [None] * 64, [None] * 64
    for i, v in enumerate(expanded):
        expected_text[order[i]] = str(v)
        expected_label[order[i]] = f"mCore {i + 1}: {v}% busy"
    assert r["n"] == 64 and r["cols"] == 8
    assert r["text"] == expected_text and r["label"] == expected_label
    assert r["p"][order[0]] == "100%" and r["q"][order[0]] == "0%"                                           # mCore 1, real core 0 = 100 (order[0] is always 0: see scatterOrder's own docstring)
    assert r["p"][order[4]] == "0%" and r["q"][order[4]] == "100%"                                           # mCore 5, real core 1 = 0: fully the dark of the logo's windows
    hot_logical = [i for i, v in enumerate(expanded) if v > 30.25]                                           # above the glow(v) > 0.55 threshold
    assert sorted(i for i, h in enumerate(r["hot"]) if h) == sorted(order[i] for i in hot_logical)
    assert len(set(r["w"])) == 1 and r["w"][0] > 20                                                          # squares, now a finer grid so each is smaller
    assert r["bg"][order[0]] == "rgb(255, 194, 75)" and r["bg"][order[4]] == "rgb(46, 58, 92)"               # the same two colours as the lit and the dark windows of the mark
    assert len(set(r["bg"])) >= 8                                                                            # in between, every load looks different


def test_one_cores_mcores_land_scattered_around_the_grid_not_boxed_together(page):
    order = page.evaluate("window.mod.scatterOrder(64)")
    assert sorted(order) == list(range(64)) and order != list(range(64))      # a true, genuine rearrangement -- not left in its original order
    for core in range(16):
        positions = order[core * 4:(core + 1) * 4]
        assert len(set(positions)) == 4
        assert not (max(positions) - min(positions) == 3)      # not left as the one contiguous block of four it used to be


def test_the_grid_redraws_itself_about_every_eighth_of_a_second_from_its_own_fast_poll(page):
    before = page.evaluate("window.calls.length")                                     # the slower, fuller poll (memory, uses)
    page.evaluate("window.cores = [7, 0, 12, 31, 55, 3, 80, 25, 0, 0, 64, 99, 7, 1, 45, 18]")   # core 0 changed; everything else is the same
    page.wait_for_function("document.querySelectorAll('.core')[window.mod.scatterOrder(64)[0]].textContent === '7'", timeout=2000)   # the grid changed well before the next slow poll could have run
    page.wait_for_timeout(450)                                                        # at one every eighth of a second, several more polls land in well under half a second
    assert page.evaluate("window.coreCalls.length") >= 3
    assert page.evaluate("window.calls.length") == before                             # none of that came from the slower poll


def test_the_memory_graph_is_black_with_yellow_grid_lines_a_total_a_used_and_an_available_line(page):
    r = page.evaluate("""() => { const g = document.querySelector('.pgraph'), box = document.querySelector('.pbox'); return { bg: getComputedStyle(box).backgroundColor,
      grid: [...g.querySelectorAll('line')].map((l) => l.getAttribute('stroke')), paths: [...g.querySelectorAll('path')].map((p) => p.getAttribute('stroke') + '|' + (p.getAttribute('stroke-dasharray') || '')),
      text: [...g.querySelectorAll('text')].map((t) => t.textContent), readout: document.querySelector('.pread').textContent }; }""")
    assert r["bg"] == "rgb(0, 0, 0)"
    assert len(r["grid"]) >= 10 and all("255,194,75" in x for x in r["grid"])                                    # yellow, all of them
    assert "#ffc24b|" in r["paths"] and "#ffc24b|5 4" in r["paths"]                                              # used (solid), available (dashed)
    assert "Total 7.8 GB" in r["text"] and "0" in r["text"] and "now" in r["text"] and "−5m" in r["text"]
    assert "In use" in r["readout"] and "Available" in r["readout"] and "Total 7.8 GB" in r["readout"]
    assert page.inner_text(".pstats").replace("\n", " ").startswith("Total memory 7.8 GB In use")


def test_the_list_names_who_holds_the_memory_and_the_machine_is_marked_awake(page):
    rows = page.evaluate("""() => [...document.querySelectorAll('#mem-uses .urow')].map((r) => [r.className, r.querySelector('.who b').textContent, r.querySelector('.amt').textContent])""")
    assert rows[0][1] == "Windows Server" and rows[0][0].startswith("urow machine") and rows[0][2] == "3.5 GB"
    assert [r[1] for r in rows] == ["Windows Server", "Yado One", "firefox", "System and drivers", "Available"]
    assert page.evaluate("getComputedStyle(document.querySelector('.urow.machine .who b'), '::after').content") == '"awake"'
    assert "given 4.0 GB" in page.inner_text("#mem-uses .urow.machine")


def test_it_asks_only_for_what_is_new_and_the_pointer_reads_a_moment_off_the_graph(page):
    assert "since=0" in page.evaluate("window.calls[0]")
    page.wait_for_function("window.calls.length >= 2", timeout=8000)
    assert re.search(r"since=\d{9,}", page.evaluate("window.calls[1]"))                                         # from the last reading it already has
    box = page.locator(".pgraph").bounding_box()
    page.mouse.move(box["x"] + box["width"] * 0.5, box["y"] + 100)
    page.wait_for_function("document.querySelector('.pread b').textContent !== 'Now'")
    assert re.match(r"\d{1,2}:\d{2}:\d{2}", page.inner_text(".pread b"))
    assert page.locator(".pgraph circle").count() == 2
    page.mouse.move(5, 5)
    page.wait_for_function("document.querySelector('.pread b').textContent === 'Now'")


def test_choosing_how_far_back_the_graph_goes_changes_its_time_axis(page):
    labels = lambda: page.evaluate("[...document.querySelectorAll('.pgraph text')].map((t) => t.textContent)")
    assert "−5m" in labels()
    page.click("button[data-span='60']")
    assert page.get_attribute("button[data-span='60']", "aria-pressed") == "true" and page.get_attribute("button[data-span='300']", "aria-pressed") == "false"
    assert "−50s" in labels() and "−5m" not in labels()
    page.click("button[data-span='1200']")
    assert "−20m" in labels() or "−15m" in labels()


# ---- the disk (Storage): the same page, a made-up disk of 512 GB with 126 GB used ---------------------------------------------------
def see(page, sel):
    return page.evaluate("(s) => [...document.querySelectorAll(s)].map((e) => e.innerText.replace(/\\s+/g, ' ').trim())", sel)


def open_clean(page):
    page.click("#storage-clean")
    page.wait_for_selector("dialog.modal[open] .cleanlist")


def approve(page, pw="admin-pw-1"):
    page.fill("dialog.modal.admin input[type=password]", pw)
    page.click("dialog.modal.admin .mf .btn.admin")


def test_the_storage_section_shows_total_used_and_available_and_what_is_using_the_disk(page):
    page.wait_for_selector("#storage-card .urow")
    head = page.inner_text("#storage-card .pstats").replace("\n", " ")
    assert head.startswith("Total storage 512 GB In use 126 GB") and "Available 386 GB" in head
    rows = page.evaluate("[...document.querySelectorAll('#storage-card .urow')].map((r) => [r.dataset.key, r.querySelector('.who b').innerText, r.querySelector('.amt').textContent])")
    assert [r[0] for r in rows] == ["disks", "backups", "library", "cache", "outside"]
    assert rows[0][2] == "60 GB" and rows[-1][1] == "Everything else on this disk" and rows[-1][2] == "45 GB"
    assert "another disk" in page.inner_text("#storage-card .urow.elsewhere")                               # not counted against this disk
    assert page.get_attribute("#storage-card .dbar", "aria-label") == "126 GB used of 512 GB, 386 GB available"
    assert page.locator("#storage-card .note").count() == 0                                                  # plenty of room: no warning
    w = page.evaluate("(() => { const b = document.querySelector('#storage-card .dbar'); return b.firstChild.getBoundingClientRect().width / b.getBoundingClientRect().width })()")
    assert 0.24 < w < 0.26                                                                                   # the bar is filled as far as the disk is (126 of 512)


def test_a_row_links_to_the_page_where_it_can_be_dealt_with_and_the_machines_are_listed_biggest_first(page):
    page.wait_for_selector("#storage-card .urow")
    assert page.get_attribute("#storage-card .urow[data-key=backups] a", "href") == "#/security"
    page.click("#storage-card details summary")
    rows = see(page, "#storage-card .mrow")
    assert rows[0].startswith("Old test") and "unchanged for 80 days" in rows[0] and "Can be erased from Machines." in rows[0]
    assert rows[1].startswith("Windows Server") and "It is awake now." in rows[1] and "changed today" in rows[1]


def test_a_nearly_full_disk_is_flagged_and_says_what_clearing_would_free(page):
    page.wait_for_selector("#storage-card .urow")
    page.evaluate("window.stor.level = 'low'; window.stor.available = 40 * (1 << 30)")
    page.click("#storage-card .uhead .btn")
    page.wait_for_selector("#storage-card .note.warn")
    assert "getting full" in page.inner_text("#storage-card .note") and "Only 40 GB is left" in page.inner_text("#storage-card .note") and "1.2 GB" in page.inner_text("#storage-card .note")
    page.evaluate("window.stor.level = 'critical'; window.stor.available = 1 << 30")
    page.click("#storage-card .uhead .btn")
    page.wait_for_selector("#storage-card .note.bad")
    assert page.get_attribute("#storage-card .dbar", "class") == "dbar critical"


def test_the_disk_is_read_on_its_own_slower_clock_not_with_every_memory_reading(page):
    page.wait_for_selector("#storage-card .urow")
    page.wait_for_function("window.calls.length >= 2", timeout=8000)
    assert len(page.evaluate("window.scalls")) == 1 and page.evaluate("window.scalls[0]") == "/api/storage"
    page.click("#storage-card .uhead .btn")
    page.wait_for_function("window.scalls.length === 2")
    assert page.evaluate("window.scalls[1]") == "/api/storage?refresh=true"


def test_the_clean_up_button_follows_the_list_and_only_the_leftovers_are_ticked_for_you(page):
    page.wait_for_selector("#storage-card .urow")
    assert page.inner_text("#storage-clean").strip() == "Clean up system storage"
    assert page.evaluate("document.querySelector('#storage-clean').compareDocumentPosition(document.querySelector('#storage-card .uses')) & Node.DOCUMENT_POSITION_PRECEDING") != 0     # after the list
    open_clean(page)
    ticked = page.evaluate("[...document.querySelectorAll('.cleanlist input')].map((c) => [c.dataset.id, c.checked])")
    assert ticked == [["temp", True], ["leftover:abc", False], ["image:ubuntu.iso", False], ["machine:old1", False]]
    assert [t for t in see(page, ".cgroup b")] == ["Safe to clear", "Have a look first", "Erases a machine for good"]
    assert page.inner_text(".ctotal").strip() == "You will free about 1.2 GB"
    page.check("#cl-image\\:ubuntu\\.iso")
    assert page.inner_text(".ctotal").strip() == "You will free about 5.7 GB"
    assert "Clear 2 things" in page.inner_text("dialog.modal .mf")
    page.uncheck("#cl-temp"); page.uncheck("#cl-image\\:ubuntu\\.iso")
    assert page.is_disabled("dialog.modal .mf .btn.primary")                                                  # nothing chosen, nothing to press


def test_clearing_asks_for_the_admin_password_then_sends_only_what_was_ticked_and_says_what_was_freed(page):
    page.wait_for_selector("#storage-card .urow")
    open_clean(page)
    page.click("dialog.modal .mf .btn.primary")
    page.wait_for_selector("dialog.modal.admin")
    approve(page)
    page.wait_for_function("window.cleaned.length === 1")
    assert page.evaluate("window.cleaned[0]") == {"ids": ["temp"], "admin_password": "admin-pw-1"}
    page.wait_for_selector(".toast.ok")
    assert page.inner_text(".toast.ok").strip() == "Freed 1.0 GB."
    page.wait_for_function("document.querySelectorAll('dialog.modal[open]').length === 0")
    page.wait_for_function("window.scalls.at(-1) === '/api/storage?refresh=true'")                              # measured again afterwards


def test_a_machine_is_erased_only_after_a_second_question_and_the_password(page):
    page.wait_for_selector("#storage-card .urow")
    open_clean(page)
    page.uncheck("#cl-temp"); page.check("#cl-machine\\:old1")
    page.click("dialog.modal .mf .btn.primary")
    page.wait_for_selector("dialog.modal .mf .btn.danger")
    q = page.inner_text("dialog.modal:last-of-type")
    assert "“Old test”" in q and "cannot be brought back" in q
    assert page.evaluate("window.cleaned.length") == 0                                                       # asked, not yet done
    page.click("dialog.modal .mf .btn.danger")
    page.wait_for_selector("dialog.modal.admin")
    approve(page)
    page.wait_for_function("window.cleaned.length === 1")
    assert page.evaluate("window.cleaned[0].ids") == ["machine:old1"]


def test_saying_no_to_the_erase_question_clears_nothing(page):
    page.wait_for_selector("#storage-card .urow")
    open_clean(page)
    page.check("#cl-machine\\:old1")
    page.click("dialog.modal .mf .btn.primary")
    page.wait_for_selector("dialog.modal .mf .btn.danger")
    page.click("dialog.modal:last-of-type .mf .btn.ghost")
    page.wait_for_function("document.querySelectorAll('dialog.modal[open]').length === 1")
    assert page.evaluate("window.cleaned.length") == 0 and page.locator("dialog.modal.admin").count() == 0


def test_what_could_not_be_cleared_is_named_with_its_reason_and_the_rest_still_goes(page):
    page.wait_for_selector("#storage-card .urow")
    open_clean(page)
    page.check("#cl-image\\:ubuntu\\.iso")
    page.click("dialog.modal .mf .btn.primary")
    approve(page)
    page.wait_for_selector(".toast.error")
    t = page.inner_text(".toast.error")
    assert "Freed 1.0 GB" in t and "Installer disc ubuntu.iso" in t and "It is in use by a machine." in t
    assert page.evaluate("window.cleaned[0].ids") == ["temp", "image:ubuntu.iso"]


def test_a_wrong_password_is_explained_in_the_dialog_and_it_stays_open(page):
    page.wait_for_selector("#storage-card .urow")
    page.evaluate("window.cleanFail = 'That admin password is not right.'")
    open_clean(page)
    page.click("dialog.modal .mf .btn.primary")
    approve(page, "nope")
    page.wait_for_selector(".cleanlist .err")
    assert page.inner_text(".cleanlist .err") == "That admin password is not right."
    assert page.locator("dialog.modal[open] .cleanlist").count() == 1 and not page.is_disabled("dialog.modal .mf .btn.primary")


def test_with_nothing_to_clear_the_dialog_says_so_and_only_closes(page):
    page.wait_for_selector("#storage-card .urow")
    page.evaluate("window.stor.items = []")
    page.click("#storage-card .uhead .btn")
    page.wait_for_function("document.querySelector('#storage-card .stfoot .hint').innerText.startsWith('Nothing is waiting')")
    open_clean(page)
    assert "nothing to clear" in page.inner_text(".cleanlist").lower()
    assert see(page, "dialog.modal .mf .btn") == ["Close"]
