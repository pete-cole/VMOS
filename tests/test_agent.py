import hashlib, json, os, socket, stat, struct, sys, threading, time
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
import vmos_agent as ga
from vmos.agent import AgentLink, safe_name

FSID = "11111111222233334444555555555555"
sha = lambda b: hashlib.sha256(b).hexdigest()


def wait(cond, t=5):
    end = time.time() + t
    while time.time() < end:
        if cond(): return True
        time.sleep(0.02)
    return False


class Prov:
    def __init__(self): self.rows, self.blobs, self.marks, self.files = [], {}, {}, {}
    def pending(self): return [r for r in self.rows if r["id"] not in self.marks]
    def data(self, r): return self.blobs[r["id"]]
    def mark(self, rid, status, detail, s): self.marks[rid] = (status, detail, s)
    def accept_file(self, name, data):
        if name == "huge.bin": return "outbox full"
        self.files[name] = data


def row(i, data, **kw):
    r = dict(id=i, kind="edit", fsid=FSID, rel="/docs/a.txt", base_sha="", version=2); r.update(kw); return r, data


@pytest.fixture
def rig(tmp_path):
    root = tmp_path / "guestroot"; (root / "docs").mkdir(parents=True)
    (tmp_path / "agent.json").write_text(json.dumps({"roots": {FSID: str(root)}}))
    h, g = socket.socketpair()
    agent = ga.Agent(ga.Chan(sock=g), str(tmp_path / "agent.json"), str(tmp_path / "inbox"), str(tmp_path / "outbox"), roots_fn=lambda: {})
    def run():
        try: agent.run()
        except (OSError, EOFError, ga.ProtocolError): pass
    threading.Thread(target=run, daemon=True).start()
    prov = Prov(); link = AgentLink(h, prov, "vm1")
    class R: pass
    r = R(); r.root, r.agent, r.prov, r.link, r.tmp, r.h, r.g = root, agent, prov, link, tmp_path, h, g
    def add(i, data, **kw):
        rw, d = row(i, data, **kw); prov.rows.append(rw); prov.blobs[i] = d
    r.add = add
    yield r
    link.close(); g.close()


def test_in_place_edit_preserves_mode_and_is_atomic(rig):
    f = rig.root / "docs" / "a.txt"; f.write_text("old"); os.chmod(f, 0o640)
    rig.add(1, b"new content", base_sha=sha(b"old"))
    rig.link.start()
    assert wait(lambda: 1 in rig.prov.marks)
    assert rig.prov.marks[1][0] == "applied" and f.read_bytes() == b"new content"
    assert stat.S_IMODE(f.stat().st_mode) == 0o640
    assert not list((rig.root / "docs").glob(".*vmos-tmp"))                      # no temp debris
    assert rig.prov.marks[1][2] == sha(b"new content") and rig.link.connected and rig.link.info["os"] == "linux"


def test_large_file_is_chunked_and_verified(rig):
    big = os.urandom(400_000)
    rig.add(1, big, rel="/big.bin"); rig.link.start()
    assert wait(lambda: 1 in rig.prov.marks) and (rig.root / "big.bin").read_bytes() == big


def test_conflict_never_overwrites_guest_changes(rig):
    f = rig.root / "docs" / "a.txt"; f.write_text("guest changed this after the host read it")
    rig.add(1, b"host edit", base_sha=sha(b"the original"))
    rig.link.start(); assert wait(lambda: 1 in rig.prov.marks)
    st, detail, _ = rig.prov.marks[1]
    assert st == "conflict" and f.read_text().startswith("guest changed")       # untouched
    assert (rig.root / "docs" / "a.txt.vmos-conflict-v2").read_bytes() == b"host edit" and "vmos-conflict" in detail


def test_already_applied_is_idempotent_and_missing_file_is_created(rig):
    (rig.root / "docs" / "a.txt").write_bytes(b"same")
    rig.add(1, b"same", base_sha="whatever"); rig.add(2, b"fresh", rel="/docs/new.txt")
    rig.link.start(); assert wait(lambda: len(rig.prov.marks) == 2)
    assert rig.prov.marks[1][1] == "already up to date" and (rig.root / "docs" / "new.txt").read_bytes() == b"fresh"


def test_unmapped_filesystem_is_refused_not_guessed(rig):
    rig.add(1, b"x", fsid="deadbeef" * 4); rig.link.start(); assert wait(lambda: 1 in rig.prov.marks)
    assert rig.prov.marks[1][0] == "unmapped" and "no mounted filesystem" in rig.prov.marks[1][1]


def test_traversal_in_target_path_is_rejected(rig):
    rig.add(1, b"pwn", rel="/../../etc/cron.d/evil"); rig.add(2, b"pwn", rel="/docs/../../x")
    rig.link.start(); assert wait(lambda: len(rig.prov.marks) == 2)
    assert {rig.prov.marks[1][0], rig.prov.marks[2][0]} == {"error"} and not (rig.tmp / "x").exists()


def test_inbox_kind_lands_in_agent_inbox(rig):
    rig.add(1, b"from vm2", kind="inbox", fsid="", rel="transfers/vm2/report.txt"); rig.link.start()
    assert wait(lambda: 1 in rig.prov.marks) and (rig.tmp / "inbox/transfers/vm2/report.txt").read_bytes() == b"from vm2"


def test_late_edit_is_pushed_to_connected_guest(rig):
    rig.link.start(); assert wait(lambda: rig.link.connected)
    rig.add(7, b"live edit"); assert rig.link.push() == 1 and wait(lambda: 7 in rig.prov.marks)
    assert rig.link.push() == 0                                                 # nothing re-sent once acknowledged


def test_guest_outbox_files_reach_host_and_are_acked(rig):
    rig.link.start(); (rig.tmp / "outbox").mkdir(exist_ok=True); p = rig.tmp / "outbox" / "report.pdf"; p.write_bytes(b"%PDF" * 50000)
    os.utime(p, (time.time() - 5,) * 2)
    assert wait(lambda: "report.pdf" in rig.prov.files, 8) and rig.prov.files["report.pdf"] == b"%PDF" * 50000
    assert wait(lambda: (rig.tmp / "outbox/.sent/report.pdf").exists())        # agent only archives after host ack
    h = rig.tmp / "outbox" / "huge.bin"; h.write_bytes(b"z"); os.utime(h, (time.time() - 5,) * 2)
    assert wait(lambda: (rig.tmp / "outbox/.rejected/huge.bin").exists(), 8)


# ---------------------------------------------------------------- hostile guest -> host
def frame(o): d = json.dumps(o).encode(); return struct.pack(">I", len(d)) + d


@pytest.fixture
def evil():
    h, g = socket.socketpair(); prov = Prov(); link = AgentLink(h, prov, "vm1").start()
    yield g, link, prov; link.close(); g.close()


def read_frames(g, n=1, t=3):
    g.settimeout(t); out = []
    try:
        while len(out) < n:
            ln = struct.unpack(">I", g.recv(4))[0]; out.append(json.loads(g.recv(ln)))
    except (socket.timeout, struct.error): pass
    return out


def test_hostile_filenames_are_neutralised(evil):
    g, link, prov = evil
    for i, name in enumerate(["../../etc/passwd", "..\\..\\evil.dll", "/abs/path.txt", ".hidden", "", "a" * 300, "ok\x00.txt"]):
        data = b"data"
        g.sendall(frame({"t": "send_begin", "xid": i, "name": name, "size": 4, "sha256": sha(data)}))
        g.sendall(frame({"t": "send_chunk", "xid": i, "off": 0, "b64": "ZGF0YQ=="})); g.sendall(frame({"t": "send_end", "xid": i}))
    time.sleep(0.8)
    assert set(prov.files) <= {"passwd", "evil.dll", "path.txt", "ok_.txt"} and all(os.sep not in n for n in prov.files)
    assert safe_name("../../etc/passwd") == "passwd" and safe_name(".ssh") is None and safe_name("") is None


def test_oversized_frame_drops_connection(evil):
    g, link, _ = evil; g.sendall(struct.pack(">I", 50 * 1024 * 1024) + b"x" * 100)
    assert wait(lambda: link.closed)


def test_declared_size_cannot_be_exceeded_or_forged(evil):
    g, link, prov = evil; d = b"A" * 10
    g.sendall(frame({"t": "send_begin", "xid": 1, "name": "a.txt", "size": 5, "sha256": sha(d)}))
    g.sendall(frame({"t": "send_chunk", "xid": 1, "off": 0, "b64": "QUFBQUFBQUFBQQ=="}))     # 10 bytes > declared 5
    g.sendall(frame({"t": "send_begin", "xid": 2, "name": "b.txt", "size": 3, "sha256": sha(b"abc")}))
    g.sendall(frame({"t": "send_chunk", "xid": 2, "off": 0, "b64": "eHl6"})); g.sendall(frame({"t": "send_end", "xid": 2}))  # wrong checksum
    time.sleep(0.6); assert prov.files == {}


def test_garbage_and_forged_acks_are_ignored_then_cut_off(evil):
    g, link, prov = evil
    g.sendall(frame({"t": "ack", "id": 999, "status": "applied"}))                          # ack for something never sent
    for _ in range(12): g.sendall(frame({"t": "exec", "cmd": "rm -rf /"}))                   # no such message exists
    assert wait(lambda: link.closed) and prov.marks == {}


def test_invalid_json_does_not_crash_host(evil):
    g, link, _ = evil; g.sendall(struct.pack(">I", 5) + b"{not}")
    time.sleep(0.3); assert not link.closed


# ---------------------------------------------------------------- guest-side helpers
def test_safe_join():
    assert ga.safe_join("/r", "/a/b.txt") == "/r/a/b.txt" and ga.safe_join("/r", "a\\b") == "/r/a/b"
    for bad in ("", "/", "/../x", "a/../../b", ".."): 
        with pytest.raises(ValueError): ga.safe_join("/r", bad)


def test_linux_root_discovery_from_mountinfo_and_by_uuid(tmp_path):
    dev = tmp_path / "vda1"; dev.touch(); by = tmp_path / "by-uuid"; by.mkdir()
    (by / "11111111-2222-3333-4444-555555555555").symlink_to(dev)
    mi = tmp_path / "mountinfo"
    mi.write_text(f"36 35 98:0 / /data rw,noatime - ext4 {dev} rw\n40 35 98:0 /sub /data/bind rw - ext4 {dev} rw\n")
    roots = ga.linux_roots(str(mi), str(by))
    assert roots[FSID] == "/data"                                                          # shallowest mount wins
    a = ga.Agent(None, "/nonexistent", roots_fn=lambda: roots)
    assert a.root_for(FSID) == "/data" and a.root_for("11111111-2222-3333-4444-555555555555") == "/data" and a.root_for("ff" * 16) is None


def test_repeat_hello_does_not_resend_but_restarted_agent_does(evil):
    g, link, prov = evil
    rw, d = row(5, b"payload"); prov.rows.append(rw); prov.blobs[5] = d
    def puts(n_wait):
        time.sleep(n_wait); g.settimeout(0.3); c = 0
        try:
            while True:
                ln = struct.unpack(">I", g.recv(4))[0]; m = json.loads(g.recv(ln))
                c += m["t"] == "put_begin"
        except (socket.timeout, struct.error): return c
    g.sendall(frame({"t": "hello", "session": "aaa"})); assert puts(0.4) == 1
    g.sendall(frame({"t": "hello", "session": "aaa"})); assert puts(0.4) == 0      # agent answered a hello_req: nothing new to send
    g.sendall(frame({"t": "hello", "session": "bbb"})); assert puts(0.4) == 1      # agent restarted: it has lost state, resend
