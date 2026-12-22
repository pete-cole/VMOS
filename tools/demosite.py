"""A real VMOS program on a throw-away vault, with a pretend hypervisor, served on a local port. Used to take the pictures of pages that travel with a preview (tools/stage.py)
and by the browser tests. Nothing here starts a virtual machine or touches the network; the screens, the people, the machines and the settings are real."""
from __future__ import annotations

import dataclasses
import os
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VOL, ADM = "Demo-Volume-Pass-2026!x", "Demo-Admin-Pass-2026!y"
MEMBER_EMAIL, MEMBER_PW = "visitor@example.com", "Visitor-Pass-2026!x"       # a made-up visitor who already joined the Public Preview by e-mail


class DemoRuntime:
    """Stands in for QEMU: one machine, same interface. The preview gives each machine its own (see Pool), so several can be awake together."""

    def __init__(self, cfg):
        self.cfg, self.vm = cfg, None

    @property
    def active(self):
        return self.vm

    def start(self, vm, sock, ram_state=None, key=None, vnc_display=0, **kw):
        (self.cfg.ram_dir / vm["id"] / "outbox").mkdir(parents=True, exist_ok=True)
        self.vm = vm["id"]
        return {"vnc": "127.0.0.1:5900", "vnc_password": "x", "resumed": bool(ram_state)}

    def freeze(self, out, key):
        from vmos.crypto import StreamEnc
        out.write_bytes(b"VMOSRAM1" + StreamEnc(key).seal(b"ram"))
        self.stop()

    def stop(self):
        shutil.rmtree(self.cfg.ram_dir / self.vm, ignore_errors=True)
        self.vm = None


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Site:
    def __init__(self, root: Path | None = None, *, staging=False, seed=True, templates=False, previewer=False, **over):
        import sys
        sys.path.insert(0, str(ROOT))
        os.environ.setdefault("VMOS_MAINT", "0")
        from vmos.api import create_app
        from vmos.config import Config
        from vmos.core import VMOS
        from vmos.runtime import Pool
        self.root = Path(root or tempfile.mkdtemp(prefix="vmos-demo-"))
        self.port = free_port()
        c = Config(vault_dir=self.root / "vault", run_dir=self.root / "run", ram_dir=self.root / "ram", backup_dir=self.root / "bk", images_dir=self.root / "images", cache_dir=self.root / "cache",
                   catalog_extra=self.root / "none.json", net_mode="none", kdf_t=1, kdf_m=1024, kdf_p=1, vuln_auto=False, port=self.port, staging=staging,
                   dev_dir=self.root / "dev", devops_dir=self.root / "ops", live_app=self.root / "live-app", staging_app=self.root / "staging-app")
        self.cfg = dataclasses.replace(c, **over) if over else c
        self.core = VMOS(self.cfg, runtime=Pool(self.cfg, make=DemoRuntime))
        self.core._cap_probe = {"meminfo": (16 << 30, 12 << 30), "cores": 8, "load": 0.4, "pressure": 0.0, "rss": {}}       # the preview pretends to be a roomy server
        self.core.init(VOL, ADM)
        if seed:
            self.seed()
        if seed and templates:
            self.seed_template()
        if seed and previewer:
            self.seed_previewer()
        self.app = create_app(self.cfg, self.core)
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = None

    def seed(self):
        """A few people and machines, so the screens have something on them."""
        c = self.core
        for name, pw in (("alice", "Alice-Pass-2026!x"), ("bob", "Bobby-Pass-2026!x")):
            c.create_user(name, pw, "user", ADM)
        for name, mem, cpus in (("Accounts desk", 2048, 2), ("Design studio", 4096, 4), ("Test server", 1024, 1)):
            c.create_vm(name, 0.01, mem, cpus)

    def seed_template(self):
        """A template (a sealed copy of a machine, kept out of the Machines list) and a machine made from it, for the Templates page to show."""
        c = self.core
        src = next(v["id"] for v in c.index.vms() if v["name"] == "Accounts desk")
        tpl = c.make_template(src, "Office desktop", "Browser, office suite and the shared printer", ADM)["vm_id"]
        c.make_machine(tpl, "Front desk PC", 2048, 2, ADM)
        c.tpl_jobs.clear()                                                  # made before anyone looked: no "ready" cards on the page

    def seed_previewer(self):
        """The Public Preview switched on, with the hidden Preview person, one machine of yours given to it ("Test server"), a visitor who has already joined by e-mail, and two made-up
        visitor notes, for the Developers page and the Home page to show."""
        c = self.core
        c.previewer.enable("user")
        c.give_to_preview(next(v["id"] for v in c.index.vms() if v["name"] == "Test server"), ADM)
        from vmos.signup import member_name
        u = c.accounts.create(member_name(MEMBER_EMAIL), MEMBER_PW, c.previewer.role(), hidden=True)
        c.previewer.add_member(u["id"], MEMBER_EMAIL)
        c.previewer.add_note("Preview", "comment", "The portal was quick to open and easy to follow.", "Sam", "demo-1", ip="203.0.113.24", place="Lisbon, Portugal")
        c.previewer.add_note("Preview", "idea", "Could the machine list show how much disk each one uses?", "", "demo-2", ip="198.51.100.7", place="Toronto, Ontario, Canada")
        import time as _t                                                   # made-up visitors (addresses reserved for examples), for the visitor log
        now = _t.time()
        for hrs, ip, place in ((30, "203.0.113.24", "Lisbon, Portugal"), (26, "198.51.100.7", "Toronto, Ontario, Canada"), (5, "192.0.2.88", "Kyiv, Kyiv City, Ukraine"),
                               (2, "203.0.113.24", "Lisbon, Portugal"), (0.4, "198.51.100.90", "Germany")):
            c.previewer.record_visit(ip, place, at=now - hrs * 3600)

    def start(self):
        import uvicorn
        self.server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="warning", lifespan="off"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(200):
            if self.server.started:
                return self
            time.sleep(0.05)
        raise RuntimeError("the demo site did not start")

    def stop(self):
        if self.server:
            self.server.should_exit = True
            self.thread.join(5)
        try:
            self.core.lock()
        except Exception:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()
