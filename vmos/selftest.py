"""Built-in self-test: boots a tiny guest from YOUR encrypted vault and proves each link of the chain really works.

The guest is a 512-byte boot sector (selftest/boot.asm). It prints a banner and runs a 32-bit counter in video memory.
Because we read that memory straight from QEMU, every check below is evidence, not a guess:
  banner present            -> the guest booted from the encrypted disk through NBD
  counter rising            -> it is executing
  counter higher after thaw -> memory was frozen to the vault and resumed (a reboot would restart it near zero)
"""
import re
import socket
import threading
import time
import uuid

BOOT_SECTOR = bytes.fromhex(
    "fa31c08ed88ed0bc007cfbb80300cd10be507cac84c07409b40ebb0700cd10eb"
    "f2b800b88ec06631db6643bf9c02b908006689da66c1c20488d0240f04303c39"
    "76020407b42fabe2ebb9ffffe2feebd9564d4f532053454c462d54455354204f"
    "4b0d0a0d0a52756e6e696e672066726f6d20796f757220656e63727970746564"
    "207661756c742e0d0a0d0a4c69766520636f756e7465723a2000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000055aa"
)
NAME = "VMOS self-test (temporary)"

STEPS = [
    ("disk", "Create an encrypted test disk", "Your vault can create and write an encrypted machine disk."),
    ("boot", "Start a test machine", "QEMU launches and attaches to the encrypted disk."),
    ("screen", "The machine boots from the encrypted disk", "The test program is running inside the machine."),
    ("console", "Browser display is ready", "The display server your browser connects to is answering."),
    ("freeze", "Freeze memory into the vault", "The running machine is saved, encrypted, and shut down."),
    ("thaw", "Resume exactly where it stopped", "The saved machine continues from the same moment, not from a reboot."),
    ("agent", "Helper channel is open", "The private line the in-machine helper will use is ready."),
    ("clean", "Clean up", "The temporary machine and its data are removed."),
]


class Fail(Exception):
    def __init__(self, detail, fix=""):
        super().__init__(detail)
        self.detail, self.fix = detail, fix


def _counter(rows):
    if rows and rows[0].startswith("VMOS SELF-TEST OK") and len(rows) > 4:
        m = re.fullmatch(r"[0-9A-F]{8}", rows[4][14:22])
        if m:
            return int(m.group(0), 16)
    return None


def start(core):
    if core.selftest_job and not core.selftest_job["done"]:
        return core.selftest_job
    if core.runtime.active:
        from .core import VMOSError
        raise VMOSError("A machine is running. Suspend it first (the test needs the memory bay to itself).")
    job = {"id": uuid.uuid4().hex[:8], "done": False, "ok": None, "summary": "", "started": time.time(),
           "steps": [{"id": i, "title": t, "why": w, "status": "pending", "detail": "", "fix": ""} for i, t, w in STEPS]}
    core.selftest_job = job
    threading.Thread(target=_run, args=(core, job), daemon=True).start()
    return job


def _run(core, job):
    steps = {s["id"]: s for s in job["steps"]}
    vid, ctx = None, {}

    def step(sid, fn):
        s = steps[sid]
        s["status"] = "running"
        try:
            s["detail"] = fn() or ""
            s["status"] = "ok"
        except Fail as e:
            s["status"], s["detail"], s["fix"] = "fail", e.detail, e.fix
            raise
        except Exception as e:                                    # unexpected: still show something readable
            s["status"], s["detail"] = "fail", f"{type(e).__name__}: {e}"
            raise Fail(s["detail"])

    try:
        def disk():
            nonlocal vid
            vm = core.create_vm(NAME, size_gb=0.01, mem_mb=64, cpus=1)
            vid = vm["id"]
            core._store(vid).write(0, BOOT_SECTOR)
            return "10 MB test disk written"

        def boot():
            try:
                ctx["info"] = core.open_vm(vid)
            except Exception as e:
                msg, fix = str(e), "Open the System page and fix anything marked red."
                if "apt install qemu-system-x86" in msg:
                    fix = "sudo apt install qemu-system-x86 qemu-utils"
                elif "usermod -aG kvm" in msg:
                    fix = "sudo usermod -aG kvm vmos && sudo systemctl restart vmos"
                elif "enough free memory" in msg:
                    fix = "Free some memory on the server, then run the self-test again."
                raise Fail(msg[:400], fix)
            return "QEMU started" + (" with hardware acceleration" if __import__("os").path.exists("/dev/kvm") else " (software emulation: no /dev/kvm)")

        def screen():
            end, c1 = time.time() + 25, None
            while time.time() < end:
                try:
                    c1 = _counter(core.runtime.vga_text())
                except Exception:
                    c1 = None
                if c1 is not None:
                    break
                time.sleep(0.4)
            if c1 is None:
                rows = [r for r in core.runtime.vga_text() if r.strip()][:2]
                raise Fail("The machine did not run the test program. Screen shows: " + (" / ".join(rows) or "(blank)"),
                           "Check that the vault drive is not full and QEMU is a recent version (8.x).")
            time.sleep(0.8)
            c2 = _counter(core.runtime.vga_text())
            if c2 is None or c2 <= c1:
                raise Fail("The test program started but is not advancing.")
            ctx["c"] = c2
            return f"Banner read from the guest's video memory; counter rising ({c1:,} → {c2:,})"

        def console():
            port = core.console_info()["port"]
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                banner = s.recv(12)
            if not banner.startswith(b"RFB "):
                raise Fail("The display port did not answer like a VNC server.")
            return f"VNC server answering on 127.0.0.1:{port}"

        def freeze():
            import io
            from .crypto import stream_decrypt
            t0 = time.time()
            core.suspend_active()
            f = core._vmdir(vid) / "ram.state.enc"
            blob = f.read_bytes()
            marker = b"VMOS SELF-TEST OK"                    # lives as plain text in the guest's RAM (its own boot sector)
            if marker in blob[8:]:                           # skip the 8-byte file-format header
                raise Fail("The saved memory image contains readable text. It is not encrypted.")
            rd = io.BytesIO(blob)
            rd.read(8)
            plain = b"".join(stream_decrypt(core.vault.subkey(f"ram:{vid}"), rd.read))
            if marker not in plain:                          # proves the scan above is capable of finding text at all
                raise Fail("The saved image could not be decrypted back to the original memory.")
            return f"Saved in {time.time() - t0:.2f} s; {len(blob) / 1024:.0f} KB on disk, unreadable without your key"

        def thaw():
            t0 = time.time()
            info = core.open_vm(vid)
            if not info.get("resumed"):
                raise Fail("The machine cold-booted instead of resuming.")
            end, c3 = time.time() + 15, None
            while time.time() < end and c3 is None:
                c3 = _counter(core.runtime.vga_text())
                time.sleep(0.2)
            if c3 is None or c3 <= ctx["c"]:
                raise Fail("The machine restarted instead of resuming where it stopped.")
            return f"Resumed in {time.time() - t0:.2f} s; counter continued ({ctx['c']:,} → {c3:,})"

        def agent():
            a = core.agent
            if not a or a.closed:
                raise Fail("The helper channel did not open.", "Your QEMU may lack virtio-serial support: sudo apt install qemu-system-x86")
            return "Channel open (the helper itself is installed later, inside your machines)"

        for sid, fn in (("disk", disk), ("boot", boot), ("screen", screen), ("console", console), ("freeze", freeze), ("thaw", thaw), ("agent", agent)):
            step(sid, fn)
    except Fail:
        for s in job["steps"]:
            if s["status"] == "pending":
                s["status"] = "skipped"
    finally:
        def clean():
            try:
                core.stop_active()
            finally:
                if vid:
                    core._purge_vm(vid)
            return "Temporary machine removed"

        try:
            steps["clean"]["status"] = "running"
            steps["clean"]["detail"] = clean()
            steps["clean"]["status"] = "ok"
        except Exception as e:
            steps["clean"]["status"], steps["clean"]["detail"] = "fail", f"{type(e).__name__}: {e}"
        bad = [s for s in job["steps"] if s["status"] == "fail"]
        job["ok"] = not bad
        job["summary"] = "Everything works." if not bad else f"{len(bad)} check{'s' if len(bad) > 1 else ''} failed."
        job["elapsed"] = round(time.time() - job["started"], 1)
        job["finished"] = time.time()
        job["done"] = True
