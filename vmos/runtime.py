"""QEMU/KVM runtime. Exactly one guest is resident at a time (the 'foreground' VM = SPFA-RAM).
Switching freezes the guest's RAM through an encrypted stream into the vault and releases it."""
import json
import os
import re
import threading as _th
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from .crypto import CHUNK, StreamEnc, stream_decrypt


class RuntimeError_(Exception):
    pass


class Qmp:
    def __init__(self, path, timeout=15):
        end = time.time() + timeout
        while True:
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(str(path))
                break
            except OSError:
                self.s.close()
                if time.time() > end:
                    raise RuntimeError_("QEMU did not expose its control socket")
                time.sleep(0.1)
        self.f = self.s.makefile("rb")
        self.lock = _th.RLock()                      # the UI polls thumbnails while other operations run
        self.f.readline()
        self.cmd("qmp_capabilities")

    def _reply(self):
        while True:
            m = json.loads(self.f.readline() or "{}")
            if "return" in m:
                return m["return"]
            if "error" in m:
                raise RuntimeError_(m["error"].get("desc", str(m["error"])))
            if not m:
                raise RuntimeError_("QMP connection closed")

    def cmd(self, execute, **args):
        with self.lock:
            self.s.sendall(json.dumps({"execute": execute, "arguments": args}).encode() + b"\n")
            return self._reply()

    def getfd(self, name, fd):
        msg = json.dumps({"execute": "getfd", "arguments": {"fdname": name}}).encode() + b"\n"
        with self.lock:
            socket.send_fds(self.s, [msg], [fd])
            return self._reply()

    def close(self):
        self.s.close()


OVMF_PAIRS = (("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
              ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
              ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
              ("/usr/share/edk2-ovmf/x64/OVMF_CODE.fd", "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"))


def find_ovmf(cfg=None):
    """(code, vars) of an installed UEFI firmware pair, or None. The two files must come from the same build, so they are only ever used as a pair."""
    env = os.environ.get("VMOS_OVMF_CODE"), os.environ.get("VMOS_OVMF_VARS")
    pairs = ([env] if all(env) else []) + list(OVMF_PAIRS)
    for code, vars_ in pairs:
        if os.path.isfile(code) and os.path.isfile(vars_):
            return code, vars_
    return None


def kvm_usable() -> bool:
    """Whether hardware virtualization can really be used (the device exists and this program may open it)."""
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


# --- Screen stream: optional Open H.264 VNC encoding -------------------------------------------
# The screen is QEMU's built-in VNC server, consumed by noVNC. Classic VNC is change-driven (a
# static screen sends nothing), but when a large region changes - dragging a window, scrolling, a
# video - it resends that whole region as fresh JPEG/Tight images every frame. A QEMU built with the
# "Open H.264 Encoding" (GStreamer) encodes the moving region as inter-frame video instead, while
# still sending nothing when the screen is static. That encoder is a BUILD-TIME feature of QEMU
# (out-of-tree at the time of writing), so a stock QEMU does not have it. We therefore never pass the
# h264 option blind: we ask the actual qemu binary which -vnc options it understands and add only what
# it advertises, so a server without a capable QEMU (or a capable one with no usable encoder) is
# untouched and keeps the standard lossy path. The client must also offer the encoding (an H.264-aware
# noVNC build); when it does not, a capable QEMU simply falls back to the usual encodings.
_VNC_H264_OPTS: dict[str, frozenset] = {}            # cache: qemu_bin -> supported -vnc option names


def _parse_vnc_help(text: str) -> set:
    """The h264 -vnc option names a `qemu -vnc help` listing offers (empty on a stock build)."""
    names = {m.group(1) for m in re.finditer(r"(?m)^\s*([a-z0-9][a-z0-9-]*)=", text or "")}
    return {n for n in ("h264", "h264-encoders") if n in names}


def vnc_h264_opts(qemu_bin: str) -> frozenset:
    """Which H.264 -vnc options this qemu build understands (empty set on a stock build). Cached per binary."""
    if qemu_bin not in _VNC_H264_OPTS:
        try:
            out = subprocess.run([qemu_bin, "-vnc", "help"], capture_output=True, text=True, timeout=10)
            text = (out.stdout or "") + (out.stderr or "")
        except Exception:
            text = ""
        _VNC_H264_OPTS[qemu_bin] = frozenset(_parse_vnc_help(text))
    return _VNC_H264_OPTS[qemu_bin]


def vnc_extra(cfg) -> str:
    """The extra ',h264=on[,h264-encoders=...]' for the -vnc line, or '' when it is off or the qemu build cannot do it.
       Off by default: switched on by the admin setting (cfg.vnc_h264, from 'video:h264') or VMOS_VNC_H264=1, and ALWAYS
       gated by what the qemu binary actually advertises - so it can never stop a machine starting on a server without it."""
    want = bool(getattr(cfg, "vnc_h264", False)) or os.environ.get("VMOS_VNC_H264") == "1"
    if not want:
        return ""
    supported = vnc_h264_opts(getattr(cfg, "qemu_bin", "qemu-system-x86_64"))
    if "h264" not in supported:
        return ""                                    # a capable QEMU is not installed: stay on the standard path
    extra = ",h264=on"
    enc = (getattr(cfg, "vnc_h264_encoders", "") or os.environ.get("VMOS_VNC_H264_ENCODERS", "")).strip()
    if enc and "h264-encoders" in supported:
        extra += f",h264-encoders={enc}"
    return extra


def kvm_problem(path="/dev/kvm") -> dict | None:
    """Why this program cannot use hardware virtualization, in plain words, and the command that fixes it: {"detail", "fix", "cmd"}; None when it can (or the device does not exist).
    The usual cause on a server where the device exists is that the device belongs to a group number that is not the 'kvm' group the VMOS services are in (it is made early in the start-up,
    before the group list is read), so the machines silently run in slow software emulation."""
    import grp
    if not os.path.exists(path) or os.access(path, os.R_OK | os.W_OK):
        return None
    try:
        gid = os.stat(path).st_gid
    except OSError:
        return None
    try:
        owner = grp.getgrgid(gid).gr_name
    except KeyError:
        owner = None
    try:
        kvm_gid = grp.getgrnam("kvm").gr_gid
    except KeyError:
        kvm_gid = None
    if kvm_gid is not None and kvm_gid != gid:
        who = f"the group '{owner}'" if owner else f"group number {gid}, which does not exist"
        return {"detail": f"KVM is there, but {path} belongs to {who}, not to the 'kvm' group that Yado One is in, so Yado One cannot use it and machines run in slow software emulation.",
                "fix": "Give the device to the kvm group (takes effect at once; updating Yado One makes this happen by itself at every start):",
                "cmd": f"sudo chgrp kvm {path} && sudo chmod 660 {path}"}
    return {"detail": "KVM exists but Yado One is not allowed to use it, so machines will be slow.",
            "fix": "Give the vmos service access to KVM, then restart it.", "cmd": "sudo usermod -aG kvm vmos && sudo systemctl restart vmos"}


def host_is_amd() -> bool:
    try:
        return "AuthenticAMD" in open("/proc/cpuinfo").read(4096)
    except OSError:
        return False


# Windows machines (the "compat" profile). Windows 11 is far less forgiving than Linux about what the processor looks like, and "-cpu max" hands the machine every feature the
# server's own processor offers, including ones a nested or hybrid-core processor reports only half of. That is a known cause of the blue screen SYSTEM_THREAD_EXCEPTION_NOT_HANDLED
# (0x7E) while Windows 11 is starting or installing, and so is software emulation (no hardware virtualization), which Windows 11 does not survive. With hardware virtualization, an
# AMD server hands Windows its own processor type (an Intel type on an AMD processor asks for features it does not have), with the virtualization extensions hidden so Windows does not
# try to start its own hypervisor inside the machine; an Intel server gets a fixed, ordinary processor (a 2015 Intel Core, which every Windows 11 requirement is met by). Both get the
# timer and spin-lock help that Windows itself asks a hypervisor for (the same four switches libvirt sets for every Windows guest).
WIN_CPU = "Skylake-Client-noTSX-IBRS"
WIN_CPU_AMD = "host,-svm"
WIN_HV = "hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"


def cpu_plan(vm, kvm: bool) -> dict:
    """The accelerator, processor and processor layout for this machine. Windows machines get the fixed processor when hardware virtualization is available (software emulation
    only ever offers what it can imitate, so it keeps "max" there). One socket with all the cores: Windows Home runs on a single socket, so a processor per socket would leave it one."""
    if vm.get("profile") != "compat":
        return {"accel": ["-accel", "kvm", "-accel", "tcg"], "cpu": "max", "smp": str(vm["cpus"]), "kvm": kvm}
    n = int(vm["cpus"])
    cpu = f"{WIN_CPU_AMD if host_is_amd() else WIN_CPU},{WIN_HV}" if kvm else "max"
    return {"accel": ["-accel", "kvm"] if kvm else ["-accel", "tcg"], "cpu": cpu, "smp": f"{n},sockets=1,cores={n},threads=1", "kvm": kvm}


def build_cmd(cfg, vm, nbd_sock, qmp_path, vnc_display, ram_vm_dir, incoming=False, net=None, netdev=None, export_prefix=""):
    """export_prefix: with several machines awake, each has its own disks on the disk server, named after it (the prefix is "<machine id>-"); alone it is empty.
       profile 'virtio' (default): fast paravirtual devices - Linux, BSD, most modern systems.
       profile 'compat': SATA disk + Intel NIC + standard VGA - what Windows installers and older systems can use without extra drivers.
       A compat machine's own disk can be switched to virtio independently of the rest (disk: "virtio"), the same way its display already can: for a Windows that was installed
       on SATA for setup reliability and later given the virtio-blk driver, without touching its Intel NIC. Converting an already-installed machine's own boot disk needs the
       driver registered as boot-start BEFORE the switch, or Windows blue-screens (INACCESSIBLE_BOOT_DEVICE): see the machine settings dialog's own warning about this."""
    compat = vm.get("profile") == "compat"
    disk_virtio = not compat or vm.get("disk") == "virtio"
    xp = export_prefix
    plan = cpu_plan(vm, kvm_usable())
    c = [cfg.qemu_bin, "-name", vm["id"], "-pidfile", f"{cfg.run_dir}/{vm['id']}.pid", *plan["accel"], "-machine", "q35,pflash0=fwcode,pflash1=fwvars" if vm.get("uefi") else "q35", "-cpu", plan["cpu"],
         "-m", str(vm["mem"]), "-smp", plan["smp"], "-device", "VGA" if compat and vm.get("display") != "virtio" else "virtio-vga", "-display", "none",
         "-vnc", f"127.0.0.1:{vnc_display},password=on,lossy=on" + vnc_extra(cfg), "-qmp", f"unix:{qmp_path},server=on,wait=off",
         "-rtc", ("base=localtime,driftfix=slew" if plan["kvm"] else "base=localtime") if compat else "base=utc",
         "-blockdev", f"driver=nbd,node-name=d0,server.type=unix,server.path={nbd_sock},export={xp}disk0",
         "-device", "virtio-blk-pci,drive=d0,bootindex=1" if disk_virtio else "ide-hd,drive=d0,bus=ide.0,bootindex=1",
         "-device", "qemu-xhci", "-device", "usb-tablet"]
    if vm.get("uefi"):
        # UEFI firmware: the code is a read-only host file; the firmware's settings (boot entries Windows writes during install) live in an encrypted store of their own.
        fw = find_ovmf(cfg)
        if not fw:
            raise RuntimeError_("This machine needs UEFI firmware, which is not installed on the server. Run: sudo apt install ovmf")
        c += ["-blockdev", f"driver=file,node-name=fwcode,filename={fw[0]},read-only=on",
              "-blockdev", f"driver=nbd,node-name=fwvars,server.type=unix,server.path={nbd_sock},export={xp}nvram"]
    if vm.get("has_cdrom"):
        # Each q35 SATA port (ide.0 ... ide.5) holds exactly ONE drive, so every drive is given its own port. When the disk is on SATA it
        # owns ide.0; once it is virtio-blk (by profile or by the disk override) the disk is not on SATA at all, so the install disc keeps ide.0 (as it always has, which keeps older frozen machines resumable).
        p0 = 0 if disk_virtio else 1
        c += ["-blockdev", f"driver=nbd,node-name=cd0,server.type=unix,server.path={nbd_sock},export={xp}cdrom,read-only=on",
              "-device", f"ide-cd,drive=cd0,bus=ide.{p0},bootindex=2"]
        if vm.get("unattend"):                      # Windows setup disc (answer file); never a boot device
            c += ["-blockdev", f"driver=nbd,node-name=cd1,server.type=unix,server.path={nbd_sock},export={xp}unattend,read-only=on",
                  "-device", f"ide-cd,drive=cd1,bus=ide.{p0 + 1}"]
    if vm.get("drivers"):
        # The Windows drivers disc (virtio-win): a public disc kept on the server, shared by every Windows machine, read-only, never a boot device. It always has the SATA port ide.3,
        # whether or not the installer disc is still attached, so that a machine sees the same hardware before and after the installer is removed.
        c += ["-blockdev", f"driver=file,node-name=cd2,filename={vm['drivers']},read-only=on", "-device", "ide-cd,drive=cd2,bus=ide.3"]
    # A volume goes on virtio-blk whenever the disk itself would (by profile or by the disk override), and also once the Windows drivers disc is attached even
    # without that override yet: the driver is then reachable inside the machine, and a disposable virtio volume is how its boot disk is safely converted later
    # (Windows needs to see a virtio-blk device and register the driver as boot-start BEFORE the boot disk itself switches, or it blue-screens on the next start).
    # A plain compat machine with no drivers disc is untouched: its volumes stay exactly as they were.
    vol_virtio = disk_virtio or bool(vm.get("drivers"))
    for i, v in enumerate(vm.get("volumes") or []):
        # Volumes (vmos/stor/): extra disks the administrator gave this machine, on the disk server like its own disk. Named by serial inside the machine ("YADO-<id>"), so they are found
        # whatever they are called there. A Windows-style machine on SATA gets them on a second SATA controller (the built-in one has no free port: disk, disc, setup disc and drivers disc use four).
        c += ["-blockdev", f"driver=nbd,node-name=v{i},server.type=unix,server.path={nbd_sock},export={xp}{v['export']}" + (",read-only=on" if v.get("ro") else "")]
        if vol_virtio:
            c += ["-device", f"virtio-blk-pci,drive=v{i},serial={v['serial']}"]
        else:
            if i == 0:
                c += ["-device", "ahci,id=ahci1"]
            c += ["-device", f"ide-hd,drive=v{i},bus=ahci1.{i},serial={v['serial']}"]
    nic = "e1000e" if compat else "virtio-net-pci"
    # The NIC is ALWAYS present so a frozen machine resumes whether or not the host network is up. Only its backend differs:
    # the real private tap, or an isolated dead-end (restrict=on: the guest sees a link but can reach nothing).
    # netdev = this machine's own port on its zone's network ({"ifname", "mac"}, made by the firewall); without one, the older shared tap is used.
    ifname = (netdev or {}).get("ifname") or cfg.tap_if
    backend = f"tap,id=n0,ifname={ifname},script=no,downscript=no" if (net or cfg.net_mode) == "tap" else "user,id=n0,restrict=on"
    mac = f",mac={netdev['mac']}" if netdev and netdev.get("mac") and (net or cfg.net_mode) == "tap" else ""
    c += ["-netdev", backend, "-device", f"{nic},netdev=n0{mac}"]
    if cfg.qemu_sandbox:
        c += ["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    if incoming:
        c += ["-incoming", "defer"]
    return c


def accel_note() -> str:
    """Why a Windows machine is about to run slowly and may crash, and what to do about it (shown when it starts)."""
    if os.path.exists("/dev/kvm"):
        pr = kvm_problem() or {}
        return ("This Windows machine is running in very slow software emulation and is likely to crash (blue screen). " + pr.get("detail", "Yado One cannot use hardware virtualization.")
                + " Run on the server:  " + pr.get("cmd", "sudo usermod -aG kvm vmos && sudo systemctl restart vmos") + "  then start the machine again.")
    return ("This server has no hardware virtualization, so this Windows machine runs in very slow software emulation, and Windows 11 may crash (blue screen) or take hours to install. "
            "If the server is a Hyper-V machine, shut it down and run on the Windows computer, in PowerShell as Administrator:  Set-VMProcessor -VMName <name of the server> -ExposeVirtualizationExtensions $true  then start it again.")


def kill_stale_qemu(run_dir):
    """A crash or `kill -9` of the control plane can leave QEMU processes running, holding RAM and dead sockets. Stop only OUR machines."""
    import signal
    n = 0
    for pf in Path(run_dir).glob("*.pid"):
        try:
            pid = int(pf.read_text().strip())
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            if b"-name" in cmd and any(a.startswith(b"qemu-system") or b"/qemu-system" in a for a in cmd[:1]) and pf.stem.encode() in cmd:
                os.kill(pid, signal.SIGKILL)
                n += 1
        except (OSError, ValueError):
            pass
        pf.unlink(missing_ok=True)
    return n


class Runtime:
    def __init__(self, cfg):
        self.cfg, self.proc, self.vm_id, self.qmp, self.log = cfg, None, None, None, None
        self._drop = None                                    # the drive of the file-drop disc that is plugged in, if any
        self.last_exit = None                                # how the last QEMU that ended on its own ended: {"vm": id, "code": n}; n < 0 means a signal (9: the kernel ran out of memory, or someone killed it)

    @property
    def active(self):
        return self.vm_id if self.proc and self.proc.poll() is None else None

    def _wait_status(self, want, timeout=60, fail=None):
        end = time.time() + timeout
        while time.time() < end:
            if self.qmp.cmd("query-status")["status"] in want:
                return
            if fail and fail():                              # the data feeder already knows it is hopeless: don't wait out the clock
                raise RuntimeError_(fail())
            time.sleep(0.2)
        raise RuntimeError_(f"guest did not reach {want}")

    @staticmethod
    def _free_display():
        for d in range(0, 100):
            with socket.socket() as s:
                try:
                    s.bind(("127.0.0.1", 5900 + d))
                    return d
                except OSError:
                    continue
        raise RuntimeError_("no free VNC port in 5900-5999")

    def start(self, vm, nbd_sock, ram_state=None, key=None, vnc_display=None, netdev=None, net_note="", export_prefix=""):
        c = self.cfg
        vnc_display = self._free_display() if vnc_display is None else vnc_display
        rvm = c.ram_dir / vm["id"]
        rvm.mkdir(parents=True, exist_ok=True)
        c.run_dir.mkdir(parents=True, exist_ok=True)
        net, note = c.net_mode, ""
        if vm.get("offline"):                                # the person said this machine needs no network: it gets a link to nothing, and no port on any zone
            net = "none"
        port = (netdev or {}).get("ifname") or c.tap_if
        if net == "tap" and not Path(f"/sys/class/net/{port}").exists():           # private network not running: start offline rather than not at all
            net, note = "none", net_note or "The private machine network isn't running, so this machine started without network access. See the System page."
        try:
            info = self._launch(vm, nbd_sock, ram_state, key, vnc_display, rvm, net, netdev, export_prefix)
        except RuntimeError_ as e:
            if net == "tap" and re.search(r"/dev/net/tun|ifname|tap", str(e), re.I):   # tap exists but cannot be attached (permissions): still start
                info = self._launch(vm, nbd_sock, ram_state, key, vnc_display, rvm, "none", netdev, export_prefix)
                note = "Yado One couldn't attach this machine to its private network (permission problem on /dev/net/tun), so it started without network access. See the System page."
            else:
                raise
        info["network_note"] = note
        if vm.get("profile") == "compat" and not kvm_usable():
            info["accel_note"] = accel_note()
        return info

    def _launch(self, vm, nbd_sock, ram_state, key, vnc_display, rvm, net, netdev=None, export_prefix=""):
        c = self.cfg
        qmp_path = c.run_dir / f"{vm['id']}.qmp"
        qmp_path.unlink(missing_ok=True)
        cmd = build_cmd(c, vm, nbd_sock, qmp_path, vnc_display, rvm, incoming=bool(ram_state), net=net, netdev=netdev, export_prefix=export_prefix)
        self.log = open(rvm / "qemu.log", "wb")
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=self.log)
        self.vm_id = vm["id"]
        try:
            self.qmp = Qmp(qmp_path)
            pw = secrets.token_urlsafe(9)
            self.qmp.cmd("set_password", protocol="vnc", password=pw)
            if ram_state:
                self._thaw(ram_state, key)
            return {"vnc": f"127.0.0.1:{5900 + vnc_display}", "port": 5900 + vnc_display, "vnc_password": pw, "resumed": bool(ram_state)}
        except Exception as e:
            tail = ""
            try:
                self.log.flush()
                tail = (rvm / "qemu.log").read_text(errors="replace").strip()[-500:]
            except Exception:
                pass
            self.kill()
            if tail:
                raise RuntimeError_(f"{e} QEMU said: {tail}") from e
            raise

    def screendump(self):
        """Raw PPM of the guest display (works for text and graphics modes)."""
        p = self.cfg.ram_dir / self.vm_id / f"screen-{secrets.token_hex(4)}.ppm"
        try:
            self.qmp.cmd("screendump", filename=str(p))
            return p.read_bytes()
        finally:
            p.unlink(missing_ok=True)

    def vga_text(self):
        """25 rows of the legacy text-mode screen, read straight from the guest's video memory (authoritative, not a picture)."""
        p = self.cfg.ram_dir / self.vm_id / f"vga-{secrets.token_hex(4)}.bin"
        try:
            self.qmp.cmd("pmemsave", val=0xB8000, size=4000, filename=str(p))
            raw = p.read_bytes()
        finally:
            p.unlink(missing_ok=True)
        return [bytes(raw[r * 160:(r + 1) * 160:2]).decode("latin1").rstrip() for r in range(25)]

    def screendump_png(self):
        from .png import ppm_to_png
        return ppm_to_png(self.screendump())

    def exited(self):
        """vm id if the QEMU process died on its own (guest powered off or crashed), else None."""
        if self.proc is not None and self.proc.poll() is not None:
            self.last_exit = {"vm": self.vm_id, "code": self.proc.returncode}
            return self.vm_id
        return None

    def request_powerdown(self):
        self.qmp.cmd("system_powerdown")                  # ACPI power button: the guest shuts itself down cleanly

    def _thaw(self, path, key):
        r, w = os.pipe()
        bad = []

        def feed():
            try:
                with open(path, "rb") as f:
                    if f.read(8) != b"VMOSRAM1":
                        raise ValueError("not a Yado One memory image")
                    for chunk in stream_decrypt(key, f.read):
                        os.write(w, chunk)
            except Exception as e:
                bad.append(f"The saved memory image is unreadable ({e}).")
            finally:
                os.close(w)

        t = threading.Thread(target=feed, daemon=True)
        t.start()
        self.qmp.getfd("mig", r)
        os.close(r)
        self.qmp.cmd("migrate-incoming", uri="fd:mig")
        self._wait_status(("paused", "postmigrate"), 120, fail=lambda: bad[0] if bad else None)
        t.join(5)
        self.qmp.cmd("cont")

    def _hmp(self, line):
        """A command of QEMU's text monitor (some things, like marking a drive as a CD, can only be asked for there). Returns what it printed."""
        return str(self.qmp.cmd("human-monitor-command", **{"command-line": line}) or "").strip()

    def drop_attach(self, iso_path):
        """Plug a disc of the person's files into the running machine as a USB CD drive (read-only for the machine), taking out the one that was there.

        It has to be the "usb-storage" device: that is the one that runs at USB 3 speed. The simpler "usb-bot" runs at the old full speed, which the
        machine's USB 3 controller never reports to the operating system: Windows and Linux alike never see the drive, though QEMU lists it. Only a
        legacy drive made with media=cdrom is shown to the machine as a CD drive rather than a flash drive, which is why the text monitor is used."""
        if not self.qmp:
            raise RuntimeError_("The machine is not running.")
        self.drop_eject()
        drv = "vmosdrop" + os.urandom(3).hex()
        path = str(iso_path).replace(",", ",,")
        out = self._hmp(f"drive_add 0 if=none,id={drv},file={path},format=raw,media=cdrom,readonly=on")
        if out != "OK":
            raise RuntimeError_(out or "QEMU did not take the disc.")
        self._drop = drv
        try:
            self.qmp.cmd("device_add", driver="usb-storage", id="vmosdropusb", drive=drv, bus="usb-bus.0", removable=True)
        except RuntimeError_:
            self.drop_eject()
            raise

    def drop_eject(self):
        """Take the file-drop disc out, if one is plugged in. A frozen machine cannot be resumed with it plugged in, so this is done before freezing."""
        drv, self._drop = self._drop, None
        if not drv or not self.qmp:
            return
        try:
            self.qmp.cmd("device_del", id="vmosdropusb")
        except RuntimeError_:
            pass                                               # already gone
        end = time.time() + 5
        while True:                                            # the drive can only be removed once the machine has really let go of it
            out = self._hmp(f"drive_del {drv}")
            if not out or "not found" in out:
                return
            if time.time() > end:
                raise RuntimeError_(out)
            time.sleep(0.1)

    def freeze(self, out_path, key):
        """Stop the guest, stream its RAM+device state through AES-GCM into the vault, then quit QEMU."""
        self.drop_eject()
        r, w = os.pipe()
        err = []

        def drain():
            try:
                enc = StreamEnc(key)
                tmp = str(out_path) + ".tmp"
                with open(tmp, "wb") as f, os.fdopen(r, "rb", buffering=0) as src:
                    f.write(b"VMOSRAM1")
                    while chunk := src.read(CHUNK):
                        f.write(enc.seal(chunk))
                    f.write(enc.seal(b"", final=True))
                    f.flush(); os.fsync(f.fileno())
                os.replace(tmp, out_path)
            except Exception as e:  # pragma: no cover
                err.append(e)

        t = threading.Thread(target=drain)
        t.start()
        self.qmp.cmd("stop")
        self.qmp.getfd("mig", w)
        os.close(w)
        self.qmp.cmd("migrate", uri="fd:mig")
        end = time.time() + 300
        while True:
            st = self.qmp.cmd("query-migrate").get("status")
            if st == "completed":
                break
            if st in ("failed", "cancelled") or time.time() > end:
                self.qmp.cmd("cont")
                raise RuntimeError_(f"RAM freeze failed ({st})")
            time.sleep(0.1)
        t.join(30)
        if err:
            raise RuntimeError_(f"RAM freeze failed: {err[0]}")
        self.stop()

    def stop(self):
        try:
            if self.qmp:
                self.qmp.cmd("quit")
        except Exception:
            pass
        self.kill()

    def kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.qmp:
            self.qmp.close()
        if self.log:
            self.log.close()
        if self.vm_id:
            shutil.rmtree(self.cfg.ram_dir / self.vm_id, ignore_errors=True)   # purge staged RAM files
        self.proc = self.qmp = self.vm_id = self._drop = None


class Pool:
    """Several machines awake at once: one Runtime (one QEMU) for each. One of them is "in front" (the one the console shows); the others keep running behind it.

    A Pool looks like a Runtime to code that only asks "which machine is awake" (`active` is the one in front), and it adds what several machines need:
    `running()`, `get(vid)` and `show(vid)`. Each machine has its own disks on the disk server (names start with "<machine id>-") so they never meet."""
    multi = True

    def __init__(self, cfg, make=None):
        self.cfg, self.make = cfg, make or Runtime
        self.rts: dict = {}                                  # machine id -> its Runtime, oldest first
        self.fg = None
        self.last_exit = None                                # how the last machine that ended on its own ended (see Runtime.last_exit)

    def running(self):
        return [v for v, r in list(self.rts.items()) if r.active == v]

    def get(self, vid):
        r = self.rts.get(vid)
        return r if r is not None and r.active == vid else None

    @property
    def active(self):
        """The machine in front; when it has gone, the one that was started last."""
        if self.fg and self.get(self.fg):
            return self.fg
        live = self.running()
        return live[-1] if live else None

    def show(self, vid):
        if not self.get(vid):
            raise RuntimeError_("That machine is not running.")
        self.fg = vid
        return vid

    def start(self, vm, nbd_sock, ram_state=None, key=None, **kw):
        rt = self.make(self.cfg)
        info = rt.start(vm, nbd_sock, ram_state, key, export_prefix=f"{vm['id']}-", **kw)
        self.rts.pop(vm["id"], None)
        self.rts[vm["id"]] = rt
        self.fg = vm["id"]
        return info

    def exited_all(self):
        """The machines whose QEMU ended on its own (the guest powered off or crashed): [(vm id, exit code)]. Each is cleaned up and forgotten."""
        out = []
        for vid, rt in list(self.rts.items()):
            dead = rt.exited() if hasattr(rt, "exited") else None
            if dead:
                code = (getattr(rt, "last_exit", None) or {}).get("code")
                self.last_exit = {"vm": vid, "code": code}
                rt.kill()
                self.rts.pop(vid, None)
                out.append((vid, code))
            elif rt.active != vid:                           # it has stopped some other way: nothing is left of it
                self.rts.pop(vid, None)
        return out

    def forget(self, vid):
        """The machine has been stopped or frozen: drop its Runtime."""
        r = self.rts.pop(vid, None)
        if self.fg == vid:
            self.fg = None
        return r

    def __getattr__(self, name):
        """What a single Runtime offers (the screen of the machine in front, say) is answered by the machine in front."""
        if name.startswith("_") or name in ("rts", "fg", "cfg", "make", "last_exit"):
            raise AttributeError(name)
        vid = self.active
        rt = self.rts.get(vid) if vid else None
        if rt is None:
            raise AttributeError(name)
        return getattr(rt, name)
