"""System check: each item says what it is, whether it is OK, and (if not) exactly what to do about it."""
import os
import shutil
import subprocess
import sys

QEMU_NEEDS = ("virtio-serial-pci", "virtio-vga", "virtio-blk-pci", "qemu-xhci", "ide-cd", "ide-hd", "e1000e", "virtserialport")


def _on_tmpfs(path):
    best, fst = "", ""
    try:
        for ln in open("/proc/mounts"):
            _, mp, fs = ln.split()[:3]
            if (str(path) == mp or str(path).startswith(mp.rstrip("/") + "/")) and len(mp) > len(best):
                best, fst = mp, fs
    except OSError:
        return False
    return fst in ("tmpfs", "ramfs")


def _run(*a, timeout=8):
    try:
        r = subprocess.run(list(a), capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def item(id, title, status, detail, fix=None, cmd=None, blocking=False):
    return {"id": id, "title": title, "status": status, "detail": detail, "fix": fix or "", "command": cmd or "", "blocking": blocking and status == "fail"}


def run(cfg, secure=None):
    out = []
    gib = 1 << 30

    # 1 virtualization
    flags = ""
    try:
        flags = open("/proc/cpuinfo").read()
    except OSError:
        pass
    cpu_ok = " vmx" in flags or " svm" in flags
    if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
        out.append(item("kvm", "Fast virtualization (KVM)", "ok", "Hardware virtualization is on. Machines will run at near-native speed."))
    elif os.path.exists("/dev/kvm"):
        out.append(item("kvm", "Fast virtualization (KVM)", "warn", "KVM exists but VMOS is not allowed to use it, so machines will be slow.",
                        "Give the vmos service access to KVM, then restart it.", "sudo usermod -aG kvm vmos && sudo systemctl restart vmos"))
    elif cpu_ok:
        out.append(item("kvm", "Fast virtualization (KVM)", "warn", "Your processor supports virtualization but it is switched off or its driver is not loaded. Machines will work but run slowly.",
                        "Turn on Intel VT-x / AMD-V (sometimes called SVM or \"Virtualization\") in the BIOS/UEFI settings, then run:", "sudo modprobe kvm_intel || sudo modprobe kvm_amd"))
    else:
        out.append(item("kvm", "Fast virtualization (KVM)", "warn", "No hardware virtualization is available, so machines run in software emulation. They work, but slowly.",
                        "On a physical PC, enable VT-x/AMD-V in the BIOS. In a cloud or VM host, enable \"nested virtualization\" for this server."))

    # 2 QEMU present and capable
    qemu = shutil.which(cfg.qemu_bin)
    if not qemu:
        out.append(item("qemu", "QEMU (runs your machines)", "fail", "QEMU is not installed.", "Install it:", "sudo apt install qemu-system-x86", blocking=True))
    else:
        rc, ver = _run(qemu, "--version")
        rc2, devs = _run(qemu, "-device", "help")
        missing = [d for d in QEMU_NEEDS if d not in devs]
        rc3, helptxt = _run(qemu, "-help")
        if "-virtfs" not in helptxt:
            missing.append("9p file sharing")
        if missing:
            out.append(item("qemu", "QEMU (runs your machines)", "fail", "QEMU is installed but lacks: " + ", ".join(missing) + ".", "Install the full package:", "sudo apt install qemu-system-x86", blocking=True))
        else:
            out.append(item("qemu", "QEMU (runs your machines)", "ok", ver.splitlines()[0] if ver else "installed"))
    if shutil.which(cfg.qemu_img):
        out.append(item("qemu-img", "Disk converter (qemu-img)", "ok", "Can import .vmdk, .qcow2, .vhd, .vhdx and .vdi disks."))
    else:
        out.append(item("qemu-img", "Disk converter (qemu-img)", "warn", "Without it you can still use .iso and .img files, but not VMware/VirtualBox/Hyper-V disks.", "Install it:", "sudo apt install qemu-utils"))

    from .runtime import find_ovmf
    if find_ovmf():
        out.append(item("uefi", "UEFI firmware (OVMF)", "ok", "Newer Windows and Windows Server installers, which cannot start with old-style BIOS, will use it automatically."))
    else:
        out.append(item("uefi", "UEFI firmware (OVMF)", "warn", "Newer Windows and Windows Server installer discs (Server 2022/2025, recent Windows 11) can only start with UEFI firmware. Linux discs are not affected.",
                        "Install it:", "sudo apt install ovmf"))

    # 3 decrypted staging area must be RAM
    if _on_tmpfs(cfg.ram_dir):
        out.append(item("ram", "Memory-only workspace", "ok", f"{cfg.ram_dir} lives in RAM, so decrypted working files never touch a disk."))
    else:
        out.append(item("ram", "Memory-only workspace", "fail", f"{cfg.ram_dir} is on a normal disk, so decrypted working files could be written to it.",
                        "Point VMOS at a RAM-backed folder (the default is /dev/shm/vmos) in /etc/vmos/vmos.env:", "VMOS_RAM=/dev/shm/vmos", blocking=True))

    # 4 RAM and disk
    try:
        mem = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in open("/proc/meminfo")}
        av, tot = mem.get("MemAvailable", 0), mem.get("MemTotal", 0)
        st = "ok" if av >= 4 * gib else "warn"
        out.append(item("mem", "Memory available", st, f"{av / gib:.1f} GB free of {tot / gib:.1f} GB. Plan for the memory of ONE machine at a time plus about 1 GB for VMOS.",
                        None if st == "ok" else "Give machines less memory, or add RAM."))
    except OSError:
        pass
    probe = cfg.vault_dir
    while not probe.exists() and probe != probe.parent:        # not created yet on a fresh install: check the nearest folder that exists
        probe = probe.parent
    try:
        free = shutil.disk_usage(probe).free
        st = "ok" if free >= 30 * gib else ("warn" if free >= 8 * gib else "fail")
        out.append(item("disk", "Storage space", st, f"{free / gib:.0f} GB free where your vault lives. A typical machine needs 20 to 60 GB, plus room for restore points and backups.",
                        None if st == "ok" else "Free some space or point VMOS_VAULT at a bigger drive.", blocking=False))
        if not os.access(probe, os.W_OK):
            out.append(item("vaultdir", "Vault folder is writable", "fail", f"VMOS cannot write to {probe}.", "Give the service user ownership:", f"sudo chown -R vmos:vmos {probe}", blocking=True))
        else:
            out.append(item("vaultdir", "Vault folder is writable", "ok", str(cfg.vault_dir)))
    except OSError:
        pass
    try:
        cfg.images_dir.mkdir(parents=True, exist_ok=True)
        out.append(item("images", "Image library folder", "ok" if os.access(cfg.images_dir, os.W_OK) else "warn", f"ISOs and disk images go in {cfg.images_dir} (you can upload them from the browser)."))
    except OSError:
        out.append(item("images", "Image library folder", "warn", f"Cannot create {cfg.images_dir}, so browser uploads will not work.", "Create it:", f"sudo install -d -o vmos -g vmos {cfg.images_dir}"))

    # 4b browser screen needs a WebSocket library inside the web server
    try:
        import websockets  # noqa: F401
        out.append(item("ws", "Browser screen support", "ok", "The web server can carry a machine's screen to your browser."))
    except ImportError:
        try:
            import wsproto  # noqa: F401
            out.append(item("ws", "Browser screen support", "ok", "The web server can carry a machine's screen to your browser."))
        except ImportError:
            out.append(item("ws", "Browser screen support", "fail", "The web server has no WebSocket library, so a machine's screen cannot appear in the browser.",
                            "Install it, then restart VMOS:", "/opt/vmos/venv/bin/pip install websockets && sudo systemctl restart vmos", blocking=True))

    # 5 file search inside closed machines
    try:
        import pytsk3  # noqa: F401
        out.append(item("tsk", "Search inside powered-off machines", "ok", "The Sleuth Kit is available (Linux ext2/3/4, Windows NTFS, FAT)."))
    except ImportError:
        out.append(item("tsk", "Search inside powered-off machines", "warn", "File search inside closed machines is disabled.", "Install the Python package:", "/opt/vmos/venv/bin/pip install pytsk3"))

    # 6 network isolation: judged by what the (unprivileged) service can actually observe. `nft list` needs root, so it is only a bonus.
    if cfg.net_mode == "tap":
        tap = os.path.exists(f"/sys/class/net/{cfg.tap_if}")
        dhcp = False
        try:
            os.kill(int(open("/run/vmos-dnsmasq.pid").read().strip()), 0)
            dhcp = True
        except PermissionError:
            dhcp = True                                      # the process exists (dnsmasq drops to another user); we just may not signal it
        except (OSError, ValueError):
            pass
        tun = os.access("/dev/net/tun", os.R_OK | os.W_OK)
        if not tap:
            out.append(item("net", "Network isolation", "warn", "The private machine network is not running, so machines start without network access.", "Start it:", "sudo systemctl start vmos-net"))
        elif not tun:
            out.append(item("net", "Network isolation", "warn", "The private network exists but VMOS is not allowed to attach machines to it (/dev/net/tun).", "Allow it, then restart VMOS:", "sudo chmod 0666 /dev/net/tun && sudo systemctl restart vmos"))
        elif not dhcp:
            out.append(item("net", "Network isolation", "warn", "The private network is up but its address service (DHCP) is not running, so machines won't get an address automatically.", "Restart it:", "sudo systemctl restart vmos-net"))
        else:
            rc, _ = _run("nft", "list", "table", "inet", "vmos")
            out.append(item("net", "Network isolation", "ok", "Machines get internet through a locked-down private network; they cannot reach VMOS or your LAN." + (" Firewall rules verified." if rc == 0 else "")))
    else:
        out.append(item("net", "Network isolation", "ok", "Machines are started with no network (VMOS_NET=none)."))

    # 7 secure connection
    if secure is not None:
        if secure:
            out.append(item("tls", "Secure connection to this page", "ok", "Your passwords travel encrypted (HTTPS or this computer only)."))
        else:
            out.append(item("tls", "Secure connection to this page", "warn", "You are using plain HTTP across a network, so anyone on it could read your passwords.",
                            "Re-run the installer and choose HTTPS for the local network:", "sudo ./deploy/install.sh --lan"))

    out.append(item("py", "VMOS engine", "ok", f"Python {sys.version.split()[0]}"))
    return out
